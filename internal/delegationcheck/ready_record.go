package delegationcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/service"
)

// runtimeReadyRecord mirrors the daemon's run/ready.json file. It is decoded
// strictly: unknown members and missing or inconsistent mode/state/predicate
// fields reject the whole record rather than falling back to an untyped
// legacy payload.
type runtimeReadyRecord struct {
	Version            int         `json:"v"`
	PID                int         `json:"pid"`
	Started            string      `json:"started"`
	DataDir            string      `json:"data_dir"`
	APIAddr            string      `json:"api_addr"`
	Listen             string      `json:"listen,omitempty"`
	At                 string      `json:"at"`
	Mode               string      `json:"mode"`
	Roles              []string    `json:"roles"`
	Profile            string      `json:"profile,omitempty"`
	State              string      `json:"state"`
	Ready              bool        `json:"ready"`
	Reason             string      `json:"reason,omitempty"`
	Predicates         []Predicate `json:"predicates"`
	Readiness          *LiveReport `json:"readiness"`
	ClockUncertaintyMS int         `json:"clock_uncertainty_ms,omitempty"`
	PolicyIssuedAt     string      `json:"policy_issued_at,omitempty"`
	PolicyNotAfter     string      `json:"policy_not_after,omitempty"`
}

// runtimeReady is the validated startup report plus the effective startup
// clock uncertainty threshold and the temporal policy window captured when the
// daemon loaded its configuration and policy.
type runtimeReady struct {
	report           *LiveReport
	clockUncertainty time.Duration
	policyIssuedAt   string
	policyNotAfter   string
}

// lockHolderPID resolves the process holding run/daemon.lock. It is a variable
// so tests can exercise the unavailable-ownership path; production uses
// config.LockHolderPID.
var lockHolderPID = config.LockHolderPID

// runtimeReadyReport returns the running daemon's published readiness when
// the daemon lock is held by another live process, run/ready.json passes the
// strict record schema and process-identity checks, and the recorded PID is
// proven to hold the lock. Unknown lock ownership is never accepted: the
// caller falls back to disk derivation instead.
func runtimeReadyReport(dataDir string) (*runtimeReady, bool) {
	lockPath := filepath.Join(dataDir, "run", "daemon.lock")
	held, err := config.LockHeld(lockPath)
	if err != nil || !held {
		return nil, false
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "run", "ready.json"))
	if err != nil {
		return nil, false
	}
	rec, err := decodeRuntimeReadyRecord(raw)
	if err != nil {
		return nil, false
	}
	abs, aerr := filepath.Abs(dataDir)
	if aerr != nil || !filepath.IsAbs(rec.DataDir) || filepath.Clean(rec.DataDir) != filepath.Clean(abs) {
		return nil, false
	}
	holder, known := lockHolderPID(lockPath)
	if !known || holder <= 0 || holder != rec.PID {
		return nil, false
	}
	started, perr := time.Parse(time.RFC3339, rec.Started)
	if perr != nil {
		return nil, false
	}
	actual, perr := service.ProcessStart(rec.PID)
	if perr != nil || !actual.Truncate(time.Second).Equal(started.Truncate(time.Second)) {
		return nil, false
	}
	if rec.Readiness == nil {
		return nil, false
	}
	rep := *rec.Readiness
	if err := validateLiveReport(&rep); err != nil {
		return nil, false
	}
	if rep.Mode != rec.Mode || rep.Ready != rec.Ready || rep.State != rec.State ||
		rep.Reason != rec.Reason || !slices.Equal(rep.Roles, rec.Roles) ||
		!slices.Equal(rep.Predicates, rec.Predicates) {
		return nil, false
	}
	rep.Source = "runtime"
	rep.Roles = append([]string{}, rep.Roles...)
	rep.Predicates = append([]Predicate{}, rep.Predicates...)
	return &runtimeReady{
		report:           &rep,
		clockUncertainty: time.Duration(rec.ClockUncertaintyMS) * time.Millisecond,
		policyIssuedAt:   rec.PolicyIssuedAt,
		policyNotAfter:   rec.PolicyNotAfter,
	}, true
}

// validateRuntimeReadySchema walks the JSON document against the exact
// runtimeReadyRecord schema before encoding/json sees it. It rejects repeated
// member names, any member whose name is not an exact, case-sensitive schema
// member at every depth, and missing or null required booleans (ready on both
// report levels and ok on every predicate); encoding/json would otherwise match
// struct fields case-insensitively or decode missing/null booleans as false.
func validateRuntimeReadySchema(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := validateJSONValue(dec, reflect.TypeOf(runtimeReadyRecord{})); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing JSON content in ready record")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, typ reflect.Type) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return validateJSONToken(dec, tok, typ)
}

func validateJSONToken(dec *json.Decoder, tok json.Token, typ reflect.Type) error {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if tok == nil {
		return nil
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		if typ.Kind() != reflect.Struct {
			return fmt.Errorf("JSON object where %s is expected in ready record", typ)
		}
		fields := jsonFieldTypes(typ)
		requiredBools := requiredBoolMembers(typ)
		requiredObjects := requiredObjectMembers(typ)
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("JSON object member name is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON member %q in ready record", key)
			}
			seen[key] = true
			fieldType, ok := fields[key]
			if !ok {
				return fmt.Errorf("unknown JSON member %q in ready record", key)
			}
			if slices.Contains(requiredBools, key) {
				valTok, err := dec.Token()
				if err != nil {
					return err
				}
				if valTok == nil {
					return fmt.Errorf("JSON member %q in ready record must be a non-null boolean", key)
				}
				if _, ok := valTok.(bool); !ok {
					return fmt.Errorf("JSON member %q in ready record must be a boolean", key)
				}
				continue
			}
			if slices.Contains(requiredObjects, key) {
				valTok, err := dec.Token()
				if err != nil {
					return err
				}
				if valTok == nil {
					return fmt.Errorf("JSON member %q in ready record must be a non-null object", key)
				}
				if err := validateJSONToken(dec, valTok, fieldType); err != nil {
					return err
				}
				continue
			}
			if err := validateJSONValue(dec, fieldType); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		for _, name := range requiredBools {
			if !seen[name] {
				return fmt.Errorf("ready record is missing required boolean member %q", name)
			}
		}
		for _, name := range requiredObjects {
			if !seen[name] {
				return fmt.Errorf("ready record is missing required object member %q", name)
			}
		}
	case '[':
		if typ.Kind() != reflect.Slice && typ.Kind() != reflect.Array {
			return fmt.Errorf("JSON array where %s is expected in ready record", typ)
		}
		for dec.More() {
			if err := validateJSONValue(dec, typ.Elem()); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}

// requiredBoolMembers lists the members that must be present, non-null JSON
// booleans on a given schema type.
func requiredBoolMembers(typ reflect.Type) []string {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch typ {
	case reflect.TypeOf(runtimeReadyRecord{}):
		return []string{"ready"}
	case reflect.TypeOf(LiveReport{}):
		return []string{"ready"}
	case reflect.TypeOf(Predicate{}):
		return []string{"ok"}
	}
	return nil
}

// requiredObjectMembers lists the members that must be present, non-null JSON
// objects on a given schema type.
func requiredObjectMembers(typ reflect.Type) []string {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == reflect.TypeOf(runtimeReadyRecord{}) {
		return []string{"readiness"}
	}
	return nil
}

func jsonFieldTypes(typ reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.PkgPath != "" {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" {
			name = f.Name
		}
		fields[name] = f.Type
	}
	return fields
}

func decodeRuntimeReadyRecord(raw []byte) (runtimeReadyRecord, error) {
	var rec runtimeReadyRecord
	if err := validateRuntimeReadySchema(raw); err != nil {
		return rec, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return rec, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return rec, errors.New("trailing JSON content in ready record")
	}
	if rec.Version != ReportVersion {
		return rec, fmt.Errorf("ready record version %d is not %d", rec.Version, ReportVersion)
	}
	if rec.PID <= 0 {
		return rec, errors.New("ready record names no pid")
	}
	if _, err := time.Parse(time.RFC3339, rec.Started); err != nil {
		return rec, fmt.Errorf("ready record started %q is not RFC 3339", rec.Started)
	}
	if rec.DataDir == "" {
		return rec, errors.New("ready record names no data directory")
	}
	if rec.APIAddr == "" {
		return rec, errors.New("ready record names no local API address")
	}
	if _, err := time.Parse(time.RFC3339, rec.At); err != nil {
		return rec, fmt.Errorf("ready record at %q is not RFC 3339", rec.At)
	}
	if rec.Readiness == nil {
		return rec, errors.New("ready record has no nested readiness report")
	}
	if rec.Roles == nil {
		return rec, errors.New("ready record has no roles array")
	}
	if rec.Predicates == nil {
		return rec, errors.New("ready record has no predicates array")
	}
	maxClockMS := int(delegationclock.MaxUncertainty / time.Millisecond)
	if rec.ClockUncertaintyMS != 0 && (rec.ClockUncertaintyMS < 1 || rec.ClockUncertaintyMS > maxClockMS) {
		return rec, errors.New("ready record clock uncertainty threshold is out of range")
	}
	if rec.Mode == string(delegationprovisioning.ModeNormal) && rec.ClockUncertaintyMS == 0 {
		return rec, errors.New("ready record names no clock uncertainty threshold")
	}
	if err := validateLiveReport(&LiveReport{
		Version: ReportVersion, Mode: rec.Mode, Roles: rec.Roles, Ready: rec.Ready,
		State: rec.State, Reason: rec.Reason, Predicates: rec.Predicates,
	}); err != nil {
		return rec, err
	}
	if (rec.PolicyIssuedAt == "") != (rec.PolicyNotAfter == "") {
		return rec, errors.New("ready record has only one policy validity timestamp")
	}
	if rec.Mode == string(delegationprovisioning.ModeNormal) && len(rec.Roles) > 0 &&
		(rec.PolicyIssuedAt == "" || rec.PolicyNotAfter == "") {
		return rec, errors.New("ready record has no policy validity interval for a normal node")
	}
	if rec.Mode == string(delegationprovisioning.ModeNormal) {
		for _, p := range rec.Predicates {
			if p.OK {
				continue
			}
			switch p.Name {
			case "caller_activation_verified":
				if strings.HasPrefix(p.Detail, "policy unavailable: policy not yet valid:") ||
					strings.HasPrefix(p.Detail, "policy unavailable: policy expired:") {
					return rec, errors.New("ready record marks activation failed from policy temporal validity")
				}
			case "issuer_loaded", "status_loaded", "receiver_loaded":
				if policyTemporalDetail(p.Detail) {
					return rec, fmt.Errorf("ready record marks %s failed from policy temporal validity", p.Name)
				}
			}
		}
	}
	if rec.PolicyIssuedAt != "" {
		issued, err1 := ids.Parse(rec.PolicyIssuedAt)
		end, err2 := ids.Parse(rec.PolicyNotAfter)
		if err1 != nil || err2 != nil || ids.Format(issued) != rec.PolicyIssuedAt ||
			ids.Format(end) != rec.PolicyNotAfter || !issued.Before(end) {
			return rec, errors.New("ready record policy validity interval is invalid")
		}
	}
	return rec, nil
}

func policyTemporalDetail(detail string) bool {
	return strings.HasPrefix(detail, "policy not yet valid:") ||
		strings.HasPrefix(detail, "policy expired:") ||
		strings.HasPrefix(detail, "policy issued_at ") ||
		strings.HasPrefix(detail, "policy not_after ") ||
		detail == "policy validity interval is empty"
}

// validateLiveReport enforces the closed report schema: a known mode, valid
// roles, ready/state/reason agreement, and the exact deterministic predicate
// set expected for the mode and roles, with pass/fail consistency.
func validateLiveReport(rep *LiveReport) error {
	if rep == nil {
		return errors.New("nil live report")
	}
	if rep.Version != ReportVersion {
		return fmt.Errorf("live report version %d is not %d", rep.Version, ReportVersion)
	}
	mode := delegationprovisioning.Mode(rep.Mode)
	switch mode {
	case delegationprovisioning.ModeUnprovisioned, delegationprovisioning.ModeProvisioning,
		delegationprovisioning.ModeNormal, delegationprovisioning.ModeContained,
		delegationprovisioning.ModeReleased, delegationprovisioning.ModeRetired:
	default:
		return fmt.Errorf("unknown mode %q", rep.Mode)
	}
	if rep.Roles == nil {
		return errors.New("live report has no roles array")
	}
	if rep.Predicates == nil {
		return errors.New("live report has no predicates array")
	}
	if rep.Source != "" && rep.Source != "disk" && rep.Source != "runtime" {
		return fmt.Errorf("unknown readiness source %q", rep.Source)
	}
	seenRoles := map[string]bool{}
	roles := make([]delegationprovisioning.Role, 0, len(rep.Roles))
	for _, role := range rep.Roles {
		switch delegationprovisioning.Role(role) {
		case delegationprovisioning.RoleSender, delegationprovisioning.RoleIssuer, delegationprovisioning.RoleReceiver:
		default:
			return fmt.Errorf("unknown role %q", role)
		}
		if seenRoles[role] {
			return fmt.Errorf("duplicate role %q", role)
		}
		seenRoles[role] = true
		roles = append(roles, delegationprovisioning.Role(role))
	}
	if mode == delegationprovisioning.ModeUnprovisioned {
		if len(rep.Roles) > 0 {
			return errors.New("unprovisioned readiness must not name protected roles")
		}
	} else {
		if len(rep.Roles) == 0 {
			return errors.New("provisioned readiness has no roles")
		}
		norm, err := delegationprovisioning.NormalizeRoles(roles)
		if err != nil {
			return fmt.Errorf("invalid roles: %v", err)
		}
		for i := range norm {
			if string(norm[i]) != rep.Roles[i] {
				return fmt.Errorf("roles %v are not in canonical order", rep.Roles)
			}
		}
	}
	if rep.State != "ready" && rep.State != "not_ready" {
		return fmt.Errorf("unknown state %q", rep.State)
	}
	if rep.Ready != (rep.State == "ready") {
		return fmt.Errorf("ready %t disagrees with state %q", rep.Ready, rep.State)
	}
	if rep.Ready && rep.Reason != "" {
		return errors.New("ready report carries a failure reason")
	}
	if !rep.Ready && rep.Reason == "" {
		return errors.New("not-ready report has no reason")
	}
	expected := expectedPredicates(mode, rep.Roles)
	if len(rep.Predicates) != len(expected) {
		return fmt.Errorf("predicate set has %d entries, want %d for mode %q", len(rep.Predicates), len(expected), rep.Mode)
	}
	for i, want := range expected {
		p := rep.Predicates[i]
		if p.Name != want.name {
			return fmt.Errorf("predicate %d is %q, want %q", i, p.Name, want.name)
		}
		if !p.Required {
			return fmt.Errorf("predicate %s is not required", p.Name)
		}
		if p.Result != "pass" && p.Result != "fail" {
			return fmt.Errorf("predicate %s result %q is not pass/fail", p.Name, p.Result)
		}
		if p.OK != (p.Result == "pass") {
			return fmt.Errorf("predicate %s ok %t disagrees with result %q", p.Name, p.OK, p.Result)
		}
		if !p.OK && p.Detail == "" {
			return fmt.Errorf("failed predicate %s has no detail", p.Name)
		}
		if want.mustPass && !p.OK {
			return fmt.Errorf("predicate %s must pass in mode %q", p.Name, rep.Mode)
		}
		if want.mustFail && p.OK {
			return fmt.Errorf("predicate %s must fail in mode %q", p.Name, rep.Mode)
		}
	}
	computedReady := true
	for _, p := range rep.Predicates {
		if p.Required && !p.OK {
			computedReady = false
		}
	}
	if rep.Ready != computedReady {
		return fmt.Errorf("ready %t disagrees with predicates (%t)", rep.Ready, computedReady)
	}
	return nil
}

type expectedPredicate struct {
	name     string
	mustPass bool
	mustFail bool
}

func expectedPredicates(mode delegationprovisioning.Mode, roles []string) []expectedPredicate {
	if mode == delegationprovisioning.ModeUnprovisioned {
		return nil
	}
	normal := mode == delegationprovisioning.ModeNormal
	out := []expectedPredicate{{name: "mode_normal", mustPass: normal, mustFail: !normal}}
	if normal {
		out = append(out, expectedPredicate{name: "clock_synchronized"})
	}
	if len(roles) > 0 {
		out = append(out, expectedPredicate{name: "policy_current", mustFail: !normal})
	}
	for _, role := range roles {
		switch delegationprovisioning.Role(role) {
		case delegationprovisioning.RoleSender:
			out = append(out, expectedPredicate{name: "caller_activation_verified", mustFail: !normal})
		case delegationprovisioning.RoleIssuer:
			out = append(out, expectedPredicate{name: "issuer_loaded", mustFail: !normal},
				expectedPredicate{name: "status_loaded", mustFail: !normal},
				expectedPredicate{name: "protection_audited", mustFail: !normal})
		case delegationprovisioning.RoleReceiver:
			out = append(out, expectedPredicate{name: "receiver_loaded", mustFail: !normal},
				expectedPredicate{name: "protection_audited", mustFail: !normal})
		}
	}
	return out
}

// refreshRuntimeReport keeps the validated startup snapshot for configuration
// and service predicates but re-evaluates the temporal predicates on every
// live request: the OS clock sample and the policy validity interval for every
// provisioned role.
func refreshRuntimeReport(dataDir string, rt *runtimeReady, opts LiveOptions) *LiveReport {
	rep := *rt.report
	rep.Roles = append([]string{}, rt.report.Roles...)
	rep.Predicates = append([]Predicate{}, rt.report.Predicates...)
	rep.Source = "runtime"
	if len(rep.Predicates) == 0 {
		return &rep
	}
	changed := false
	clockFn := opts.Clock
	if clockFn == nil {
		clockFn = func(u time.Duration) error {
			_, err := delegationclock.SampleOSClock(u)
			return err
		}
	}
	if i := predicateIndex(rep.Predicates, "clock_synchronized"); i >= 0 {
		p := predPass("clock_synchronized")
		// Use the threshold captured at startup; never reload configuration.
		if rt.clockUncertainty <= 0 || rt.clockUncertainty > delegationclock.MaxUncertainty {
			p = predFail("clock_synchronized", "ready record has no valid clock uncertainty threshold")
		} else if cerr := clockFn(rt.clockUncertainty); cerr != nil {
			p = predFail("clock_synchronized", cerr.Error())
		}
		if rep.Predicates[i] != p {
			rep.Predicates[i] = p
			changed = true
		}
	}
	if i := predicateIndex(rep.Predicates, "policy_current"); i >= 0 {
		cur := rep.Predicates[i]
		recheck := cur.OK || strings.HasPrefix(cur.Detail, "policy expired:") ||
			strings.HasPrefix(cur.Detail, "policy not yet valid:")
		if recheck {
			now := evaluationTime(opts)
			var verr error
			if rt.policyIssuedAt != "" && rt.policyNotAfter != "" {
				verr = policyWindowError(rt.policyIssuedAt, rt.policyNotAfter, now)
			} else {
				verr = errors.New("ready record has no policy validity interval")
			}
			p := predPass("policy_current")
			if verr != nil {
				p = predFail("policy_current", verr.Error())
			}
			if rep.Predicates[i] != p {
				rep.Predicates[i] = p
				changed = true
			}
		}
	}
	if changed || rep.Mode == string(delegationprovisioning.ModeNormal) {
		recomputeReady(&rep)
	}
	return &rep
}

func predicateIndex(preds []Predicate, name string) int {
	for i := range preds {
		if preds[i].Name == name {
			return i
		}
	}
	return -1
}

func recomputeReady(rep *LiveReport) {
	ready := true
	reason := ""
	for _, p := range rep.Predicates {
		if p.Required && !p.OK {
			ready = false
			if reason == "" {
				reason = p.Name + ": " + p.Detail
			}
		}
	}
	rep.Ready = ready
	if ready {
		rep.State = "ready"
		rep.Reason = ""
		return
	}
	rep.State = "not_ready"
	if reason != "" {
		rep.Reason = reason
	}
}
