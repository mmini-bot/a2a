package delegationfirstprofile

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationprotection"
)

func fpProtChange(state delegationprotection.State) *delegationprotection.Change {
	return &delegationprotection.Change{
		V: 1, Type: delegationprotection.ChangeType, Domain: "example.test",
		ReceiverNode: "node-b", Revision: 1, PrevDigest: delegationprotection.GenesisDigest,
		DefaultState: delegationprotection.Disabled,
		Rules: []delegationprotection.Rule{{
			Operation: "send.text", MessageKind: "msg.text",
			RepresentedAgent: "agent-a", DestinationAgent: "agent-b", State: state,
		}},
	}
}

func TestCheckNormalRequiredFreshSwitches(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	prot := fpProtChange(delegationprotection.RequiredFresh)
	base := CheckOptions{Mode: "normal", NodeID: "node-b", Roles: []string{"R"}, Protection: prot,
		Switches: Switches{Protection: true}}
	if err := CheckWithOptions(&p, f.roster, base); err == nil {
		t.Fatal("normal required-fresh with receiver/clock off accepted")
	}
	base.Switches.DelegationReceiver, base.Switches.DelegationClock = true, true
	if err := CheckWithOptions(&p, f.roster, base); err != nil {
		t.Fatalf("normal required-fresh with switches on: %v", err)
	}
	base.Switches.DelegationClock = false
	fpExpectRefused(t, "receiver without clock", CheckWithOptions(&p, f.roster, base), "clock")
	// Issuer side.
	issuer := CheckOptions{Mode: "normal", NodeID: "hub", Roles: []string{"I"}, Protection: prot,
		Switches: Switches{DelegationIssuer: true, DelegationStatus: true, Protection: true}}
	if err := CheckWithOptions(&p, f.roster, issuer); err != nil {
		t.Fatalf("issuer required-fresh with switches on: %v", err)
	}
	issuer.Switches.DelegationStatus = false
	fpExpectRefused(t, "issuer without status", CheckWithOptions(&p, f.roster, issuer), "status")
	// Tuple must match an enabled rule for this node.
	unknown := &delegationprotection.Change{DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{{
		Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "agent-a", DestinationAgent: "nobody",
		State: delegationprotection.RequiredFresh,
	}}}
	opts := base
	opts.Protection = unknown
	opts.Switches = Switches{DelegationReceiver: true, DelegationClock: true, Protection: true}
	fpExpectRefused(t, "unmatched tuple", CheckWithOptions(&p, f.roster, opts), "enabled rule")
}

func TestCheckNormalNonDisabledRequiresProtectionSwitch(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	for _, state := range []delegationprotection.State{
		delegationprotection.Observe, delegationprotection.RequiredFresh,
	} {
		t.Run(string(state), func(t *testing.T) {
			opts := CheckOptions{
				Mode: "normal", NodeID: "node-b", Roles: []string{"R"},
				Protection: fpProtChange(state),
				Switches:   Switches{DelegationReceiver: true, DelegationClock: true},
			}
			fpExpectRefused(t, string(state)+" with protection off", CheckWithOptions(&p, f.roster, opts), "protection_enabled")
		})
	}
	// An all-disabled head with protection off is accepted.
	disabled := fpProtChange(delegationprotection.Disabled)
	opts := CheckOptions{Mode: "normal", NodeID: "node-b", Roles: []string{"R"}, Protection: disabled}
	if err := CheckWithOptions(&p, f.roster, opts); err != nil {
		t.Fatalf("all-disabled head with protection off: %v", err)
	}
}

func TestCheckModeIndependentShape(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	badDefault := fpProtChange(delegationprotection.Disabled)
	badDefault.DefaultState = delegationprotection.Observe
	fpExpectRefused(t, "default observe", CheckWithOptions(&p, f.roster, CheckOptions{
		Mode: "normal", NodeID: "node-b", Roles: []string{"R"}, Protection: badDefault,
	}), "default_state")
	bounded := fpProtChange(delegationprotection.RequiredBounded)
	fpExpectRefused(t, "required-bounded tuple", CheckWithOptions(&p, f.roster, CheckOptions{
		Mode: "normal", NodeID: "node-b", Roles: []string{"R"}, Protection: bounded,
		Switches: Switches{DelegationReceiver: true, DelegationClock: true},
	}), "state")
	taskTuple := &delegationprotection.Change{DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{{
		Operation: "send.task", MessageKind: "msg.task", RepresentedAgent: "agent-a", DestinationAgent: "agent-b",
		State: delegationprotection.Observe,
	}}}
	fpExpectRefused(t, "task tuple", CheckWithOptions(&p, f.roster, CheckOptions{
		Mode: "normal", NodeID: "node-b", Roles: []string{"R"}, Protection: taskTuple,
	}), "send.text")
}

func TestCheckContainedAndReleased(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	prot := fpProtChange(delegationprotection.RequiredFresh)
	rSwitches := Switches{Protection: true, DelegationPolicy: true, DelegationClock: true}
	base := CheckOptions{Mode: "contained", NodeID: "node-b", Roles: []string{"R"}, Protection: prot,
		Switches: rSwitches, ContainedRuleID: "rule-text"}
	if err := CheckWithOptions(&p, f.roster, base); err != nil {
		t.Fatalf("valid contained receiver: %v", err)
	}
	on := base
	on.Switches.DelegationReceiver = true
	fpExpectRefused(t, "contained receiver on", CheckWithOptions(&p, f.roster, on), "delegation_receiver_enabled false")
	noClock := base
	noClock.Switches.DelegationClock = false
	fpExpectRefused(t, "contained receiver without clock", CheckWithOptions(&p, f.roster, noClock), "clock")
	noPolicy := base
	noPolicy.Switches.DelegationPolicy = false
	fpExpectRefused(t, "contained receiver without policy", CheckWithOptions(&p, f.roster, noPolicy), "policy")
	// Issuer contained switches.
	issuer := CheckOptions{Mode: "contained", NodeID: "hub", Roles: []string{"I"}, Protection: prot,
		ContainedRuleID: "rule-text"}
	if err := CheckWithOptions(&p, f.roster, issuer); err != nil {
		t.Fatalf("valid contained issuer: %v", err)
	}
	issuerOn := issuer
	issuerOn.Switches.DelegationIssuer = true
	fpExpectRefused(t, "contained issuer on", CheckWithOptions(&p, f.roster, issuerOn), "delegation_issuer_enabled")
	// Other enabled rule refuses.
	multi := f.policyCopy()
	multi.Rules = append(multi.Rules, f.secondRule())
	fpExpectRefused(t, "other rule enabled", CheckWithOptions(&multi, f.roster, base), "must be disabled")
	// Tuple must match the contained rule.
	otherTuple := fpProtChange(delegationprotection.Observe)
	otherTuple.Rules[0].RepresentedAgent = "agent-a2"
	otherTuple.Rules[0].DestinationAgent = "agent-b2"
	opt := base
	opt.Protection = otherTuple
	fpExpectRefused(t, "tuple outside contained rule", CheckWithOptions(&p, f.roster, opt), "contained rule")
	// Released requires an all-disabled head.
	released := base
	released.Mode = "released"
	fpExpectRefused(t, "released enforced head", CheckWithOptions(&p, f.roster, released), "all-disabled")
	disabled := &delegationprotection.Change{DefaultState: delegationprotection.Disabled, Rules: []delegationprotection.Rule{{
		Operation: "send.text", MessageKind: "msg.text", RepresentedAgent: "agent-a", DestinationAgent: "agent-b",
		State: delegationprotection.Disabled,
	}}}
	releasedOk := base
	releasedOk.Mode = "released"
	releasedOk.Protection = disabled
	if err := CheckWithOptions(&p, f.roster, releasedOk); err != nil {
		t.Fatalf("valid released receiver: %v", err)
	}
	// Key files are not evaluated in contained/released.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	nodePub, nodePriv := fpNewKey(t)
	_ = nodePub
	writeFPKey(t, filepath.Join(dir, "keys", "node.ed25519"), nodePriv)
	writeFPKey(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), nodePriv)
	containedWithKeys := base
	containedWithKeys.DataDir = dir
	containedWithKeys.NodeKey = nodePriv
	if err := CheckWithOptions(&p, f.roster, containedWithKeys); err != nil {
		t.Fatalf("contained should not evaluate local keys: %v", err)
	}
}

func TestCheckRetiredWarnsSwitches(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	var warned []string
	opts := CheckOptions{Mode: "retired", NodeID: "node-b", Roles: []string{"R"},
		Switches: Switches{DelegationReceiver: true, Protection: true}, Warn: func(w string) { warned = append(warned, w) }}
	if err := CheckWithOptions(&p, f.roster, opts); err != nil {
		t.Fatalf("retired check: %v", err)
	}
	if len(warned) != 1 || warned[0] != "retired_switches_set" {
		t.Fatalf("retired warnings = %v", warned)
	}
}

func TestCheckLocalKeySeparationNormal(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, nodePriv := fpNewKey(t)
	writeFPKey(t, filepath.Join(dir, "keys", "node.ed25519"), nodePriv)
	writeFPKey(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), nodePriv)
	opts := CheckOptions{Mode: "normal", NodeID: "hub", Roles: []string{"I"}, DataDir: dir, NodeKey: nodePriv,
		Switches: Switches{DelegationIssuer: false, DelegationStatus: false}}
	err := CheckWithOptions(&p, f.roster, opts)
	fpExpectRefused(t, "local issuer reuses node key", err, "reuse")
}

func TestCheckLocalKeySeparationRejectsCallerAndStagedIssuerDuplicates(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	t.Run("duplicate active caller keys across agents", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, nodePriv := fpNewKey(t)
		writeFPKey(t, filepath.Join(dir, "keys", "node.ed25519"), nodePriv)
		_, callerPriv := fpNewKey(t)
		writeFPKey(t, filepath.Join(dir, "keys", "delegation-caller-agent-a.ed25519"), callerPriv)
		writeFPKey(t, filepath.Join(dir, "keys", "delegation-caller-agent-b.ed25519"), callerPriv)
		opts := CheckOptions{
			Mode: "normal", NodeID: "node-b", Roles: []string{"R"},
			DataDir: dir, NodeKey: nodePriv,
		}
		fpExpectRefused(t, "duplicate caller keys", CheckWithOptions(&p, f.roster, opts), "reuse")
	})
	t.Run("identical active and staged issuer keys", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, nodePriv := fpNewKey(t)
		writeFPKey(t, filepath.Join(dir, "keys", "node.ed25519"), nodePriv)
		issuerPub, issuerPriv := fpNewKey(t)
		writeFPKey(t, filepath.Join(dir, "keys", "delegation-issuer.ed25519"), issuerPriv)
		if err := os.WriteFile(filepath.Join(dir, "keys", "delegation-issuer.next.pub"),
			[]byte(fpKeyStr(issuerPub)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		opts := CheckOptions{
			Mode: "normal", NodeID: "hub", Roles: []string{"I"},
			DataDir: dir, NodeKey: nodePriv,
		}
		fpExpectRefused(t, "identical active and staged issuer", CheckWithOptions(&p, f.roster, opts), "reuse")
	})
}

func TestCheckLocalKeySeparationIncludesDotNextAgentName(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, nodePriv := fpNewKey(t)
	writeFPKey(t, filepath.Join(dir, "keys", "node.ed25519"), nodePriv)
	_, callerPriv := fpNewKey(t)
	// "alice.next.prod" is a valid agent name; its active key must not be
	// mistaken for a staged .next key and skipped by duplicate detection.
	writeFPKey(t, filepath.Join(dir, "keys", "delegation-caller-alice.next.prod.ed25519"), callerPriv)
	writeFPKey(t, filepath.Join(dir, "keys", "delegation-caller-bob.ed25519"), callerPriv)
	opts := CheckOptions{
		Mode: "normal", NodeID: "node-b", Roles: []string{"R"},
		DataDir: dir, NodeKey: nodePriv,
	}
	fpExpectRefused(t, "active caller key for alice.next.prod", CheckWithOptions(&p, f.roster, opts), "reuse")
}

func writeFPKey(t *testing.T, path string, priv ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckFlexibleEntryPoint(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	prot := fpProtChange(delegationprotection.Observe)
	if err := Check(&p, f.roster, prot, "node-b", []string{"R"}, "normal", Switches{Protection: true}); err != nil {
		t.Fatalf("flexible Check: %v", err)
	}
	err := Check(&p, f.roster, prot, "node-b", []string{"R"}, "released")
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "all-disabled") {
		t.Fatalf("flexible Check released = %v", err)
	}
}
