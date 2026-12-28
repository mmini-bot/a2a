package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationauditexport"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type auditExportFixture struct {
	dir        string
	rosterPath string
	trustPath  string
	adminCP    string
	recCP      string
	keys       *identity.Keys
}

func newAuditExportFixture(t *testing.T) *auditExportFixture {
	t.Helper()
	dir := t.TempDir()
	if code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "n1", "--api", freeAPIAddr(t)); code != ExitOK {
		t.Fatalf("init: exit %d %s", code, errs)
	}
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	cfg.CoordinatorKey = identity.SignKeyString(capPub)
	cfg.MateKey = identity.SignKeyString(matePub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	node := keys.Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{{
		ID: "n1", SignKey: node.SignKey, EncKey: node.EncKey, TLSSPKI: node.TLSSPKI,
		Agents: []string{"agent-a"},
	}}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	rosterPath := filepath.Join(outside, "roster.json")
	if err := os.WriteFile(rosterPath, rawRoster, 0o644); err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(outside, "trust.json")
	trustRaw, err := json.Marshal(map[string]string{
		"coordinator_key": identity.SignKeyString(capPub),
		"mate_key":        identity.SignKeyString(matePub),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, trustRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	// Admin stream with two events.
	adminDir := filepath.Join(dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dir, "protected", "delegation-admin-audit.head")
	if err := os.MkdirAll(adminDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(adminCP), 0o700); err != nil {
		t.Fatal(err)
	}
	admin, err := delegationadminaudit.Create(adminDir, adminCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	ev1, err := delegationadminaudit.NewStatusChangeEvent("n1", keys.KeyID(), "example.test", "", "", "status:n1", "set_heads", 1, digest, ids.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Append(*ev1); err != nil {
		t.Fatal(err)
	}
	ev2, err := delegationadminaudit.NewIntegrityFailureEvent("n1", keys.KeyID(), "protected-delegation", "test_failure", digest, ids.Now(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Append(*ev2); err != nil {
		t.Fatal(err)
	}
	if err := admin.Close(); err != nil {
		t.Fatal(err)
	}
	// Receiver stream with one valid event.
	recDir := filepath.Join(dir, "state", "delegation-audit")
	recCP := filepath.Join(dir, "protected", "delegation-audit.head")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rec, err := delegationaudit.Create(recDir, recCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rev := delegationaudit.Event{
		EventTime: ids.Now(), EventID: ids.UUIDv7(), ReceiverNode: "n1",
		Decision: "recovery", VerificationStage: "commit", Reason: "test_recovery",
	}
	if _, err := rec.Append(rev); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	return &auditExportFixture{dir: dir, rosterPath: rosterPath, trustPath: trustPath,
		adminCP: adminCP, recCP: recCP, keys: keys}
}

func decodeJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAuditShowExportVerifyAdminAndReceiver(t *testing.T) {
	f := newAuditExportFixture(t)
	// Show is read-only.
	beforeCP, err := os.ReadFile(f.adminCP)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "audit", "show", "--stream", "admin", "--json", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("show admin: exit %d stderr %s", code, errs)
	}
	var shown struct {
		Stream string            `json:"stream"`
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil {
		t.Fatalf("show json: %v\n%s", err, out)
	}
	if shown.Stream != "admin" || len(shown.Events) != 2 {
		t.Fatalf("show admin result: %s", out)
	}
	afterCP, err := os.ReadFile(f.adminCP)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeCP, afterCP) {
		t.Fatal("audit show advanced the checkpoint")
	}
	// Export admin and verify elsewhere (no data-dir required).
	adminExport := filepath.Join(t.TempDir(), "admin-export.json")
	code, _, errs = runCLI(t, "audit", "export", "--stream", "admin", "--out", adminExport, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("export admin: exit %d %s", code, errs)
	}
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	code, out, errs = runCLI(t, "audit", "verify", "--export", adminExport,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json", "--data-dir", missingDir)
	if code != ExitOK {
		t.Fatalf("verify admin: exit %d out %s stderr %s", code, out, errs)
	}
	var rep struct {
		OK      bool   `json:"ok"`
		Stream  string `json:"stream"`
		Node    string `json:"node"`
		Seq     uint64 `json:"seq"`
		Records int    `json:"records"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Stream != "admin" || rep.Node != "n1" || rep.Seq != 2 || rep.Records != 2 {
		t.Fatalf("verify report: %s", out)
	}
	// Deterministic export bytes.
	adminExport2 := filepath.Join(t.TempDir(), "admin-export2.json")
	if code, _, errs := runCLI(t, "audit", "export", "--stream", "admin", "--out", adminExport2, "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("export admin repeat: %s", errs)
	}
	b1, _ := os.ReadFile(adminExport)
	b2, _ := os.ReadFile(adminExport2)
	if !bytes.Equal(b1, b2) {
		t.Fatal("export is not deterministic")
	}
	// Receiver stream too.
	recBefore, _ := os.ReadFile(f.recCP)
	code, out, errs = runCLI(t, "audit", "show", "--stream", "receiver", "--json", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("show receiver: exit %d %s", code, errs)
	}
	var recShown struct {
		Stream string            `json:"stream"`
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal([]byte(out), &recShown); err != nil || recShown.Stream != "receiver" || len(recShown.Events) != 1 {
		t.Fatalf("show receiver: %v %s", err, out)
	}
	recAfter, _ := os.ReadFile(f.recCP)
	if !bytes.Equal(recBefore, recAfter) {
		t.Fatal("audit show advanced receiver checkpoint")
	}
	recExport := filepath.Join(t.TempDir(), "receiver-export.json")
	if code, _, errs := runCLI(t, "audit", "export", "--stream", "receiver", "--out", recExport, "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("export receiver: %s", errs)
	}
	code, out, errs = runCLI(t, "audit", "verify", "--export", recExport,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json", "--data-dir", missingDir)
	if code != ExitOK {
		t.Fatalf("verify receiver: exit %d out %s stderr %s", code, out, errs)
	}
	var recRep struct {
		OK     bool   `json:"ok"`
		Stream string `json:"stream"`
		Seq    uint64 `json:"seq"`
	}
	if err := json.Unmarshal([]byte(out), &recRep); err != nil || !recRep.OK || recRep.Stream != "receiver" || recRep.Seq != 1 {
		t.Fatalf("verify receiver report: %v %s", err, out)
	}
}

func writeCanonicalMutated(t *testing.T, raw []byte, mutate func(map[string]any)) string {
	t.Helper()
	m := decodeJSONMap(t, raw)
	mutate(m)
	canon, err := jcs.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mutated.json")
	if err := os.WriteFile(path, canon, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuditExportVerifyRejectsTampering(t *testing.T) {
	f := newAuditExportFixture(t)
	exportPath := filepath.Join(t.TempDir(), "admin-export.json")
	if code, _, errs := runCLI(t, "audit", "export", "--stream", "admin", "--out", exportPath, "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("export: %s", errs)
	}
	raw, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(path string) (int, string, string) {
		return runCLI(t, "audit", "verify", "--export", path, "--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json")
	}
	tampered := map[string]func(map[string]any){
		"record": func(m map[string]any) {
			rec := m["records"].([]any)[0].(map[string]any)
			event := rec["event"].(map[string]any)
			event["reason"] = "tampered"
		},
		"attestation_seq": func(m map[string]any) {
			m["attestation"].(map[string]any)["seq"] = json.Number("1")
		},
		"attestation_link": func(m map[string]any) {
			m["attestation"].(map[string]any)["link"] = "sha256:" + strings.Repeat("0", 64)
		},
		"attestation_time": func(m map[string]any) {
			m["attestation"].(map[string]any)["time"] = "2026-01-02T03:04:05.006Z"
		},
		"signature": func(m map[string]any) {
			a := m["attestation"].(map[string]any)
			sig := a["sig"].(string)
			if strings.HasSuffix(sig, "A") {
				sig = sig[:len(sig)-1] + "B"
			} else {
				sig = sig[:len(sig)-1] + "A"
			}
			a["sig"] = sig
		},
		"record_seq": func(m map[string]any) {
			rec := m["records"].([]any)[0].(map[string]any)
			rec["seq"] = json.Number("2")
		},
	}
	for name, mutate := range tampered {
		t.Run(name, func(t *testing.T) {
			path := writeCanonicalMutated(t, raw, mutate)
			code, out, _ := verify(path)
			if code == ExitOK {
				t.Fatalf("tampered %s verified: %s", name, out)
			}
			var rep map[string]any
			if json.Unmarshal([]byte(out), &rep) == nil {
				if ok, _ := rep["ok"].(bool); ok {
					t.Fatalf("tampered %s reported ok: %s", name, out)
				}
			}
		})
	}
	// Noncanonical pretty encoding is refused.
	pretty, err := json.MarshalIndent(decodeJSONMap(t, raw), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	prettyPath := filepath.Join(t.TempDir(), "pretty.json")
	if err := os.WriteFile(prettyPath, pretty, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := verify(prettyPath); code == ExitOK {
		t.Fatal("noncanonical export verified")
	}
	// Wrong roster trust refuses.
	wrongTrust := filepath.Join(t.TempDir(), "wrong-trust.json")
	pub, _ := signKey(t)
	if err := os.WriteFile(wrongTrust, []byte(`{"coordinator_key":"`+identity.SignKeyString(pub)+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "audit", "verify", "--export", exportPath, "--roster", f.rosterPath, "--roster-trust", wrongTrust, "--json"); code == ExitOK {
		t.Fatal("wrong roster trust verified")
	}
	// Unknown stream.
	if code, _, _ := runCLI(t, "audit", "show", "--stream", "other", "--json", "--data-dir", f.dir); code == ExitOK {
		t.Fatal("unknown show stream accepted")
	}
	if code, _, _ := runCLI(t, "audit", "export", "--stream", "other", "--out", filepath.Join(t.TempDir(), "x"), "--data-dir", f.dir); code == ExitOK {
		t.Fatal("unknown export stream accepted")
	}
	// Missing export file.
	if code, _, _ := verify(filepath.Join(t.TempDir(), "missing.json")); code == ExitOK {
		t.Fatal("missing export file accepted")
	}
}

func TestAuditShowAndExportReadThroughSignedCheckpoint(t *testing.T) {
	f := newAuditExportFixture(t)
	cpBefore, err := os.ReadFile(f.adminCP)
	if err != nil {
		t.Fatal(err)
	}
	// Leave a third event synced in the journal but behind the signed checkpoint.
	dir := filepath.Join(f.dir, "state", "delegation-admin-audit")
	cp := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
	stream, err := delegationadminaudit.Open(dir, cp, f.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewIntegrityFailureEvent("n1", f.keys.KeyID(), "protected-delegation", "ahead_test",
		"sha256:"+strings.Repeat("b", 64), ids.Now(), "ahead")
	if err != nil {
		t.Fatal(err)
	}
	restore := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error { return errors.New("crash") })
	_, aerr := stream.Append(*ev)
	restore()
	if aerr == nil {
		t.Fatal("fault did not trigger")
	}
	_ = stream.Close()
	// Export contains only records through the signed checkpoint (2), not the ahead third.
	exportPath := filepath.Join(t.TempDir(), "through-cp.json")
	if code, _, errs := runCLI(t, "audit", "export", "--stream", "admin", "--out", exportPath, "--data-dir", f.dir); code != ExitOK {
		t.Fatalf("export through checkpoint: %s", errs)
	}
	code, out, errs := runCLI(t, "audit", "verify", "--export", exportPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json")
	if code != ExitOK {
		t.Fatalf("verify through checkpoint: exit %d out %s errs %s", code, out, errs)
	}
	var rep struct {
		Records int    `json:"records"`
		Seq     uint64 `json:"seq"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Records != 2 || rep.Seq != 2 {
		t.Fatalf("verify through checkpoint report: %v %s", err, out)
	}
	// Show still reads the on-disk journal read-only and leaves the checkpoint alone.
	code, out, errs = runCLI(t, "audit", "show", "--stream", "admin", "--json", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("show with ahead journal: exit %d %s", code, errs)
	}
	var shown struct {
		Ahead  bool              `json:"ahead"`
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || !shown.Ahead || len(shown.Events) != 3 {
		t.Fatalf("show ahead result: %v %s", err, out)
	}
	cpAfter, err := os.ReadFile(f.adminCP)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cpBefore, cpAfter) {
		t.Fatal("show advanced the signed checkpoint")
	}
}

func TestAuditExportVerifyReadBounded(t *testing.T) {
	f := newAuditExportFixture(t)
	big := filepath.Join(t.TempDir(), "big-export.json")
	file, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(delegationauditexport.MaxExportBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "audit", "verify", "--export", big,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json")
	if code == ExitOK {
		t.Fatalf("oversized export verified: %s", out)
	}
	if !strings.Contains(out, "exceeds size limit") {
		t.Fatalf("oversized verify output = %q stderr = %q", out, errs)
	}
}

func TestAuditExportHelpDocumentsAttestationTime(t *testing.T) {
	_, out, errs := runCLI(t, "audit", "export", "--help")
	combined := out + errs
	for _, want := range []string{"last exported event time", "Unix epoch for an empty stream", "not the export creation time"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("audit export --help missing %q:\n%s", want, combined)
		}
	}
}
