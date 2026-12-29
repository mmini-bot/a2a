package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// writeCLIConflictWithoutEvent creates a final intent and appends a conflict
// entry with its canonical event bytes but without publishing the event.
func writeCLIConflictWithoutEvent(t *testing.T, f *protectedInitFixture, keys *identity.Keys) (rid string, ev *delegationadminaudit.Event) {
	t.Helper()
	rid, msgID := ids.UUIDv7(), ids.UUIDv7()
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign,
		Now: func() (time.Time, error) { return time.Now().UTC(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := mgr.StartNew(senderBindings(rid), msgID, now.Add(time.Hour)); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.RecordRequested(rid, 1, "challenge", "sha256:"+strings.Repeat("ef", 32), now.Add(-time.Hour), "sha256:"+strings.Repeat("12", 32)); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.RecordIssuanceUnknown(rid, 1, "crash after requested"); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if _, err := mgr.Abandon(rid, "abandoned"); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	body := delegationadminaudit.IntentConflictBody{
		RequestID: rid, Digest: "sha256:" + strings.Repeat("ab", 32),
		PriorState: delegationintents.StateAbandoned, EventTime: ids.Format(now),
	}
	pub := keys.Sign.Public().(ed25519.PublicKey)
	e, raw, err := delegationadminaudit.NewIntentConflictEvent("n1", identity.Fingerprint(pub), body)
	if err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	payload := map[string]any{
		"v": 1, "request_id": rid, "attempt": 1, "state": delegationintents.StateConflict,
		"conflict_body": body, "receiver_node": "n1",
		"event_bytes": base64.StdEncoding.EncodeToString(raw),
	}
	if _, err := mgr.Journal().Append(delegationintents.KindConflict, payload); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	return rid, e
}

func TestCLICloseConflictPublicationFailureAndIntegrityBytes(t *testing.T) {
	f, _, keys := initSenderCLIFixture(t)
	rid, _ := writeCLIConflictWithoutEvent(t, f, keys)
	adminDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
	// A persistent admin audit append failure must surface as the
	// conflict_publication_pending refusal through the real CLI path even
	// though sender recovery attempts publication first.
	restore := fsutil.InjectFileSyncFailure(adminDir, errors.New("injected admin audit append failure"))
	code, out, errs := runCLI(t, "send", "--close-conflict", rid, "--reason", "reviewed", "--data-dir", f.dir)
	restore()
	if code == ExitOK {
		t.Fatalf("close-conflict with publication failure succeeded: out=%q errs=%q", out, errs)
	}
	combined := out + errs
	if !strings.Contains(combined, delegationintents.RefusalConflictPublication) {
		t.Fatalf("close-conflict publication failure = %q, want conflict_publication_pending", combined)
	}
	if strings.Contains(combined, "storage_integrity_failure") {
		t.Fatalf("publication failure surfaced as storage integrity failure: %q", combined)
	}
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign,
		Now: func() (time.Time, error) { return time.Now().UTC(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := mgr.LookupByRequestID(rid); it == nil || it.State != delegationintents.StateConflict {
		_ = mgr.Close()
		t.Fatalf("intent changed while publication pending: %+v", it)
	}
	_ = mgr.Close()
	// Once publication works, the same command closes the conflict.
	code, out, errs = runCLI(t, "send", "--close-conflict", rid, "--reason", "reviewed", "--data-dir", f.dir, "--json")
	if code != ExitOK || !strings.Contains(out, `"state": "conflict_closed"`) {
		t.Fatalf("close-conflict after publication restore = %d out=%q errs=%q", code, out, errs)
	}

	// Conflicting event bytes remain an integrity failure and still abort.
	rid2, conflictEv := writeCLIConflictWithoutEvent(t, f, keys)
	other, err := delegationadminaudit.NewIntegrityFailureEventAt("n1",
		identity.Fingerprint(keys.Sign.Public().(ed25519.PublicKey)), "protected-delegation",
		"different_reason", "sha256:"+strings.Repeat("cc", 32), ids.Format(time.Now().UTC()), conflictEv.EventID)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := delegationadminaudit.Open(adminDir, adminCP, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Append(*other); err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "send", "--close-conflict", rid2, "--reason", "reviewed", "--data-dir", f.dir)
	combined = out + errs
	if code == ExitOK || !strings.Contains(combined, "storage_integrity_failure") {
		t.Fatalf("conflicting event bytes = exit %d out=%q errs=%q, want storage_integrity_failure", code, out, errs)
	}
	if strings.Contains(combined, delegationintents.RefusalConflictPublication) {
		t.Fatalf("conflicting event bytes became publication refusal: %q", combined)
	}
	mgr, err = delegationintents.OpenManager(delegationintents.Options{
		DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign,
		Now: func() (time.Time, error) { return time.Now().UTC(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if it, _ := mgr.LookupByRequestID(rid2); it == nil || it.State != delegationintents.StateConflict {
		t.Fatalf("intent closed despite conflicting event bytes: %+v", it)
	}
}
