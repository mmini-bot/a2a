package publicgateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openStreamForTest(t *testing.T, f *fixture) *AuditStream {
	t.Helper()
	s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatalf("NewAuditStream: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func decodeStoredAuditEvent(t *testing.T, line []byte) AuditEvent {
	t.Helper()
	ev, err := parseAuditRecord(line)
	if err != nil {
		t.Fatalf("stored line did not verify: %v (%s)", err, line)
	}
	return ev
}

func TestAuditStreamAppendChainAndFields(t *testing.T) {
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	stream := openStreamForTest(t, f)
	if stream.StreamName() != "gateway" || filepath.Base(stream.StreamPath()) != "gateway.jsonl" ||
		filepath.Base(filepath.Dir(stream.StreamPath())) != "log" {
		t.Fatalf("stream path = %q", stream.StreamPath())
	}
	deadline := f.now.Add(30 * time.Second).Format(timestampLayout)
	first := AuditEvent{
		Side: "gateway", Event: AuditEventRequestDecision, GatewayID: "gateway-a",
		GatewayRequestID: "gw-request-1", Decision: AuditDecisionRejected, Outcome: "refused",
		ErrorCode: ErrorCodeForbidden, Reason: "destination_denied", CallerAuthenticated: true,
		CallerPrincipal: "gateway-caller:c1", CallerKeyID: "k1", SourceAddress: "127.0.0.1",
		TrustedProxy: true, Method: http.MethodPost, Route: GatewayRPCPath, Operation: GatewayOperationSend,
		DestinationNode: "peer-a", DestinationAgent: "worker", Kind: GatewayMessageKind,
		ContentType: GatewayTextContentType, PayloadBytes: 5, Deadline: deadline,
		JSONRPCIDDigest: "sha256:" + strings.Repeat("a", 32), RegistryRevision: 3,
		ConfigRevision: 42, RevocationSequence: 7, Rule: "allowlist",
		ReplayOutcome: "reserved", IdempotencyOutcome: "per_request",
	}
	if err := stream.Emit(context.Background(), first); err != nil {
		t.Fatalf("emit first: %v", err)
	}
	second := AuditEvent{
		Event: AuditEventConfigRefused, Reason: "configuration_invalid", Field: "listen",
		Decision: AuditDecisionFailure, Outcome: "failure", ConfigRevision: 42,
	}
	if err := stream.EmitAdministrative(context.Background(), second); err != nil {
		t.Fatalf("emit admin: %v", err)
	}
	if !stream.Healthy() {
		t.Fatal("stream unhealthy after valid appends")
	}
	info, err := os.Stat(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("stream mode = %o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(stream.StreamPath()))
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("log dir mode = %v (%v), want 0700", dirInfo.Mode(), err)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 2 {
		t.Fatalf("lines = %d err=%v", len(lines), err)
	}
	ev1 := decodeStoredAuditEvent(t, lines[0])
	ev2 := decodeStoredAuditEvent(t, lines[1])
	if ev1.EventTime != timestampNow(f.now) {
		t.Fatalf("event time = %q, want stream clock %q", ev1.EventTime, timestampNow(f.now))
	}
	if !strings.HasPrefix(ev1.Integrity, "sha256:") || len(ev1.Integrity) != 7+64 || ev1.Sequence != 1 || ev1.PrevDigest != "" {
		t.Fatalf("first chain metadata = %+v", ev1)
	}
	if ev1.Side != "gateway" || ev1.TrustedProxy != true || ev1.ConfigRevision != 42 || ev1.RevocationSequence != 7 ||
		ev1.CallerPrincipal != "gateway-caller:c1" || ev1.CallerKeyID != "k1" || ev1.Reason != "destination_denied" ||
		ev1.ReplayOutcome != "reserved" || ev1.Outcome != "refused" || ev1.PayloadBytes != 5 ||
		ev1.DestinationNode != "peer-a" || ev1.DestinationAgent != "worker" || ev1.Deadline != deadline {
		t.Fatalf("stored first event lost fields: %+v", ev1)
	}
	if ev2.Event != AuditEventConfigRefused || ev2.Field != "listen" || ev2.Sequence != 2 || ev2.PrevDigest != ev1.Integrity ||
		ev2.EventID == ev1.EventID || ev2.Decision != AuditDecisionFailure || ev2.Outcome != "failure" {
		t.Fatalf("stored admin event = %+v", ev2)
	}
	if !validAuditDigest(ev2.Integrity, 64) {
		t.Fatalf("second integrity = %q", ev2.Integrity)
	}
	// Reopen verifies the whole chain and continues it.
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatalf("reopen verified stream: %v", err)
	}
	defer reopened.Close()
	if err := reopened.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled, Decision: AuditDecisionSuccess}); err != nil {
		t.Fatalf("emit after reopen: %v", err)
	}
	lines, err = readAuditStreamLines(reopened.StreamPath())
	if err != nil || len(lines) != 3 {
		t.Fatalf("lines after reopen = %d err=%v", len(lines), err)
	}
	ev3 := decodeStoredAuditEvent(t, lines[2])
	if ev3.Sequence != 3 || ev3.PrevDigest != ev2.Integrity || ev3.Event != AuditEventGatewayEnabled {
		t.Fatalf("third event chain = %+v", ev3)
	}
}

func TestAuditStreamRedactionDropsSecrets(t *testing.T) {
	f := newFixture(t)
	stream := openStreamForTest(t, f)
	secrets := []string{
		"SECRET-TOKEN-123", "SECRET-GATEWAY-ID", "SECRET REQUEST", "SECRET-DECISION",
		"SECRET-OUTCOME", "SECRET-ERROR", "SECRET-REASON", "SECRET_PRINCIPAL",
		"SECRET_KEY", "SECRET_SOURCE", "SECRET_FIELD", "SECRET_RULE", "SECRET_NATIVE",
	}
	event := AuditEvent{
		Side: "not-gateway", Event: AuditEventRequestDecision,
		GatewayID: "SECRET-GATEWAY-ID!", GatewayRequestID: "SECRET REQUEST",
		Decision: "SECRET-DECISION", Outcome: "SECRET-OUTCOME", ErrorCode: "SECRET-ERROR",
		Reason: "SECRET-REASON", CallerAuthenticated: true, CallerPrincipal: "SECRET_PRINCIPAL",
		CallerKeyID: "SECRET_KEY", SourceAddress: "SECRET_SOURCE",
		Method: "SECRET METHOD", Route: "/SECRET-ROUTE", Operation: "SECRET-OP",
		DestinationNode: "SECRET_NODE!", DestinationAgent: "SECRET_AGENT!",
		Kind: "SECRET_KIND", ContentType: "SECRET_TYPE", PayloadBytes: 1 << 20,
		Deadline: "SECRET_DEADLINE", JSONRPCIDDigest: "SECRET_DIGEST",
		RegistryRevision: 1 << 60, ConfigRevision: 1 << 60, RevocationSequence: 1 << 60,
		Rule: "SECRET_RULE", ReplayOutcome: "SECRET-REPLAY", IdempotencyOutcome: "SECRET-IDEM",
		NativeMessageID: "SECRET NATIVE", State: "SECRET-STATE", Field: "SECRET FIELD",
	}
	if err := stream.Emit(context.Background(), event); err != nil {
		t.Fatalf("redacted emit: %v", err)
	}
	raw, err := os.ReadFile(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("audit stream stored secret %q: %s", secret, raw)
		}
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 1 {
		t.Fatalf("lines = %d err=%v", len(lines), err)
	}
	ev := decodeStoredAuditEvent(t, lines[0])
	if ev.Side != "gateway" || ev.GatewayID != "" || ev.Reason != "" || ev.CallerPrincipal != "" ||
		ev.CallerKeyID != "" || ev.SourceAddress != "" || ev.NativeMessageID != "" || ev.PayloadBytes != 0 ||
		ev.ConfigRevision != 0 || ev.RegistryRevision != 0 || ev.RevocationSequence != 0 {
		t.Fatalf("redaction left fields: %+v", ev)
	}
	if ev.EventTime == "" || ev.EventID == "" || ev.Sequence != 1 || ev.Integrity == "" {
		t.Fatalf("redaction lost required fields: %+v", ev)
	}
	// Unknown event names are refused and never persisted.
	if err := stream.Emit(context.Background(), AuditEvent{Event: "SECRET-EVENT"}); !errors.Is(err, ErrAuditRejected) {
		t.Fatalf("unknown event error = %v", err)
	}
	lines, err = readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 1 {
		t.Fatalf("rejected event was persisted: %d %v", len(lines), err)
	}
	// Administrative helper refuses request events and caller fields.
	if err := stream.EmitAdministrative(context.Background(), AuditEvent{
		Event: AuditEventRequestDecision, CallerPrincipal: "gateway-caller:c1",
	}); !errors.Is(err, ErrAuditRejected) {
		t.Fatalf("admin helper accepted request event: %v", err)
	}
	if err := stream.EmitAdministrative(context.Background(), AuditEvent{
		Event: AuditEventRegistryReloadFailed, Reason: "registry_stale", Outcome: "failure",
		CallerPrincipal: "gateway-caller:c1", SourceAddress: "127.0.0.1", PayloadBytes: 4,
	}); err != nil {
		t.Fatalf("admin failure event: %v", err)
	}
	lines, err = readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 2 {
		t.Fatalf("admin lines = %d err=%v", len(lines), err)
	}
	admin := decodeStoredAuditEvent(t, lines[1])
	if admin.Decision != AuditDecisionFailure || admin.CallerPrincipal != "" || admin.SourceAddress != "" || admin.PayloadBytes != 0 {
		t.Fatalf("administrative event fields = %+v", admin)
	}
}

func TestAuditStreamIntegrityAndPermissionsFailClosed(t *testing.T) {
	t.Run("permissive log directory", func(t *testing.T) {
		f := newFixture(t)
		logDir := filepath.Join(f.dir, "log")
		if err := os.Chmod(logDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(logDir, 0o700) })
		if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
			t.Fatal("accepted a permissive audit directory")
		}
	})
	t.Run("missing log directory", func(t *testing.T) {
		f := newFixture(t)
		if err := os.RemoveAll(filepath.Join(f.dir, "log")); err != nil {
			t.Fatal(err)
		}
		if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
			t.Fatal("accepted a missing audit directory")
		}
	})
	t.Run("permissive stream file", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stream.StreamPath(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("emit with permissive file = %v", err)
		}
		if stream.Healthy() {
			t.Fatal("stream reported healthy after permission failure")
		}
	})
	t.Run("removed stream file", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(stream.StreamPath()); err != nil {
			t.Fatal(err)
		}
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("emit after removal = %v", err)
		}
	})
	t.Run("same-size corruption detected before append", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(stream.StreamPath())
		if err != nil {
			t.Fatal(err)
		}
		idx := bytes.Index(raw, []byte(`"event":"gateway_enabled"`))
		if idx < 0 {
			t.Fatalf("event field not found in %s", raw)
		}
		tampered := append([]byte(nil), raw...)
		tampered[idx+len(`"event":"`)] ^= 1
		if err := os.WriteFile(stream.StreamPath(), tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("emit after same-size corruption = %v", err)
		}
	})
	t.Run("corrupt file rejected on reopen", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		for i := 0; i < 2; i++ {
			if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := os.ReadFile(stream.StreamPath())
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(raw, []byte{'\n'})
		// Flip one byte in the first complete line and keep the file valid UTF-8.
		pos := bytes.Index(lines[0], []byte(`"gateway_enabled"`))
		if pos < 0 {
			t.Fatalf("event not found in %s", lines[0])
		}
		lines[0][pos+2] = 'X'
		corrupt := bytes.Join(lines, []byte{'\n'})
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stream.StreamPath(), corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
			t.Fatal("reopened corrupt audit stream")
		}
	})
	t.Run("partial trailing line rejected on reopen", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
			t.Fatal(err)
		}
		fh, err := os.OpenFile(stream.StreamPath(), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fh.WriteString(`{"partial":true`); err != nil {
			t.Fatal(err)
		}
		fh.Close()
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
			t.Fatal("reopened stream with partial trailing line")
		}
	})
	t.Run("file appearing after open fails closed", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := os.WriteFile(stream.StreamPath(), []byte("planted\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("emit with planted file = %v", err)
		}
	})
	t.Run("removed log directory fails closed", func(t *testing.T) {
		f := newFixture(t)
		stream := openStreamForTest(t, f)
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(f.dir, "log")); err != nil {
			t.Fatal(err)
		}
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); !errors.Is(err, ErrAuditUnavailable) {
			t.Fatalf("emit after directory removal = %v", err)
		}
	})
}

func TestAuditStreamMissingCurrentWithArchivesFailsClosed(t *testing.T) {
	f := newFixture(t)
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.ConfigureRetention(600, time.Hour, 2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := stream.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled, GatewayID: "gateway-a"}); err != nil {
			t.Fatal(err)
		}
	}
	archives, err := stream.ArchiveNames()
	if err != nil || len(archives) == 0 {
		t.Fatalf("archives = %v (%v)", archives, err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(stream.StreamPath()); err != nil {
		t.Fatal(err)
	}
	if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
		t.Fatal("reopened a stream whose current file was deleted beside archives")
	}
}

func TestAuthenticatorFailuresAreAudited(t *testing.T) {
	f := newAuthFixture(t)
	requireReplay(t)
	f.now = f.now.Truncate(time.Millisecond)
	stream := openStreamForTest(t, f.fixture)
	a := f.auth()
	a.SetAuditHook(stream)
	// Unknown key signature failure is denied and audited without body data.
	r := f.signed(1, f.now, "pa-secret-body")
	r.Header.Set(HeaderKey, "unknown-key")
	if _, err := a.Authenticate(r); err == nil {
		t.Fatal("unknown key accepted")
	}
	// Replay of a valid request is denied and audited too.
	first := f.signed(2, f.now, "first-body")
	if _, err := a.Authenticate(first); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "first-body")); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay error = %v", err)
	}
	if err := a.FlushAudit(context.Background()); err != nil {
		t.Fatalf("flush auth audit: %v", err)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != 2 {
		t.Fatalf("auth audit lines = %d err=%v", len(lines), err)
	}
	evs := []AuditEvent{decodeStoredAuditEvent(t, lines[0]), decodeStoredAuditEvent(t, lines[1])}
	if evs[0].Event != AuditEventRequestDecision || evs[0].Decision != AuditDecisionDenied ||
		evs[0].ErrorCode != ErrorCodeUnauthorized || evs[0].HTTPStatus != 401 ||
		evs[0].GatewayID != f.cfg.GatewayID || evs[0].ConfigRevision == 0 {
		t.Fatalf("first auth failure audit = %+v", evs[0])
	}
	if evs[1].Decision != AuditDecisionDenied || evs[1].Reason != "replay_detected" {
		t.Fatalf("replay audit = %+v", evs[1])
	}
	raw, err := os.ReadFile(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"pa-secret-body", "first-body", "X-A2A-Gateway"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("auth audit leaked %q: %s", secret, raw)
		}
	}
}

func readArchiveRecords(t *testing.T, path string) []AuditEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var reader io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		reader = zr
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		return nil
	}
	if raw[len(raw)-1] != '\n' {
		t.Fatalf("archive %s has no terminal newline", path)
	}
	var out []AuditEvent
	for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		out = append(out, decodeStoredAuditEvent(t, line))
	}
	return out
}

func TestAuditStreamRotationRetentionAndChain(t *testing.T) {
	f := newFixture(t)
	clock := f.now
	stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.ConfigureRetention(900, time.Hour, 2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 14; i++ {
		ev := AuditEvent{
			Event: AuditEventRequestDecision, GatewayID: "gateway-a", GatewayRequestID: "gw-rotate-" + string(rune('a'+i)),
			Decision: AuditDecisionRejected, Outcome: "refused", ErrorCode: ErrorCodeForbidden,
			Reason: "destination_denied", CallerAuthenticated: true,
			CallerPrincipal: "gateway-caller:c1", CallerKeyID: "k1", SourceAddress: "127.0.0.1",
			Method: http.MethodPost, Route: GatewayRPCPath, Operation: GatewayOperationSend,
			DestinationNode: "peer-a", DestinationAgent: "worker", Kind: GatewayMessageKind,
			ContentType: GatewayTextContentType, PayloadBytes: 5, RegistryRevision: 1, Rule: "allowlist",
		}
		if err := stream.Emit(context.Background(), ev); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	archives, err := stream.ArchiveNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) == 0 || len(archives) > 2 {
		t.Fatalf("archives = %v, want bounded 1..2", archives)
	}
	info, err := os.Stat(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 900 {
		t.Fatalf("current stream file size %d exceeds rotation ceiling", info.Size())
	}
	// Reconstruct retained records across archives and current file; sequence
	// and digest chain must stay contiguous from the oldest retained archive.
	var all []AuditEvent
	for _, base := range archives {
		path := filepath.Join(f.dir, "log", base+".jsonl.gz")
		if _, err := os.Stat(path); err != nil {
			path = filepath.Join(f.dir, "log", base+".jsonl")
		}
		all = append(all, readArchiveRecords(t, path)...)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		all = append(all, decodeStoredAuditEvent(t, line))
	}
	if len(all) == 0 || all[len(all)-1].Sequence != 14 {
		t.Fatalf("retained record count=%d last seq=%v", len(all), all[len(all)-1].Sequence)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Sequence != all[i-1].Sequence+1 || all[i].PrevDigest != all[i-1].Integrity {
			var seqs []uint64
			for _, ev := range all {
				seqs = append(seqs, ev.Sequence)
			}
			t.Fatalf("chain break at retained record %d: seqs=%v archives=%v", i, seqs, archives)
		}
	}
	// Age-based rotation with the controlled clock.
	f2 := newFixture(t)
	clock2 := f2.now
	aged, err := NewAuditStream(f2.dir, f2.cfg, func() time.Time { return clock2 })
	if err != nil {
		t.Fatal(err)
	}
	defer aged.Close()
	if err := aged.ConfigureRetention(1<<20, time.Hour, 2); err != nil {
		t.Fatal(err)
	}
	if err := aged.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayEnabled}); err != nil {
		t.Fatal(err)
	}
	clock2 = clock2.Add(2 * time.Hour)
	if err := aged.Emit(context.Background(), AuditEvent{Event: AuditEventGatewayDisabled}); err != nil {
		t.Fatal(err)
	}
	names, err := aged.ArchiveNames()
	if err != nil || len(names) != 1 {
		t.Fatalf("age rotation archives = %v (%v)", names, err)
	}
}

func TestAuditStreamConcurrentEmit(t *testing.T) {
	f := newFixture(t)
	stream := openStreamForTest(t, f)
	const workers = 48
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := stream.Emit(context.Background(), AuditEvent{
				Event: AuditEventRequestDecision, GatewayID: "gateway-a",
				Decision: AuditDecisionRejected, Reason: "invalid_request",
				GatewayRequestID: "gw-concurrent-" + string(rune('A'+i%26)) + string(rune('a'+i/26)),
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent emit: %v", err)
	}
	lines, err := readAuditStreamLines(stream.StreamPath())
	if err != nil || len(lines) != workers {
		t.Fatalf("concurrent lines = %d err=%v", len(lines), err)
	}
	ids := map[string]bool{}
	var prevDigest string
	for i, line := range lines {
		ev := decodeStoredAuditEvent(t, line)
		if ev.Sequence != uint64(i+1) || ev.PrevDigest != prevDigest || ids[ev.EventID] {
			t.Fatalf("concurrent chain at %d = %+v prev=%q", i, ev, prevDigest)
		}
		ids[ev.EventID] = true
		prevDigest = ev.Integrity
	}
}

func TestAuditStreamDisabledConfigCreatesNothing(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*fixture)
	}{
		{"gateway disabled", func(f *fixture) { f.cfg.Enabled = false }},
		{"audit disabled", func(f *fixture) { f.cfg.Audit.Enabled = false }},
		{"fail closed false", func(f *fixture) { f.cfg.Audit.FailClosedOnUnavailable = false }},
		{"invalid stream", func(f *fixture) { f.cfg.Audit.EventStream = "../gateway" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mut(f)
			if s, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now }); err == nil || s != nil {
				t.Fatal("disabled audit configuration opened a stream")
			}
			entries, err := os.ReadDir(filepath.Join(f.dir, "log"))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("disabled audit configuration wrote %v", entries)
			}
		})
	}
}

func TestAuditStreamProcessorAcceptedAndFailClosed(t *testing.T) {
	t.Run("accepted path writes durable redacted events", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.now = f.now.Truncate(time.Millisecond)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		queue, err := NewQueueAdmission(8, 25)
		if err != nil {
			t.Fatal(err)
		}
		cap, err := NewSubmissionCapabilityWithQueue(f.cfg, gid, f.roster, f.reg, sink, queue, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		stream := openStreamForTest(t, f.fixture)
		proc, err := NewProcessor(f.cfg, f.auth, cap, stream)
		if err != nil {
			t.Fatal(err)
		}
		const payload = "DURABLE-PAYLOAD-SECRET"
		body := makeSendJSON(t, "req-durable", "peer-a/worker", payload, "", "11111111-1111-4111-8111-111111111111", "ctx-1")
		auth := &AuthenticatedRequest{Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"),
			TrustedProxy: true, ReplayOutcome: "reserved", Body: []byte(body)}
		rec := httptest.NewRecorder()
		result := proc.Handle(context.Background(), rec, auth)
		if !result.Success || result.Status != 200 || len(sink.calls) != 1 {
			t.Fatalf("handle result = %+v status=%d", result, rec.Code)
		}
		if result.PendingReservationID == "" || result.QueueReservationID == "" {
			t.Fatalf("reservation tokens missing: %+v", result)
		}
		lines, err := readAuditStreamLines(stream.StreamPath())
		if err != nil || len(lines) != 2 {
			t.Fatalf("stream lines = %d err=%v", len(lines), err)
		}
		evs := []AuditEvent{decodeStoredAuditEvent(t, lines[0]), decodeStoredAuditEvent(t, lines[1])}
		if evs[0].Event != AuditEventAuthorizationDecision || evs[0].Decision != AuditDecisionAuthorized ||
			evs[1].Event != AuditEventSubmissionOutcome || evs[1].Decision != AuditDecisionAccepted ||
			evs[1].NativeMessageID != result.NativeMessageID {
			t.Fatalf("durable event sequence = %+v", evs)
		}
		if evs[0].TrustedProxy != true || evs[0].ReplayOutcome != "reserved" || evs[0].ConfigRevision == 0 ||
			evs[0].RevocationSequence != 1 || evs[0].EventTime == "" || evs[0].EventID == "" {
			t.Fatalf("durable event metadata = %+v", evs[0])
		}
		raw, err := os.ReadFile(stream.StreamPath())
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{payload, "req-durable", "ctx-1", "X-A2A-Gateway"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("durable audit leaked %q: %s", forbidden, raw)
			}
		}
		// Releasing reservations returns all gauges to zero.
		if !proc.ReleasePendingReservation(result.PendingReservationID) || !proc.ReleaseQueueReservation(result.QueueReservationID) {
			t.Fatal("reservation release failed")
		}
		health := proc.Health()
		if health.Admission.PendingByCaller["gateway-caller:c1"] != 0 || health.Queue.GatewayUsed != 0 {
			t.Fatalf("health after release = %+v", health)
		}
	})
	t.Run("audit unavailable fails closed before native submission", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.now = f.now.Truncate(time.Millisecond)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		stream := openStreamForTest(t, f.fixture)
		proc, err := NewProcessor(f.cfg, f.auth, cap, stream)
		if err != nil {
			t.Fatal(err)
		}
		logDir := filepath.Join(f.dir, "log")
		if err := os.Chmod(logDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(logDir, 0o700) })
		body := makeSendJSON(t, 1, "peer-a/worker", "secret-text", "", "", "")
		auth := &AuthenticatedRequest{Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body)}
		rec := httptest.NewRecorder()
		result := proc.Handle(context.Background(), rec, auth)
		if result.Success || result.Status != http.StatusServiceUnavailable || result.ErrorCode != ErrorCodeUnavailable ||
			result.Reason != "audit_unavailable" {
			t.Fatalf("fail-closed result = %+v body=%s", result, rec.Body.String())
		}
		if len(sink.calls) != 0 {
			t.Fatalf("sink called %d times when audit unavailable", len(sink.calls))
		}
		if strings.Contains(rec.Body.String(), "secret-text") {
			t.Fatalf("response leaked payload: %s", rec.Body.String())
		}
		if proc.Metrics().Snapshot().AuditFailures == 0 {
			t.Fatalf("audit failure not counted: %+v", proc.Metrics().Snapshot())
		}
		if proc.Admission().InflightGlobal() != 0 || proc.Admission().PendingFor("gateway-caller:c1") != 0 {
			t.Fatalf("failed request leaked admission reservations: %+v", proc.Admission().Stats())
		}
		if stats := cap.QueueAdmission().Stats(); stats.GatewayUsed != 0 {
			t.Fatalf("failed request leaked queue reservation: %+v", stats)
		}
	})
	t.Run("closed stream fails closed", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.now = f.now.Truncate(time.Millisecond)
		gid, err := LoadGatewayIdentity(f.dir, "local-node", "gateway", f.roster)
		if err != nil {
			t.Fatal(err)
		}
		sink := &recordingSink{result: SubmissionResult{NativeMessageID: "01890f5c-1a2b-7c3d-9e4f-0123456789ab"}}
		cap, err := NewSubmissionCapability(f.cfg, gid, f.roster, f.reg, sink, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		stream, err := NewAuditStream(f.dir, f.cfg, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		proc, err := NewProcessor(f.cfg, f.auth, cap, stream)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
		rec := httptest.NewRecorder()
		result := proc.Handle(context.Background(), rec, &AuthenticatedRequest{Caller: callerFor("k1"), ClientIP: netip.MustParseAddr("127.0.0.1"), Body: []byte(body)})
		if result.Status != http.StatusServiceUnavailable || result.Reason != "audit_unavailable" || len(sink.calls) != 0 {
			t.Fatalf("closed stream result = %+v calls=%d", result, len(sink.calls))
		}
	})
}
