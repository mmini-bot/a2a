package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func protectionPostRaw(t *testing.T, api protectionAPI, body string) (int, localapi.Error, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/local/v1/delegation/protection", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+api.operator)
	w := httptest.NewRecorder()
	api.mux.ServeHTTP(w, r)
	if w.Code == http.StatusOK {
		return w.Code, localapi.Error{}, w.Body.String()
	}
	var le localapi.Error
	if err := json.Unmarshal(w.Body.Bytes(), &le); err != nil {
		t.Fatalf("decode error: %v: %s", err, w.Body)
	}
	return w.Code, le, w.Body.String()
}

func TestProtectionEndpointErrorSplit(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	head := protectionNext(t, b, dp.Observe)
	headDigest, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	// Stale predecessor: expected prev digest does not name the current head.
	stale := head
	stale.PrevDigest = "sha256:" + strings.Repeat("a", 64)
	code, le, body := protectionPostRaw(t, api, protectionBody(t, stale, b.keys.Sign, "enable_observe"))
	if code != http.StatusConflict || le.Code != localapi.CodeStalePredecessor || statusForCode(le.Code) != http.StatusConflict {
		t.Fatalf("stale predecessor = %d %q: %s", code, le.Code, body)
	}
	// Malformed candidate.
	code, le, body = protectionPostRaw(t, api, `{}`)
	if code != http.StatusBadRequest || le.Code != localapi.CodeInvalidSuccessor {
		t.Fatalf("malformed candidate = %d %q: %s", code, le.Code, body)
	}
	// Invalid successor: revision skip with the matching predecessor digest.
	skip := head
	skip.Revision++
	code, le, body = protectionPostRaw(t, api, protectionBody(t, skip, b.keys.Sign, "enable_observe"))
	if code != http.StatusBadRequest || le.Code != localapi.CodeInvalidSuccessor ||
		statusForCode(le.Code) != http.StatusBadRequest {
		t.Fatalf("invalid successor = %d %q: %s", code, le.Code, body)
	}
	// Invalid successor: no effective state transition.
	noop := head
	noop.Rules = append([]dp.Rule(nil), head.Rules...)
	noop.Rules[0].State = dp.RequiredFresh
	code, le, body = protectionPostRaw(t, api, protectionBody(t, noop, b.keys.Sign, "noop_change"))
	if code != http.StatusBadRequest || le.Code != localapi.CodeInvalidSuccessor {
		t.Fatalf("no transition = %d %q: %s", code, le.Code, body)
	}
	// Apply revision 2, then a fork at the same revision has a different digest.
	body2 := protectionBody(t, head, b.keys.Sign, "enable_observe")
	code, _, out := protectionPostRaw(t, api, body2)
	if code != http.StatusOK || !strings.Contains(out, headDigest) {
		t.Fatalf("apply rev2 = %d: %s", code, out)
	}
	fork := head
	fork.Rules = append([]dp.Rule(nil), head.Rules...)
	fork.Rules[0].State = dp.Disabled
	code, le, body = protectionPostRaw(t, api, protectionBody(t, fork, b.keys.Sign, "fork_rule"))
	if code != http.StatusConflict || le.Code != localapi.CodeRevisionConflict ||
		statusForCode(le.Code) != http.StatusConflict {
		t.Fatalf("fork = %d %q: %s", code, le.Code, body)
	}
	// Audit conflict (same retry with another reason) is a 500 integrity_failure.
	code, le, body = protectionPostRaw(t, api, strings.Replace(body2, "enable_observe", "other_reason", 1))
	if code != http.StatusInternalServerError || le.Code != localapi.CodeIntegrityFailure ||
		statusForCode(le.Code) != http.StatusInternalServerError {
		t.Fatalf("audit conflict = %d %q: %s", code, le.Code, body)
	}
}

func TestProtectionEndpointModeRefusals(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	candidate := protectionNext(t, b, dp.Disabled)
	body := protectionBody(t, candidate, b.keys.Sign, "withdraw_rule")
	b.delegationMode = delegationprovisioning.ModeReleased
	code, le, out := protectionPostRaw(t, api, body)
	if code != http.StatusConflict || le.Code != localapi.CodeConflict || !strings.Contains(le.Message, "released") {
		t.Fatalf("released apply = %d %q: %s", code, le.Code, out)
	}
	b.delegationMode = delegationprovisioning.ModeRetired
	code, le, out = protectionPostRaw(t, api, body)
	if code != http.StatusConflict || le.Code != localapi.CodeConflict || !strings.Contains(le.Message, "retired") {
		t.Fatalf("retired apply = %d %q: %s", code, le.Code, out)
	}
	b.delegationMode = ""
	if r, _ := protectionHeadForTestDaemon(t, b); r != 1 {
		t.Fatalf("mode refusals mutated head to rev %d", r)
	}
}

func protectionHeadForTestDaemon(t *testing.T, b *reachNode) (uint64, string) {
	t.Helper()
	head, err := delegationprovisioning.LoadProtectionHead(b.dataDir, b.keys.Sign)
	if err != nil || head == nil {
		t.Fatalf("load head: %v", err)
	}
	d, err := head.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return head.Revision, d
}

func TestProtectionEndpointConcurrentPredecessorChange(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	installProtection(t, b, dp.RequiredFresh)
	initAdminAudit(t, b)
	api := newProtectionAPI(t, b)
	first := protectionBody(t, protectionNext(t, b, dp.Observe), b.keys.Sign, "first_rule")
	second := protectionBody(t, protectionNext(t, b, dp.Disabled), b.keys.Sign, "second_rule")
	if first == second {
		t.Fatal("concurrent candidates are identical")
	}
	start := make(chan struct{})
	results := make([]struct {
		code int
		le   localapi.Error
	}, 2)
	var wg sync.WaitGroup
	for i, body := range []string{first, second} {
		wg.Add(1)
		go func(i int, body string) {
			defer wg.Done()
			<-start
			code, le, _ := protectionPostRaw(t, api, body)
			results[i].code, results[i].le = code, le
		}(i, body)
	}
	close(start)
	wg.Wait()
	success, conflicts := 0, 0
	for _, res := range results {
		switch res.code {
		case http.StatusOK:
			success++
		case http.StatusConflict:
			if res.le.Code != localapi.CodeStalePredecessor && res.le.Code != localapi.CodeRevisionConflict {
				t.Fatalf("conflict code = %q", res.le.Code)
			}
			conflicts++
		default:
			t.Fatalf("unexpected status %d code %q", res.code, res.le.Code)
		}
	}
	if success != 1 || conflicts != 1 {
		t.Fatalf("concurrent results = %d success, %d conflict", success, conflicts)
	}
	if r, _ := protectionHeadForTestDaemon(t, b); r != 2 {
		t.Fatalf("head revision after concurrent apply = %d, want 2", r)
	}
}

var _ = ed25519.PublicKey(nil)
var _ = identity.Fingerprint
