package delegationexchange

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/jcs"
)

func padTo(t *testing.T, raw []byte, size int) []byte {
	t.Helper()
	if len(raw) >= size {
		t.Fatalf("document of %d bytes already exceeds %d", len(raw), size)
	}
	return append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), size-len(raw))...)
}

func TestSizeLimitsQueriesAndResponses(t *testing.T) {
	sf := newStatusFixture(t)
	qraw := sf.queryRaw(t)
	if _, err := ParseStatusQuery(padTo(t, qraw, MaxQueryBytes)); err != nil {
		t.Fatalf("query at the limit refused: %v", err)
	}
	if _, err := ParseStatusQuery(padTo(t, qraw, MaxQueryBytes+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize status query accepted: %v", err)
	}
	rraw := sf.signed(t)
	if _, err := VerifyStatusResponse(padTo(t, rraw, MaxResponseBytes), sf.pub); err != nil {
		t.Fatalf("status response at the limit refused: %v", err)
	}
	if _, err := VerifyStatusResponse(padTo(t, rraw, MaxResponseBytes+1), sf.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize status response accepted: %v", err)
	}

	cf := newCapFixture(t)
	cq := cf.queryRaw(t)
	if _, err := ParseCapabilityQuery(padTo(t, cq, MaxQueryBytes+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize capability query accepted: %v", err)
	}
	craw := cf.signed(t)
	if _, err := VerifyCapability(padTo(t, craw, MaxResponseBytes+1), cf.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize capability accepted: %v", err)
	}

	nf := newSnapFixture(t)
	nq := mustJSON(t, nf.qs)
	if _, err := ParseSnapshotQuery(padTo(t, nq, MaxQueryBytes+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize snapshot query accepted: %v", err)
	}
	nraw := nf.signed(t)
	if _, err := VerifySnapshotResponse(padTo(t, nraw, MaxSnapshotBytes+1), nf.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize snapshot accepted: %v", err)
	}

	// Issuance documents use the 64 KiB class.
	kf := newKFixture(t)
	if _, err := VerifyIssueRequest(padTo(t, kf.reqRaw, MaxIssuanceBytes+1), kf.callerPub, kf.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize issue request accepted: %v", err)
	}
	if _, err := VerifyIssueResponse(padTo(t, kf.respRaw, MaxIssuanceBytes+1), kf.issuerPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize issue response accepted: %v", err)
	}
}

func TestDepthLimit(t *testing.T) {
	var v any = 1
	for i := 0; i < MaxDepth; i++ {
		v = []any{v}
	}
	if depthOf(v) != MaxDepth || checkDepth(v) != nil {
		t.Fatalf("depth %d should be allowed", MaxDepth)
	}
	v = []any{v}
	if depthOf(v) != MaxDepth+1 || !errors.Is(checkDepth(v), ErrInvalid) {
		t.Fatalf("depth %d should be refused", MaxDepth+1)
	}
}

func TestIdentityTextLength(t *testing.T) {
	sf := newStatusFixture(t)
	q := sf.qs
	q.Domain = strings.Repeat("a", MaxIdentityBytes)
	if _, err := ParseStatusQuery(mustJSON(t, q)); err != nil {
		t.Fatalf("domain at the limit refused: %v", err)
	}
	q.Domain = strings.Repeat("a", MaxIdentityBytes+1)
	if _, err := ParseStatusQuery(mustJSON(t, q)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("domain over the limit accepted: %v", err)
	}
	q = sf.qs
	q.RuleID = strings.Repeat("r", MaxIdentityBytes+1)
	if _, err := ParseStatusQuery(mustJSON(t, q)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rule_id over the limit accepted: %v", err)
	}
}

func TestSignOutputsAreJCS(t *testing.T) {
	check := func(name string, raw []byte) {
		t.Helper()
		canon, err := jcs.Transform(raw)
		if err != nil {
			t.Fatalf("%s: transform: %v", name, err)
		}
		if !bytes.Equal(raw, canon) {
			t.Fatalf("%s: signed output is not JCS canonical", name)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s: not JSON: %v", name, err)
		}
	}
	check("status response", newStatusFixture(t).signed(t))
	check("capability", newCapFixture(t).signed(t))
	check("snapshot", newSnapFixture(t).signed(t))
	check("issue challenge", newIssueFixture(t).signedChallenge(t))
	kf := newKFixture(t)
	reqRaw, err := SignIssueRequest(&kf.req, kf.callerPriv)
	if err != nil {
		t.Fatal(err)
	}
	check("issue request", reqRaw)
	respRaw, err := SignIssueResponse(&kf.resp, kf.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	check("issue response", respRaw)
}

func TestSignSnapshotNormalizesNilArrays(t *testing.T) {
	f := newSnapFixture(t)
	s := f.resp
	s.ActiveCredentials = nil
	s.RevokedIDs = nil
	s.RevokedKIDs = nil
	s.DisabledAgents = nil
	raw, err := SignSnapshotResponse(&s, f.key)
	if err != nil {
		t.Fatalf("sign with nil arrays: %v", err)
	}
	parsed, err := ParseSnapshotResponse(raw)
	if err != nil {
		t.Fatalf("signed nil-array snapshot does not parse: %v", err)
	}
	if parsed.ActiveCredentials == nil || parsed.RevokedIDs == nil ||
		parsed.RevokedKIDs == nil || parsed.DisabledAgents == nil {
		t.Fatalf("arrays are not empty arrays in the signed document: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"active_credentials":[]`)) {
		t.Fatalf("nil arrays were not normalized: %s", raw)
	}
}
