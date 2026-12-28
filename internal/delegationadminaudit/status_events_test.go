package delegationadminaudit

import (
	"strings"
	"testing"
)

func TestStatusAndIssuanceEventHelpersDeterministic(t *testing.T) {
	node := "node-a"
	actor := "sha256:" + strings.Repeat("a", 32)
	domain := "example.test"
	credID := "018f1234-abcd-7000-8000-000000000002"
	digest := "sha256:" + strings.Repeat("b", 64)
	at := "2026-01-02T03:04:05.006Z"

	ev, err := NewCredentialIssuanceEvent(node, actor, domain, "node-b", "agent-b", credID, digest, at, "credential_issuance")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ev.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Kind != "credential_issuance" || parsed.DetailDigest != digest || parsed.CredentialID != credID {
		t.Fatalf("unexpected event %+v", parsed)
	}
	id2, err := CredentialIssuanceEventID(credID, at)
	if err != nil || id2 != ev.EventID {
		t.Fatalf("deterministic issuance id = %q, %v; want %q", id2, err, ev.EventID)
	}

	rev, err := NewCredentialRevocationEvent(node, actor, domain, "node-b", "agent-b", credID, digest, at, "credential_revocation")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(mustCanonical(t, rev)); err != nil {
		t.Fatal(err)
	}
	if rid, err := CredentialRevocationEventID(digest, at); err != nil || rid != rev.EventID {
		t.Fatalf("deterministic revocation id = %q, %v", rid, err)
	}

	st, err := NewStatusChangeEvent(node, actor, domain, "node-b", "agent-b", "status:example.test:node-a:rule:node-a:statuskid", "set_heads", 3, digest, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(mustCanonical(t, st)); err != nil {
		t.Fatal(err)
	}
	if st.PolicySeq != 3 || st.Kind != "status_change" {
		t.Fatalf("unexpected status event %+v", st)
	}
	sid, err := StatusChangeEventID("status:example.test:node-a:rule:node-a:statuskid", 3, "set_heads", digest, at)
	if err != nil || sid != st.EventID {
		t.Fatalf("deterministic status id = %q, %v", sid, err)
	}

	// status_change requires a detail digest and forbids credential_id.
	bad := *st
	bad.DetailDigest = ""
	if bad.Validate() == nil {
		t.Fatal("status_change without detail_digest accepted")
	}
	bad = *st
	bad.CredentialID = credID
	if bad.Validate() == nil {
		t.Fatal("status_change with credential_id accepted")
	}
	// Distinct kind produces a distinct deterministic id.
	sidOther, err := StatusChangeEventID("status:example.test:node-a:rule:node-a:statuskid", 3, "set_rule", digest, at)
	if err != nil || sidOther == st.EventID {
		t.Fatalf("status id did not vary with kind: %q %q", sid, sidOther)
	}
}

func mustCanonical(t *testing.T, e *Event) []byte {
	t.Helper()
	raw, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAutomaticStatusEventIdentitySeparateFromOperatorToggles(t *testing.T) {
	node := "node-a"
	actor := "sha256:" + strings.Repeat("a", 32)
	domain := strings.Repeat("d", 128)
	ruleID := strings.Repeat("r", 128)
	storeID, err := StatusStoreIdentity(domain, node, ruleID, node, "sha256:"+strings.Repeat("1", 32))
	if err != nil {
		t.Fatal(err)
	}
	if len(storeID) != len("sha256:")+64 {
		t.Fatalf("status store identity = %q, want digest", storeID)
	}
	missing, err := StatusStoreIdentity(domain[:len(domain)-1]+"e", node, ruleID, node, "sha256:"+strings.Repeat("1", 32))
	if err != nil {
		t.Fatal(err)
	}
	if missing == storeID {
		t.Fatal("status store identity is ambiguous")
	}
	at := "2026-01-02T03:04:05.006Z"
	digest := "sha256:" + strings.Repeat("b", 64)
	ev, err := NewAutomaticStatusChangeEvent(node, actor, domain, "", "", storeID, "set_heads", 3, digest, at)
	if err != nil {
		t.Fatal(err)
	}
	autoID, err := AutomaticStatusChangeEventID(storeID, 3, "set_heads", at)
	if err != nil || autoID != ev.EventID {
		t.Fatalf("automatic event id = %q, %v; want %q", autoID, err, ev.EventID)
	}
	if _, err := ParseEvent(mustCanonical(t, ev)); err != nil {
		t.Fatal(err)
	}
	// Automatic identity ignores detail digest and event time.
	otherDigest := "sha256:" + strings.Repeat("c", 64)
	ev2, err := NewAutomaticStatusChangeEvent(node, actor, domain, "", "", storeID, "set_heads", 3, otherDigest, "2026-01-02T03:04:05.007Z")
	if err != nil {
		t.Fatal(err)
	}
	if ev2.EventID != ev.EventID {
		t.Fatalf("automatic id varied with detail/time: %s vs %s", ev.EventID, ev2.EventID)
	}
	// Operator toggles with the same kind and policy seq still differ by entry digest.
	op1, err := NewStatusChangeEvent(node, actor, domain, "", "", storeID, "set_rule", 3, digest, at)
	if err != nil {
		t.Fatal(err)
	}
	op2, err := NewStatusChangeEvent(node, actor, domain, "", "", storeID, "set_rule", 3, otherDigest, at)
	if err != nil {
		t.Fatal(err)
	}
	if op1.EventID == op2.EventID {
		t.Fatal("operator toggle identities collided across distinct entry digests")
	}
	if op1.EventID == ev.EventID {
		t.Fatal("operator toggle identity equals automatic identity")
	}
	// Long composite legacy input no longer trips the 128-byte component check.
	legacy := "status:" + domain + ":" + node + ":" + ruleID + ":" + node + ":sha256:" + strings.Repeat("1", 32)
	if _, err := StatusChangeEventID(legacy, 3, "set_rule", digest, at); err != nil {
		t.Fatalf("long composite status identity refused: %v", err)
	}
}
