package delegationissuance

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

func issueFixture(t *testing.T) (*Store, *delegationexchange.IssueChallenge, *delegationexchange.IssueRequest) {
	t.Helper()
	s := createTestIssuance(t)
	ch := newChallenge(t, ids.UUIDv7())
	q := delegationexchange.IssueQuery{
		V: ch.V, Type: delegationexchange.IssueQueryType, Domain: ch.Domain, Issuer: ch.Issuer,
		RuleID: ch.RuleID, CallerKID: ch.CallerKID, ClientNonce: ch.ClientNonce, CreatedAt: ch.IssuedAt,
		RosterSeq: ch.RosterSeq, RosterDigest: ch.RosterDigest, PolicySeq: ch.PolicySeq, PolicyDigest: ch.PolicyDigest,
		Action: delegationexchange.Action{
			V: ch.V, Type: delegationexchange.ActionType, Domain: ch.Domain,
			RequestID: ch.RequestID, IdempotencyKey: ch.RequestID,
			SubjectNode: ch.SubjectNode, SubjectAgent: ch.SubjectAgent, RepresentedAgent: ch.SubjectAgent,
			AudienceNode: "node-b", DestinationNode: "node-b", DestinationAgent: "agent-b",
			Operation: "send.text", MessageKind: "msg.text", PayloadDigest: "sha256:" + strings.Repeat("33", 32),
			Parameters: delegationexchange.Parameters{V: 1, Schema: "text", ContentType: delegationexchange.TextContentType},
		},
	}
	var err error
	ch.RequestDigest, err = q.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ch.ActionDigest, err = q.Action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ch.Sig = base64.StdEncoding.EncodeToString(make([]byte, 64))
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	req, err := delegationexchange.ParseIssueRequest(marshal(delegationexchange.IssueRequest{
		V: ch.V, Type: delegationexchange.IssueRequestType, Domain: ch.Domain, Issuer: ch.Issuer,
		RuleID: ch.RuleID, CallerKID: ch.CallerKID, CreatedAt: ch.IssuedAt, Sig: ch.Sig,
		Query: marshal(q), Challenge: marshal(ch),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordChallenge(ch); err != nil {
		t.Fatal(err)
	}
	return s, ch, req
}

func TestIssue(t *testing.T) {
	s, ch, req := issueFixture(t)
	now := at(t, ch.IssuedAt)
	digest, err := req.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rec, created, err := Issue(s, req, now)
	if err != nil || !created || rec == nil || rec.RequestDigest != digest || digest == ch.RequestDigest || rec.ActionDigest != ch.ActionDigest || rec.RequestID != ch.RequestID || rec.Challenge != ch.Challenge {
		t.Fatalf("first issuance: %+v %v %v", rec, created, err)
	}
	retry, created, err := Issue(s, req, at(t, ch.NotAfter))
	if err != nil || created || retry == nil || *retry != *rec {
		t.Fatalf("retry: %+v %v %v", retry, created, err)
	}
	req.CreatedAt = "2026-12-20T10:00:01.000Z"
	if _, _, err := Issue(s, req, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
}

func TestIssueCrashRecovery(t *testing.T) {
	s, ch, req := issueFixture(t)
	now := at(t, ch.IssuedAt)
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(s, req, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consumed: %v", err)
	}

	digest, err := req.Digest()
	if err != nil {
		t.Fatal(err)
	}
	recovered, created, err := s.RecordIssuance(ch.RequestID, digest, ch.Challenge, ch.ActionDigest, now)
	if err != nil || !created || recovered == nil {
		t.Fatalf("recover: %v %v %v", recovered, created, err)
	}
	retry, created, err := Issue(s, req, now)
	if err != nil || created || retry == nil || *retry != *recovered {
		t.Fatalf("retry: %v %v %v", retry, created, err)
	}
}

func TestIssueConcurrentRetry(t *testing.T) {
	s, ch, req := issueFixture(t)
	now := at(t, ch.IssuedAt)
	digest, err := req.Digest()
	if err != nil {
		t.Fatal(err)
	}
	// Pause the first attempt between consumption and commit.
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(s, req, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("retry: %v", err)
	}
	if rec, err := s.LookupIssuance(ch.RequestID); err != nil || rec != nil {
		t.Fatalf("before commit: %v %v", rec, err)
	}
	if _, created, err := s.RecordIssuance(ch.RequestID, digest, ch.Challenge, ch.ActionDigest, now); err != nil || !created {
		t.Fatalf("commit: %v %v", created, err)
	}
	if rec, err := s.LookupIssuance(ch.RequestID); err != nil || rec == nil || rec.RequestDigest != digest {
		t.Fatalf("after commit: %v %v", rec, err)
	}
}

func TestIssueStoredBindings(t *testing.T) {
	for _, field := range strings.Fields("issuer rule_id caller_kid subject_node subject_agent request_id request_digest action_digest client_nonce issued_at not_after domain issuer_kid roster_seq roster_digest policy_seq policy_digest") {
		t.Run(field, func(t *testing.T) {
			s, ch, req := issueFixture(t)
			original := read(t, s.file.Name())
			raw, err := json.Marshal(challengeRecord(ch))
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if _, ok := fields[field]; !ok {
				t.Fatalf("missing %s", field)
			}
			delete(fields, field)
			raw, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			// Missing bindings are corrupt on disk. Exercise the separate
			// Issue mismatch check against the same incomplete binding.
			path := s.file.Name()
			put(t, path, `{"seq":1,"kind":"challenge","challenge":`+string(raw)+"}\n")
			reopen(t, s, ErrCorrupt)
			put(t, path, original)
			var changed ChallengeRecord
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			s.challenges[ch.Challenge] = changed
			if _, _, err := Issue(s, req, at(t, ch.IssuedAt)); !errors.Is(err, ErrMismatch) {
				t.Fatalf("missing binding: %v", err)
			}
		})
	}
}

func TestIssueUnknown(t *testing.T) {
	_, ch, req := issueFixture(t)
	s := createTestIssuance(t)
	if _, _, err := Issue(s, req, at(t, ch.IssuedAt)); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown challenge: %v", err)
	}
}

// Both the explicit CheckQueryBindings call and req.Digest validate the
// bindings, so this test cannot distinguish which check rejected the query.
func TestIssueQueryMismatch(t *testing.T) {
	s, ch, req := issueFixture(t)
	req.Query = []byte(strings.Replace(string(req.Query), ch.ClientNonce, strings.Repeat("ab", 32), 1))
	now := at(t, ch.IssuedAt)
	if _, _, err := Issue(s, req, now); err == nil {
		t.Fatal("accepted different query")
	}
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); err != nil {
		t.Fatal(err)
	}
}

func TestClassifyExisting(t *testing.T) {
	rec := &IssuanceRecord{RequestDigest: "signed"}
	for _, tc := range []struct {
		name     string
		existing *IssuanceRecord
		digest   string
		want     *IssuanceRecord
		wantErr  error
	}{
		{"matching", rec, "signed", rec, nil},
		{"conflicting", rec, "different", nil, ErrConflict},
		{"nil", nil, "signed", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, created, err := classifyExisting(tc.existing, tc.digest)
			if got != tc.want || created || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got (%v, %t, %v), want (%v, false, %v)", got, created, err, tc.want, tc.wantErr)
			}
		})
	}
}
