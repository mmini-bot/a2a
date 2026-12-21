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
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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

func TestIssueAlreadyConsumed(t *testing.T) {
	s, ch, req := issueFixture(t)
	now := at(t, ch.IssuedAt)
	if err := s.ConsumeChallenge(ch.Challenge, ch.RequestID, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Issue(s, req, now); !errors.Is(err, ErrConsumed) {
		t.Fatalf("consumed: %v", err)
	}
}
