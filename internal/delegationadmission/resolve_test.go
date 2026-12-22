package delegationadmission

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

func queryFor(r Record) delegationexchange.AdmissionQuery {
	return delegationexchange.AdmissionQuery{
		V: delegationexchange.Version, Type: delegationexchange.AdmissionQueryType,
		Domain: r.Domain, From: r.OriginNode, To: r.ReceiverNode,
		RequestID: r.RequestID, MsgID: r.MsgID,
		ActionDigest: r.ActionDigest, EnvelopeDigest: r.EnvelopeDigest,
		Challenge: strings.Repeat("ab", 32), CreatedAt: "2026-12-20T10:00:01.000Z",
	}
}

func TestResolveQuery(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	r.ActionDigest = "sha256:" + strings.Repeat("11", 32)
	r.Audit = buildAudit(r)
	r.EnvelopeDigest = "sha256:" + strings.Repeat("22", 32)
	q := queryFor(r)
	if d, receipt, err := s.ResolveQuery(&q); err != nil || d != delegationexchange.DecisionUnseen || receipt != nil {
		t.Fatalf("empty store: %q, %s, %v", d, receipt, err)
	}
	admitNew(t, s, r, 1)
	s = openTestStore(t, dir)
	for i := 0; i < 2; i++ {
		d, receipt, err := s.ResolveQuery(&q)
		if err != nil || d != delegationexchange.DecisionAdmitted || !bytes.Equal(receipt, r.Receipt) {
			t.Fatalf("matching query: %q, %s, %v", d, receipt, err)
		}
		receipt[0] = '!'
	}

	other := "sha256:" + strings.Repeat("cd", 32)
	for name, change := range map[string]func(*delegationexchange.AdmissionQuery){
		"envelope":       func(q *delegationexchange.AdmissionQuery) { q.EnvelopeDigest = other },
		"action":         func(q *delegationexchange.AdmissionQuery) { q.ActionDigest = other },
		"message":        func(q *delegationexchange.AdmissionQuery) { q.MsgID = ids.UUIDv7() },
		"receiver":       func(q *delegationexchange.AdmissionQuery) { q.To = "node-d" },
		"reused message": func(q *delegationexchange.AdmissionQuery) { q.RequestID = ids.UUIDv7() },
	} {
		t.Run(name, func(t *testing.T) {
			changed := q
			change(&changed)
			if d, receipt, err := s.ResolveQuery(&changed); err != nil || d != delegationexchange.DecisionConflict || receipt != nil {
				t.Fatalf("conflicting query: %q, %s, %v", d, receipt, err)
			}
		})
	}
	otherDomain := q
	otherDomain.Domain = "other.test"
	if d, receipt, err := s.ResolveQuery(&otherDomain); err != nil || d != delegationexchange.DecisionConflict || receipt != nil {
		t.Fatalf("reused message across domains: %q, %s, %v", d, receipt, err)
	}
	for _, fresh := range []delegationexchange.AdmissionQuery{otherDomain, q} {
		fresh.RequestID = ids.UUIDv7()
		fresh.MsgID = ids.UUIDv7()
		if d, receipt, err := s.ResolveQuery(&fresh); err != nil || d != delegationexchange.DecisionUnseen || receipt != nil {
			t.Fatalf("fresh identifiers in %s: %q, %s, %v", fresh.Domain, d, receipt, err)
		}
	}

	q.From = "node-d"
	if d, receipt, err := s.ResolveQuery(&q); err != nil || d != delegationexchange.DecisionUnseen || receipt != nil {
		t.Fatalf("other origin: %q, %s, %v", d, receipt, err)
	}
}

func TestResolveQueryErrors(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	q := queryFor(r)
	if d, receipt, err := (*Store)(nil).ResolveQuery(&q); !errors.Is(err, ErrInvalid) || d != "" || receipt != nil {
		t.Fatalf("nil store: %q, %s, %v", d, receipt, err)
	}
	if d, receipt, err := s.ResolveQuery(nil); !errors.Is(err, ErrInvalid) || d != "" || receipt != nil {
		t.Fatalf("nil query: %q, %s, %v", d, receipt, err)
	}
	invalid := q
	invalid.Challenge = ""
	if d, receipt, err := s.ResolveQuery(&invalid); !errors.Is(err, delegationexchange.ErrInvalid) || d != "" || receipt != nil {
		t.Fatalf("invalid challenge: %q, %s, %v", d, receipt, err)
	}
	admitNew(t, openTestStore(t, dir), r, 1)
	if d, receipt, err := s.ResolveQuery(&q); err == nil || err.Error() != "admission journal changed: reopen store" || d != "" || receipt != nil {
		t.Fatalf("stale handle: %q, %s, %v", d, receipt, err)
	}
}

func TestResolveRejectionAndReplacement(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	original := sampleRecord()
	rejectNew(t, s, rejectionFor(original), 1)
	q := queryFor(original)
	check := func(query delegationexchange.AdmissionQuery, want string) {
		t.Helper()
		got, receipt, err := s.ResolveQuery(&query)
		if err != nil || got != want || receipt != nil {
			t.Fatalf("query %+v = %q %s %v, want %s", query, got, receipt, err, want)
		}
	}
	check(q, delegationexchange.DecisionRejected)
	for _, change := range []func(*delegationexchange.AdmissionQuery){
		func(b *delegationexchange.AdmissionQuery) { b.To = "node-d" },
		func(b *delegationexchange.AdmissionQuery) { b.MsgID = ids.UUIDv7() },
		func(b *delegationexchange.AdmissionQuery) { b.ActionDigest = original.Heads.PolicyDigest },
		func(b *delegationexchange.AdmissionQuery) { b.EnvelopeDigest = original.Heads.PolicyDigest },
		func(b *delegationexchange.AdmissionQuery) { b.Domain = "other.test" },
		func(b *delegationexchange.AdmissionQuery) { b.RequestID = ids.UUIDv7() },
	} {
		b := q
		change(&b)
		check(b, delegationexchange.DecisionConflict)
	}
	other := q
	other.From = "node-d"
	check(other, delegationexchange.DecisionUnseen)
	different := rejectionFor(sampleRecord())
	different.OriginNode, different.MsgID = other.From, other.MsgID
	different.Audit = denialAudit(different)
	rejectNew(t, s, different, 2)
	check(other, delegationexchange.DecisionConflict)
	check(queryFor(sampleRecord()), delegationexchange.DecisionUnseen)
	replacement := sampleRecord()
	replacement.RequestID, replacement.IdempotencyKey = q.RequestID, q.RequestID
	replacement.EnvelopeDigest = original.Heads.PolicyDigest
	replacement.Audit = buildAudit(replacement)
	admitNew(t, s, replacement, 1)
	s = openTestStore(t, dir)
	check(q, delegationexchange.DecisionRejected)
	fresh := queryFor(replacement)
	if got, receipt, err := s.ResolveQuery(&fresh); err != nil || got != delegationexchange.DecisionAdmitted || !bytes.Equal(receipt, replacement.Receipt) {
		t.Fatal(got, receipt, err)
	}
	fresh.MsgID = q.MsgID
	check(fresh, delegationexchange.DecisionConflict)
}
