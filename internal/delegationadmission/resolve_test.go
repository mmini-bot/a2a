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
	dir := t.TempDir()
	s := openTestStore(t, dir)
	r := sampleRecord()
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
	q.From = "node-d"
	if d, receipt, err := s.ResolveQuery(&q); err != nil || d != delegationexchange.DecisionUnseen || receipt != nil {
		t.Fatalf("other origin: %q, %s, %v", d, receipt, err)
	}
}

func TestResolveQueryErrors(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	r := sampleRecord()
	q := queryFor(r)
	if _, _, err := (*Store)(nil).ResolveQuery(&q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store: %v", err)
	}
	if _, _, err := s.ResolveQuery(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query: %v", err)
	}
	invalid := q
	invalid.Challenge = ""
	if _, _, err := s.ResolveQuery(&invalid); !errors.Is(err, delegationexchange.ErrInvalid) {
		t.Fatalf("invalid challenge: %v", err)
	}
	admitNew(t, openTestStore(t, dir), r, 1)
	if d, receipt, err := s.ResolveQuery(&q); err == nil || err.Error() != "admission journal changed: reopen store" || d != "" || receipt != nil {
		t.Fatalf("stale handle: %q, %s, %v", d, receipt, err)
	}
}
