package delegationfirstprofile

import (
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func fpRosterRaw(t *testing.T, r *roster.Roster) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheckRosterPinsWithHistory(t *testing.T) {
	f := fpNewFixture(t)
	pinned := f.rosterCopy()
	pinned.Seq = 10
	pinnedRaw := fpRosterRaw(t, pinned)
	pinnedDigest, err := roster.Hash(pinnedRaw)
	if err != nil {
		t.Fatal(err)
	}
	p := f.policyCopy()
	p.RosterSeq = int64(pinned.Seq)
	p.RosterDigest = pinnedDigest

	renewal := f.rosterCopy()
	renewal.Seq = pinned.Seq + 1
	renewal.Prev = pinnedDigest
	renewal.IssuedAt = "2026-12-27T10:00:00.000Z"
	renewalRaw := fpRosterRaw(t, renewal)

	// Exact pin still passes, even without a pinned history document.
	if err := CheckRosterPinsWithHistory(&p, pinnedRaw, pinned, nil); err != nil {
		t.Fatalf("exact pin refused: %v", err)
	}
	// Pure renewal passes with the authenticated pinned raw.
	if err := CheckRosterPinsWithHistory(&p, renewalRaw, renewal, pinnedRaw); err != nil {
		t.Fatalf("pure renewal refused: %v", err)
	}
	// A multi-step pure renewal (current newer than pinned) also passes.
	renewal2 := f.rosterCopy()
	renewal2.Seq = renewal.Seq + 1
	renewal2.Prev = fpDigest("cd")
	renewal2.IssuedAt = "2026-12-28T10:00:00.000Z"
	renewal2Raw := fpRosterRaw(t, renewal2)
	if err := CheckRosterPinsWithHistory(&p, renewal2Raw, renewal2, pinnedRaw); err != nil {
		t.Fatalf("second pure renewal refused: %v", err)
	}

	// Missing pinned raw refuses the renewal.
	fpExpectRefused(t, "missing pinned raw", CheckRosterPinsWithHistory(&p, renewalRaw, renewal, nil), "pinned")

	// Wrong pinned hash: the supplied pinned document does not have the
	// policy's digest.
	other := f.rosterCopy()
	other.Seq = pinned.Seq
	other.Nodes[0].Agents = append(other.Nodes[0].Agents, "extra-agent")
	otherRaw := fpRosterRaw(t, other)
	fpExpectRefused(t, "wrong pinned hash", CheckRosterPinsWithHistory(&p, renewalRaw, renewal, otherRaw), "roster_digest")

	// Wrong pinned seq: the pinned document has the policy digest but its
	// parsed sequence is not policy.RosterSeq.
	wrongSeqPinned := f.rosterCopy()
	wrongSeqPinned.Seq = pinned.Seq + 1
	wrongSeqPinnedRaw := fpRosterRaw(t, wrongSeqPinned)
	wrongSeqDigest, err := roster.Hash(wrongSeqPinnedRaw)
	if err != nil {
		t.Fatal(err)
	}
	pWrongSeq := p
	pWrongSeq.RosterDigest = wrongSeqDigest
	greater := f.rosterCopy()
	greater.Seq = wrongSeqPinned.Seq + 1
	greater.IssuedAt = "2026-12-29T10:00:00.000Z"
	greaterRaw := fpRosterRaw(t, greater)
	fpExpectRefused(t, "wrong pinned seq", CheckRosterPinsWithHistory(&pWrongSeq, greaterRaw, greater, wrongSeqPinnedRaw), "roster_seq")

	// Same sequence and older sequence are not descendants/ newer.
	equal := f.rosterCopy()
	equal.Seq = pinned.Seq
	equal.IssuedAt = "2026-12-27T10:00:00.000Z"
	equalRaw := fpRosterRaw(t, equal)
	fpExpectRefused(t, "same seq current", CheckRosterPinsWithHistory(&p, equalRaw, equal, pinnedRaw), "roster_seq")
	older := f.rosterCopy()
	older.Seq = pinned.Seq - 1
	olderRaw := fpRosterRaw(t, older)
	fpExpectRefused(t, "older current", CheckRosterPinsWithHistory(&p, olderRaw, older, pinnedRaw), "roster_seq")

	// Content changes are refused even with a newer sequence and valid pin.
	contentCases := []struct {
		name   string
		mutate func(*roster.Roster)
	}{
		{"node agents", func(r *roster.Roster) { r.Nodes[0].Agents = append(r.Nodes[0].Agents, "extra-agent") }},
		{"node listen", func(r *roster.Roster) { r.Nodes[0].Listen = []string{"https://changed.example"} }},
		{"node key", func(r *roster.Roster) { r.Nodes[0].SignKey = fpKeyStr(fpKeyStrTestPub(t)) }},
		{"human", func(r *roster.Roster) { r.Humans = append(r.Humans, roster.Human{ID: "alice"}) }},
		{"limits", func(r *roster.Roster) { r.Limits = &roster.Limits{SenderRPS: 9, SenderBurst: 18} }},
		{"epoch", func(r *roster.Roster) { r.Epoch = 4 }},
		{"schema", func(r *roster.Roster) { r.Schema = 2 }},
	}
	for _, tc := range contentCases {
		t.Run(tc.name, func(t *testing.T) {
			changed := f.rosterCopy()
			changed.Seq = renewal.Seq
			changed.IssuedAt = renewal.IssuedAt
			tc.mutate(changed)
			raw := fpRosterRaw(t, changed)
			fpExpectRefused(t, tc.name, CheckRosterPinsWithHistory(&p, raw, changed, pinnedRaw), "content")
		})
	}

	// Malformed pinned raw refuses fail closed.
	fpExpectRefused(t, "malformed pinned raw", CheckRosterPinsWithHistory(&p, renewalRaw, renewal, []byte("{not json")), "pinned")
}
