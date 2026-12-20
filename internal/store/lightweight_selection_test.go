package store

import (
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
)

func TestOutIDsAndInRefsAvoidFullClone(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"m-b", "m-a", "m-c"} {
		if err := st.PutOut(&OutRecord{MsgID: id, Peer: "b", Kind: envelope.KindText,
			PayloadHash: "p", State: envelope.Queued, History: []Transition{{State: string(envelope.Queued)}},
			Envelope: []byte(`"x"`)}); err != nil {
			t.Fatal(err)
		}
	}
	ids := st.OutIDs(func(r *OutRecord) bool { return r.State == envelope.Queued })
	if len(ids) != 3 || ids[0] != "m-a" || ids[1] != "m-b" || ids[2] != "m-c" {
		t.Fatalf("OutIDs = %v", ids)
	}
	if err := st.WithInbox(func(tx *InboxTx) error {
		if err := tx.Put(&InRecord{From: "b", MsgID: "m-z", Kind: envelope.KindText,
			State: envelope.RxAccepted, PayloadHash: "p", Envelope: []byte(`"z"`)}); err != nil {
			return err
		}
		return tx.Put(&InRecord{From: "a", MsgID: "m-y", Kind: envelope.KindText,
			State: envelope.RxAccepted, PayloadHash: "p", Envelope: []byte(`"y"`)})
	}); err != nil {
		t.Fatal(err)
	}
	refs := st.InRefs(func(r *InRecord) bool { return r.State == envelope.RxAccepted })
	if len(refs) != 2 || refs[0].From != "a" || refs[0].MsgID != "m-y" ||
		refs[1].From != "b" || refs[1].MsgID != "m-z" {
		t.Fatalf("InRefs = %+v", refs)
	}
	row, ok := st.GetIn("b", "m-z")
	if !ok || row.MsgID != "m-z" || row.From != "b" {
		t.Fatalf("GetIn = %+v %v", row, ok)
	}
}
