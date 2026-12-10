package daemon

// D2 case 23: the class stored with an outbox row is the class on the wire.
//
// A reply that inherits L3 from its parent is promoted after the caller's
// request is read. Storing the caller's input would record "known non-L3" for
// a row the envelope says is L3, which is the fail-open the D2 parent veto
// exists to prevent (ARCH-341 section 3.6.1).

import (
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestOrdinarySendStoresTheWireClass(t *testing.T) {
	a, _ := l3Cluster(t)
	resp, err := sendL3(t, a, localapi.SendRequest{To: "b", Text: "hello there"})
	if err != nil {
		t.Fatal(err)
	}
	out, ok := a.st.GetOut(resp.MsgID)
	if !ok {
		t.Fatal("the row was not stored")
	}
	if !out.ContentTypeKnown {
		t.Fatal("a row this build wrote must carry a known class")
	}
	if out.ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("stored class %q, want the default text class", out.ContentType)
	}
	if got := StatusOf(out); got.ContentType != out.ContentType || !got.ContentTypeKnown {
		t.Fatalf("status projection lost the class: %+v", got)
	}
}

func TestPromotedReplyStoresTheWireClassNotTheCallersInput(t *testing.T) {
	a, _ := l3Cluster(t)
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatal(err)
	}
	// The caller says nothing about a class; the thread promotes it to L3.
	reply, err := sendL3(t, a, localapi.SendRequest{To: "b", InReplyTo: parent.MsgID,
		Text: outcomeBody("ARCH-342", "done")})
	if err != nil {
		t.Fatal(err)
	}
	out, ok := a.st.GetOut(reply.MsgID)
	if !ok {
		t.Fatal("the reply was not stored")
	}
	e, err := envelope.Parse(out.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if e.Payload == nil {
		t.Fatal("the stored envelope has no payload")
	}
	if out.ContentType != e.Payload.ContentType {
		t.Fatalf("stored class %q, wire class %q", out.ContentType, e.Payload.ContentType)
	}
	if out.ContentType != l3scan.MediaOutcome {
		t.Fatalf("promoted reply stored class %q, want %q", out.ContentType, l3scan.MediaOutcome)
	}
	if !out.ContentTypeKnown {
		t.Fatal("a promoted reply must carry a known class")
	}
	st := StatusOf(out)
	if st.ContentType != out.ContentType || !st.ContentTypeKnown {
		t.Fatalf("status projection lost the promoted class: %+v", st)
	}
}

func TestReferenceStoresItsMarkerClass(t *testing.T) {
	a, _ := l3Cluster(t)
	resp, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := a.st.GetOut(resp.MsgID)
	if !out.ContentTypeKnown || out.ContentType != l3scan.MediaRef {
		t.Fatalf("stored class %q known=%v, want %q", out.ContentType, out.ContentTypeKnown, l3scan.MediaRef)
	}
}
