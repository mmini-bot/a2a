package daemon

// ARCH-383: text above the dispatch convention limit (8 KiB) is refused at the
// local API unless the sender explicitly opts in; text at the limit and an
// opted-in long text both go through unchanged.

import (
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestSendTextOverInlineConventionIsRefusedUntilOptedIn(t *testing.T) {
	a, _ := l3Cluster(t)
	atLimit := strings.Repeat("x", envelope.MaxInlineText)
	over := strings.Repeat("x", envelope.MaxInlineText+1)

	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "msg.text", Text: atLimit}); err != nil {
		t.Fatalf("text at the convention limit was refused: %v", err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "msg.text", Text: over})
	wantRefusal(t, err, localapi.CodeTooLarge)

	if _, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "msg.text", Text: over, AllowLongText: true}); err != nil {
		t.Fatalf("text over the limit with allow_long_text was refused: %v", err)
	}
}
