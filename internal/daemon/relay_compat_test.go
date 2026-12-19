package daemon

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	"github.com/mmini-bot/a2a/internal/envelope"
)

func TestRelayLegacyDepositRequestShape(t *testing.T) {
	a, _, h := relayPeers(t, false)
	_, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("legacy deposit"), "text/plain",
		envOpts{Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"envelope_b64":%q}`, base64.StdEncoding.EncodeToString(raw))
	path := "/v1/hub/deposit"
	hdr, _ := auth.SignRequest(a.keys, http.MethodPost, path, []byte(body), "h")
	req, err := http.NewRequest(http.MethodPost, "https://hub.example"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(auth.HeaderName, hdr)
	p, _ := a.peer("h")
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy deposit: HTTP %d %s, %v", resp.StatusCode, reply, err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(reply, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["durability"]; ok {
		t.Fatalf("legacy sender got durability field: %s", reply)
	}
	if stored, err := h.hub.List("b", time.Now()); err != nil || len(stored) != 1 {
		t.Fatalf("legacy deposit stored %d envelopes, %v", len(stored), err)
	}
}
