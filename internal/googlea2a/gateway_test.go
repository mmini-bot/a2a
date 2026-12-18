package googlea2a

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAgentCardAndSendMessage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var gotPeer, gotText string
	srv, err := Start(ctx, Config{
		Listen: "127.0.0.1:0", Token: []byte("gateway-token-value-0123456789"),
		NodeID: "node-a", Agent: "bridge", DefaultPeer: "", Version: "test",
	}, func(_ context.Context, peer, text string) (string, string, error) {
		gotPeer, gotText = peer, text
		return "msg-1", "QUEUED", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.Addr == "" {
		t.Fatal("gateway did not publish its listen address")
	}
	base := "http://" + srv.Addr
	var res *http.Response
	var body []byte
	deadline := time.Now().Add(2 * time.Second)
	for {
		res, err = http.Get(base + "/.well-known/agent-card.json")
		if err == nil {
			body, _ = io.ReadAll(res.Body)
			res.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	card := string(body)
	if res.StatusCode != http.StatusOK || !strings.Contains(card, "protocolVersion") || !strings.Contains(card, "message/send") {
		t.Fatalf("agent card %d %s", res.StatusCode, body)
	}
	call := func(method, payload, token string) map[string]any {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, base+"/", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	params := `{"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"role":"user","contextId":"c1","parts":[{"kind":"text","text":"hello"}],"metadata":{"peer":"node-b"}}}}`
	ok := call("message/send", params, "gateway-token-value-0123456789")
	result, _ := ok["result"].(map[string]any)
	task, _ := result["task"].(map[string]any)
	if task["id"] != "msg-1" || gotPeer != "node-b" || gotText != "hello" {
		t.Fatalf("send result %+v peer %q text %q", ok, gotPeer, gotText)
	}
	denied := call("message/send", params, "nope")
	if errObj, _ := denied["error"].(map[string]any); errObj["code"] == nil {
		t.Fatalf("missing token was accepted: %+v", denied)
	}
	unsupported := call("tasks/get", `{"jsonrpc":"2.0","id":"2","method":"tasks/get","params":{}}`, "gateway-token-value-0123456789")
	errObj, _ := unsupported["error"].(map[string]any)
	msg, _ := errObj["message"].(string)
	if errObj["code"] != float64(-32601) || !strings.Contains(msg, "message/send") {
		t.Fatalf("unsupported method: %+v", unsupported)
	}
	mixed := call("message/send", `{"jsonrpc":"2.0","id":"5","method":"message/send","params":{"message":{"parts":[{"kind":"text","type":"file","text":"x"}],"metadata":{"peer":"node-b"}}}}`, "gateway-token-value-0123456789")
	errObj, _ = mixed["error"].(map[string]any)
	if errObj["code"] != float64(-32602) {
		t.Fatalf("contradictory part: %+v", mixed)
	}
	filePart := call("message/send", `{"jsonrpc":"2.0","id":"3","method":"message/send","params":{"message":{"parts":[{"kind":"file","text":"x"}],"metadata":{"peer":"node-b"}}}}`, "gateway-token-value-0123456789")
	errObj, _ = filePart["error"].(map[string]any)
	if errObj["code"] != float64(-32602) {
		t.Fatalf("file part: %+v", filePart)
	}
	huge := `{"jsonrpc":"2.0","id":"4","method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"` + strings.Repeat("x", 1<<20) + `"}],"metadata":{"peer":"node-b"}}}}`
	req, err := http.NewRequest(http.MethodPost, base+"/", strings.NewReader(huge))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer gateway-token-value-0123456789")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var big map[string]any
	if err := json.NewDecoder(res.Body).Decode(&big); err != nil {
		t.Fatal(err)
	}
	errObj, _ = big["error"].(map[string]any)
	if errObj["code"] != float64(-32700) {
		t.Fatalf("oversized body: %+v", big)
	}
}
