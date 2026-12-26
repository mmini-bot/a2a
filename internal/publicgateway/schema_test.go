package publicgateway

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

const minimalSend = `{"jsonrpc":"2.0","method":"message/send","id":"req-1","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello"}]}}}`

func parseWithLimits(body []byte, limits config.PublicGatewayLimitsConfig) (*SendRequest, *APIError) {
	return ParseSendRequest(body, limits)
}

func TestParseSendRequestValid(t *testing.T) {
	defaults := config.DefaultPublicGatewayLimits()
	context64 := strings.Repeat("a", 64)
	uuidV4 := "11111111-1111-4111-8111-111111111111"
	uuidV7 := "01890f5c-1a2b-7c3d-9e4f-0123456789ab"
	tests := []struct {
		name  string
		body  string
		limit config.PublicGatewayLimitsConfig
		check func(t *testing.T, req *SendRequest)
	}{
		{
			name: "minimal string id",
			body: minimalSend,
			check: func(t *testing.T, req *SendRequest) {
				if !req.ID.IsString || req.ID.String != "req-1" {
					t.Fatalf("id = %+v", req.ID)
				}
				if req.Text != "hello" || req.TextBytes != 5 || len(req.Parts) != 1 {
					t.Fatalf("text = %q parts=%v", req.Text, req.Parts)
				}
				if !req.HasPeer && req.HasContextID && req.HasDeadline {
					t.Fatal("unexpected optional fields")
				}
			},
		},
		{
			name: "safe integer ids",
			body: `{"jsonrpc":"2.0","method":"message/send","id":0,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.ID.IsString || req.ID.Int != 0 {
					t.Fatalf("id = %+v", req.ID)
				}
			},
		},
		{
			name: "negative integer id",
			body: `{"jsonrpc":"2.0","method":"message/send","id":-9007199254740991,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.ID.IsString || req.ID.Int != -gatewayMaxSafeInteger {
					t.Fatalf("id = %+v", req.ID)
				}
			},
		},
		{
			name: "maximum safe integer id",
			body: `{"jsonrpc":"2.0","method":"message/send","id":9007199254740991,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.ID.IsString || req.ID.Int != gatewayMaxSafeInteger {
					t.Fatalf("id = %+v", req.ID)
				}
			},
		},
		{
			name: "string id safe alphabet",
			body: `{"jsonrpc":"2.0","method":"message/send","id":"Az09_.:-","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.ID.String != "Az09_.:-" || jsonRPCIDDigest(req.ID) == "" {
					t.Fatalf("id = %+v", req.ID)
				}
			},
		},
		{
			name: "parts concatenated with single LF and exact semantics",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"  a "},{"kind":"text","text":"b\n"},{"kind":"text","text":"c"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.Text != "  a \nb\n\nc" {
					t.Fatalf("text = %q", req.Text)
				}
				if req.TextBytes != len(req.Text) {
					t.Fatalf("text bytes = %d", req.TextBytes)
				}
			},
		},
		{
			name: "eight parts default limit",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[` +
				`{"kind":"text","text":"1"},{"kind":"text","text":"2"},{"kind":"text","text":"3"},{"kind":"text","text":"4"},` +
				`{"kind":"text","text":"5"},{"kind":"text","text":"6"},{"kind":"text","text":"7"},{"kind":"text","text":"8"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.Text != "1\n2\n3\n4\n5\n6\n7\n8" || len(req.Parts) != 8 {
					t.Fatalf("text = %q", req.Text)
				}
			},
		},
		{
			name: "context message id metadata peer and deadline",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"` + context64 + `","messageId":"` + uuidV4 + `","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a/worker","deadline":"2026-12-26T12:00:30.000Z"}}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.ContextID != context64 || !req.HasContextID || req.MessageID != uuidV4 {
					t.Fatalf("context/message = %q %q", req.ContextID, req.MessageID)
				}
				if !req.HasPeer || req.Peer.Node != "peer-a" || req.Peer.Agent != "worker" {
					t.Fatalf("peer = %+v", req.Peer)
				}
				if !req.HasDeadline || req.Deadline.UTC().Format(timestampLayout) != "2026-12-26T12:00:30.000Z" {
					t.Fatalf("deadline = %v", req.Deadline)
				}
			},
		},
		{
			name: "uuid v7 and node peer and empty metadata",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"` + uuidV7 + `","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a"}}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.MessageID != uuidV7 || req.Peer.Node != "peer-a" || req.Peer.Agent != "" {
					t.Fatalf("messageId=%q peer=%+v", req.MessageID, req.Peer)
				}
			},
		},
		{
			name: "empty metadata uses no explicit peer",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{}}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.HasPeer || req.HasDeadline {
					t.Fatal("empty metadata set optional fields")
				}
			},
		},
		{
			name: "unicode text preserved",
			body: `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"caf\u00e9"}]}}}`,
			check: func(t *testing.T, req *SendRequest) {
				if req.Text != "caf\u00e9" || req.TextBytes != len("caf\u00e9") {
					t.Fatalf("text = %q (%d bytes)", req.Text, req.TextBytes)
				}
			},
		},
		{
			name:  "text at exact default byte limit",
			body:  `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"` + strings.Repeat("a", defaults.MaxTextBytes) + `"}]}}}`,
			limit: defaults,
			check: func(t *testing.T, req *SendRequest) {
				if req.TextBytes != defaults.MaxTextBytes {
					t.Fatalf("bytes = %d", req.TextBytes)
				}
			},
		},
		{
			name:  "parts at exact configured byte limit including LF",
			body:  `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"abc"},{"kind":"text","text":"de"}]}}}`,
			limit: func() config.PublicGatewayLimitsConfig { l := defaults; l.MaxTextBytes = 6; return l }(),
			check: func(t *testing.T, req *SendRequest) {
				if req.Text != "abc\nde" || req.TextBytes != 6 {
					t.Fatalf("text = %q", req.Text)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			limit := tc.limit
			if limit == (config.PublicGatewayLimitsConfig{}) {
				limit = defaults
			}
			req, apiErr := parseWithLimits([]byte(tc.body), limit)
			if apiErr != nil {
				t.Fatalf("unexpected error: %v (%s)", apiErr, apiErr.Reason)
			}
			if tc.check != nil {
				tc.check(t, req)
			}
		})
	}
}

func TestParseSendRequestRejectsStrictly(t *testing.T) {
	defaults := config.DefaultPublicGatewayLimits()
	deep := strings.Repeat("[", 17) + "0" + strings.Repeat("]", 17)
	tests := []struct {
		name   string
		body   string
		limit  config.PublicGatewayLimitsConfig
		status int
	}{
		{"empty body", ``, defaults, 400},
		{"malformed json", `{"jsonrpc":`, defaults, 400},
		{"trailing data", minimalSend + `{}`, defaults, 400},
		{"trailing garbage", minimalSend + ` x`, defaults, 400},
		{"batch array", `[` + minimalSend + `]`, defaults, 400},
		{"root string", `"hello"`, defaults, 400},
		{"root null", `null`, defaults, 400},
		{"root number", `1`, defaults, 400},
		{"invalid utf8", "{\"jsonrpc\":\"2.0\",\"method\":\"message/send\",\"id\":1,\"params\":{\"message\":{\"role\":\"user\",\"parts\":[{\"kind\":\"text\",\"text\":\"\xff\"}]}}}", defaults, 400},
		{"lone surrogate", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"\ud800"}]}}}`, defaults, 400},
		{"duplicate root key", `{"jsonrpc":"2.0","method":"message/send","id":1,"id":2,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"duplicate nested key", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"duplicate escaped key", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a","\u0070eer":"peer-b"}}}}`, defaults, 400},
		{"unknown root field", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}},"extra":true}`, defaults, 400},
		{"case variant root field", `{"JSONRPC":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"case variant message field", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"ContextId":"c"}}}`, defaults, 400},
		{"missing jsonrpc", `{"method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"wrong jsonrpc version", strings.Replace(minimalSend, `"2.0"`, `"1.0"`, 1), defaults, 400},
		{"jsonrpc number", `{"jsonrpc":2.0,"method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"SendMessage alias", strings.Replace(minimalSend, `message/send`, `SendMessage`, 1), defaults, 400},
		{"tasks get method", strings.Replace(minimalSend, `message/send`, `tasks/get`, 1), defaults, 400},
		{"missing id", `{"jsonrpc":"2.0","method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"null id", `{"jsonrpc":"2.0","method":"message/send","id":null,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"bool id", `{"jsonrpc":"2.0","method":"message/send","id":true,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"object id", `{"jsonrpc":"2.0","method":"message/send","id":{},"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"array id", `{"jsonrpc":"2.0","method":"message/send","id":[],"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"float id", `{"jsonrpc":"2.0","method":"message/send","id":1.0,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"fraction id", `{"jsonrpc":"2.0","method":"message/send","id":1.5,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"exponent id", `{"jsonrpc":"2.0","method":"message/send","id":1e2,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unsafe integer id", `{"jsonrpc":"2.0","method":"message/send","id":9007199254740992,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"negative zero id", `{"jsonrpc":"2.0","method":"message/send","id":-0,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"empty string id", `{"jsonrpc":"2.0","method":"message/send","id":"","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"long string id", `{"jsonrpc":"2.0","method":"message/send","id":"` + strings.Repeat("a", 65) + `","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"space string id", `{"jsonrpc":"2.0","method":"message/send","id":"a b","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"control string id", `{"jsonrpc":"2.0","method":"message/send","id":"a\u0001b","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unicode string id", `{"jsonrpc":"2.0","method":"message/send","id":"a\u00e9b","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"missing params", `{"jsonrpc":"2.0","method":"message/send","id":1}`, defaults, 400},
		{"params array", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":[]}`, defaults, 400},
		{"params null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":null}`, defaults, 400},
		{"params empty object", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{}}`, defaults, 400},
		{"unknown params field", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]},"taskId":"t"}}`, defaults, 400},
		{"stream params field", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]},"stream":true}}`, defaults, 400},
		{"message null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":null}}`, defaults, 400},
		{"message array", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":[]}}`, defaults, 400},
		{"missing role", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"wrong role value", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"agent","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"null role", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":null,"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field type", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","type":"text","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field from", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","from":"operator","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field from_agent", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","from_agent":"gateway","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field delegation", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","delegation":"d","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field referenceTaskIds", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","referenceTaskIds":[],"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field extensions", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","extensions":{},"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field taskId", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","taskId":"t","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"unknown message field pushNotification", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","pushNotification":true,"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"missing parts", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user"}}}`, defaults, 400},
		{"null parts", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":null}}}`, defaults, 400},
		{"empty parts", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[]}}}`, defaults, 400},
		{"nine parts default limit", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[` +
			`{"kind":"text","text":"1"},{"kind":"text","text":"2"},{"kind":"text","text":"3"},{"kind":"text","text":"4"},` +
			`{"kind":"text","text":"5"},{"kind":"text","text":"6"},{"kind":"text","text":"7"},{"kind":"text","text":"8"},{"kind":"text","text":"9"}]}}}`, defaults, 400},
		{"nine parts with configured max_parts 32", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[` +
			`{"kind":"text","text":"1"},{"kind":"text","text":"2"},{"kind":"text","text":"3"},{"kind":"text","text":"4"},` +
			`{"kind":"text","text":"5"},{"kind":"text","text":"6"},{"kind":"text","text":"7"},{"kind":"text","text":"8"},{"kind":"text","text":"9"}]}}}`, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxParts = 32
			return l
		}(), 400},
		{"four parts above configured max", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[` +
			`{"kind":"text","text":"1"},{"kind":"text","text":"2"},{"kind":"text","text":"3"},{"kind":"text","text":"4"}]}}}`, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxParts = 3
			return l
		}(), 400},
		{"part not object", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":["x"]}}}`, defaults, 400},
		{"part unknown type field", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"type":"text","text":"x"}]}}}`, defaults, 400},
		{"part contradictory type", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","type":"file","text":"x"}]}}}`, defaults, 400},
		{"part mediaType", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","mediaType":"text/plain","text":"x"}]}}}`, defaults, 400},
		{"part url", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","url":"https://example.test/","text":"x"}]}}}`, defaults, 400},
		{"part data", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","data":"eA==","text":"x"}]}}}`, defaults, 400},
		{"part bytes", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","bytes":"eA==","text":"x"}]}}}`, defaults, 400},
		{"nontext kind file", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"file","text":"x"}]}}}`, defaults, 400},
		{"missing kind", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"text":"x"}]}}}`, defaults, 400},
		{"missing text", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text"}]}}}`, defaults, 400},
		{"empty text", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":""}]}}}`, defaults, 400},
		{"null text", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":null}]}}}`, defaults, 400},
		{"text with nul", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"a\u0000b"}]}}}`, defaults, 400},
		{"text with control", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"a\u0007b"}]}}}`, defaults, 400},
		{"oversized single part", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"` + strings.Repeat("a", 9) + `"}]}}}`, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxTextBytes = 8
			return l
		}(), 413},
		{"oversized concatenated with LF", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"12345"},{"kind":"text","text":"6"}]}}}`, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxTextBytes = 6
			return l
		}(), 413},
		{"body over limit", minimalSend, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxBodyBytes = 16
			l.MaxTextBytes = 16
			return l
		}(), 413},
		{"context empty", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context too long", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"` + strings.Repeat("a", 65) + `","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context bad char", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"a/b","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context whitespace", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"a b","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context unicode", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"caf\u00e9","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":null,"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"context above configured max", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","contextId":"abcd","parts":[{"kind":"text","text":"x"}]}}}`, func() config.PublicGatewayLimitsConfig {
			l := defaults
			l.MaxContextIDBytes = 3
			return l
		}(), 400},
		{"messageId uppercase", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"11111111-1111-4111-8111-11111111111A","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"messageId v1", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"11111111-1111-1111-8111-111111111111","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"messageId v5", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"11111111-1111-5111-8111-111111111111","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"messageId no hyphens", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"11111111111141118111111111111111","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"messageId bad variant", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":"11111111-1111-4111-1111-111111111111","parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"messageId null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","messageId":null,"parts":[{"kind":"text","text":"x"}]}}}`, defaults, 400},
		{"metadata null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":null}}}`, defaults, 400},
		{"metadata idempotency_key", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"idempotency_key":"k"}}}}`, defaults, 400},
		{"metadata unknown principal", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"principal":"c1"}}}}`, defaults, 400},
		{"metadata unknown from_agent", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"from_agent":"gateway"}}}}`, defaults, 400},
		{"metadata peer empty", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":""}}}}`, defaults, 400},
		{"metadata peer uppercase", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"Peer-A"}}}}`, defaults, 400},
		{"metadata peer extra slash", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a/worker/extra"}}}}`, defaults, 400},
		{"metadata peer operator agent", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a/operator"}}}}`, defaults, 400},
		{"metadata peer null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":null}}}}`, defaults, 400},
		{"metadata deadline no fraction", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-12-26T12:00:30Z"}}}}`, defaults, 400},
		{"metadata deadline one fraction", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-12-26T12:00:30.0Z"}}}}`, defaults, 400},
		{"metadata deadline six fractions", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-12-26T12:00:30.000000Z"}}}}`, defaults, 400},
		{"metadata deadline offset timezone", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-12-26T12:00:30.000+00:00"}}}}`, defaults, 400},
		{"metadata deadline lowercase z", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-12-26T12:00:30.000z"}}}}`, defaults, 400},
		{"metadata deadline invalid date", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"2026-02-30T12:00:30.000Z"}}}}`, defaults, 400},
		{"metadata deadline null", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":null}}}}`, defaults, 400},
		{"deep nesting", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}},"extra":` + deep + `}`, defaults, 400},
		{"unexpected null unknown", `{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"peer-a","deadline":null}}}}`, defaults, 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			limit := tc.limit
			if limit == (config.PublicGatewayLimitsConfig{}) {
				limit = defaults
			}
			req, apiErr := parseWithLimits([]byte(tc.body), limit)
			if apiErr == nil || req != nil {
				t.Fatalf("accepted invalid request: %+v", req)
			}
			if apiErr.Status != tc.status {
				t.Fatalf("status = %d, want %d (%v)", apiErr.Status, tc.status, apiErr)
			}
			if tc.status == 413 {
				if apiErr.Code != ErrorCodePayloadTooLarge {
					t.Fatalf("code = %q, want payload_too_large", apiErr.Code)
				}
			} else if apiErr.Code != ErrorCodeInvalidRequest {
				t.Fatalf("code = %q, want invalid_request", apiErr.Code)
			}
			if apiErr.Message != apiErrorSpecs[apiErr.Code].message {
				t.Fatalf("message is not the fixed sanitized text: %q", apiErr.Message)
			}
			if apiErr.Reason == "" {
				t.Fatal("missing internal reason code")
			}
		})
	}
}

func TestParseSendRequestErrorsAreSanitized(t *testing.T) {
	defaults := config.DefaultPublicGatewayLimits()
	const secret = "TOPSECRET-VALUE-123"
	bodies := []string{
		`{"jsonrpc":"2.0","method":"message/send","id":"` + secret + ` x","params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
		`{"jsonrpc":"2.0","method":"` + secret + `","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}]}}}`,
		`{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"` + secret + `":"v"}}}}`,
		`{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"peer":"` + secret + `"}}}}`,
		`{"jsonrpc":"2.0","method":"message/send","id":1,"params":{"message":{"role":"user","parts":[{"kind":"text","text":"x"}],"metadata":{"deadline":"` + secret + `"}}}}`,
		`not json ` + secret,
	}
	for i, body := range bodies {
		_, apiErr := ParseSendRequest([]byte(body), defaults)
		if apiErr == nil {
			t.Fatalf("case %d accepted", i)
		}
		if strings.Contains(apiErr.Error(), secret) || strings.Contains(apiErr.Message, secret) || strings.Contains(apiErr.Reason, secret) {
			t.Fatalf("case %d leaked input into sanitized error: %+v", i, apiErr)
		}
	}
}

func TestJSONIDMarshal(t *testing.T) {
	for _, tc := range []struct {
		id   JSONID
		want string
	}{
		{JSONID{IsString: true, String: "req-1"}, `"req-1"`},
		{JSONID{Int: 0}, `0`},
		{JSONID{Int: -42}, `-42`},
		{JSONID{Int: 9007199254740991}, `9007199254740991`},
	} {
		got, err := json.Marshal(tc.id)
		if err != nil || string(got) != tc.want {
			t.Fatalf("marshal(%+v) = %s, %v; want %s", tc.id, got, err, tc.want)
		}
	}
}

func TestParseDestinationExact(t *testing.T) {
	for _, s := range []string{"peer-a", "peer-a/worker", "a/b-c_d.e"} {
		dest, ok := ParseDestination(s)
		if !ok || dest.String() != s {
			t.Fatalf("ParseDestination(%q) = %+v, %v", s, dest, ok)
		}
	}
	for _, s := range []string{"", "Peer-A", "peer_a", "peer-a/", "/worker", "peer-a/worker/x", "peer-a/operator", "peer a", "peer-a/worker ", "a..b/c"} {
		if dest, ok := ParseDestination(s); ok {
			t.Fatalf("ParseDestination(%q) accepted as %+v", s, dest)
		}
	}
}

func TestParseDeadlineStrict(t *testing.T) {
	valid := "2026-12-26T12:00:30.000Z"
	tm, ok := timestamp(valid)
	if !ok || tm.UTC().Format(timestampLayout) != valid || tm.Location() != time.UTC {
		t.Fatalf("timestamp(%q) = %v, %v", valid, tm, ok)
	}
	for _, s := range []string{"2026-12-26T12:00:30Z", "2026-12-26T12:00:30.000+00:00", "2026-12-26t12:00:30.000Z", "2026-12-26T12:00:30.000z"} {
		if _, ok := timestamp(s); ok {
			t.Fatalf("timestamp(%q) accepted a noncanonical value", s)
		}
	}
}

func TestParseSendRequestRejectsNativeAndRoutingFields(t *testing.T) {
	defaults := config.DefaultPublicGatewayLimits()
	const secret = "/secret/path-value-42"
	makeBody := func(place, field string, value any) string {
		part := map[string]any{"kind": "text", "text": "hello"}
		message := map[string]any{"role": "user", "parts": []any{part}}
		metadata := map[string]any{}
		switch place {
		case "message":
			message[field] = value
		case "part":
			part[field] = value
		case "metadata":
			metadata[field] = value
			message["metadata"] = metadata
		}
		body, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "method": "message/send", "id": 1,
			"params": map[string]any{"message": message},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	type badField struct {
		place string
		name  string
		value any
	}
	var fields []badField
	for _, name := range []string{
		"type", "mediaType", "url", "data", "file", "bytes", "role", "referenceTaskIds",
		"extensions", "taskId", "status", "final", "pushNotification", "historyLength",
		"attach", "attach_data", "attach_name", "allow_long_text", "broadcast", "delegation",
		"data_class", "correlation_id", "in_reply_to", "from", "from_agent", "to", "to_agent",
		"require_path", "path", "file_path", "recipient", "agent",
	} {
		fields = append(fields, badField{"message", name, secret})
	}
	for _, name := range []string{"idempotency_key", "principal", "from", "from_agent", "agent", "admin", "operator", "broadcast", "delegation", "attach", "path", "file", "correlation_id", "in_reply_to", "allow_long_text", "data_class"} {
		fields = append(fields, badField{"metadata", name, secret})
	}
	for _, name := range []string{"type", "mediaType", "url", "data", "file", "bytes", "mimeType", "filename", "path"} {
		fields = append(fields, badField{"part", name, secret})
	}
	fields = append(fields,
		badField{"metadata", "peer", "../../etc/passwd"},
		badField{"metadata", "peer", secret},
		badField{"metadata", "deadline", secret},
	)
	for _, tc := range fields {
		if tc.name == "broadcast" || tc.name == "allow_long_text" || tc.name == "final" {
			tc.value = true
		}
		if tc.name == "historyLength" {
			tc.value = 1
		}
		t.Run(tc.place+"."+tc.name, func(t *testing.T) {
			body := makeBody(tc.place, tc.name, tc.value)
			req, apiErr := ParseSendRequest([]byte(body), defaults)
			if apiErr == nil || req != nil {
				t.Fatalf("accepted forbidden field %s.%s", tc.place, tc.name)
			}
			if apiErr.Status != 400 || apiErr.Code != ErrorCodeInvalidRequest {
				t.Fatalf("error = %+v", apiErr)
			}
			if strings.Contains(apiErr.Error(), secret) || strings.Contains(apiErr.Message, secret) {
				t.Fatalf("error leaked field value: %+v", apiErr)
			}
		})
	}
}

func TestJSONIDRoundTrip(t *testing.T) {
	for _, raw := range []string{`"req-1"`, `0`, `-12`, `9007199254740991`} {
		var id JSONID
		if err := json.Unmarshal([]byte(raw), &id); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		got, err := json.Marshal(id)
		if err != nil || string(got) != raw {
			t.Fatalf("roundtrip %s = %s, %v", raw, got, err)
		}
	}
	for _, raw := range []string{`null`, `true`, `{}`, `[]`, `1.5`, `1e2`, `-0`, `9007199254740992`, `""`, `"a b"`} {
		var id JSONID
		if err := json.Unmarshal([]byte(raw), &id); err == nil {
			t.Fatalf("unmarshal accepted %s as %+v", raw, id)
		}
	}
}
