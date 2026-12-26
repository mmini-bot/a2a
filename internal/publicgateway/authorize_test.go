package publicgateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

type authzFixture struct {
	*fixture
	doc    RegistryFile
	roster RosterSnapshot
	reg    *Registry
	auth   *Authorizer
}

func makeCallerKey(t *testing.T, now time.Time, keyID string) (RegistryKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return RegistryKey{
		KeyID:     keyID,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Enabled:   true,
		NotBefore: now.Add(-time.Hour).Format(timestampLayout),
		NotAfter:  now.Add(time.Hour).Format(timestampLayout),
	}, priv
}

func defaultRoster() RosterSnapshot {
	return RosterSnapshot{
		LocalNode: "local-node",
		Nodes: map[string]RosterNode{
			"local-node": {Agents: []string{"gateway"}},
			"peer-a":     {Agents: []string{"worker"}},
			"peer-b":     {Agents: []string{"worker"}},
			"peer-root":  {Agents: []string{"worker"}},
			"peer-c":     {Agents: []string{"worker"}},
		},
	}
}

func newAuthzFixture(t *testing.T) *authzFixture {
	return newAuthzFixtureCustom(t, nil, nil)
}

func newAuthzFixtureCustom(t *testing.T, cfgMut func(*config.PublicGatewayConfig), docMut func(*RegistryFile, map[string]ed25519.PrivateKey)) *authzFixture {
	t.Helper()
	f := newFixture(t)
	f.now = f.now.Truncate(time.Millisecond)
	if cfgMut != nil {
		cfgMut(&f.cfg)
	}
	k1, p1 := makeCallerKey(t, f.now, "k1")
	k2, p2 := makeCallerKey(t, f.now, "k2")
	limits := CallerLimits{RatePerMinute: 10, Burst: 2, MaxInflight: 1, MaxTextBytes: 64, MaxPending: 2, MaxDeadlineSeconds: 60}
	doc := RegistryFile{
		SchemaVersion: 1,
		Revision:      1,
		Callers: []RegistryCaller{
			{
				CallerID:     "c1",
				GatewayAgent: f.cfg.GatewayAgent,
				Enabled:      true,
				Keys:         []RegistryKey{k1},
				AllowedDestinations: []Destination{
					{Node: "peer-a", Agent: "worker"},
					{Node: "peer-root"},
					{Node: "ghost-node", Agent: "worker"},
					{Node: "local-node"},
				},
				DefaultDestination: &Destination{Node: "peer-a", Agent: "worker"},
				Limits:             limits,
			},
			{
				CallerID:            "c2",
				GatewayAgent:        f.cfg.GatewayAgent,
				Enabled:             true,
				Keys:                []RegistryKey{k2},
				AllowedDestinations: []Destination{{Node: "peer-b", Agent: "worker"}},
				Limits:              limits,
			},
		},
	}
	if docMut != nil {
		docMut(&doc, map[string]ed25519.PrivateKey{"k1": p1, "k2": p2})
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fsutil.WriteFileAtomic(filepath.Join(f.dir, f.cfg.Auth.CallerRegistryFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := NewRegistry(f.dir, f.cfg, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	roster := defaultRoster()
	auth, err := NewAuthorizer(f.cfg, reg, roster, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	return &authzFixture{fixture: f, doc: doc, roster: roster, reg: reg, auth: auth}
}

func (f *authzFixture) rewrite() {
	f.t.Helper()
	data, err := json.Marshal(f.doc)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := fsutil.WriteFileAtomic(filepath.Join(f.dir, f.cfg.Auth.CallerRegistryFile), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	if err := f.reg.Reload(); err != nil {
		f.t.Fatal(err)
	}
}

func callerFor(keyID string) Caller {
	principal := "gateway-caller:c1"
	if keyID == "k2" {
		principal = "gateway-caller:c2"
	}
	return Caller{Principal: principal, GatewayAgent: "gateway", KeyID: keyID, Revision: 1}
}

func makeSendJSON(t *testing.T, id any, peer, text, deadline, messageID, contextID string) string {
	t.Helper()
	message := map[string]any{
		"role":  "user",
		"parts": []any{map[string]any{"kind": "text", "text": text}},
	}
	if messageID != "" {
		message["messageId"] = messageID
	}
	if contextID != "" {
		message["contextId"] = contextID
	}
	metadata := map[string]any{}
	if peer != "" {
		metadata["peer"] = peer
	}
	if deadline != "" {
		metadata["deadline"] = deadline
	}
	if len(metadata) > 0 {
		message["metadata"] = metadata
	}
	request := map[string]any{
		"jsonrpc": "2.0",
		"method":  "message/send",
		"id":      id,
		"params":  map[string]any{"message": message},
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (f *authzFixture) authorize(caller Caller, body string) (*AuthorizationDecision, *APIError) {
	f.t.Helper()
	req, apiErr := ParseSendRequest([]byte(body), f.cfg.Limits)
	if apiErr != nil {
		f.t.Fatalf("fixture body did not parse: %v", apiErr)
	}
	return f.auth.Authorize(context.Background(), caller, req)
}

func TestAuthorizerAllowsExplicitAndDefaultDestination(t *testing.T) {
	f := newAuthzFixture(t)
	c1 := callerFor("k1")
	cases := []struct {
		name     string
		body     string
		wantDest Destination
		wantRule string
		check    func(t *testing.T, d *AuthorizationDecision)
	}{
		{
			name:     "explicit destination",
			body:     makeSendJSON(t, "r1", "peer-a/worker", "hello", "", "", ""),
			wantDest: Destination{Node: "peer-a", Agent: "worker"},
			wantRule: "allowlist",
			check: func(t *testing.T, d *AuthorizationDecision) {
				if d.CallerPrincipal != "gateway-caller:c1" || d.CallerKeyID != "k1" || d.GatewayAgent != "gateway" {
					t.Fatalf("identity tuple = %+v", d)
				}
				if d.Kind != GatewayMessageKind || d.Operation != GatewayOperationSend || d.ContentType != GatewayTextContentType {
					t.Fatalf("operation tuple = %+v", d)
				}
				if d.DeadlineSeconds != 60 || d.Deadline != f.now.Add(60*time.Second) {
					t.Fatalf("default deadline = %d %v, want caller cap 60", d.DeadlineSeconds, d.Deadline)
				}
				if d.IdempotencyKey != "" || d.MessageID != "" {
					t.Fatalf("unexpected idempotency: %+v", d)
				}
				if !d.Authorized() || d.RegistryRevision != 1 {
					t.Fatalf("decision = %+v", d)
				}
			},
		},
		{
			name:     "default destination without peer",
			body:     makeSendJSON(t, "r2", "", "hello", "", "", ""),
			wantDest: Destination{Node: "peer-a", Agent: "worker"},
			wantRule: "default_allowlist",
		},
		{
			name:     "node level destination",
			body:     makeSendJSON(t, "r3", "peer-root", "hello", "", "", ""),
			wantDest: Destination{Node: "peer-root"},
			wantRule: "allowlist",
		},
		{
			name:     "explicit deadline rounded down",
			body:     makeSendJSON(t, "r4", "peer-a/worker", "hello", f.now.Add(30*time.Second+900*time.Millisecond).Format(timestampLayout), "11111111-1111-4111-8111-111111111111", "ctx-1"),
			wantDest: Destination{Node: "peer-a", Agent: "worker"},
			wantRule: "allowlist",
			check: func(t *testing.T, d *AuthorizationDecision) {
				if d.DeadlineSeconds != 30 {
					t.Fatalf("deadline seconds = %d, want 30", d.DeadlineSeconds)
				}
				if d.MessageID != "11111111-1111-4111-8111-111111111111" {
					t.Fatalf("messageId = %q", d.MessageID)
				}
				if d.IdempotencyKey != DeriveIdempotencyKey(f.cfg.GatewayID, "gateway-caller:c1", d.MessageID) {
					t.Fatalf("idempotency key = %q", d.IdempotencyKey)
				}
				if d.ContextID != "ctx-1" || !d.HasContextID {
					t.Fatalf("contextId = %q", d.ContextID)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision, apiErr := f.authorize(c1, tc.body)
			if apiErr != nil {
				t.Fatalf("unexpected denial: %v (%s)", apiErr, apiErr.Reason)
			}
			if decision.Destination != tc.wantDest || decision.Rule != tc.wantRule {
				t.Fatalf("destination/rule = %+v/%s, want %+v/%s", decision.Destination, decision.Rule, tc.wantDest, tc.wantRule)
			}
			if tc.check != nil {
				tc.check(t, decision)
			}
		})
	}
}

func TestAuthorizerUniformDestinationDenial(t *testing.T) {
	f := newAuthzFixture(t)
	c1 := callerFor("k1")
	denials := []struct {
		name   string
		caller Caller
		body   string
	}{
		{"roster destination outside allowlist", c1, makeSendJSON(t, 1, "peer-b/worker", "hello", "", "", "")},
		{"unknown roster node that is allowlisted", c1, makeSendJSON(t, 1, "ghost-node/worker", "hello", "", "", "")},
		{"unknown agent on allowed node", c1, makeSendJSON(t, 1, "peer-a/ghost", "hello", "", "", "")},
		{"local node destination allowlisted", c1, makeSendJSON(t, 1, "local-node", "hello", "", "", "")},
		{"missing default destination", callerFor("k2"), makeSendJSON(t, 1, "", "hello", "", "", "")},
	}
	var baseline *APIError
	for _, tc := range denials {
		t.Run(tc.name, func(t *testing.T) {
			decision, apiErr := f.authorize(tc.caller, tc.body)
			if decision != nil || apiErr == nil {
				t.Fatalf("denial returned decision=%+v err=%v", decision, apiErr)
			}
			if apiErr.Status != 403 || apiErr.Code != ErrorCodeForbidden || apiErr.Message != "forbidden" || apiErr.Reason != "destination_denied" {
				t.Fatalf("non-uniform denial: %+v", apiErr)
			}
			if baseline == nil {
				baseline = apiErr
			} else if *apiErr != *baseline {
				t.Fatalf("denial differs from baseline: %+v vs %+v", apiErr, baseline)
			}
		})
	}
}

type callerSourceFunc func(keyID string, now time.Time) (Caller, error)

func (f callerSourceFunc) ActiveCaller(keyID string, now time.Time) (Caller, error) {
	return f(keyID, now)
}

func TestAuthorizerRejectsDefaultOutsideAllowlistAndInvalidMapping(t *testing.T) {
	f := newAuthzFixture(t)
	base := Caller{
		Principal: "gateway-caller:c1", GatewayAgent: "gateway", KeyID: "k1", Revision: 1,
		AllowedDestinations: []Destination{{Node: "peer-a", Agent: "worker"}},
		DefaultDestination:  &Destination{Node: "peer-b", Agent: "worker"},
		Limits:              CallerLimits{RatePerMinute: 10, Burst: 2, MaxInflight: 1, MaxTextBytes: 64, MaxPending: 2, MaxDeadlineSeconds: 60},
	}
	source := callerSourceFunc(func(string, time.Time) (Caller, error) { return base, nil })
	auth, err := NewAuthorizer(f.cfg, source, f.roster, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	req, parseErr := ParseSendRequest([]byte(makeSendJSON(t, 1, "", "hello", "", "", "")), f.cfg.Limits)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if decision, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req); decision != nil || apiErr == nil || apiErr.Reason != "destination_denied" {
		t.Fatalf("default outside allowlist = %+v, %v", decision, apiErr)
	}
	for _, agent := range []string{"operator", "other-agent", ""} {
		c := callerFor("k1")
		c.GatewayAgent = agent
		if decision, apiErr := auth.Authorize(context.Background(), c, req); decision != nil || apiErr == nil || apiErr.Code != ErrorCodeForbidden {
			t.Fatalf("caller-supplied gateway agent %q = %+v, %v", agent, decision, apiErr)
		}
	}
	base.DefaultDestination = &Destination{Node: "peer-a", Agent: "worker"}
	base.GatewayAgent = "operator"
	if decision, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req); decision != nil || apiErr == nil || apiErr.Code != ErrorCodeForbidden {
		t.Fatalf("registry mapping to operator = %+v, %v", decision, apiErr)
	}
	base.GatewayAgent = "gateway"
	base.Limits.RatePerMinute = 0
	if decision, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req); decision != nil || apiErr == nil || apiErr.Code != ErrorCodeUnavailable {
		t.Fatalf("invalid caller limits = %+v, %v", decision, apiErr)
	}
}

func TestAuthorizerCallerStateAndRegistryFailures(t *testing.T) {
	t.Run("disabled caller", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.doc.Revision++
		f.doc.Callers[0].Enabled = false
		f.rewrite()
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
			t.Fatalf("disabled caller = %+v, %v", decision, apiErr)
		}
	})
	t.Run("revoked key", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.doc.Revision++
		f.doc.Callers[0].Keys[0].Revoked = true
		f.rewrite()
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 401 {
			t.Fatalf("revoked key = %+v, %v", decision, apiErr)
		}
	})
	t.Run("key not yet valid", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.doc.Revision++
		f.doc.Callers[0].Keys[0].NotBefore = f.now.Add(2 * time.Second).Format(timestampLayout)
		f.rewrite()
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 401 {
			t.Fatalf("future key = %+v, %v", decision, apiErr)
		}
	})
	t.Run("key expired", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.doc.Revision++
		f.doc.Callers[0].Keys[0].NotAfter = f.now.Add(2 * time.Second).Format(timestampLayout)
		f.rewrite()
		f.now = f.now.Add(3 * time.Second)
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 401 {
			t.Fatalf("expired key = %+v, %v", decision, apiErr)
		}
	})
	t.Run("principal mismatch", func(t *testing.T) {
		f := newAuthzFixture(t)
		c := callerFor("k1")
		c.Principal = "gateway-caller:other"
		if decision, apiErr := f.authorize(c, makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 401 {
			t.Fatalf("principal mismatch = %+v, %v", decision, apiErr)
		}
	})
	t.Run("registry stale fails closed", func(t *testing.T) {
		f := newAuthzFixture(t)
		f.now = f.now.Add(31 * time.Second)
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "registry_unavailable" {
			t.Fatalf("stale registry = %+v, %v", decision, apiErr)
		}
	})
	t.Run("closed registry unavailable", func(t *testing.T) {
		f := newAuthzFixture(t)
		if err := f.reg.Close(); err != nil {
			t.Fatal(err)
		}
		if decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")); decision != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "registry_unavailable" {
			t.Fatalf("closed registry = %+v, %v", decision, apiErr)
		}
	})
	t.Run("source unavailable fails closed", func(t *testing.T) {
		f := newAuthzFixture(t)
		source := callerSourceFunc(func(string, time.Time) (Caller, error) { return Caller{}, ErrRegistryUnavailable })
		auth, err := NewAuthorizer(f.cfg, source, f.roster, nil)
		if err != nil {
			t.Fatal(err)
		}
		req, parseErr := ParseSendRequest([]byte(makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")), f.cfg.Limits)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if decision, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req); decision != nil || apiErr == nil || apiErr.Status != 503 {
			t.Fatalf("unavailable source = %+v, %v", decision, apiErr)
		}
		source = callerSourceFunc(func(string, time.Time) (Caller, error) { return Caller{}, errors.New("raw internal failure") })
		auth, _ = NewAuthorizer(f.cfg, source, f.roster, nil)
		_, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req)
		if apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "registry_unavailable" || apiErr.Error() == "raw internal failure" {
			t.Fatalf("unknown source failure = %v", apiErr)
		}
	})
}

func TestAuthorizerStrictCallerPrincipalNamespace(t *testing.T) {
	f := newAuthzFixture(t)
	reserved := []string{
		"operator",
		"human:alice",
		"agent:local-node/gateway",
		"gateway-caller:",
		"gateway-caller:c1\n",
		"gateway-caller:c1\r",
		"gateway-caller:c1\t",
		"gateway-caller:c1 space",
		"gateway-caller:C1",
	}
	body := makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")
	t.Run("caller supplied privileged or malformed principal", func(t *testing.T) {
		for _, principal := range reserved {
			caller := callerFor("k1")
			caller.Principal = principal
			decision, apiErr := f.authorize(caller, body)
			if decision != nil || apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
				t.Fatalf("caller principal %q = %+v, %v", principal, decision, apiErr)
			}
		}
	})
	t.Run("caller source returns privileged or malformed principal", func(t *testing.T) {
		req, parseErr := ParseSendRequest([]byte(body), f.cfg.Limits)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		for _, principal := range reserved {
			source := callerSourceFunc(func(keyID string, now time.Time) (Caller, error) {
				c, err := f.reg.ActiveCaller(keyID, now)
				if err != nil {
					return Caller{}, err
				}
				c.Principal = principal
				return c, nil
			})
			auth, err := NewAuthorizer(f.cfg, source, f.roster, func() time.Time { return f.now })
			if err != nil {
				t.Fatal(err)
			}
			decision, apiErr := auth.Authorize(context.Background(), callerFor("k1"), req)
			if decision != nil || apiErr == nil || apiErr.Status != 401 || apiErr.Reason != "caller_inactive" {
				t.Fatalf("source principal %q = %+v, %v", principal, decision, apiErr)
			}
		}
	})
}

func TestAuthorizerTextLimitsAndDeadlines(t *testing.T) {
	t.Run("caller max text bytes", func(t *testing.T) {
		f := newAuthzFixtureCustom(t, nil, func(doc *RegistryFile, _ map[string]ed25519.PrivateKey) {
			doc.Callers[0].Limits.MaxTextBytes = 8
		})
		body8 := makeSendJSON(t, 1, "peer-a/worker", "12345678", "", "", "")
		if decision, apiErr := f.authorize(callerFor("k1"), body8); apiErr != nil || decision.PayloadBytes != 8 {
			t.Fatalf("text at caller limit = %+v, %v", decision, apiErr)
		}
		body9 := makeSendJSON(t, 1, "peer-a/worker", "123456789", "", "", "")
		if decision, apiErr := f.authorize(callerFor("k1"), body9); decision != nil || apiErr == nil || apiErr.Status != 413 || apiErr.Code != ErrorCodePayloadTooLarge {
			t.Fatalf("text above caller limit = %+v, %v", decision, apiErr)
		}
	})
	t.Run("deadline bounds", func(t *testing.T) {
		f := newAuthzFixture(t)
		valid := map[string]struct {
			deadline time.Time
			wantS    int64
			ok       bool
		}{
			"minimum one second":      {f.now.Add(time.Second), 1, true},
			"one and a half seconds":  {f.now.Add(1500 * time.Millisecond), 1, true},
			"maximum caller deadline": {f.now.Add(60 * time.Second), 60, true},
			"past":                    {f.now.Add(-time.Second), 0, false},
			"below minimum lead":      {f.now.Add(500 * time.Millisecond), 0, false},
			"over caller maximum":     {f.now.Add(61 * time.Second), 0, false},
			"far in the future":       {f.now.Add(24 * time.Hour), 0, false},
		}
		for name, tc := range valid {
			t.Run(name, func(t *testing.T) {
				body := makeSendJSON(t, 1, "peer-a/worker", "hello", tc.deadline.Format(timestampLayout), "", "")
				decision, apiErr := f.authorize(callerFor("k1"), body)
				if tc.ok {
					if apiErr != nil || decision.DeadlineSeconds != tc.wantS {
						t.Fatalf("deadline = %+v, %v; want %d", decision, apiErr, tc.wantS)
					}
					return
				}
				if decision != nil || apiErr == nil || apiErr.Status != 400 || apiErr.Code != ErrorCodeInvalidRequest {
					t.Fatalf("invalid deadline accepted: %+v, %v", decision, apiErr)
				}
			})
		}
	})
	t.Run("configured default deadline", func(t *testing.T) {
		f := newAuthzFixtureCustom(t, func(cfg *config.PublicGatewayConfig) {
			cfg.Limits.DefaultDeadlineSeconds = 12
		}, nil)
		decision, apiErr := f.authorize(callerFor("k1"), makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", ""))
		if apiErr != nil || decision.DeadlineSeconds != 12 {
			t.Fatalf("configured default = %+v, %v", decision, apiErr)
		}
	})
}

func TestAuthorizerContextCancellationAndClockRollback(t *testing.T) {
	f := newAuthzFixture(t)
	req, parseErr := ParseSendRequest([]byte(makeSendJSON(t, 1, "peer-a/worker", "hello", "", "", "")), f.cfg.Limits)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if decision, apiErr := f.auth.Authorize(ctx, callerFor("k1"), req); decision != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "request_cancelled" {
		t.Fatalf("canceled context = %+v, %v", decision, apiErr)
	}
	if decision, apiErr := f.auth.Authorize(context.Background(), callerFor("k1"), req); apiErr != nil || decision == nil {
		t.Fatalf("valid request = %+v, %v", decision, apiErr)
	}
	f.now = f.now.Add(-time.Second)
	decision, apiErr := f.auth.Authorize(context.Background(), callerFor("k1"), req)
	if decision != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Reason != "clock_untrusted" {
		t.Fatalf("clock rollback = %+v, %v", decision, apiErr)
	}
}

func TestDeriveIdempotencyKey(t *testing.T) {
	a := DeriveIdempotencyKey("gateway-a", "gateway-caller:c1", "11111111-1111-4111-8111-111111111111")
	b := DeriveIdempotencyKey("gateway-a", "gateway-caller:c1", "11111111-1111-4111-8111-111111111111")
	if a != b || len(a) != len("gateway-idem-v1:")+64 {
		t.Fatalf("key not deterministic or wrong length: %q", a)
	}
	for _, other := range []string{
		DeriveIdempotencyKey("gateway-b", "gateway-caller:c1", "11111111-1111-4111-8111-111111111111"),
		DeriveIdempotencyKey("gateway-a", "gateway-caller:c2", "11111111-1111-4111-8111-111111111111"),
		DeriveIdempotencyKey("gateway-a", "gateway-caller:c1", "11111111-1111-4111-8111-111111111112"),
		DeriveIdempotencyKey("gateway-a", "ab", "c"),
	} {
		if other == a {
			t.Fatalf("idempotency keys collided: %q", a)
		}
	}
	if DeriveIdempotencyKey("gateway-a", "a", "bc") == DeriveIdempotencyKey("gateway-a", "ab", "c") {
		t.Fatal("length-delimited idempotency keys collided")
	}
}

func TestNewAuthorizerRejectsInvalidIdentityConfig(t *testing.T) {
	f := newAuthzFixture(t)
	badCfg := f.cfg
	badCfg.GatewayAgent = "operator"
	if _, err := NewAuthorizer(badCfg, f.reg, f.roster, nil); err == nil {
		t.Fatal("accepted operator gateway agent")
	}
	badCfg = f.cfg
	badCfg.Enabled = false
	if _, err := NewAuthorizer(badCfg, f.reg, f.roster, nil); err == nil {
		t.Fatal("accepted disabled gateway configuration")
	}
	noAgent := defaultRoster()
	n := noAgent.Nodes["local-node"]
	n.Agents = []string{"other"}
	noAgent.Nodes["local-node"] = n
	if _, err := NewAuthorizer(f.cfg, f.reg, noAgent, nil); err == nil {
		t.Fatal("accepted gateway agent that is not assigned to local node")
	}
}
