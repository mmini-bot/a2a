package daemon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/auth"
	dx "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

func capabilityQuery() *dx.CapabilityQuery {
	return &dx.CapabilityQuery{V: 1, Type: dx.CapabilityQueryType, Domain: "example", From: "a", To: "b",
		Challenge: strings.Repeat("ab", 32), SubjectAgent: "caller", RepresentedAgent: "operator",
		Operation: "send.text", MessageKind: "msg.text", DestinationAgent: "worker", CreatedAt: ids.Now()}
}

func installCapabilityPolicy(t *testing.T, b *reachNode, change func(*delegationpolicy.Policy)) *delegationpolicy.Policy {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey := func() string {
		k, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(k)
	}
	r, raw := b.rs.Current()
	digest, err := roster.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := &delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example", Seq: 1, RosterSeq: int64(r.Seq), RosterDigest: digest,
		IssuedAt: ids.Format(now.Add(-time.Hour)), NotAfter: ids.Format(now.Add(time.Hour)), KeyID: identity.Fingerprint(pub),
		Rules: []delegationpolicy.Rule{{RuleID: "text", Enabled: true, Issuer: "hub", IssuerKey: newKey(), SubjectNode: "a", SubjectAgent: "caller", CallerKey: newKey(),
			RepresentedAgent: "operator", AudienceNode: "b", DestinationAgent: "worker", Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub", StatusKey: newKey()}}}
	if change != nil {
		change(p)
	}
	signed, err := delegationpolicy.Sign(p, key)
	if err != nil {
		t.Fatal(err)
	}
	s, err := delegationpolicy.CreateStore(filepath.Join(b.dataDir, "state", "delegation-policy"), filepath.Join(b.dataDir, "protected", "delegation-policy.head"), b.keys.Sign, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Install(signed, pub); err != nil {
		t.Fatal(err)
	}
	b.cfg.DelegationPolicyEnabled = true
	b.cfg.DelegationPolicyKey = identity.SignKeyString(pub)
	b.delegationPolicy, err = loadDelegationPolicy(b.dataDir, b.cfg, b.keys)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCapabilityLoadPolicy(t *testing.T) {
	_, b, _, _ := receiptNodes(t)
	fail := func() {
		t.Helper()
		if s, err := loadDelegationPolicy(b.dataDir, b.cfg, b.keys); s != nil || err == nil {
			t.Fatal("expected startup refusal")
		}
	}
	b.cfg.DelegationPolicyEnabled = true
	fail()
	b.cfg.DelegationPolicyKey = "bad"
	fail()
	b.cfg.DelegationPolicyKey = b.pub.SignKey
	fail()
	installCapabilityPolicy(t, b, nil)
	if err := os.WriteFile(filepath.Join(b.dataDir, "protected", "delegation-policy.head"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	fail()
	b.cfg.DelegationPolicyEnabled = false
	b.cfg.DelegationPolicyKey = "bad"
	if s, err := loadDelegationPolicy(b.dataDir, b.cfg, nil); s != nil || err != nil {
		t.Fatal(s, err)
	}
}

func capabilityPair(t *testing.T, setup func(*reachNode, *http.Server)) (*reachNode, *reachNode) {
	t.Helper()
	return capabilityPairWithSigner(t, newRosterSigner(t), setup)
}

func capabilityPairWithSigner(t *testing.T, rs *rosterSigner, setup func(*reachNode, *http.Server)) (*reachNode, *reachNode) {
	t.Helper()
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNodeWith(t, "b", rs.pub, false)
	rs.publish([]roster.Node{a.pub, withListen(b.pub, "https://127.0.0.1:8443")}, a, b)
	srv := &http.Server{Handler: b.peerMux()}
	if setup != nil {
		setup(b, srv)
	}
	// Keep both transport signatures and the real peer routes without opening sockets.
	peer, _ := a.peer("b")
	client := a.httpClient(peer, b.pub.TLSSPKI)
	client.Transport = relayRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	return a, b
}

func TestCapabilityExchange(t *testing.T) {
	for _, state := range []dp.State{dp.Disabled, dp.Observe, dp.RequiredFresh, dp.RequiredBounded} {
		t.Run(string(state), func(t *testing.T) {
			var p *delegationpolicy.Policy
			a, b := capabilityPair(t, func(b *reachNode, _ *http.Server) {
				installProtection(t, b, state)
				p = installCapabilityPolicy(t, b, func(p *delegationpolicy.Policy) {
					if state == dp.Observe {
						p.NotAfter = ids.Format(time.Now().Add(time.Minute))
					}
				})
			})
			pd, err := p.Digest()
			if err != nil {
				t.Fatal(err)
			}
			for _, kind := range []string{"text", "task", "reply"} {
				q := capabilityQuery()
				q.Operation, q.MessageKind = "send."+kind, "msg."+kind
				raw, c, err := a.fetchDelegationCapability(t.Context(), "b", q)
				if err != nil {
					t.Fatal(err)
				}
				verified, err := dx.VerifyCapability(raw, b.keys.Sign.Public().(ed25519.PublicKey))
				if err != nil || verified.CheckBindings(q) != nil || verified.Sig != c.Sig {
					t.Fatal("invalid signed capability", err)
				}
				want := state
				if kind != "text" {
					want = dp.Disabled
				}
				freshness := "fresh"
				if want == dp.RequiredBounded {
					freshness = "bounded"
				}
				if c.Protection != string(want) || !slices.Equal(c.Freshness, []string{freshness}) || !slices.Equal(c.ProtocolVersions, []int64{1}) || !slices.Equal(c.CredentialVersions, []int64{2}) || c.KeyID != b.keys.KeyID() || c.PolicySeq != p.Seq || c.PolicyDigest != pd || c.RosterSeq != p.RosterSeq || c.RosterDigest != p.RosterDigest {
					t.Fatalf("unexpected capability: %+v", c)
				}
				start, _ := ids.Parse(c.IssuedAt)
				end, _ := ids.Parse(c.NotAfter)
				expiry, _ := ids.Parse(p.NotAfter)
				if !end.After(start) || end.Sub(start) > 300*time.Second || end.After(expiry) || (end != expiry && end.Sub(start) != 300*time.Second) {
					t.Fatal(start, end, expiry)
				}
			}
		})
	}
}

func TestCapabilityRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*delegationpolicy.Policy)
	}{
		{"no protection", "delegation_unavailable", nil}, {"no policy", "delegation_unavailable", nil},
		{"expired", "delegation_unavailable", func(p *delegationpolicy.Policy) { p.NotAfter = ids.Format(time.Now().Add(-time.Minute)) }},
		{"seq", "stale_heads", func(p *delegationpolicy.Policy) { p.RosterSeq++ }},
		{"digest", "stale_heads", func(p *delegationpolicy.Policy) { p.RosterDigest = "sha256:" + strings.Repeat("ab", 32) }},
		{"invalid", "bad_query", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			if tc.name != "no protection" {
				installProtection(t, b, dp.RequiredFresh)
			}
			if tc.name != "no policy" {
				installCapabilityPolicy(t, b, tc.change)
			}
			check := func(body []byte, status int) {
				t.Helper()
				req := httptest.NewRequest("POST", capabilityPath, bytes.NewReader(body))
				header, _ := auth.SignRequest(a.keys, "POST", capabilityPath, body, "b")
				req.Header.Set(auth.HeaderName, header)
				w := httptest.NewRecorder()
				b.admit(b.handleDelegationCapabilities)(w, req)
				if w.Code != status || w.Body.String() != tc.reason+"\n" {
					t.Fatalf("%s: %d %s", body, w.Code, w.Body)
				}
			}
			body, err := json.Marshal(capabilityQuery())
			if err != nil {
				t.Fatal(err)
			}
			if tc.name != "invalid" {
				check(body, 503)
				return
			}
			check([]byte("{"), 400)
			check(append([]byte(`{"unknown":1,`), body[1:]...), 400)
			for _, pair := range [][2]string{{`"a"`, `"other"`}, {`"b"`, `"other"`}, {"example", "other"}, {"msg.text", "msg.task"}} {
				check(bytes.Replace(body, []byte(pair[0]), []byte(pair[1]), 1), 400)
			}
		})
	}
}

func TestCapabilityClientErrors(t *testing.T) {
	a, _ := capabilityPair(t, nil)
	q := capabilityQuery()
	_, _, err := a.fetchDelegationCapability(t.Context(), "b", q)
	var busy *busyError
	if !errors.As(err, &busy) {
		t.Fatalf("expected peer 503, got %v", err)
	}
	wrongFrom, wrongTo, invalid := capabilityQuery(), capabilityQuery(), capabilityQuery()
	wrongFrom.From = "other"
	wrongTo.To = "unknown"
	invalid.Challenge = "short"
	for _, tc := range []struct {
		peer string
		q    *dx.CapabilityQuery
		want string
	}{
		{"unknown", wrongTo, "unknown peer"},
		{"b", nil, "invalid capability query endpoints"},
		{"b", wrongFrom, "invalid capability query endpoints"},
		{"b", wrongTo, "invalid capability query endpoints"},
		{"b", invalid, "challenge"},
	} {
		if _, _, err := a.fetchDelegationCapability(t.Context(), tc.peer, tc.q); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("expected %q, got %v", tc.want, err)
		}
	}
}

func TestCapabilityClientRejectsSignedTransport(t *testing.T) {
	for _, want := range []string{"bad signature", "challenge does not match"} {
		t.Run(want, func(t *testing.T) {
			a, _ := capabilityPair(t, func(b *reachNode, srv *http.Server) {
				installProtection(t, b, dp.Observe)
				installCapabilityPolicy(t, b, nil)
				srv.Handler = b.admit(func(w http.ResponseWriter, r *http.Request, peer string, body []byte, f *auth.Fields) {
					rec := httptest.NewRecorder()
					b.handleDelegationCapabilities(rec, r, peer, body, f)
					c, err := dx.ParseCapability(rec.Body.Bytes())
					if err != nil {
						t.Error(err)
						return
					}
					c.Challenge = strings.Repeat("cd", 32)
					var raw []byte
					if want == "bad signature" {
						raw, err = json.Marshal(c)
					} else {
						raw, err = dx.SignCapability(c, b.keys.Sign)
					}
					if err != nil {
						t.Error(err)
						return
					}
					b.writeSigned(w, r, peer, f.Nonce, raw)
				})
			})
			if _, _, err := a.fetchDelegationCapability(t.Context(), "b", capabilityQuery()); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCapabilityPolicySnapshotImmutable(t *testing.T) {
	var p *delegationpolicy.Policy
	a, b := capabilityPair(t, func(b *reachNode, _ *http.Server) {
		installProtection(t, b, dp.RequiredFresh)
		p = installCapabilityPolicy(t, b, nil)
	})
	if p == nil {
		t.Fatal("missing policy")
	}
	// Runtime storage damage cannot silently switch the advertised policy.
	if err := os.RemoveAll(filepath.Join(b.dataDir, "state", "delegation-policy")); err != nil {
		t.Fatal(err)
	}
	raw, c, err := a.fetchDelegationCapability(t.Context(), "b", capabilityQuery())
	if err != nil || len(raw) == 0 || c.PolicySeq != p.Seq {
		t.Fatalf("snapshot capability: %v %+v", err, c)
	}
}
