package delegationreceiver

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/credential"
	payload "github.com/mmini-bot/a2a/internal/delegationpayload"
	policy "github.com/mmini-bot/a2a/internal/delegationpolicy"
	p "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func inboundFrom(r Request) Inbound {
	return Inbound{
		NodeID: "receiver", Path: r.Gate.Path, OuterKind: r.Gate.OuterKind, Selector: r.Gate.Selector,
		Plaintext: r.Plaintext, PolicyRaw: r.PolicyRaw, PolicyKey: r.PolicyKey,
		Trusted: r.Trusted, Envelope: r.Envelope,
	}
}

func plaintextObject(t *testing.T, r Request) object {
	t.Helper()
	var m object
	expect(t, json.Unmarshal(r.Plaintext, &m), nil)
	return m
}

func rewritePlaintext(t *testing.T, r Request, m object) Request {
	t.Helper()
	r.Plaintext = encode(t, m)
	return r
}

// resignCredential signs the credential body with priv without checking that
// issuer_kid matches priv, so tests can model a signer/key-claim mismatch.
func resignCredential(t *testing.T, raw []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	c, err := credential.ParseV2(raw)
	expect(t, err, nil)
	unsigned := *c
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	expect(t, err, nil)
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(c)
	expect(t, err, nil)
	return out
}

// resignProof signs the proof body with priv without checking that caller_kid
// matches priv, so tests can model a signer/key-claim mismatch.
func resignProof(t *testing.T, raw []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	q, err := payload.ParseProof(raw)
	expect(t, err, nil)
	unsigned := *q
	unsigned.Sig = ""
	body, err := jcs.Marshal(unsigned)
	expect(t, err, nil)
	q.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	out, err := jcs.Marshal(q)
	expect(t, err, nil)
	return out
}

func TestPrepareInboundRuleGatesPositiveControl(t *testing.T) {
	r := fixture(t, "text", p.RequiredFresh, nil)
	got, err := PrepareInbound(inboundFrom(r))
	expect(t, err, nil)
	if got == nil {
		t.Fatal("expected prepared result")
	}
	if got.Rule == nil || got.Rule.RuleID != "one" {
		t.Fatalf("unexpected located rule: %+v", got.Rule)
	}
}

func TestPrepareInboundCredentialIssuerMismatch(t *testing.T) {
	// The credential RuleID exists in policy, but its issuer does not match
	// the issuer of that rule. Rule location must refuse with ErrRule.
	r := fixture(t, "text", p.RequiredFresh, func(doc *policy.Policy, c *credential.CredentialV2) {
		c.Issuer = "other"
		if doc.Rules[0].Issuer == c.Issuer {
			t.Fatal("fixture policy and credential issuers must differ")
		}
	})
	got, err := PrepareInbound(inboundFrom(r))
	if got != nil {
		t.Fatalf("expected nil prepared, got %+v", got)
	}
	if err == nil {
		t.Fatal("expected refusal")
	}
	expect(t, err, ErrRule)
}

func TestPrepareInboundWrongCredentialSigningKey(t *testing.T) {
	// The located rule names the issuer key in issuer_kid, but the credential
	// signature was produced by a different issuer key.
	r := fixture(t, "text", p.RequiredFresh, nil)
	wrongIssuer := ed25519.NewKeyFromSeed(append([]byte{6}, make([]byte, 31)...))
	m := plaintextObject(t, r)
	credRaw := encode(t, m["credential"])
	newCred := resignCredential(t, credRaw, wrongIssuer)
	var credObj object
	expect(t, json.Unmarshal(newCred, &credObj), nil)
	if credObj["issuer_kid"] != identity.Fingerprint(ip) {
		t.Fatalf("issuer_kid must still claim the rule issuer key: %v", credObj["issuer_kid"])
	}
	q, err := payload.ParseProof(encode(t, m["proof"]))
	expect(t, err, nil)
	q.CredentialDigest = hash(encode(t, credObj))
	newProof, err := payload.SignProof(q, caller)
	expect(t, err, nil)
	var proofObj object
	expect(t, json.Unmarshal(newProof, &proofObj), nil)
	m["credential"] = credObj
	m["proof"] = proofObj
	r = rewritePlaintext(t, r, m)
	got, err := PrepareInbound(inboundFrom(r))
	if got != nil {
		t.Fatalf("expected nil prepared, got %+v", got)
	}
	if err == nil {
		t.Fatal("expected refusal")
	}
	expect(t, err, ErrKey)
}

func TestPrepareInboundWrongCallerSigningKey(t *testing.T) {
	// The located rule names the caller key in caller_kid, but the proof was
	// signed by a different caller key.
	r := fixture(t, "text", p.RequiredFresh, nil)
	wrongCaller := ed25519.NewKeyFromSeed(append([]byte{7}, make([]byte, 31)...))
	m := plaintextObject(t, r)
	newProof := resignProof(t, encode(t, m["proof"]), wrongCaller)
	var proofObj object
	expect(t, json.Unmarshal(newProof, &proofObj), nil)
	if proofObj["caller_kid"] != identity.Fingerprint(cp) {
		t.Fatalf("caller_kid must still claim the rule caller key: %v", proofObj["caller_kid"])
	}
	if m["credential"].(object)["caller_kid"] != identity.Fingerprint(cp) {
		t.Fatal("credential caller_kid must still claim the rule caller key")
	}
	m["proof"] = proofObj
	r = rewritePlaintext(t, r, m)
	got, err := PrepareInbound(inboundFrom(r))
	if got != nil {
		t.Fatalf("expected nil prepared, got %+v", got)
	}
	if err == nil {
		t.Fatal("expected refusal")
	}
	expect(t, err, ErrKey)
}
