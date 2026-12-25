package delegationreceiver

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationpayload"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
)

// TestPrepareRejectsResignedPayloadWithOriginalCredential covers AC-1: the
// authorized caller key may re-sign an altered request, but the retained
// credential still binds the original action digest.
func TestPrepareRejectsResignedPayloadWithOriginalCredential(t *testing.T) {
	t.Parallel()
	r := fixture(t, "text", delegationprotection.RequiredFresh, nil)
	var doc map[string]any
	expect(t, json.Unmarshal(r.Plaintext, &doc), nil)
	action := doc["action"].(map[string]any)

	data := []byte("b")
	doc["data"] = base64.StdEncoding.EncodeToString(data)
	action["payload_digest"] = hash(data)
	actionDigest := hash(encode(t, action))

	var proof delegationpayload.Proof
	expect(t, json.Unmarshal(encode(t, doc["proof"]), &proof), nil)
	proof.ActionDigest = actionDigest
	signedProof, err := delegationpayload.SignProof(&proof, caller)
	expect(t, err, nil)
	var proofDoc map[string]any
	expect(t, json.Unmarshal(signedProof, &proofDoc), nil)
	doc["proof"] = proofDoc

	r.Plaintext = encode(t, doc)
	// The credential keeps the original action_digest, so the binding fails
	// even though the altered action digest and proof signature are consistent.
	reject(t, r, delegationpayload.ErrBinding)
}
