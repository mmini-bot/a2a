package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// Check the complete wrapper before typed decoding. Keep the signed bytes
// intact for Verify, including its independent size and canonical form checks.
func decodeProtectionRequest(r *http.Request, req *localapi.DelegationProtectionRequest) error {
	const limit = dp.MaxChangeBytes + 128 // Wrapper and a reason of up to 64 bytes.
	bad := apiErr(localapi.CodeBadRequest, "invalid delegation protection request")
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(raw) > limit {
		return bad
	}
	value, err := jcs.Decode(raw)
	obj, ok := value.(map[string]any)
	if err != nil || !ok || len(obj) != 2 || obj["change"] == nil || obj["reason"] == nil {
		return bad
	}
	canonical, err := jcs.Encode(value)
	if err != nil || !bytes.Equal(raw, canonical) || json.Unmarshal(raw, req) != nil {
		return bad
	}
	return nil
}

func (n *Node) apiDelegationProtection(r *http.Request) (any, error) {
	if err := operatorOnly(r, "change delegation protection"); err != nil {
		return nil, err
	}
	p := n.protection
	if n.cfg == nil || !n.cfg.ProtectionEnabled || p == nil {
		return nil, apiErr(localapi.CodeNotFound, "delegation protection not enabled")
	}
	var req localapi.DelegationProtectionRequest
	if err := decodeProtectionRequest(r, &req); err != nil {
		return nil, err
	}
	// Local bearers can also fit the reason-code alphabet and length.
	if _, credential := n.agents.Scope(req.Reason); credential {
		return nil, apiErr(localapi.CodeBadRequest, "invalid delegation protection reason")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	result, err := applyProtectionChange(n.dataDir, n.cfg, n.keys, req.Change, req.Reason, p.digest)
	switch {
	case errors.Is(err, errProtectionInput), errors.Is(err, dp.ErrNoTransition):
		return nil, apiErr(localapi.CodeBadRequest, "invalid delegation protection change")
	case errors.Is(err, dp.ErrStaleRevision), errors.Is(err, dp.ErrConflict), errors.Is(err, dp.ErrSuccessor), errors.Is(err, delegationadminaudit.ErrConflict):
		return nil, apiErr(localapi.CodeConflict, "conflicting delegation protection change")
	case err != nil || result == nil || result.selector == nil:
		return nil, apiErr(localapi.CodeInternal, "delegation protection storage unavailable")
	}
	// A retry may be the first successful publication after a durable append.
	notice := result.Notice
	p.digest = notice.Digest
	p.selector.Store(result.selector)
	return localapi.DelegationProtectionResponse{
		Revision: notice.Revision, Digest: notice.Digest, Downgrade: notice.Downgrade != nil,
	}, nil
}
