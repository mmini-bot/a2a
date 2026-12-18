package daemon

import (
	"crypto/ed25519"
	"net/http"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func (n *Node) apiCredentialIssue(r *http.Request) (any, error) {
	if err := operatorOnly(r, "credential issue"); err != nil {
		return nil, err
	}
	if n.creds == nil || n.keys == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no credential store")
	}
	var req localapi.CredentialIssueRequest
	if err := decodeLimit(r, &req, 1<<16); err != nil {
		return nil, err
	}
	rn, ok := n.rosterNode(req.SubjectNode)
	if !ok || rn == nil || !rn.HasAgent(req.SubjectAgent) {
		return nil, apiErr(localapi.CodeBadRequest, "the subject is not an agent on a node in the current roster")
	}
	if req.SubjectNode == n.cfg.NodeID {
		return nil, apiErr(localapi.CodeBadRequest, "a credential is for another party's agent")
	}
	now := time.Now().UTC()
	c := &credential.Credential{
		Issuer: n.cfg.NodeID, SubjectNode: req.SubjectNode, SubjectAgent: req.SubjectAgent,
		Scope: req.Scope, RosterSeq: n.rs.Seq(),
	}
	if req.TTLSeconds != 0 {
		if req.TTLSeconds < 1 || time.Duration(req.TTLSeconds)*time.Second > credential.MaxLifetime {
			return nil, apiErr(localapi.CodeBadRequest, "ttl_seconds must be from 1 to %d", int(credential.MaxLifetime/time.Second))
		}
		c.NotBefore = ids.Format(now)
		c.NotAfter = ids.Format(now.Add(time.Duration(req.TTLSeconds) * time.Second))
	}
	raw, err := credential.Sign(c, n.keys.Sign, now)
	if err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "%s", err.Error())
	}
	if err := n.creds.Put(raw); err != nil {
		return nil, apiErr(localapi.CodeConflict, "%s", err.Error())
	}
	n.audit(map[string]any{
		"side": "issuer", "event": "credential_issued", "id": c.ID,
		"subject_node": c.SubjectNode, "subject_agent": c.SubjectAgent, "roster_seq": c.RosterSeq,
	})
	return localapi.CredentialIssueResponse{
		ID: c.ID, Credential: raw, NotBefore: c.NotBefore, NotAfter: c.NotAfter, VaultGrant: false,
	}, nil
}

func (n *Node) apiCredentialRevoke(r *http.Request) (any, error) {
	if err := operatorOnly(r, "credential revoke"); err != nil {
		return nil, err
	}
	if n.creds == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no credential store")
	}
	var req localapi.CredentialRevokeRequest
	if err := decodeLimit(r, &req, 1<<16); err != nil {
		return nil, err
	}
	if err := n.creds.Revoke(req.ID, time.Now()); err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "%s", err.Error())
	}
	n.audit(map[string]any{"side": "issuer", "event": "credential_revoked", "id": req.ID})
	return map[string]any{"id": req.ID, "revoked": true, "vault_grant": false}, nil
}

func (n *Node) apiCredentialCheck(r *http.Request) (any, error) {
	if err := operatorOnly(r, "credential check"); err != nil {
		return nil, err
	}
	if n.creds == nil || n.keys == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no credential store")
	}
	var req localapi.CredentialCheckRequest
	if err := decodeLimit(r, &req, 1<<16); err != nil {
		return nil, err
	}
	pub, ok := n.keys.Sign.Public().(ed25519.PublicKey)
	if !ok {
		return nil, apiErr(localapi.CodeInternal, "this node has no signing key")
	}
	d := n.creds.Check(req.ID, n.cfg.NodeID, req.SubjectNode, req.SubjectAgent, req.Scope, pub, time.Now())
	d.VaultGrant = false
	return d, nil
}

func (n *Node) apiCredentialList(r *http.Request) (any, error) {
	if err := operatorOnly(r, "credential list"); err != nil {
		return nil, err
	}
	if n.creds == nil {
		return nil, apiErr(localapi.CodeInternal, "this node has no credential store")
	}
	list, err := n.creds.List()
	if err != nil {
		return nil, apiErr(localapi.CodeInternal, "the credential store could not be read")
	}
	if list == nil {
		list = []credential.Credential{}
	}
	out := make([]localapi.CredentialInfo, 0, len(list))
	for _, c := range list {
		out = append(out, localapi.CredentialInfo{
			ID: c.ID, SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
			Scope: c.Scope, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
			Revoked: n.creds.Revoked(c.ID), VaultGrant: false,
		})
	}
	return out, nil
}
