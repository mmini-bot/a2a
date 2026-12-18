package daemon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

const (
	// defaultVaultTicketTTL is the short lifetime of an export ticket unless the
	// holder's config sets a smaller one. It is always capped by the grant's own
	// NotAfter, so a ticket never outlives the authorisation it came from.
	defaultVaultTicketTTL = 10 * time.Minute
	// vaultUnavailableDetail is the receiver-facing detail for a valid redeem
	// while the holder's vault pickup endpoint is not configured or not healthy.
	// The grant is not spent, so the requester can retry after the vault returns.
	vaultUnavailableDetail = "vault_unavailable"
)

// answerRedeem spends a grant and answers with a result.
//
// A redemption is the one place in this protocol where a message changes durable
// state by design, so the order matters: every check runs before the ledger records
// anything, and the ledger's record is the single point that decides which of two
// concurrent redemptions wins. Nothing after that record can turn a refusal back into
// a success.
//
// Slice-2 data delivery (option A): on a valid redeem the holder confirms its vault
// pickup endpoint is configured and healthy, builds a short-lived signed export
// ticket, and commits the ticket together with the single-use ledger record in one
// O_EXCL write. The result carries the ticket and keeps delivered:false; bytes are
// fetched directly from the vault, never through A2A. A repeated redeem by the same
// requester for the same unexpired exchange returns the original ticket instead of
// minting a second one.
func (n *Node) answerRedeem(peerID string, e *envelope.Envelope, plain []byte) {
	var r access.Redeem
	if err := json.Unmarshal(plain, &r); err != nil {
		n.log.Error("redeem stored but not decodable; not answering",
			"msg_id", e.MsgID, "peer", peerID, "err", err.Error())
		return
	}
	if err := r.Validate(); err != nil {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_invalid", "peer": peerID, "grant_id": r.GrantID,
		})
		return
	}

	// The redemption has to name the same node the envelope came from. A peer that
	// forwards somebody else's grant id is either confused or trying to spend a grant
	// it was not given.
	if r.RedeemedBy.Node != e.From {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_identity_mismatch",
			"envelope_from": e.From, "claims": r.RedeemedBy.Node, "grant_id": r.GrantID,
		})
		n.log.Warn("redeem names a different node than the envelope sender; refused",
			"grant_id", r.GrantID, "envelope_from", e.From, "claims", r.RedeemedBy.Node)
		n.sendResult(peerID, r.RequestID, "refused", nil, "the redemption did not come from the node it names", nil)
		return
	}

	g, ok := n.st.IssuedGrantByID(r.GrantID)
	if !ok {
		// Either this node never issued it, or it issued it on a different host. Both
		// mean there is no authorisation to spend here.
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_unknown_grant", "grant_id": r.GrantID, "peer": peerID,
		})
		n.sendResult(peerID, r.RequestID, "refused", nil, "no such grant was issued here", nil)
		return
	}
	// The redeem must name the exchange the grant belongs to. Without this a grant
	// could be spent while pointing at a different request in the result.
	if r.RequestID != g.RequestID {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_request_mismatch",
			"grant_id": r.GrantID, "grant_request_id": g.RequestID, "redeem_request_id": r.RequestID,
		})
		n.sendResult(peerID, r.RequestID, "refused", nil, "the redemption names a different request than the grant", nil)
		return
	}
	// Only the node the grant names may spend it. Without this check a grant id leaked
	// to a third node would be a grant the third node could use.
	if g.Requester != e.From {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_wrong_requester",
			"grant_id": r.GrantID, "requester": g.Requester, "spender": e.From,
		})
		n.log.Warn("a grant was presented by a node other than the one it names; refused",
			"grant_id", r.GrantID, "grant_requester", g.Requester, "presented_by", e.From)
		n.sendResult(peerID, r.RequestID, "refused", nil, "the grant names a different requester", nil)
		return
	}
	if !g.NotAfter.IsZero() && time.Now().UTC().After(g.NotAfter) {
		n.sendResult(peerID, r.RequestID, "expired", nil, "the grant has expired", nil)
		return
	}

	// Idempotent retry: if the grant was already spent by this same requester for
	// this same unexpired exchange and the original ticket is on disk, return that
	// ticket instead of a second-use refusal. A different requester or a different
	// request still takes the second-use refusal path below.
	if prev, spent := n.st.GrantRedeemed(g.GrantID); spent {
		n.answerExistingRedemption(peerID, e.From, r, prev, g)
		return
	}

	// Confirm the vault pickup endpoint is configured and healthy before spending
	// the grant. A failed health check is not fatal to the authorisation: the grant
	// stays unspent and the result says vault_unavailable so the requester can retry.
	if why := n.vaultUnavailable(); why != "" {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_vault_unavailable",
			"grant_id": r.GrantID, "request_id": r.RequestID, "requester": e.From, "why": why,
		})
		n.log.Warn("redeem deferred: vault pickup endpoint unavailable; grant not spent",
			"grant_id", r.GrantID, "why", why)
		n.sendResult(peerID, r.RequestID, "granted", &g, vaultUnavailableDetail, nil)
		return
	}

	ticket, err := n.buildExportTicket(&g)
	if err != nil {
		n.audit(map[string]any{
			"side": "holder", "event": "redeem_export_ticket_failed",
			"grant_id": r.GrantID, "request_id": r.RequestID, "requester": e.From, "err": err.Error(),
		})
		n.log.Error("export ticket could not be built; refusing", "grant_id", r.GrantID, "err", err.Error())
		n.sendResult(peerID, r.RequestID, "refused", nil, "the export ticket could not be issued", nil)
		return
	}
	exportRaw, err := json.Marshal(ticket)
	if err != nil {
		n.log.Error("export ticket not encodable; refusing", "grant_id", r.GrantID, "err", err.Error())
		n.sendResult(peerID, r.RequestID, "refused", nil, "the export ticket could not be issued", nil)
		return
	}

	// The ledger decides. O_EXCL means exactly one of two concurrent redemptions
	// creates the record; the ticket is written inside that same record, so there is
	// no window where a ticket exists without a spent grant or vice versa.
	err = n.st.RedeemGrant(store.Redemption{
		GrantID: r.GrantID, RequestID: r.RequestID,
		RedeemedBy: e.From, Agent: r.RedeemedBy.Agent, At: time.Now().UTC(),
		Export: exportRaw,
	})
	if err != nil {
		if errors.Is(err, store.ErrAlreadyRedeemed) {
			// We lost the race (or a retry slipped past the pre-check). Re-read the
			// winner's record: the same requester gets the winner's ticket, anyone
			// else gets the second-use refusal.
			if prev, spent := n.st.GrantRedeemed(g.GrantID); spent {
				n.answerExistingRedemption(peerID, e.From, r, prev, g)
				return
			}
			n.audit(map[string]any{
				"side": "holder", "event": "redeem_second_use", "grant_id": r.GrantID, "peer": peerID,
			})
			n.sendResult(peerID, r.RequestID, "refused", nil, "this grant has already been redeemed", nil)
			return
		}
		// A ledger that could not record the redemption must not be followed by data:
		// handing data over for an unrecorded redemption is how a grant gets spent
		// twice after a crash.
		n.log.Error("redemption not recorded; refusing", "grant_id", r.GrantID, "err", err.Error())
		n.sendResult(peerID, r.RequestID, "refused", nil, "the redemption could not be recorded", nil)
		return
	}

	n.audit(map[string]any{
		"side": "holder", "event": "grant_redeemed", "grant_id": r.GrantID,
		"request_id": r.RequestID, "requester": e.From, "dataset": g.Dataset,
		"export_id": ticket.ExportID,
	})
	n.sendResult(peerID, r.RequestID, "granted", &g, "", ticket)
}

// answerExistingRedemption answers a redeem naming an already-spent grant. The same
// requester/redeem pair is an idempotent retry and gets the original unexpired
// ticket; every other presentation is the existing second-use refusal.
func (n *Node) answerExistingRedemption(peerID, from string, r access.Redeem, prev store.Redemption, g store.IssuedGrant) {
	if prev.RequestID == r.RequestID && prev.RedeemedBy == from && len(prev.Export) > 0 {
		var t access.ExportTicket
		if json.Unmarshal(prev.Export, &t) == nil && t.Validate() == nil {
			if exp, err := time.Parse(time.RFC3339Nano, t.ExpiresAt); err == nil && time.Now().UTC().Before(exp) {
				n.audit(map[string]any{
					"side": "holder", "event": "redeem_idempotent_replay",
					"grant_id": r.GrantID, "request_id": r.RequestID, "requester": from,
					"export_id": t.ExportID,
				})
				n.sendResult(peerID, r.RequestID, "granted", &g, "", &t)
				return
			}
		}
	}
	n.audit(map[string]any{
		"side": "holder", "event": "redeem_second_use", "grant_id": r.GrantID, "peer": peerID,
	})
	n.log.Warn("a grant was presented a second time; refused",
		"grant_id", r.GrantID, "peer", peerID)
	n.sendResult(peerID, r.RequestID, "refused", nil, "this grant has already been redeemed", nil)
}

// vaultUnavailable returns a non-empty stable reason when this holder cannot issue
// an export ticket right now. An unconfigured vault and an unreachable/unhealthy one
// are both fail closed and both leave the grant unspent.
func (n *Node) vaultUnavailable() string {
	v := n.cfg.Vault
	base := strings.TrimSpace(v.URL)
	if base == "" || strings.TrimSpace(v.Aud) == "" {
		return "vault_not_configured"
	}
	if !strings.HasPrefix(base, "https://") {
		return "vault_url_not_https"
	}
	tr, why := vaultHealthTransport(v.Pin)
	if why != "" {
		return why
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+"/health", nil)
	if err != nil {
		return "vault_health_request_invalid"
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "vault_unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "vault_not_healthy"
	}
	return ""
}

// vaultHealthTransport uses the system trust store unless the operator pinned a
// private vault certificate SPKI. A configured pin is fail-closed: a certificate
// for another key fails during the health check and the grant is not spent.
func vaultHealthTransport(pin string) (*http.Transport, string) {
	pin = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(pin), "sha256:"), "SHA256:")
	tr := &http.Transport{}
	if pin == "" {
		return tr, ""
	}
	want, err := hex.DecodeString(pin)
	if err != nil || len(want) != sha256.Size {
		return nil, "vault_pin_invalid"
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("vault presented no certificate")
			}
			spki, err := x509.MarshalPKIXPublicKey(cs.PeerCertificates[0].PublicKey)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(spki)
			if string(sum[:]) != string(want) {
				return errors.New("vault certificate SPKI pin mismatch")
			}
			return nil
		},
	}
	return tr, ""
}

// buildExportTicket creates and signs the short-lived ticket for a valid grant.
// It deliberately carries no content hash and no dataset bytes.
func (n *Node) buildExportTicket(g *store.IssuedGrant) (*access.ExportTicket, error) {
	if g.NotAfter.IsZero() {
		return nil, errors.New("grant has no not_after")
	}
	if n.cfg.Vault.Aud == "" {
		return nil, errors.New("vault audience is not configured")
	}
	now := time.Now().UTC()
	ttl := defaultVaultTicketTTL
	if n.cfg.Vault.TTLSeconds > 0 {
		ttl = time.Duration(n.cfg.Vault.TTLSeconds) * time.Second
	}
	expires := now.Add(ttl)
	if expires.After(g.NotAfter) {
		expires = g.NotAfter
	}
	if !expires.After(now) {
		return nil, errors.New("grant has no remaining validity for a ticket")
	}
	t := &access.ExportTicket{
		ExportID:      ids.UUIDv7(),
		RequestID:     g.RequestID,
		GrantID:       g.GrantID,
		Holder:        n.cfg.NodeID,
		// Default binding is node-level. Agent-bound tickets are only meaningful
		// when the deployment can prove the agent key at pickup; until that exists
		// we deliberately do not narrow the ticket to an unprovable agent name.
		Requester:     access.Principal{Node: g.Requester},
		Dataset:       g.Dataset,
		ScopeHash:     g.ScopeHash,
		Size:          0,
		ContentType:   "application/octet-stream",
		GrantNotAfter: ids.Format(g.NotAfter),
		IssuedAt:      ids.Format(now),
		ExpiresAt:     ids.Format(expires),
		Aud:           n.cfg.Vault.Aud,
		KID:           n.keys.KeyID(),
		Nonce:         ids.Random(16),
	}
	if err := t.Sign(n.keys.Sign); err != nil {
		return nil, err
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return t, nil
}

// sendResult queues the last message in an exchange.
func (n *Node) sendResult(peerID, requestID, outcome string, g *store.IssuedGrant, detail string, export *access.ExportTicket) {
	res := access.Result{
		RequestID: requestID,
		Outcome:   outcome,
		Detail:    detail,
		// Delivered is false in every case this build can produce: no data is
		// attached to a result. An export ticket only authorises a vault pickup.
		Delivered: false,
		Export:    export,
	}
	if g != nil {
		res.Grant = &access.Grant{
			GrantID:   g.GrantID,
			Holder:    g.Holder,
			Requester: access.Principal{Node: g.Requester, Agent: g.Agent},
			NotBefore: ids.Format(g.NotBefore),
			NotAfter:  ids.Format(g.NotAfter),
		}
	}
	if err := res.Validate(); err != nil {
		n.log.Error("refusing to send a result that does not validate",
			"request_id", requestID, "outcome", outcome, "err", err.Error())
		return
	}
	plain, err := json.Marshal(res)
	if err != nil {
		return
	}
	if err := n.enqueueNodeMessage(peerID, envelope.KindAccessResult, plain); err != nil {
		n.log.Error("result not queued", "request_id", requestID, "peer", peerID, "err", err.Error())
	}
}
