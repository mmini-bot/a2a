package delegationfirstprofile

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"

	"github.com/mmini-bot/a2a/internal/jcs"
)

// LedgerRecord is one approval ledger record of section 6.3:
// {challenge_id, scope_digest, approval_bytes}. ApprovalBytes is the standard
// base64 encoding of the canonical approval JSON bytes.
type LedgerRecord struct {
	ChallengeID   string `json:"challenge_id"`
	ScopeDigest   string `json:"scope_digest"`
	ApprovalBytes string `json:"approval_bytes"`
}

var ledgerRecordMembers = []string{"challenge_id", "scope_digest", "approval_bytes"}

// ParseLedgerRecord strictly decodes one ledger record and verifies its
// embedded approval under policyKey. The record must have exactly the three
// ledger members, approval_bytes must be standard base64 of canonical JCS
// approval bytes, and the record's challenge_id and scope_digest must equal
// those of the decoded approval.
func ParseLedgerRecord(raw []byte, policyKey ed25519.PublicKey) (*LedgerRecord, *Approval, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, nil, invalidf("ledger record: %v", err)
	}
	doc, ok := x.(map[string]any)
	if !ok {
		return nil, nil, invalidf("ledger record: expected a JSON object")
	}
	for name := range doc {
		known := false
		for _, member := range ledgerRecordMembers {
			if member == name {
				known = true
				break
			}
		}
		if !known {
			return nil, nil, invalidf("ledger record: unknown member %q", name)
		}
	}
	for _, name := range ledgerRecordMembers {
		v, ok := doc[name]
		if !ok || v == nil {
			return nil, nil, invalidf("ledger record: missing or null member %q", name)
		}
	}
	var rec LedgerRecord
	if err := jcs.Unmarshal(raw, &rec); err != nil {
		return nil, nil, invalidf("ledger record: %v", err)
	}
	a, _, err := verifyLedgerRecord(&rec, policyKey)
	if err != nil {
		return nil, nil, err
	}
	return &rec, a, nil
}

func verifyLedgerRecord(rec *LedgerRecord, policyKey ed25519.PublicKey) (*Approval, []byte, error) {
	if rec == nil {
		return nil, nil, invalidf("ledger record is nil")
	}
	if !validApprovalText(rec.ChallengeID) {
		return nil, nil, invalidf("ledger record: challenge_id must be nonempty UTF-8 within 128 bytes without whitespace or control characters")
	}
	if !approvalDigestRe.MatchString(rec.ScopeDigest) {
		return nil, nil, invalidf("ledger record: scope_digest must be a sha256 digest")
	}
	if rec.ApprovalBytes == "" {
		return nil, nil, invalidf("ledger record: approval_bytes is empty")
	}
	approvalRaw, err := base64.StdEncoding.Strict().DecodeString(rec.ApprovalBytes)
	if err != nil {
		return nil, nil, invalidf("ledger record: approval_bytes is not standard base64: %v", err)
	}
	if base64.StdEncoding.EncodeToString(approvalRaw) != rec.ApprovalBytes {
		return nil, nil, invalidf("ledger record: approval_bytes is not canonical standard base64")
	}
	a, err := VerifyApproval(approvalRaw, policyKey)
	if err != nil {
		return nil, nil, invalidf("ledger record: %v", err)
	}
	if rec.ChallengeID != a.ChallengeID {
		return nil, nil, invalidf("ledger record: challenge_id %q does not match approval challenge_id %q", rec.ChallengeID, a.ChallengeID)
	}
	if rec.ScopeDigest != a.ScopeDigest {
		return nil, nil, invalidf("ledger record: scope_digest %s does not match approval scope_digest %s", rec.ScopeDigest, a.ScopeDigest)
	}
	canonical, err := jcs.Marshal(a)
	if err != nil {
		return nil, nil, invalidf("ledger record: approval: %v", err)
	}
	if !bytes.Equal(approvalRaw, canonical) {
		return nil, nil, invalidf("ledger record: approval_bytes is not the canonical approval JSON")
	}
	return a, canonical, nil
}
