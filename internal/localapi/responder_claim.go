package localapi

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

type ResponderClaimRow struct {
	ID, State, TakenBy, TakenClaim string
}

type ResponderFault struct {
	Status     int    `json:"status"`
	Code       string `json:"code"`
	TakenBy    string `json:"taken_by"`
	TakenClaim string `json:"taken_claim"`
}

type ResponderForceAudit struct {
	MessageID, Operator, TakenBy, TakenClaim, Reason string
	Time                                             time.Time
}

func responderFault(status int, code string, row ResponderClaimRow) *ResponderFault {
	return &ResponderFault{status, code, row.TakenBy, row.TakenClaim}
}

func responderUUID(claim string) bool {
	if len(claim) != 36 || claim[8] != '-' || claim[13] != '-' || claim[18] != '-' || claim[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(claim, "-", ""))
	return err == nil && len(strings.ReplaceAll(claim, "-", "")) == 32
}

// Call inside the transaction that reads and saves the inbox row.
func ResponderAck(row *ResponderClaimRow, caller ResponderIdentity, claim string, claimOnly bool) *ResponderFault {
	if caller.Kind != "operator" && caller.Kind != "agent" {
		return responderFault(http.StatusForbidden, "FORBIDDEN", ResponderClaimRow{})
	}
	if claim == "" && caller.Kind != "operator" || claim != "" && !responderUUID(claim) {
		return responderFault(http.StatusBadRequest, "INVALID_CLAIM", *row)
	}
	switch row.State {
	case "TAKEN":
		if row.TakenBy == caller.Scope && row.TakenClaim == claim {
			return nil
		}
		return responderFault(http.StatusConflict, "ALREADY_TAKEN", *row)
	case "AVAILABLE":
		if !claimOnly {
			row.State, row.TakenBy, row.TakenClaim = "TAKEN", caller.Scope, claim
			return nil
		}
	}
	return responderFault(http.StatusNotFound, "NOT_TAKEN", *row)
}

// appendAudit must enqueue the audit in the same transaction as completion.
func ResponderComplete(row ResponderClaimRow, caller ResponderIdentity, claim string,
	force bool, reason string, appendAudit func(ResponderForceAudit) error) (*ResponderFault, error) {
	operator := caller.Kind == "operator"
	if !operator && caller.Kind != "agent" {
		return responderFault(http.StatusForbidden, "FORBIDDEN", ResponderClaimRow{}), nil
	}
	if force && (!operator || strings.TrimSpace(reason) == "") {
		return responderFault(http.StatusForbidden, "FORCE_FORBIDDEN", ResponderClaimRow{}), nil
	}
	if row.State == "COMPLETED" {
		return responderFault(http.StatusConflict, "ALREADY_COMPLETED", row), nil
	}
	if row.State != "TAKEN" {
		return responderFault(http.StatusConflict, "NOT_TAKEN", row), nil
	}
	if force {
		if appendAudit == nil {
			return nil, errors.New("force audit unavailable")
		}
		return nil, appendAudit(ResponderForceAudit{
			row.ID, caller.Scope, row.TakenBy, row.TakenClaim, reason, time.Now().UTC(),
		})
	}
	if row.TakenClaim == "" && operator && claim == "" &&
		(row.TakenBy == "" || row.TakenBy == caller.Scope) {
		return nil, nil
	}
	if row.TakenClaim == "" || row.TakenClaim != claim || row.TakenBy != caller.Scope {
		return responderFault(http.StatusConflict, "CLAIM_MISMATCH", row), nil
	}
	return nil, nil
}
