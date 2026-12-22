// Package delegationpath classifies routes before execution or inbox acceptance.
// ProtectedAdmission requires the full admission procedure before any side effect.
package delegationpath

import (
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationprotection"
)

type Path string

const (
	SyncRequest        Path = "sync-request"
	SyncResponse       Path = "sync-response"
	RelayDeposit       Path = "relay-deposit"
	RelayRetrieval     Path = "relay-retrieval"
	BroadcastExpansion Path = "broadcast-expansion"
	LegacyKind         Path = "legacy-kind"
	LocalSubmission    Path = "local-submission"
	InternalDispatch   Path = "internal-dispatch"
	AlternativeRoute   Path = "alternative-route"
	FastPath           Path = "fast-path"
	DirectInbox        Path = "direct-inbox"
)

var (
	ErrInvalid               = errors.New("invalid delegation path request")
	ErrKindMismatch          = fmt.Errorf("%w: inconsistent outer kind", ErrInvalid)
	ErrProtectedRequired     = errors.New("protected envelope required")
	ErrProtectedKindRejected = errors.New("protected kind rejected")
	ErrRelayForbidden        = errors.New("protected relay forbidden")
	ErrBroadcastForbidden    = errors.New("protected broadcast forbidden")
	ErrWildcardForbidden     = errors.New("protected wildcard destination forbidden")
	ErrFastPathForbidden     = errors.New("protected fast path forbidden")
	ErrNotEnforced           = fmt.Errorf("%w: protection is not enforced", ErrProtectedKindRejected)
)

// Request must describe the actual operation, message kind and both agents
// reconstructed from authenticated content. Never use outer claims for them.
type Request struct {
	Path                Path
	ProtectedKind       bool
	OuterKind           string
	Operation           string
	MessageKind         string
	RepresentedAgent    string
	DestinationAgent    string
	Broadcast           bool
	WildcardDestination bool
	Selector            *delegationprotection.Selector
	SignatureVerified   bool // Informational only. A node signature cannot replace protection.
}

type Action string

const (
	Reject             Action = "reject"
	Ordinary           Action = "ordinary"
	Observe            Action = "observe"
	ProtectedAdmission Action = "protected-admission"
)

type Decision struct {
	Action                        Action
	State                         delegationprotection.State
	Enforced, AllowsProtectedOnly bool
	Reason                        string
}

func RequiresProtectedOperation(state delegationprotection.State) bool {
	return delegationprotection.IsEnforced(state)
}

func (d Decision) ClaimsEnforcement() bool {
	return d.Action == ProtectedAdmission && d.Enforced && RequiresProtectedOperation(d.State)
}

func reject(state delegationprotection.State, err error) (Decision, error) {
	return Decision{Action: Reject, State: state, Reason: err.Error()}, err
}

// protectedRoute returns nil only for routes supporting protected admission.
// ErrInvalid denotes a path unknown even for ordinary messages.
func protectedRoute(path Path) error {
	switch path {
	case SyncRequest, SyncResponse:
		return nil
	case RelayDeposit, RelayRetrieval:
		return ErrRelayForbidden
	case BroadcastExpansion:
		return ErrBroadcastForbidden
	case FastPath:
		return ErrFastPathForbidden
	case LegacyKind, LocalSubmission, InternalDispatch, AlternativeRoute, DirectInbox:
		return ErrProtectedKindRejected
	default:
		return ErrInvalid
	}
}

// Evaluate selects policy independently of the route and outer encoding.
func Evaluate(req Request) (Decision, error) {
	routeErr := protectedRoute(req.Path)
	if routeErr == ErrInvalid || req.Selector == nil {
		return reject("", ErrInvalid)
	}
	switch req.OuterKind {
	case "delegation.protected":
		if !req.ProtectedKind {
			return reject("", ErrKindMismatch)
		}
	case "msg.text", "msg.task", "msg.reply":
		if req.ProtectedKind {
			return reject("", ErrKindMismatch)
		}
	default:
		return reject("", ErrKindMismatch)
	}

	// Resolve validates the closed operation/kind pairing and both agent names.
	state, err := req.Selector.Resolve(req.Operation, req.MessageKind, req.RepresentedAgent, req.DestinationAgent)
	if err != nil {
		return reject("", fmt.Errorf("%w: %w", ErrInvalid, err))
	}
	switch state {
	case delegationprotection.Disabled, delegationprotection.Observe, delegationprotection.RequiredFresh:
	case delegationprotection.RequiredBounded:
		if req.Operation != "send.text" {
			return reject("", ErrInvalid)
		}
	default:
		return reject("", ErrInvalid)
	}
	if !req.ProtectedKind {
		switch state {
		case delegationprotection.Disabled:
			return Decision{Action: Ordinary, State: state}, nil
		case delegationprotection.Observe:
			return Decision{Action: Observe, State: state, Reason: "observation"}, nil
		default:
			return reject(state, ErrProtectedRequired)
		}
	}
	if routeErr != nil {
		return reject(state, routeErr)
	}
	if req.Broadcast {
		return reject(state, ErrBroadcastForbidden)
	}
	if req.WildcardDestination {
		return reject(state, ErrWildcardForbidden)
	}
	if !RequiresProtectedOperation(state) {
		return reject(state, ErrNotEnforced)
	}
	reason := "fresh"
	if state == delegationprotection.RequiredBounded {
		reason = "bounded"
	}
	return Decision{Action: ProtectedAdmission, State: state, Enforced: true, AllowsProtectedOnly: true, Reason: reason}, nil
}
