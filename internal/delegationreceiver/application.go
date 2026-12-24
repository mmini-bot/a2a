package delegationreceiver

import (
	"bytes"
	"errors"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/delegationpayload"
)

// Application is the verified application-visible view of a prepared
// protected request. It never exposes the protected wrapper, credential or
// proof and is derived only from a prepared snapshot.
type Application struct {
	Operation        string
	MessageKind      string
	Schema           string
	ContentType      string
	Data             []byte
	InReplyTo        string
	CorrelationID    string
	RepresentedAgent string
	DestinationAgent string
	DestinationNode  string
}

// Application returns the verified application delivery view. The caller must
// not interpret the protected wrapper as message content.
func (p *Prepared) Application() (Application, error) {
	if p == nil || p.Protected == nil || p.Protected.Action == nil ||
		p.Protected.Credential == nil || p.Policy == nil || p.Rule == nil ||
		!p.Decision.ClaimsEnforcement() {
		return Application{}, ErrNotProtected
	}
	if len(p.Protected.Data) == 0 || len(p.Protected.Data) > delegationpayload.MaxDataBytes ||
		!utf8.Valid(p.Protected.Data) || bytes.IndexByte(p.Protected.Data, 0) >= 0 {
		return Application{}, errors.New("invalid application data")
	}
	a, c := p.Protected.Action, p.Protected.Credential
	var kind string
	switch a.Parameters.Schema {
	case "text":
		kind = "msg.text"
	case "task":
		kind = "msg.task"
	case "reply":
		kind = "msg.reply"
	default:
		return Application{}, errors.New("unsupported application schema")
	}
	if a.Operation != "send."+a.Parameters.Schema || a.MessageKind != kind {
		return Application{}, errors.New("action operation or message kind mismatch")
	}
	if p.Rule.Operation != a.Operation || p.Rule.MessageKind != a.MessageKind {
		return Application{}, errors.New("application does not match rule")
	}
	correlation := ""
	if a.Parameters.CorrelationID != nil {
		correlation = *a.Parameters.CorrelationID
	}
	return Application{
		Operation: a.Operation, MessageKind: a.MessageKind, Schema: a.Parameters.Schema,
		ContentType: a.Parameters.ContentType, Data: bytes.Clone(p.Protected.Data),
		InReplyTo: a.Parameters.InReplyTo, CorrelationID: correlation,
		RepresentedAgent: c.RepresentedAgent, DestinationAgent: c.DestinationAgent, DestinationNode: c.DestinationNode,
	}, nil
}
