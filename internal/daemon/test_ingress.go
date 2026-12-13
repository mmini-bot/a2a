//go:build a2atest

package daemon

// The A4b bench needs one exact signed wrapper to arrive three times at the
// point where the daemon accepts it. The production listener authenticates the
// peer before that layer, so a live bench has no peer TLS key it can replay
// with.
//
// This file is compiled only with the a2atest build tag, so a production binary
// carries neither the route nor the handler: there is no environment variable
// an operator could set to open an ingress path that skips peer authentication.
// Build the bench binary with:
//
//	go build -tags a2atest -o a2a-bench ./cmd/a2a
//
// and point the bench at it (--binary / A2A_BIN).

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// registerTestIngress installs POST /local/v1/test/ingress. Bench builds only.
func registerTestIngress(mux *http.ServeMux, n *Node) {
	mux.HandleFunc("POST /local/v1/test/ingress", n.local(n.apiTestIngress))
}

// apiTestIngress is POST /local/v1/test/ingress: the A4b bench's replay of one
// exact signed wrapper after peer authentication. It is bound to loopback with
// the normal local bearer and is not a production operation.
func (n *Node) apiTestIngress(r *http.Request) (any, error) {
	var req struct {
		From     string          `json:"from"`
		Attempt  int             `json:"attempt"`
		SentAt   string          `json:"sent_at"`
		Envelope json.RawMessage `json:"envelope"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	if err := dec.Decode(&req); err != nil {
		return nil, apiErr(localapi.CodeBadRequest, "invalid replay body: %v", err)
	}
	if req.From == "" || len(req.Envelope) == 0 {
		return nil, apiErr(localapi.CodeBadRequest, "from and envelope are required")
	}
	if req.Attempt <= 0 {
		req.Attempt = 1
	}
	if req.SentAt == "" {
		req.SentAt = ids.Now()
	}
	w := envelope.Wrapper{Attempt: req.Attempt, SentAt: req.SentAt, Envelope: req.Envelope}
	return n.acceptInbound(req.From, w, pathPushedByPeer), nil
}
