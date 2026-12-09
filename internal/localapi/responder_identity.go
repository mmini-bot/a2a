package localapi

import (
	"encoding/json"
	"errors"
	"net/http"
)

type ResponderIdentity struct {
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
	Node  string `json:"node"`
	Agent string `json:"agent"`
}

type ResponderStatusRow struct {
	ID, Sender, SenderNode, State, ReplyTo string
}

var ErrResponderStatusMissing = errors.New("message missing")

// Lookup must scope idempotency keys to the same sender namespace as send.
type ResponderLookup func(*http.Request, ResponderIdentity, string, string) (ResponderStatusRow, error)
type ResponderAuth func(*http.Request) (ResponderIdentity, bool)

func responderJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func ResponderWhoami(auth ResponderAuth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		identity, valid := auth(r)
		if !valid {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		responderJSON(w, http.StatusOK, identity)
	}
}

func ResponderStatus(auth ResponderAuth, lookup ResponderLookup) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		identity, valid := auth(r)
		if !valid {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if identity.Kind != "operator" && identity.Kind != "agent" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		query := r.URL.Query()
		id, idem := query.Get("msg_id"), query.Get("idem")
		if (id == "") == (idem == "") || len(query["msg_id"])+len(query["idem"]) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		row, err := lookup(r, identity, id, idem)
		if errors.Is(err, ErrResponderStatusMissing) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if identity.Kind == "agent" && (identity.Agent == "" || row.Sender != identity.Agent ||
			row.SenderNode != identity.Node) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		responderJSON(w, http.StatusOK, map[string]string{
			"msg_id": row.ID, "state": row.State, "reply_to": row.ReplyTo,
		})
	}
}
