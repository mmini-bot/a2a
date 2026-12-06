package localapi

import (
	"encoding/json"
	"net/http"
)

type ResponderIdentity struct {
	Scope string `json:"scope"`
	Kind  string `json:"kind"`
	Node  string `json:"node"`
	Agent string `json:"agent"`
}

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
