// Command a2a-vaultpickup serves the slice-2 export pickup endpoint on the
// secrets host. It is deliberately a separate process from the A2A daemon:
// A2A only carries the signed ticket, while this process is the only component
// that can turn an export ticket into bytes (ARCH-392, option A).
//
// It runs on the secrets host (mmega), loads roster public keys from the signed
// roster snapshot, verifies the holder ticket and requester challenge in the
// shared vaultpickup contract, durably consumes export_id, and only then asks the
// local L3 helper for the one whitelisted credential dataset.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/secretfile"
	"github.com/mmini-bot/a2a/internal/vaultpickup"
)

type rosterFile struct {
	Nodes []rosterNode `json:"nodes"`
}

type rosterNode struct {
	ID      string `json:"id"`
	SignKey string `json:"sign_key"`
}

type issuedGrant struct {
	GrantID   string    `json:"grant_id"`
	RequestID string    `json:"request_id"`
	Holder    string    `json:"holder"`
	Requester string    `json:"requester"`
	Dataset   string    `json:"dataset"`
	ScopeHash string    `json:"scope_hash"`
	NotAfter  time.Time `json:"not_after"`
}

func loadKeys(path string) (map[string]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rf rosterFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{}
	for _, n := range rf.Nodes {
		k := strings.TrimPrefix(n.SignKey, "ed25519:")
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("roster node %q has an invalid sign_key", n.ID)
		}
		keys[n.ID] = ed25519.PublicKey(b)
	}
	return keys, nil
}

func main() {
	listen := flag.String("listen", "172.200.50.7:8945", "TLS listen address")
	cert := flag.String("cert", "", "TLS certificate PEM file")
	key := flag.String("key", "", "TLS private key PEM file")
	aud := flag.String("aud", "mmega-l3-vault", "vault audience id")
	consumeDir := flag.String("consume-dir", "", "durable export_id consume directory")
	rosterPath := flag.String("roster", "/Users/mmega/a2a-node/roster/current.json", "signed roster snapshot")
	grantsDir := flag.String("grants-dir", "/Users/mmega/a2a-node/state/grants", "holder A2A grants directory")
	auditPath := flag.String("audit", "/Users/mmega/.hermes/logs/l3-vault-pickup-audit.jsonl", "append-only audit log")
	l3helper := flag.String("l3-helper", "/Users/mmega/.hermes/scripts/l3-io.py", "L3 root helper path")
	dataset := flag.String("dataset", "nuc10-zs-login", "single whitelisted credential dataset")
	service := flag.String("service", "nuc10-zs-login", "L3 accounts service for the dataset")
	flag.Parse()
	if *cert == "" || *key == "" || *consumeDir == "" {
		log.Fatal("-cert, -key and -consume-dir are required")
	}
	keys, err := loadKeys(*rosterPath)
	if err != nil {
		log.Fatalf("roster: %v", err)
	}
	if _, statErr := os.Stat(*auditPath); os.IsNotExist(statErr) {
		if _, err := secretfile.CreateExclusive(*auditPath, nil, 0o600, secretfile.Key); err != nil && !os.IsExist(err) {
			log.Fatalf("audit: %v", err)
		}
	}
	if err := os.Chmod(*auditPath, 0o600); err != nil {
		log.Fatalf("audit chmod: %v", err)
	}
	auditFile, err := os.OpenFile(*auditPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer auditFile.Close()
	audit := func(ev map[string]any) {
		b, _ := json.Marshal(ev)
		_, _ = auditFile.Write(append(b, '\n'))
	}
	authority := vaultpickup.Authority{
		HolderKey: func(holder string) (ed25519.PublicKey, bool) {
			b, ok := keys[holder]
			return b, ok
		},
		RequesterKey: func(node string) (ed25519.PublicKey, bool) {
			b, ok := keys[node]
			return b, ok
		},
		GrantCheck: func(t access.ExportTicket, now time.Time) string {
			// Read the holder's own issued-grant record from the local A2A state
			// directory. Missing or unreadable means fail closed; the vault never
			// trusts the ticket's expiry alone.
			raw, err := os.ReadFile(filepath.Join(*grantsDir, t.GrantID+".json.issued"))
			if err != nil {
				return "grant_unknown"
			}
			var g issuedGrant
			if json.Unmarshal(raw, &g) != nil {
				return "grant_unreadable"
			}
			if g.GrantID != t.GrantID || g.RequestID != t.RequestID || g.Holder != t.Holder ||
				g.Requester != t.Requester.Node || g.Dataset != t.Dataset || g.ScopeHash != t.ScopeHash {
				return "grant_mismatch"
			}
			if !g.NotAfter.IsZero() && now.After(g.NotAfter) {
				return "grant_expired"
			}
			return ""
		},
		ReadDataset: func(name string) ([]byte, bool) {
			if name != *dataset {
				return nil, false
			}
			// The password is read into this process only, never logged, and sent
			// straight to the authenticated requester over TLS.
			// Use the same localhost SSH path as the existing L3 vault web service:
			// a LaunchAgent process opening the removable L3 sqlite file directly
			// hits TCC (denied or an invisible approval wait), while the vault's
			// established ssh localhost -> sudo helper path has access.
			remote := "/usr/bin/sudo -n /usr/bin/python3 " + *l3helper + " get_account " + *service
			cmd := exec.Command("/usr/bin/ssh", "-o", "BatchMode=yes", "localhost", remote)
			out, err := cmd.Output()
			if err != nil {
				// Never log helper stdout/stderr verbatim: it can contain secret values.
				log.Printf("l3 helper failed: %T", err)
				return nil, false
			}
			if len(out) == 0 {
				log.Printf("l3 helper returned empty output")
				return nil, false
			}
			if strings.HasPrefix(strings.TrimSpace(string(out)), "{") {
				log.Printf("l3 helper returned error json")
				return nil, false
			}
			return out, true
		},
	}
	srv, err := vaultpickup.NewServer(vaultpickup.Options{
		Aud: *aud, ConsumeDir: *consumeDir, Authority: authority, Audit: audit,
	})
	if err != nil {
		log.Fatal(err)
	}
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("vault pickup listening on https://%s (aud=%s dataset=%s)", *listen, *aud, *dataset)
	log.Fatal(httpSrv.ListenAndServeTLS(*cert, *key))
}
