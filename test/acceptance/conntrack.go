package acceptance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// osMonitor is an OS-level observer of TCP connections (per-OS files).
type osMonitor interface {
	Stop() (count int, longest time.Duration)
}

// ConnRecord mirrors the daemon's per-connection record.
type ConnRecord struct {
	ID        int64   `json:"id"`
	Dir       string  `json:"dir"`
	Local     string  `json:"local"`
	Remote    string  `json:"remote"`
	Opened    string  `json:"opened"`
	Closed    string  `json:"closed"`
	DurationS float64 `json:"duration_s"`
	Open      bool    `json:"open"`
	BytesIn   int64   `json:"bytes_in"`
	BytesOut  int64   `json:"bytes_out"`
}

// LocalGET reads a JSON document from the daemon's local API.
func (h *Host) LocalGET(path string, v any) error {
	addr, err1 := os.ReadFile(filepath.Join(h.Dir, "run", "api.addr"))
	tok, err2 := os.ReadFile(filepath.Join(h.Dir, "run", "api.token"))
	if err1 != nil || err2 != nil {
		return fmt.Errorf("%s: daemon run files missing", h.Name)
	}
	req, _ := http.NewRequest("GET", "http://"+strings.TrimSpace(string(addr))+path, nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: %s: HTTP %d", h.Name, path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// Conns fetches the daemon's record of every peer connection it accepted or
// dialled (GET /local/v1/conns).
func (h *Host) Conns() ([]ConnRecord, error) {
	var recs []ConnRecord
	return recs, h.LocalGET("/local/v1/conns", &recs)
}

// WireTotal sums bytes in and out over every peer connection the daemon has
// had since it started.
func (h *Host) WireTotal() (int64, int, error) {
	recs, err := h.Conns()
	var sum int64
	for _, r := range recs {
		sum += r.BytesIn + r.BytesOut
	}
	return sum, len(recs), err
}
