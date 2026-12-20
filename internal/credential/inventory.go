package credential

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Stable InventoryProblem kinds.
const (
	ProblemReadDirectory         = "read_directory"
	ProblemReadDocument          = "read_document"
	ProblemParseDocument         = "parse_document"
	ProblemUnknownVersion        = "unknown_version"
	ProblemIDMismatch            = "id_mismatch"
	ProblemBadSignature          = "bad_signature"
	ProblemRevocationUnavailable = "revocation_unavailable"
	ProblemOrphanMarker          = "orphan_marker"
	ProblemMarkerCaseMismatch    = "marker_case_mismatch"
	ProblemKeyUnavailable        = "key_unavailable"
)

// Inventory states describe independent checks. A valid signature or window
// says nothing about whether the credential may be used.
const (
	RevocationRevoked     = "revoked"
	RevocationNotRevoked  = "not_revoked"
	RevocationUnavailable = "unavailable"

	WindowValid       = "valid"
	WindowNotYetValid = "not_yet_valid"
	WindowExpired     = "expired"

	SignatureValid      = "valid"
	SignatureInvalid    = "invalid"
	SignatureNotChecked = "not_checked"
)

// InventoryEntry describes a decoded document without exposing its signature.
type InventoryEntry struct {
	V            int      `json:"v"`
	ID           string   `json:"id"`
	Issuer       string   `json:"issuer"`
	SubjectNode  string   `json:"subject_node"`
	SubjectAgent string   `json:"subject_agent"`
	Scope        []string `json:"scope"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
	Revocation   string   `json:"revocation"`
	Window       string   `json:"window"`
	Signature    string   `json:"signature"`
}

// InventoryProblem identifies an affected file or, for a scan-wide problem,
// the credential directory.
type InventoryProblem struct {
	Kind   string `json:"kind"`
	File   string `json:"file"`
	Detail string `json:"detail"`
}

// InventoryCounts counts decoded documents. Revocation and window counts
// can overlap.
type InventoryCounts struct {
	V1          int `json:"v1"`
	V2          int `json:"v2"`
	Revoked     int `json:"revoked"`
	Expired     int `json:"expired"`
	NotYetValid int `json:"not_yet_valid"`
	Problems    int `json:"problems"`
}

// InventoryReport is an administrative inventory, never an admission decision.
type InventoryReport struct {
	Counts    InventoryCounts    `json:"counts"`
	Documents []InventoryEntry   `json:"documents"`
	Problems  []InventoryProblem `json:"problems"`
}

func (r *InventoryReport) problem(kind, file, detail string) {
	const maxDetail = 200
	detail = strings.ToValidUTF8(detail, "\uFFFD")
	if len(detail) > maxDetail {
		end := maxDetail - len("...")
		for !utf8.RuneStart(detail[end]) {
			end--
		}
		detail = detail[:end] + "..."
	}
	r.Problems = append(r.Problems, InventoryProblem{Kind: kind, File: file, Detail: detail})
	r.Counts.Problems++
}

// VerifyInventoryDir scans an existing credential directory without creating it.
func VerifyInventoryDir(dir string, pub ed25519.PublicKey, now time.Time) InventoryReport {
	return (&Store{dir: dir}).VerifyInventory(pub, now)
}

// VerifyInventory inspects the store without modifying it. Documents are in
// ID order. A missing or malformed public key produces one problem and leaves
// v1 signatures unchecked. There is no registered v2 issuer key yet.
func (s *Store) VerifyInventory(pub ed25519.PublicKey, now time.Time) InventoryReport {
	r := InventoryReport{Documents: []InventoryEntry{}, Problems: []InventoryProblem{}}
	if len(pub) != ed25519.PublicKeySize {
		r.problem(ProblemKeyUnavailable, s.dir, "issuer public key unavailable for version 1 signature checks")
	}
	// Keep document opens relative to the directory we listed even if it moves.
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		r.problem(ProblemReadDirectory, s.dir, err.Error())
		return r
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	r.scanDirectory(root, entries, err, pub, now)
	return r
}

func (r *InventoryReport) scanDirectory(root *os.Root, entries []os.DirEntry, listErr error, pub ed25519.PublicKey, now time.Time) {
	if listErr != nil {
		r.problem(ProblemReadDirectory, root.Name(), listErr.Error())
	}
	// A differently cased marker can sort before its document. Even a
	// damaged document occupies its path, so index names before decoding.
	expected := make(map[string]bool)
	expectedLower := make(map[string]bool)
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			marker := e.Name() + ".revoked"
			expected[marker] = true
			expectedLower[strings.ToLower(marker)] = true
		}
	}
	revoked := make(map[string]bool)
	mismatched := make(map[string]bool)
	for _, e := range entries {
		name := e.Name()
		lower := strings.ToLower(name)
		if listErr == nil && !expected[name] && expectedLower[lower] {
			mismatched[lower] = true
			r.problem(ProblemMarkerCaseMismatch, name, "marker case differs from credential filename")
			continue
		}
		if strings.HasSuffix(name, ".json.revoked") {
			revoked[strings.TrimSuffix(name, ".json.revoked")] = true
			if listErr == nil && !expected[name] {
				r.problem(ProblemOrphanMarker, name, "no corresponding credential file")
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if !e.Type().IsRegular() {
			r.problem(ProblemReadDocument, name, "expected a regular credential file")
			continue
		}
		raw, err := readInventoryDocument(root, name)
		if err != nil {
			r.problem(ProblemReadDocument, name, err.Error())
			continue
		}
		r.inspectDocument(name, raw, pub, now)
	}
	// A partial listing cannot establish revocation state, even for rows
	// whose documents could be read.
	for i := range r.Documents {
		row := &r.Documents[i]
		switch {
		case listErr != nil:
			row.Revocation = RevocationUnavailable
		case revoked[row.ID]:
			row.Revocation = RevocationRevoked
			r.Counts.Revoked++
		case mismatched[strings.ToLower(row.ID)+".json.revoked"]:
			row.Revocation = RevocationUnavailable
		default:
			row.Revocation = RevocationNotRevoked
		}
	}
	sort.SliceStable(r.Documents, func(i, j int) bool { return r.Documents[i].ID < r.Documents[j].ID })
}

const maxInventoryDocument = 1 << 20

func readInventoryDocument(root *os.Root, name string) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|openNonBlock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Root permits links within the directory. Before reading, require
	// the name itself to refer to the regular file we opened.
	entry, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !entry.Mode().IsRegular() || !os.SameFile(info, entry) {
		return nil, errors.New("expected a regular credential file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxInventoryDocument+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxInventoryDocument {
		return nil, fmt.Errorf("credential file exceeds %d bytes", maxInventoryDocument)
	}
	return raw, nil
}

func (r *InventoryReport) inspectDocument(name string, raw []byte, pub ed25519.PublicKey, now time.Time) {
	// Check JSON structure independently of signature verification. Decode
	// tolerates extra v1 members, unlike schema-aware jcs.Unmarshal.
	if _, err := jcs.Decode(raw); err != nil {
		r.problem(ProblemParseDocument, name, err.Error())
		return
	}
	c, err := parseSummary(raw)
	if err != nil {
		kind := ProblemParseDocument
		if errors.Is(err, errUnknownVersion) {
			kind = ProblemUnknownVersion
		}
		detail := err.Error()
		// The v2 schema check visits a map and can name any unknown field.
		if strings.Contains(detail, "jcs: unknown field ") {
			detail = "unknown field in version 2 credential"
		}
		r.problem(kind, name, detail)
		return
	}
	if name != c.ID+".json" {
		r.problem(ProblemIDMismatch, name, fmt.Sprintf("document has id %q", c.ID))
	}
	nb, startErr := ids.Parse(c.NotBefore)
	na, endErr := ids.Parse(c.NotAfter)
	if startErr != nil || endErr != nil || !na.After(nb) {
		r.problem(ProblemParseDocument, name, "invalid validity window")
		return
	}
	row := InventoryEntry{
		V: c.V, ID: c.ID, Issuer: c.Issuer, SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
		Scope: c.Scope, NotBefore: c.NotBefore, NotAfter: c.NotAfter, Signature: SignatureNotChecked,
	}
	switch {
	case now.Before(nb):
		row.Window = WindowNotYetValid
		r.Counts.NotYetValid++
	case !now.Before(na):
		row.Window = WindowExpired
		r.Counts.Expired++
	default:
		row.Window = WindowValid
	}
	if c.V == 1 {
		r.Counts.V1++
		if len(pub) == ed25519.PublicKeySize {
			if _, err := Verify(raw, pub); err != nil {
				row.Signature = SignatureInvalid
				r.problem(ProblemBadSignature, name, err.Error())
			} else {
				row.Signature = SignatureValid
			}
		}
	} else {
		r.Counts.V2++
	}
	r.Documents = append(r.Documents, row)
}
