// Package delegationauditexport implements read-only display, export and
// offline verification of the protected delegation admin and receiver audit
// streams (Stage 4.1 design section 11.3).
//
// Verification proves that an export is a valid, canonically encoded prefix of
// a node-signed audit chain and that its attestation verifies under the
// authenticated roster. An older valid export can only be detected by
// comparing its seq/link against the operator's off-node checklist heads.
package delegationauditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

const (
	ExportVersion      = 1
	ExportType         = "delegation-audit-export"
	AttestationVersion = 1
	AttestationType    = "delegation-audit-export-v1"
	StreamAdmin        = "admin"
	StreamReceiver     = "receiver"
	MaxExportBytes     = 64 << 20
)

var (
	ErrInvalidStream  = errors.New("unknown audit stream")
	ErrInvalidExport  = errors.New("invalid delegation audit export")
	ErrExportTooLarge = errors.New("export exceeds size limit")
)

// Record is one exported audit record with its canonical event bytes.
type Record struct {
	Seq   uint64          `json:"seq"`
	Prev  string          `json:"prev"`
	Event json.RawMessage `json:"event"`
	Link  string          `json:"link"`
}

// Attestation is the node-signed export attestation carrying the node,
// stream, signed checkpoint seq and link, and a canonical time.
type Attestation struct {
	V      int    `json:"v"`
	Type   string `json:"type"`
	Node   string `json:"node"`
	Stream string `json:"stream"`
	Seq    uint64 `json:"seq"`
	Link   string `json:"link"`
	// Time is the last exported event's event_time (or the Unix epoch for an
	// empty stream), not the export creation time.
	Time string `json:"time"`
	Sig  string `json:"sig"`
}

type unsignedAttestation struct {
	V      int    `json:"v"`
	Type   string `json:"type"`
	Node   string `json:"node"`
	Stream string `json:"stream"`
	Seq    uint64 `json:"seq"`
	Link   string `json:"link"`
	Time   string `json:"time"`
}

// Export is the canonical export document.
type Export struct {
	V           int         `json:"v"`
	Type        string      `json:"type"`
	Stream      string      `json:"stream"`
	Records     []Record    `json:"records"`
	Attestation Attestation `json:"attestation"`
}

// ShowResult is the read-only event listing for one stream.
type ShowResult struct {
	Stream         string            `json:"stream"`
	Node           string            `json:"node"`
	CheckpointSeq  uint64            `json:"checkpoint_seq"`
	CheckpointLink string            `json:"checkpoint_link"`
	HeadSeq        uint64            `json:"head_seq"`
	HeadLink       string            `json:"head_link"`
	Ahead          bool              `json:"ahead"`
	Records        []Record          `json:"records"`
	Events         []json.RawMessage `json:"events"`
}

// Report is the offline verification report.
type Report struct {
	OK       bool     `json:"ok"`
	Stream   string   `json:"stream,omitempty"`
	Node     string   `json:"node,omitempty"`
	Seq      uint64   `json:"seq,omitempty"`
	Link     string   `json:"link,omitempty"`
	Time     string   `json:"time,omitempty"`
	Records  int      `json:"records"`
	Problems []string `json:"problems,omitempty"`
}

// Note documents the residual limit of offline verification.
const ChecklistLimitNote = "an older valid export is detected only by comparing its seq and link against the operator's off-node checklist heads"

func validStream(stream string) bool {
	return stream == StreamAdmin || stream == StreamReceiver
}

func checkpointPaths(dataDir, stream string) (string, string, error) {
	switch stream {
	case StreamAdmin:
		return filepath.Join(dataDir, "state", "delegation-admin-audit"), filepath.Join(dataDir, "protected", "delegation-admin-audit.head"), nil
	case StreamReceiver:
		return filepath.Join(dataDir, "state", "delegation-audit"), filepath.Join(dataDir, "protected", "delegation-audit.head"), nil
	}
	return "", "", ErrInvalidStream
}

func sha256Digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func chainLinkAdmin(prev string, seq uint64, eventDigest string) string {
	return sha256Digest([]byte(fmt.Sprintf("delegation-admin-audit-v1\n%d\n%s\n%s", seq, prev, eventDigest)))
}

func chainLinkReceiver(prev string, seq uint64, eventDigest string) string {
	return sha256Digest([]byte(fmt.Sprintf("delegation-audit-v1\n%d\n%s\n%s", seq, prev, eventDigest)))
}

func eventTime(stream string, raw json.RawMessage) (string, error) {
	if stream == StreamAdmin {
		ev, err := delegationadminaudit.ParseEvent(raw)
		if err != nil {
			return "", err
		}
		return ev.EventTime, nil
	}
	ev, err := delegationaudit.Parse(raw)
	if err != nil {
		return "", err
	}
	return ev.EventTime, nil
}

func canonicalEvent(stream string, raw json.RawMessage) ([]byte, string, string, error) {
	if stream == StreamAdmin {
		ev, err := delegationadminaudit.ParseEvent(raw)
		if err != nil {
			return nil, "", "", err
		}
		canon, err := ev.Canonical()
		if err != nil {
			return nil, "", "", err
		}
		return canon, ev.EventID, ev.ReceiverNode, nil
	}
	ev, err := delegationaudit.Parse(raw)
	if err != nil {
		return nil, "", "", err
	}
	canon, err := ev.Canonical()
	if err != nil {
		return nil, "", "", err
	}
	return canon, ev.EventID, ev.ReceiverNode, nil
}

// Show reads one stream read-only (never advancing its checkpoint) and returns
// every verified journal record.
func Show(dataDir, stream string) (*ShowResult, error) {
	if !validStream(stream) {
		return nil, ErrInvalidStream
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	dir, cp, err := checkpointPaths(dataDir, stream)
	if err != nil {
		return nil, err
	}
	res := &ShowResult{Stream: stream, Node: keys.NodeID, Records: []Record{}, Events: []json.RawMessage{}}
	switch stream {
	case StreamAdmin:
		insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, keys.Sign)
		if err != nil {
			return nil, err
		}
		res.CheckpointSeq, res.CheckpointLink = insp.CheckpointSeq, insp.CheckpointDigest
		res.HeadSeq, res.HeadLink, res.Ahead = insp.HeadSeq, insp.HeadDigest, insp.Ahead
		for _, r := range insp.Records {
			canon, err := r.Event.Canonical()
			if err != nil {
				return nil, err
			}
			res.Records = append(res.Records, Record{Seq: r.Seq, Prev: r.Prev, Event: canon, Link: r.Link})
			res.Events = append(res.Events, canon)
		}
	case StreamReceiver:
		insp, err := delegationaudit.InspectRecovery(dir, cp, keys.Sign)
		if err != nil {
			return nil, err
		}
		res.CheckpointSeq, res.CheckpointLink = insp.CheckpointSeq, insp.CheckpointDigest
		res.HeadSeq, res.HeadLink, res.Ahead = insp.HeadSeq, insp.HeadDigest, insp.Ahead
		for _, r := range insp.Records {
			canon, err := r.Event.Canonical()
			if err != nil {
				return nil, err
			}
			res.Records = append(res.Records, Record{Seq: r.Seq, Prev: r.Prev, Event: canon, Link: r.Link})
			res.Events = append(res.Events, canon)
		}
	}
	return res, nil
}

// Build produces the canonical export document for records through the signed
// checkpoint of stream. It is deterministic for a given store state and node
// key. The attestation time is the last exported event time (or the Unix epoch
// for an empty stream); it is not the export creation time. Build fails with
// ErrExportTooLarge instead of returning an artifact larger than
// MaxExportBytes, which Verify would reject.
func Build(dataDir, stream string) ([]byte, error) {
	return buildExport(dataDir, stream, MaxExportBytes)
}

func buildExport(dataDir, stream string, maxBytes int) ([]byte, error) {
	if !validStream(stream) {
		return nil, ErrInvalidStream
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, err
	}
	dir, cp, err := checkpointPaths(dataDir, stream)
	if err != nil {
		return nil, err
	}
	var records []Record
	var cpSeq uint64
	var cpLink string
	var lastTime string
	switch stream {
	case StreamAdmin:
		insp, err := delegationadminaudit.InspectAllowAhead(dir, cp, keys.Sign)
		if err != nil {
			return nil, err
		}
		cpSeq, cpLink = insp.CheckpointSeq, insp.CheckpointDigest
		if uint64(len(insp.Records)) < cpSeq {
			return nil, fmt.Errorf("%w: checkpoint prefix shorter than checkpoint seq", ErrInvalidExport)
		}
		for _, r := range insp.Records[:cpSeq] {
			canon, err := r.Event.Canonical()
			if err != nil {
				return nil, err
			}
			records = append(records, Record{Seq: r.Seq, Prev: r.Prev, Event: canon, Link: r.Link})
			lastTime = r.Event.EventTime
		}
	case StreamReceiver:
		insp, err := delegationaudit.InspectRecovery(dir, cp, keys.Sign)
		if err != nil {
			return nil, err
		}
		cpSeq, cpLink = insp.CheckpointSeq, insp.CheckpointDigest
		if uint64(len(insp.Records)) < cpSeq {
			return nil, fmt.Errorf("%w: checkpoint prefix shorter than checkpoint seq", ErrInvalidExport)
		}
		for _, r := range insp.Records[:cpSeq] {
			canon, err := r.Event.Canonical()
			if err != nil {
				return nil, err
			}
			records = append(records, Record{Seq: r.Seq, Prev: r.Prev, Event: canon, Link: r.Link})
			lastTime = r.Event.EventTime
		}
	}
	if records == nil {
		records = []Record{}
	}
	if lastTime == "" {
		lastTime = ids.Format(time.Unix(0, 0).UTC())
	}
	if t, err := ids.Parse(lastTime); err != nil || ids.Format(t) != lastTime {
		return nil, fmt.Errorf("%w: noncanonical attestation time", ErrInvalidExport)
	}
	unsigned := unsignedAttestation{
		V: AttestationVersion, Type: AttestationType, Node: keys.NodeID,
		Stream: stream, Seq: cpSeq, Link: cpLink, Time: lastTime,
	}
	msg, err := jcs.Marshal(unsigned)
	if err != nil {
		return nil, err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(keys.Sign, msg))
	doc := Export{
		V: ExportVersion, Type: ExportType, Stream: stream, Records: records,
		Attestation: Attestation{
			V: unsigned.V, Type: unsigned.Type, Node: unsigned.Node,
			Stream: unsigned.Stream, Seq: unsigned.Seq, Link: unsigned.Link,
			Time: unsigned.Time, Sig: sig,
		},
	}
	return encodeExportBounded(doc, maxBytes)
}

func encodeExportBounded(doc Export, maxBytes int) ([]byte, error) {
	raw, err := jcs.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%w: %w: %d bytes exceeds limit of %d bytes", ErrInvalidExport, ErrExportTooLarge, len(raw), maxBytes)
	}
	return raw, nil
}

func canonicalUnsignedAttestation(a Attestation) ([]byte, error) {
	return jcs.Marshal(unsignedAttestation{
		V: a.V, Type: a.Type, Node: a.Node, Stream: a.Stream, Seq: a.Seq, Link: a.Link, Time: a.Time,
	})
}

// Verify strictly parses and verifies a canonical export document against the
// authenticated roster. It requires no data directory. It returns a report
// even when verification fails, together with an error naming the failure.
func Verify(raw []byte, r *roster.Roster) (Report, error) {
	rep := Report{}
	fail := func(format string, args ...any) (Report, error) {
		msg := fmt.Sprintf(format, args...)
		rep.OK = false
		rep.Problems = append(rep.Problems, msg)
		return rep, fmt.Errorf("%w: %s", ErrInvalidExport, msg)
	}
	if len(raw) > MaxExportBytes {
		rep.Problems = append(rep.Problems, ErrExportTooLarge.Error())
		return rep, fmt.Errorf("%w: %w", ErrInvalidExport, ErrExportTooLarge)
	}
	if r == nil {
		return fail("roster is required")
	}
	decoded, err := jcs.Decode(raw)
	if err != nil {
		return fail("malformed JSON: %v", err)
	}
	canonical, err := jcs.Encode(decoded)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail("export is not canonically encoded")
	}
	var doc Export
	if err := jcs.Unmarshal(raw, &doc); err != nil {
		return fail("invalid export document: %v", err)
	}
	// The generic canonical check above accepts an omitted or null member
	// because canonical JSON omits nothing; re-encoding the typed document
	// requires every field to be present and non-null with its exact type.
	typedCanonical, err := jcs.Marshal(&doc)
	if err != nil || !bytes.Equal(raw, typedCanonical) {
		return fail("export is not an exact canonical typed document")
	}
	if doc.V != ExportVersion || doc.Type != ExportType {
		return fail("invalid export header")
	}
	if !validStream(doc.Stream) {
		return fail("unknown stream %q", doc.Stream)
	}
	if doc.Records == nil {
		return fail("records must be an array")
	}
	a := doc.Attestation
	rep.Stream, rep.Node, rep.Seq, rep.Link, rep.Time = doc.Stream, a.Node, a.Seq, a.Link, a.Time
	rep.Records = len(doc.Records)
	if a.V != AttestationVersion || a.Type != AttestationType || a.Stream != doc.Stream || !identity.ValidNodeID(a.Node) {
		return fail("invalid attestation header")
	}
	if t, err := ids.Parse(a.Time); err != nil || t.IsZero() || ids.Format(t) != a.Time {
		return fail("invalid attestation time")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(a.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != a.Sig {
		return fail("invalid attestation signature encoding")
	}
	node, ok := r.Lookup(a.Node)
	if !ok {
		return fail("attestation node %q is not in the roster", a.Node)
	}
	pub, err := identity.ParseSignKey(node.SignKey)
	if err != nil {
		return fail("roster node key is unusable")
	}
	msg, err := canonicalUnsignedAttestation(a)
	if err != nil || !ed25519.Verify(pub, msg, sig) {
		return fail("attestation signature does not verify under roster node %s", a.Node)
	}
	prev := delegationadminaudit.GenesisLink
	if doc.Stream == StreamReceiver {
		prev = delegationaudit.GenesisLink
	}
	seen := map[string]bool{}
	var headSeq uint64
	for i := range doc.Records {
		rec := doc.Records[i]
		if rec.Seq != uint64(i+1) {
			return fail("record %d has seq %d", i+1, rec.Seq)
		}
		if rec.Prev != prev {
			return fail("record %d prev does not match the preceding link", rec.Seq)
		}
		canon, id, receiverNode, err := canonicalEvent(doc.Stream, rec.Event)
		if err != nil {
			return fail("record %d has an invalid event: %v", rec.Seq, err)
		}
		if !bytes.Equal(canon, rec.Event) {
			return fail("record %d event is not canonically encoded", rec.Seq)
		}
		if receiverNode != a.Node {
			return fail("record %d event receiver_node %q does not match attesting node %q", rec.Seq, receiverNode, a.Node)
		}
		if seen[id] {
			return fail("duplicate event id %s", id)
		}
		seen[id] = true
		digest := sha256Digest(rec.Event)
		var wantLink string
		if doc.Stream == StreamAdmin {
			wantLink = chainLinkAdmin(rec.Prev, rec.Seq, digest)
		} else {
			wantLink = chainLinkReceiver(rec.Prev, rec.Seq, digest)
		}
		if rec.Link != wantLink {
			return fail("record %d link does not match its hash chain", rec.Seq)
		}
		prev = rec.Link
		headSeq = rec.Seq
	}
	if a.Seq != headSeq || a.Link != prev {
		return fail("attestation seq/link does not match the exported chain head")
	}
	rep.OK = true
	rep.Problems = nil
	return rep, nil
}

// VerifyFile is a convenience wrapper around Verify for CLI use.
func VerifyFile(raw []byte, r *roster.Roster) (Report, error) {
	return Verify(raw, r)
}
