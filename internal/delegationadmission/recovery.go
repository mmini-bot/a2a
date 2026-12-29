package delegationadmission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// RecoveryInspection is the read-only recovery view of the admission store.
// It reports the primary admission journal's checkpoint/head pair for
// compatibility plus the checkpoint, head and verified prefixes of all four
// journals (admission, rejection, outcome, fence) in Journals.
type RecoveryInspection struct {
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PartialTail      bool
	NeedsRecovery    bool
	PrefixDigests    []string
	GenesisDigest    string
	Journals         []JournalRecovery
}

// JournalRecovery is the recovery view of one admission journal.
type JournalRecovery struct {
	Name             string
	CheckpointSeq    uint64
	CheckpointDigest string
	HeadSeq          uint64
	HeadDigest       string
	Ahead            bool
	PartialTail      bool
	NeedsRecovery    bool
	PrefixDigests    []string
	GenesisDigest    string
}

type admissionJournalRecovery struct {
	seq         uint64
	cpSeq       uint64
	cpDigest    string
	headDigest  string
	prefix      []string
	ahead       bool
	partialTail bool
}

// InspectRecovery verifies all admission journals and their signed
// checkpoints read-only, allowing journals ahead of their checkpoints.
func InspectRecovery(dir, checkpointPath string, priv ed25519.PrivateKey, _ *delegationaudit.Stream) (*RecoveryInspection, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, ErrInvalid
	}
	if err := checkMode(dir, 0o700); err != nil {
		return nil, err
	}
	emptyDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(nil))
	var primary admissionJournalRecovery
	journals := make([]JournalRecovery, 0, 4)
	anyAhead := false
	anyPartial := false
	for i, j := range []struct {
		name, journal, checkpoint string
		valid                     func([]byte, uint64) bool
	}{
		{"admission", filepath.Join(dir, "admission.journal"), checkpointPath, func(line []byte, seq uint64) bool {
			r, err := decodeRecord(line)
			return err == nil && r.Seq == seq && r.validate() == nil
		}},
		{"rejection", filepath.Join(dir, rejectionFileName), checkpointPath + ".rejections", func(line []byte, seq uint64) bool {
			r, err := decodeRejection(line)
			return err == nil && r.Seq == seq
		}},
		{"outcome", filepath.Join(dir, outcomeFileName), checkpointPath + ".outcomes", func(line []byte, seq uint64) bool {
			r, err := decodeOutcome(line)
			return err == nil && r.Seq == seq
		}},
		{"fence", filepath.Join(dir, fenceFileName), checkpointPath + fenceCheckpointSuffix, func(line []byte, seq uint64) bool {
			f, err := decodeFence(line)
			return err == nil && f.Seq == seq
		}},
	} {
		r, err := inspectRecoveryJournal(j.journal, j.checkpoint, priv, emptyDigest, j.valid)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			primary = r
		}
		anyAhead = anyAhead || r.ahead
		anyPartial = anyPartial || r.partialTail
		journals = append(journals, JournalRecovery{
			Name: j.name, CheckpointSeq: r.cpSeq, CheckpointDigest: r.cpDigest,
			HeadSeq: r.seq, HeadDigest: r.headDigest,
			Ahead: r.ahead, PartialTail: r.partialTail, NeedsRecovery: r.ahead || r.partialTail,
			PrefixDigests: r.prefix, GenesisDigest: emptyDigest,
		})
	}
	out := &RecoveryInspection{
		CheckpointSeq: primary.cpSeq, CheckpointDigest: primary.cpDigest,
		HeadSeq: primary.seq, HeadDigest: primary.headDigest,
		Ahead: anyAhead, PartialTail: anyPartial,
		NeedsRecovery: anyAhead || anyPartial,
		PrefixDigests: primary.prefix, GenesisDigest: emptyDigest,
		Journals: journals,
	}
	return out, nil
}

func inspectRecoveryJournal(journalPath, checkpointPath string, priv ed25519.PrivateKey, emptyDigest string,
	valid func([]byte, uint64) bool) (admissionJournalRecovery, error) {
	var out admissionJournalRecovery
	if err := checkMode(checkpointPath, 0o600); err != nil {
		return out, errors.Join(ErrCheckpoint, err)
	}
	cpRaw, err := os.ReadFile(checkpointPath)
	if err != nil {
		return out, errors.Join(ErrCheckpoint, err)
	}
	var cp checkpoint
	if len(cpRaw) > maxCheckpointBytes || decodeCheckpoint(cpRaw, &cp) != nil ||
		cp.V != 1 || cp.KeyID != identity.Fingerprint(priv.Public().(ed25519.PublicKey)) || !digestRe.MatchString(cp.Digest) ||
		(cp.Seq == 0 && cp.Digest != emptyDigest) {
		return out, ErrCheckpoint
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != cp.Sig {
		return out, ErrCheckpoint
	}
	msg, err := jcs.Marshal(cp.unsignedCheckpoint)
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig) {
		return out, ErrCheckpoint
	}
	if err := checkMode(journalPath, 0o600); err != nil {
		return out, err
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		return out, err
	}
	h := sha256.New()
	start := 0
	for i, b := range raw {
		if b != '\n' {
			continue
		}
		if valid != nil && (out.seq+1 == 0 || !valid(raw[start:i], out.seq+1)) {
			return out, ErrCorrupt
		}
		h.Write(raw[start : i+1])
		start = i + 1
		out.seq++
		out.prefix = append(out.prefix, fmt.Sprintf("sha256:%x", h.Sum(nil)))
	}
	if start < len(raw) {
		out.partialTail = true
		if json.Valid(raw[start:]) {
			if valid != nil && (out.seq+1 == 0 || !valid(raw[start:], out.seq+1)) {
				return out, ErrCorrupt
			}
			h.Write(raw[start:])
			h.Write([]byte{'\n'})
			out.seq++
			out.prefix = append(out.prefix, fmt.Sprintf("sha256:%x", h.Sum(nil)))
		}
	}
	out.cpSeq, out.cpDigest = cp.Seq, cp.Digest
	if out.seq < cp.Seq {
		return out, ErrRollback
	}
	var cpPrefix string
	if cp.Seq == 0 {
		cpPrefix = emptyDigest
	} else {
		cpPrefix = out.prefix[cp.Seq-1]
	}
	if cpPrefix != cp.Digest {
		return out, ErrCorrupt
	}
	out.headDigest = emptyDigest
	if out.seq > 0 {
		out.headDigest = out.prefix[out.seq-1]
	}
	out.ahead = out.seq > cp.Seq
	return out, nil
}
