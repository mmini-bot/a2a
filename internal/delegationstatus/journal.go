package delegationstatus

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

const (
	journalPrefix    = "a2a/delegationstatus/journal/v1\x00"
	checkpointPrefix = "a2a/delegationstatus/checkpoint/v1\x00"
	maxLine          = 64 << 10
)

type entry struct {
	Seq     uint64          `json:"seq"`
	Prev    string          `json:"prev"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

type genesis struct {
	Config Config `json:"config"`
	Nonce  []byte `json:"nonce"`
}

type signed[T any] struct {
	Body T      `json:"body"`
	Sig  []byte `json:"sig"`
}

// The disk encoding is compact encoding/json on fixed structs. Check the
// exact encoding, including field order, duplicate keys and base64 spelling.
func sign[T any](priv ed25519.PrivateKey, prefix string, body T) ([]byte, error) {
	msg, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signed[T]{body, ed25519.Sign(priv, append([]byte(prefix), msg...))})
}

func verify[T any](pub ed25519.PublicKey, prefix string, raw []byte, dst *T) error {
	var v signed[T]
	if json.Unmarshal(raw, &v) != nil {
		return ErrCorrupt
	}
	encoded, err := json.Marshal(v)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrCorrupt
	}
	msg, err := json.Marshal(v.Body)
	if err != nil || !ed25519.Verify(pub, append([]byte(prefix), msg...), v.Sig) {
		return ErrCorrupt
	}
	*dst = v.Body
	return nil
}

func (s *Store) header() ([]byte, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return s.line("header", genesis{s.a.cfg, nonce})
}

func (s *Store) line(kind string, value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	raw, err := sign(s.priv, journalPrefix, entry{s.head.Count, s.head.Digest, kind, payload})
	if err != nil {
		return nil, err
	}
	if len(raw) >= maxLine {
		return nil, ErrTooLarge
	}
	return append(raw, '\n'), nil
}

// Count includes the header. Its random nonce separates independent stores.
func (s *Store) advance(line []byte) {
	s.head.Version = 1
	s.head.Count++
	s.head.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(line))
	s.prefix.Write(line)
	s.size += int64(len(line))
}

func (s *Store) appendEntry(kind string, value any) error {
	line, err := s.line(kind, value)
	if err != nil {
		return err
	}
	if err = s.checkJournal(); err == nil {
		_, err = s.file.WriteAt(line, s.size)
	}
	if err == nil {
		err = fsutil.SyncFile(s.file)
	}
	if err != nil {
		return fmt.Errorf("%w: append: %w", ErrStorage, err)
	}
	s.advance(line)
	return nil
}

func (s *Store) replay(cp checkpoint) error {
	r := bufio.NewReaderSize(s.file, maxLine)
	pub := s.priv.Public().(ed25519.PublicKey)
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			if s.head.Count < cp.Count {
				return ErrRollback
			}
			if len(line) > 0 {
				if err = s.file.Truncate(s.size); err != nil {
					return err
				}
			}
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			return ErrCorrupt
		}
		if err != nil {
			return err
		}
		var e entry
		if verify(pub, journalPrefix, line[:len(line)-1], &e) != nil || e.Seq != s.head.Count || e.Prev != s.head.Digest || s.apply(e) != nil {
			return ErrCorrupt
		}
		s.advance(line)
		if s.head.Count == cp.Count && s.head != cp {
			return ErrRollback
		}
	}
	// A previous process may have died before syncing a complete line.
	if err := fsutil.SyncFile(s.file); err != nil {
		return err
	}
	if s.head != cp {
		return s.writeCheckpoint(false)
	}
	_, err := fsutil.SyncDir(filepath.Dir(s.path))
	return err
}

func (s *Store) apply(e entry) error {
	if e.Seq == 0 {
		var g genesis
		if e.Kind != "header" || json.Unmarshal(e.Payload, &g) != nil || g.Config != s.a.cfg || len(g.Nonce) != 32 {
			return ErrCorrupt
		}
		payload, _ := json.Marshal(g)
		if !bytes.Equal(payload, e.Payload) {
			return ErrCorrupt
		}
		return nil
	}
	// Require precisely the change Authority would have persisted. This also
	// rejects no-ops, nulls, extra members and noncanonical credentials.
	changed := false
	s.a.beforeChange = func(kind string, value any) error {
		payload, err := json.Marshal(value)
		changed = err == nil && kind == e.Kind && bytes.Equal(payload, e.Payload)
		return nil
	}
	defer func() { s.a.beforeChange = nil }()
	var err error
	switch e.Kind {
	case "register":
		var raw []byte
		if json.Unmarshal(e.Payload, &raw) != nil {
			return ErrCorrupt
		}
		_, err = s.a.RegisterCredential(raw)
	case "set_heads":
		var h Heads
		if json.Unmarshal(e.Payload, &h) != nil {
			return ErrCorrupt
		}
		err = s.a.SetHeads(h)
	case "set_rule":
		var enabled bool
		if json.Unmarshal(e.Payload, &enabled) != nil {
			return ErrCorrupt
		}
		err = s.a.setRuleEnabled(enabled)
	case "revoke_id", "revoke_kid", "disable_agent":
		var v string
		if json.Unmarshal(e.Payload, &v) != nil {
			return ErrCorrupt
		}
		switch e.Kind {
		case "revoke_id":
			err = s.a.RevokeID(v)
		case "revoke_kid":
			err = s.a.RevokeKID(v)
		case "disable_agent":
			err = s.a.DisableAgent(v)
		}
	default:
		return ErrCorrupt
	}
	if err != nil || !changed {
		return ErrCorrupt
	}
	return nil
}
