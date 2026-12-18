package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Grants are the holder's record that an authorisation was spent. One file per
// grant, created with O_EXCL: the first redemption to create the file wins and every
// later one is told the grant is already spent. That is where single-use lives - not
// in a check-then-write, which two concurrent redemptions can both pass.
//
// A grant is never deleted. "Already redeemed" and "never existed" have to stay
// distinguishable, and a file that disappears when spent makes them the same answer.

// Redemption is what the holder records when a grant is spent.
type Redemption struct {
	GrantID    string    `json:"grant_id"`
	RequestID  string    `json:"request_id"`
	RedeemedBy string    `json:"redeemed_by"`
	Agent      string    `json:"agent,omitempty"`
	At         time.Time `json:"at"`
	// Export is the signed vault export ticket issued in the same single-use
	// commit, stored as raw JSON so this package stays independent of access.
	// It is empty for a pre-slice-2 redemption. Keeping it in the grant file
	// makes the O_EXCL write the one durable commit point: a retry of the same
	// redeem can return the original ticket without spending a second grant.
	Export json.RawMessage `json:"export,omitempty"`
}

// ErrAlreadyRedeemed is returned when the grant's file already exists.
var ErrAlreadyRedeemed = errors.New("store: grant already redeemed")

func (s *Store) grantsDir() string { return filepath.Join(s.dir, "grants") }

func (s *Store) grantPath(grantID string) (string, error) {
	// A grant id reaches this from a peer's message, so it is checked rather than
	// trusted: an id containing a separator would write outside the grants directory.
	if grantID == "" {
		return "", errors.New("store: empty grant id")
	}
	for _, r := range grantID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return "", fmt.Errorf("store: grant id has a character that cannot appear in a file name: %q", grantID)
		}
	}
	return filepath.Join(s.grantsDir(), grantID+".json"), nil
}

// RedeemGrant records that a grant was spent, and reports whether this call was the
// one that spent it.
//
// It returns ErrAlreadyRedeemed when the grant was already spent, which is an answer
// rather than a failure: the caller refusing the redemption is the correct outcome.
func (s *Store) RedeemGrant(r Redemption) error {
	if s.readOnly {
		return ErrNotDurable
	}
	path, err := s.grantPath(r.GrantID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.grantsDir(), 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return ErrAlreadyRedeemed
	}
	if err != nil {
		return err
	}
	// Write and flush before closing. A redemption that is not on disk before the
	// data is handed over is one a crash can lose, which would spend the grant twice.
	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// GrantRedeemed reports whether a grant has been spent, and by what.
func (s *Store) GrantRedeemed(grantID string) (Redemption, bool) {
	path, err := s.grantPath(grantID)
	if err != nil {
		return Redemption{}, false
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Redemption{}, false
	}
	var r Redemption
	if json.Unmarshal(body, &r) != nil {
		// A file that exists but does not parse still means the grant was spent. The
		// safe reading of an unreadable redemption record is "spent", because treating
		// it as unspent would allow a second use.
		return Redemption{GrantID: grantID}, true
	}
	return r, true
}

// IssuedGrant is the holder's copy of a grant it signed. A redemption names only the
// grant id, so without this the holder could not tell a grant it issued from one a
// peer invented.
type IssuedGrant struct {
	GrantID   string    `json:"grant_id"`
	RequestID string    `json:"request_id"`
	Holder    string    `json:"holder"`
	Requester string    `json:"requester"`
	Agent     string    `json:"agent,omitempty"`
	Dataset   string    `json:"dataset"`
	ScopeHash string    `json:"scope_hash"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

func (s *Store) issuedPath(grantID string) (string, error) {
	p, err := s.grantPath(grantID)
	if err != nil {
		return "", err
	}
	return p + ".issued", nil
}

// PutIssuedGrant records a grant this node signed. It overwrites: the same grant id
// is issued once, and a retry of the same decision must not fail on the second write.
func (s *Store) PutIssuedGrant(g IssuedGrant) error {
	if s.readOnly {
		return ErrNotDurable
	}
	path, err := s.issuedPath(g.GrantID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.grantsDir(), 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(g)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// IssuedGrantByID returns a grant this node issued, if it has one.
func (s *Store) IssuedGrantByID(grantID string) (IssuedGrant, bool) {
	path, err := s.issuedPath(grantID)
	if err != nil {
		return IssuedGrant{}, false
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return IssuedGrant{}, false
	}
	var g IssuedGrant
	if json.Unmarshal(body, &g) != nil {
		return IssuedGrant{}, false
	}
	return g, true
}
