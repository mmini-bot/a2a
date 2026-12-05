// Package secretfile writes and checks the files a node must keep from other
// local users: the local API bearer tokens, the node's private keys, the
// per-agent signing keys, the retained encryption keys and the offline
// recovery key an operator generates.
//
// "This file is protected" is a question with a real answer on each platform,
// and never a claim:
//
//   - Unix: the file's mode, and a refusal when group or other can write it.
//     That check is correct there and is unchanged.
//   - Windows: os.Stat reports 0666 for an ordinary file and Chmod does not map
//     to an ACL, so a mode check can only ever say "writable by everyone".
//     The answer there is the file's DACL: the owner, SYSTEM and
//     Administrators may hold write access and nobody else.
//
// When the platform cannot answer - an access control list that cannot be
// applied, or one that cannot be read - that is said in exactly those words and
// the caller refuses. There is no fallback to the mode check (which on Windows
// would pass a lie) and no fallback to "assume protected".
package secretfile

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// The kinds of secret file a node holds. The kind only picks the sentence a
// refusal prints, so an operator knows which file and which consequence: a
// token file that cannot be protected is a refused start, a key file that
// cannot be protected is a key that was not written.
const (
	Token = "token" // a local API bearer token
	Key   = "key"   // a private key, including the offline recovery key
)

// windowsPlatform is the platform name whose answer is an access control list.
// It is a constant because the sentence a refusal prints names it, and because
// a test stands in for it by naming it.
const windowsPlatform = "windows"

// ErrNoAnswer is a platform's answer to both questions - how a file is
// protected, and whether it is - when the platform has an access control list
// and the call that reads or sets it failed. Check and Protect turn it into an
// Unavailable, so a caller can tell "this file is not protected" (an answer)
// from "this platform would not tell me" (a refusal).
var ErrNoAnswer = errors.New("the platform could not read the file's access control list")

// Platform is one operating system's pair of answers: how a file written by
// this package is protected, and how a reader decides whether a file is
// protected. It is a value so a test can stand in for another platform; the
// production values come from platform_unix.go and platform_windows.go.
type Platform struct {
	// Name is the platform's name in a refusal's sentence: "windows" for the
	// one whose answer is an ACL.
	Name string
	// Apply sets the file's protection after it is written. It returns
	// ErrNoAnswer (wrapped) when the platform has an ACL and could not set it.
	Apply func(path string, perm os.FileMode) error
	// Check reports, in the platform's own terms, what protects the file, or
	// an error saying it is not protected. As with Apply, ErrNoAnswer means
	// "the platform has an ACL and could not read it".
	Check func(path string) (string, error)
}

var (
	mu      sync.RWMutex
	current = nativePlatform()
)

// platformNow returns the platform through the seam, so a write and the check
// that follows it can never disagree about which platform they are on.
func platformNow() Platform {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// InjectPlatform replaces the platform for the duration of a test and returns
// the function that puts the real one back. It is how a host of one operating
// system exercises the other's answer: an ACL that is applied and read back,
// one that cannot be applied, and one that cannot be read. Nothing in
// production calls it.
func InjectPlatform(p Platform) (restore func()) {
	mu.Lock()
	prev := current
	current = p
	mu.Unlock()
	return func() {
		mu.Lock()
		current = prev
		mu.Unlock()
	}
}

// Unavailable is a secret file whose protection the platform has an access
// control list for and could not apply or read. It is never returned on a
// platform without one - there the file's mode is the whole answer, and a mode
// that cannot be set is a plain error.
type Unavailable struct {
	Path     string // the file
	Kind     string // Token or Key
	Op       string // "applied" or "read"
	Platform string // the platform's name in the sentence
	Err      error
}

func (e *Unavailable) Error() string {
	noun := "key"
	consequence := "so it was not written"
	if e.Kind == Token {
		noun = "token"
		consequence = "so this node will not start"
	}
	if e.Platform == windowsPlatform {
		return fmt.Sprintf("the %s file's access control list could not be %s (Windows), %s: %v",
			noun, e.Op, consequence, e.Err)
	}
	return fmt.Sprintf("the %s file's protection could not be %s on %s, %s: %v",
		noun, e.Op, e.Platform, consequence, e.Err)
}

// Unwrap keeps the platform's own error reachable.
func (e *Unavailable) Unwrap() error { return e.Err }

// Write writes data to path and applies the platform's protection to the
// result. A file this call created is removed again when its protection cannot
// be applied: a secret is not left on disk under a protection nobody could set.
func Write(path string, data []byte, perm os.FileMode, kind string) (fsutil.Durability, error) {
	return writeThenProtect(path, perm, kind, func() (fsutil.Durability, error) {
		return fsutil.WriteFileAtomic(path, data, perm)
	})
}

// CreateExclusive writes data to a path that must not exist yet and applies
// the platform's protection to the result, with Write's rule for a file whose
// protection cannot be applied.
func CreateExclusive(path string, data []byte, perm os.FileMode, kind string) (fsutil.Durability, error) {
	return writeThenProtect(path, perm, kind, func() (fsutil.Durability, error) {
		return fsutil.CreateFileExclusive(path, data, perm)
	})
}

func writeThenProtect(path string, perm os.FileMode, kind string, write func() (fsutil.Durability, error)) (fsutil.Durability, error) {
	_, statErr := os.Stat(path)
	existed := statErr == nil
	d, err := write()
	if err != nil {
		return d, err
	}
	if err := protect(path, perm, kind); err != nil {
		if !existed {
			_ = os.Remove(path)
		}
		return d, err
	}
	return d, nil
}

// protect applies the platform's protection and then reads it back. The
// read-back is what makes the protection a fact instead of a claim: a platform
// that accepted the call but did not change the file is caught here, not by an
// attacker later.
func protect(path string, perm os.FileMode, kind string) error {
	p := platformNow()
	if err := p.Apply(path, perm); err != nil {
		return &Unavailable{Path: path, Kind: kind, Op: "applied", Platform: p.Name, Err: err}
	}
	_, err := p.Check(path)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrNoAnswer) {
		return &Unavailable{Path: path, Kind: kind, Op: "read", Platform: p.Name, Err: err}
	}
	// The platform answered: the file is not protected. That is an answer,
	// not an unavailable one, and it is returned with the platform's own
	// words (which name the file).
	return err
}

// Check reports the platform's own evidence that path is protected, or an
// error saying it is not. A file that is not there is reported as such
// (errors.Is(err, fs.ErrNotExist)), so a reader can skip it rather than call
// it unprotected.
func Check(path string, kind string) (string, error) {
	if _, err := os.Stat(path); err != nil {
		return "", err
	}
	p := platformNow()
	evidence, err := p.Check(path)
	if err == nil {
		return evidence, nil
	}
	if errors.Is(err, ErrNoAnswer) {
		return "", &Unavailable{Path: path, Kind: kind, Op: "read", Platform: p.Name, Err: err}
	}
	return "", err
}
