package secretfile

// The call-site rule. A file a package writes with a private mode (0600 or
// 0640) is treated as a secret file, and has to be written through this
// package, so the platform is asked the only question that has a real answer
// there: the mode on Unix, the access control list on Windows.
//
// The rule is a source scan, not a convention: a new secret file that skips the
// helper fails the moment it lands, and the allowances below are the writes that
// are private-mode for a reason that is not secrecy - each one says which.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// allowance is one path (a file, or a package directory when it ends in "/")
// that writes a private-mode file for a reason written down here. A path not
// listed must use secretfile.Write or secretfile.CreateExclusive.
type allowance struct {
	path   string
	reason string
}

var privateModeWriters = []allowance{
	{"internal/auth/auth.go", "the replay floor and accepted-nonce records hold numbers and spent nonces, not a credential"},
	{"internal/blob/", "received payload bytes and their part metadata: message content, never a credential"},
	{"internal/config/", "the data-directory marker and the config lock: neither authenticates anything"},
	{"internal/credential/", "signed authorization documents and revocation markers: no private key and no bearer"},
	{"internal/hub/", "sealed envelopes in the optional hub: ciphertext, not a key or a bearer"},
	{"internal/daemon/", "the log files, the start record and partial-blob staging: a log is not a credential"},
	{"internal/delegation/", "signed documents, the journal and its head: document text, no private material"},
	{"internal/delegationpolicy/", "signed delegation policy documents and the fork marker: no private key and no bearer"},
	{"internal/delegationissuance/", "issuance challenge records, consumption markers and issuance history: document metadata, no private key and no bearer"},
	{"internal/delegationadmission/", "receiver admission records: identifiers, digests and the signed receipt, no private key and no bearer"},
	{"internal/delegationaudit/", "protected admission audit journal, lock and signed checkpoints: digests and public metadata, no private key and no bearer"},
	{"internal/publicgateway/replay.go", "replay anchor, ledger and lock hold only spent nonce digests, expiry times, policy metadata and format metadata"},
	{"internal/publicgateway/audit_stream.go", "the durable gateway audit stream and rotated archives hold redacted decision records and integrity metadata, no credentials or payloads"},
	{"internal/recoverystate/", "signed legacy recovery checkpoints and storage identity marker: digests and public metadata, no private key and no bearer"},
	{"internal/enckeys/enckeys.go", "the record beside a retained key holds its id and retirement time, not the key itself"},
	{"internal/identity/agentkeys.go", "the record beside an agent key holds the public key, not the private one"},
	{"internal/roster/roster.go", "the audit log: what happened, not what it happened with"},
	{"internal/selftest/", "throwaway keys inside the ceremony's own work directory, removed when the ceremony ends"},
	{"internal/store/", "the journals and state records: signed documents, no credential and no private key"},
}

func (a allowance) covers(rel string) bool {
	if strings.HasSuffix(a.path, "/") {
		return strings.HasPrefix(rel, a.path)
	}
	return rel == a.path
}

// writeCalls are the functions that put bytes on disk. The scan looks at the
// mode line and up to three lines above it, because a call may wrap.
var writeCalls = []string{
	"fsutil.WriteFileAtomic(",
	"fsutil.CreateFileExclusive(",
	"fsutil.WriteJSONAtomic(",
	"createFileExclusiveAt(",
	"writeFileAtomicAt(",
	"os.WriteFile(",
	"os.OpenFile(",
}

// scanSecretWrites lists every private-mode write in root that does not go
// through this package, and the private-mode writers it saw.
func scanSecretWrites(root string) (problems []string, seen map[string]bool, err error) {
	// Absolute, because a relative root's own base name is ".." and the
	// dot-directory rule below would skip the whole tree.
	root, aerr := filepath.Abs(root)
	if aerr != nil {
		return nil, nil, aerr
	}
	seen = map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case "vendor", ".gocache", "node_modules", "testdata", "secretfile", "fsutil":
				return fs.SkipDir
			case "test":
				// The acceptance harness writes its own fixtures (keys, logs,
				// unsigned rosters) in a scratch directory; it ships nothing.
				return fs.SkipDir
			}
			if strings.HasPrefix(name, ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if !strings.Contains(line, "0o600") && !strings.Contains(line, "0o640") {
				continue
			}
			if !privateModeWriteAt(lines, i) {
				continue
			}
			seen[rel] = true
			allowed := false
			for _, a := range privateModeWriters {
				if a.covers(rel) {
					allowed = true
					break
				}
			}
			if allowed {
				continue
			}
			problems = append(problems, fmt.Sprintf("%s:%d writes a private-mode file without secretfile: %s",
				rel, i+1, strings.TrimSpace(line)))
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return problems, seen, nil
}

// privateModeWriteAt reports whether the line at index i carries the mode of a
// write call that started on it or within the three lines above.
func privateModeWriteAt(lines []string, i int) bool {
	for j := i; j >= 0 && j >= i-3; j-- {
		for _, call := range writeCalls {
			if strings.Contains(lines[j], call) {
				return true
			}
		}
		if strings.Contains(lines[j], ";") && j < i {
			return false // a previous statement, not this call
		}
	}
	return false
}

// TestEverySecretFileGoesThroughThisPackage is the rule over the real tree: no
// private-mode write outside the allowances, and every allowance still names a
// private-mode writer (a stale allowance would hide the next finding).
func TestEverySecretFileGoesThroughThisPackage(t *testing.T) {
	problems, seen, err := scanSecretWrites(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("the source scan failed: %v", err)
	}
	for _, a := range privateModeWriters {
		found := false
		for rel := range seen {
			if a.covers(rel) {
				found = true
				break
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("the allowance for %s is stale: it no longer writes a private-mode file (%s)",
				a.path, a.reason))
		}
	}
	if len(problems) > 0 {
		for _, p := range problems {
			t.Log(p)
		}
		t.Fatalf("%d call site(s) write a secret file without asking the platform's question", len(problems))
	}
	for _, must := range []string{
		"internal/enckeys/enckeys.go",
		"internal/identity/agentkeys.go",
		"internal/daemon/daemon.go",
	} {
		if !seen[must] {
			t.Fatalf("the scan did not see %s write a secret: the rule is not looking at what it claims", must)
		}
	}
}

// TestTheCallSiteRuleCatchesANewSecretWriter proves the rule above is not a
// formality: a package that writes a 0600 file without this package is caught.
func TestTheCallSiteRuleCatchesANewSecretWriter(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "internal", "newpkg")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "package newpkg\n\nfunc Write(p string, b []byte) error {\n\treturn fsutil.WriteFileAtomic(p, b, 0o600)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	problems, _, err := scanSecretWrites(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) == 0 {
		t.Fatalf("a new 0600 writer that skips this package was not caught")
	}
	if !strings.Contains(strings.Join(problems, "\n"), "internal/newpkg/new.go") {
		t.Fatalf("the finding does not name the new file: %v", problems)
	}
}

// TestTheCallSiteRuleAcceptsTheHelper proves the rule does not fire on a file
// written through this package.
func TestTheCallSiteRuleAcceptsTheHelper(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "internal", "newpkg")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "package newpkg\n\nfunc Write(p string, b []byte) error {\n\t_, err := secretfile.Write(p, b, 0o600, secretfile.Key)\n\treturn err\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	problems, _, err := scanSecretWrites(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Fatalf("a file written through this package was still reported: %v", problems)
	}
}
