package delegationadminaudit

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
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type fixture struct {
	dir, cp, journal string
	key              ed25519.PrivateKey
}

func setup(t *testing.T) fixture {
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err)
	dir := filepath.Join(root, "audit")
	_, key, err := ed25519.GenerateKey(nil)
	check(t, err)
	return fixture{dir, filepath.Join(root, "protected", "head"), filepath.Join(dir, "admin.journal"), key}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func (f fixture) stream(t *testing.T, create bool) *Stream {
	t.Helper()
	open := Open
	if create {
		open = Create
	}
	s, err := open(f.dir, f.cp, f.key)
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })
	return s
}
func (f fixture) reject(t *testing.T, want error) {
	t.Helper()
	s, err := Open(f.dir, f.cp, f.key)
	if s != nil {
		s.Close()
	}
	if !errors.Is(err, want) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open = %v, want %v", err, want)
	}
}
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return string(b)
}
func write(t *testing.T, path, data string) {
	t.Helper()
	check(t, os.WriteFile(path, []byte(data), 0600))
}
func sample(n int) Event {
	e := registration()
	e.EventID = fmt.Sprintf("018f1234-abcd-7000-8000-%012x", n+1)
	return e
}
func appendEvent(t *testing.T, s *Stream, n int) Record {
	t.Helper()
	r, err := s.Append(sample(n))
	check(t, err)
	return r
}
func verifyHead(t *testing.T, s *Stream, want Record) {
	t.Helper()
	r, ok, err := s.Head()
	check(t, err)
	if !ok || r == nil || *r != want {
		t.Fatalf("unexpected head %v", r)
	}
	r.Seq = 0
}
func (f fixture) verifyCheckpoint(t *testing.T, seq uint64, link string) {
	t.Helper()
	var m map[string]any
	check(t, json.Unmarshal([]byte(read(t, f.cp)), &m))
	pub := f.key.Public().(ed25519.PublicKey)
	if len(m) != 5 || m["v"] != float64(1) || m["seq"] != float64(seq) || m["link"] != link || m["key_id"] != identity.Fingerprint(pub) {
		t.Fatal(m)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(m["sig"].(string))
	check(t, err)
	delete(m, "sig")
	msg, err := jcs.Marshal(m)
	check(t, err)
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("bad signature")
	}
}

func TestStream(t *testing.T) {
	f := setup(t)
	f.reject(t, ErrMissing)
	s := f.stream(t, true)
	f.verifyCheckpoint(t, 0, GenesisLink)
	if runtime.GOOS != "windows" {
		for _, p := range []string{f.dir, filepath.Dir(f.cp), f.journal, f.cp, filepath.Join(f.dir, "admin.lock")} {
			info, err := os.Stat(p)
			check(t, err)
			want := os.FileMode(0600)
			if info.IsDir() {
				want = 0700
			}
			if info.Mode().Perm() != want {
				t.Fatal(p, info.Mode())
			}
		}
	}
	check(t, s.Close())
	s = f.stream(t, false)
	h, ok, err := s.Head()
	if err != nil || ok || h != nil {
		t.Fatal(h, ok, err)
	}
	prev := GenesisLink
	var last Record
	for i := 1; i <= 3; i++ {
		e := sample(i)
		d, err := e.Digest()
		check(t, err)
		link := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprintf("delegation-admin-audit-v1\n%d\n%s\n%s", i, prev, d))))
		last = Record{uint64(i), prev, e, link}
		if appendEvent(t, s, i) != last {
			t.Fatal(i)
		}
		f.verifyCheckpoint(t, uint64(i), link)
		verifyHead(t, s, last)
		prev = link
	}
	check(t, s.Close())
	s = f.stream(t, false)
	verifyHead(t, s, last)
	if r := appendEvent(t, s, 4); r.Seq != 4 || r.Prev != prev {
		t.Fatal(r)
	}
}

func TestConcurrentAppend(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	const count = 24
	records := make(chan Record, count)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			r, err := s.Append(sample(i))
			if err != nil {
				t.Error(err)
				return
			}
			records <- r
		})
	}
	wg.Wait()
	close(records)
	bySeq := map[uint64]Record{}
	for r := range records {
		bySeq[r.Seq] = r
	}
	prev := GenesisLink
	for i := uint64(1); i <= count; i++ {
		r := bySeq[i]
		if r.Prev != prev || r.Seq != i {
			t.Fatal(i)
		}
		prev = r.Link
	}
	check(t, s.Close())
	verifyHead(t, f.stream(t, false), bySeq[count])
}

func TestJournalIntegrity(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	first := appendEvent(t, s, 1)
	appendEvent(t, s, 2)
	appendEvent(t, s, 3)
	check(t, s.Close())
	data := read(t, f.journal)
	lines := strings.SplitAfter(data, "\n")
	a, b, c := lines[0], lines[1], lines[2]
	change := func(old, new string) string {
		if !strings.Contains(data, old) {
			t.Fatal(old)
		}
		return strings.Replace(data, old, new, 1)
	}
	d, err := first.Event.Digest()
	check(t, err)
	dup := strings.Replace(a, `"seq":1`, `"seq":2`, 1)
	dup = strings.Replace(dup, first.Link, chainLink(first.Link, 2, d), 1)
	dup = strings.Replace(dup, GenesisLink, first.Link, 1)
	for name, bad := range map[string]string{
		"event": change("issuer&co", "issuer&cX"), "seq": change(`"seq":1`, `"seq":9`),
		"prev": change(GenesisLink, first.Link), "link": change(first.Link, GenesisLink),
		"gap": a + c, "swap": b + a + c, "torn": a + b + c[:len(c)/2], "newline": data[:len(data)-1],
		"garbage": data + "garbage\n", "blank": data + "\n", "canonical": change(`"event":{`, `"event":{ `),
		"duplicate ID": a + dup, "case": change(`"seq"`, `"Seq"`), "duplicate": change(`"seq":1`, `"seq":1,"seq":1`),
		"unknown": change(`"seq":1`, `"seq":1,"x":1`), "null": change(`"seq":1`, `"seq":null`),
		"size":         strings.Repeat(" ", MaxRecordBytes) + data,
		"bad kind":     change("caller_registration", "not_registered"),
		"seq type":     change(`"seq":1`, `"seq":"1"`),
		"missing prev": change(`"prev":"`+GenesisLink+`",`, ""),
	} {
		t.Run(name, func(t *testing.T) {
			write(t, f.journal, bad)
			f.reject(t, ErrCorrupt)
			if read(t, f.journal) != bad {
				t.Fatal("journal modified")
			}
		})
	}
}

func TestRecovery(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	appendEvent(t, s, 1)
	old, cp := read(t, f.journal), read(t, f.cp)
	r := appendEvent(t, s, 2)
	check(t, s.Close())
	full := read(t, f.journal)
	write(t, f.journal, old)
	f.reject(t, ErrRollback)
	write(t, f.journal, full)
	write(t, f.cp, cp)
	fail := errors.New("checkpoint unavailable")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(f.cp), fail)
	_, err := Open(f.dir, f.cp, f.key)
	restore()
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	for range 2 {
		s = f.stream(t, false)
		verifyHead(t, s, r)
		f.verifyCheckpoint(t, 2, r.Link)
		check(t, s.Close())
	}
}

func TestCheckpointIntegrity(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	appendEvent(t, s, 1)
	check(t, s.Close())
	wrong := f
	wrong.key = setup(t).key
	wrong.reject(t, ErrCorrupt)
	cp := read(t, f.cp)
	for k, v := range map[string]any{"v": 2, "seq": 2, "key_id": "wrong", "link": GenesisLink, "sig": base64.StdEncoding.EncodeToString(make([]byte, 64)), "unknown": true} {
		t.Run(k, func(t *testing.T) {
			var m map[string]any
			check(t, json.Unmarshal([]byte(cp), &m))
			m[k] = v
			write(t, f.cp, string(encode(t, m)))
			f.reject(t, ErrCorrupt)
		})
	}
	for _, bad := range []string{"{", cp + strings.Repeat(" ", 4096), strings.Replace(cp, `"seq":1`, `"seq":1,"seq":1`, 1), strings.Replace(cp, `"seq":1`, `"seq":null`, 1), strings.Replace(cp, `"seq":1,`, "", 1), strings.Replace(cp, `"seq"`, `"Seq"`, 1)} {
		write(t, f.cp, bad)
		f.reject(t, ErrCorrupt)
	}
}

func TestStorageRequirements(t *testing.T) {
	for _, open := range []func(string, string, ed25519.PrivateKey) (*Stream, error){Create, Open} {
		f := setup(t)
		if _, err := open(f.dir, filepath.Join(f.dir, "head"), f.key); err == nil {
			t.Fatal("same directory")
		}
		if _, err := open(f.dir, f.cp, f.key[:32]); err == nil {
			t.Fatal("short key")
		}
	}
	for _, removeJournal := range []bool{true, false} {
		f := setup(t)
		check(t, f.stream(t, true).Close())
		path := f.cp
		if removeJournal {
			path = f.journal
		}
		check(t, os.Remove(path))
		f.reject(t, ErrMissing)
		if _, err := Create(f.dir, f.cp, f.key); err == nil {
			t.Fatal("recreated store")
		}
		f.reject(t, ErrMissing)
	}
}

func TestHandleState(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	other := f.stream(t, false)
	bad := sample(1)
	bad.Domain = strings.Repeat("x", MaxEventBytes+1)
	if _, err := s.Append(bad); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	appendEvent(t, s, 1)
	_, err := other.Append(sample(2))
	_, _, headErr := other.Head()
	for _, e := range []error{err, headErr} {
		if e == nil || !strings.Contains(e.Error(), "reopen") {
			t.Fatal(e)
		}
	}
	check(t, s.Close())
	if _, err = s.Append(sample(2)); err == nil {
		t.Fatal("closed append")
	}
	if _, _, err = s.Head(); err == nil {
		t.Fatal("closed head")
	}
	s = f.stream(t, false)
	if _, err = s.Append(sample(1)); !errors.Is(err, ErrConflict) || !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestSyncFailures(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	fail := errors.New("sync failed")
	restore := fsutil.InjectFileSyncFailure(f.dir, fail)
	_, err := s.Append(sample(1))
	restore()
	if _, _, headErr := s.Head(); !errors.Is(headErr, os.ErrClosed) {
		t.Fatal("failed rollback sync left handle usable", headErr)
	}
	if !errors.Is(err, fail) || read(t, f.journal) != "" {
		t.Fatal(err)
	}
	check(t, s.Close())
	s = f.stream(t, false)
	restore = fsutil.InjectFileSyncFailure(filepath.Dir(f.cp), fail)
	_, err = s.Append(sample(1))
	restore()
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	f.verifyCheckpoint(t, 0, GenesisLink)
	h, ok, err := s.Head()
	if err != nil || !ok || h.Seq != 1 || h.Event != sample(1) {
		t.Fatal(h, ok, err)
	}
	if _, err = s.Append(sample(1)); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	r := appendEvent(t, s, 2)
	f.verifyCheckpoint(t, 2, r.Link)
	if !bytes.Contains([]byte(read(t, f.journal)), []byte("issuer&co")) {
		t.Fatal("HTML escaping")
	}
}

func TestSignedCheckpointFork(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	appendEvent(t, s, 1)
	appendEvent(t, s, 2)
	check(t, s.Close())
	fork := setup(t)
	fork.key = f.key
	other := fork.stream(t, true)
	appendEvent(t, other, 3)
	check(t, other.Close())
	write(t, f.cp, read(t, fork.cp))
	f.reject(t, ErrCorrupt)
}

func TestGenesisWriteFailure(t *testing.T) {
	f := setup(t)
	fail := errors.New("genesis sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(f.cp), fail)
	_, err := Create(f.dir, f.cp, f.key)
	restore()
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	f.reject(t, ErrMissing)
	f.stream(t, true)
}

func signedCheckpoint(t *testing.T, key ed25519.PrivateKey, u unsignedCheckpoint) string {
	t.Helper()
	msg, err := jcs.Marshal(u)
	check(t, err)
	raw, err := json.Marshal(checkpoint{u, base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))})
	check(t, err)
	return string(raw)
}

func TestInvalidPrivateKeyAndCheckpointEvidence(t *testing.T) {
	f := setup(t)
	badKey := bytes.Clone(f.key)
	badKey[0] ^= 1
	fresh := setup(t)
	if _, err := Create(fresh.dir, fresh.cp, badKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inconsistent private key: %v", err)
	}
	if _, err := os.Stat(fresh.journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("storage created before key check: %v", err)
	}
	check(t, fresh.stream(t, true).Close())
	if s, err := Open(fresh.dir, fresh.cp, badKey); !errors.Is(err, ErrInvalid) || s != nil {
		t.Fatalf("inconsistent key on open: %v", err)
	}
	s := f.stream(t, true)
	first := appendEvent(t, s, 1)
	check(t, s.Close())
	pub := f.key.Public().(ed25519.PublicKey)
	good := unsignedCheckpoint{1, 1, first.Link, identity.Fingerprint(pub)}
	for name, u := range map[string]unsignedCheckpoint{
		"wrong key_id":   {1, 1, first.Link, "sha256:" + strings.Repeat("0", 32)},
		"version":        {2, 1, first.Link, identity.Fingerprint(pub)},
		"genesis link":   {1, 0, "sha256:" + strings.Repeat("1", 64), identity.Fingerprint(pub)},
		"wrong seq link": {1, 1, GenesisLink, identity.Fingerprint(pub)},
	} {
		t.Run(name, func(t *testing.T) {
			write(t, f.cp, signedCheckpoint(t, f.key, u))
			f.reject(t, ErrCorrupt)
		})
	}
	write(t, f.cp, signedCheckpoint(t, f.key, good))
	s = f.stream(t, false)
	verifyHead(t, s, first)
}

func TestStaleHandleCannotReplaceJournal(t *testing.T) {
	f := setup(t)
	a := f.stream(t, true)
	b := f.stream(t, false)
	appendEvent(t, a, 1)
	check(t, a.Close())
	cp := read(t, f.cp)
	write(t, f.journal, "")
	if _, err := b.Append(sample(2)); err == nil || !strings.Contains(err.Error(), "reopen") {
		t.Fatalf("stale append: %v", err)
	}
	if read(t, f.cp) != cp {
		t.Fatal("checkpoint overwritten")
	}
	check(t, b.Close())
}

func TestRecoverySyncsJournalBeforeCheckpoint(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	cp0 := read(t, f.cp)
	appendEvent(t, s, 1)
	r := appendEvent(t, s, 2)
	check(t, s.Close())
	write(t, f.cp, cp0)
	fail := errors.New("journal sync failed")
	restore := fsutil.InjectFileSyncFailure(f.dir, fail)
	_, err := Open(f.dir, f.cp, f.key)
	restore()
	if !errors.Is(err, fail) {
		t.Fatalf("recovery sync: %v", err)
	}
	f.verifyCheckpoint(t, 0, GenesisLink)
	s = f.stream(t, false)
	verifyHead(t, s, r)
	f.verifyCheckpoint(t, 2, r.Link)
}

func TestDirSyncFailureAndPlatformPromise(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	fail := errors.New("dir sync failed")
	restore := fsutil.InjectDirSyncFailure(filepath.Dir(f.cp), fail)
	_, err := s.Append(sample(1))
	restore()
	if !errors.Is(err, fail) {
		t.Fatalf("checkpoint dir sync: %v", err)
	}
	check(t, s.SyncCheckpoint())
	check(t, s.Close())
	keep := fsutil.InjectDirSyncFailure(filepath.Dir(f.cp), fail)
	_, err = Open(f.dir, f.cp, f.key)
	keep()
	if !errors.Is(err, fail) {
		t.Fatalf("reopen accepted an unsettled checkpoint: %v", err)
	}
	s = f.stream(t, false)
	verifyHead(t, s, appendEvent(t, s, 2))
	check(t, s.Close())

	g := setup(t)
	restore = fsutil.InjectNoDirSync()
	gs := g.stream(t, true)
	r := appendEvent(t, gs, 1)
	g.verifyCheckpoint(t, 1, r.Link)
	check(t, gs.Close())
	restore()
	verifyHead(t, g.stream(t, false), r)
}

func TestLookupDigest(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	stale := f.stream(t, false)
	e := sample(1)
	if d, ok, err := s.LookupDigest(e.EventID); err != nil || ok || d != "" {
		t.Fatal(d, ok, err)
	}
	appendEvent(t, s, 1)
	appendEvent(t, s, 2)
	want, err := e.Digest()
	check(t, err)
	for _, stream := range []*Stream{s, f.stream(t, false)} {
		for range 2 {
			if d, ok, err := stream.LookupDigest(e.EventID); err != nil || !ok || d != want {
				t.Fatal(d, ok, err)
			}
		}
	}
	if _, ok, err := stale.LookupDigest(e.EventID); err == nil || ok || !strings.Contains(err.Error(), "reopen") {
		t.Fatal(ok, err)
	}
	check(t, s.Close())
	if _, ok, err := s.LookupDigest(e.EventID); !errors.Is(err, os.ErrClosed) || ok {
		t.Fatal(ok, err)
	}
}

func TestSyncCheckpoint(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	fail := errors.New("checkpoint failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(f.cp), fail)
	_, err := s.Append(sample(1))
	restore()
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	f.verifyCheckpoint(t, 0, GenesisLink)
	if h, ok, err := s.Head(); err != nil || !ok || h.Seq != 1 {
		t.Fatalf("head %v %v %v", h, ok, err)
	}
	if err := s.SyncCheckpoint(); err != nil {
		t.Fatal(err)
	}
	f.verifyCheckpoint(t, 1, mustLink(t, sample(1)))
	r := appendEvent(t, s, 2)
	f.verifyCheckpoint(t, 2, r.Link)
	check(t, s.Close())
	if err := s.SyncCheckpoint(); err == nil {
		t.Fatal("closed sync")
	}
}

func mustLink(t *testing.T, e Event) string {
	t.Helper()
	d, err := e.Digest()
	check(t, err)
	return chainLink(GenesisLink, 1, d)
}

func TestSeparatedDirectories(t *testing.T) {
	f := setup(t)
	root := filepath.Dir(f.dir)
	for _, pair := range [][2]string{
		{f.dir, filepath.Join(f.dir, "child", "head")},
		{filepath.Join(f.dir, "child"), filepath.Join(f.dir, "head")},
		{f.dir, filepath.Join(root, "AUDIT", "child", "head")},
	} {
		if s, err := Create(pair[0], pair[1], f.key); err == nil {
			s.Close()
			t.Fatal(pair)
		}
	}
	if _, err := os.Stat(f.dir); !os.IsNotExist(err) {
		t.Fatal("created storage before checking paths")
	}
	if runtime.GOOS == "windows" {
		return
	}
	check(t, os.Mkdir(f.dir, 0700))
	alias := filepath.Join(root, "alias")
	check(t, os.Symlink(f.dir, alias))
	for _, pair := range [][2]string{
		{f.dir, filepath.Join(alias, "head")},
		{filepath.Join(alias, "nested"), filepath.Join(f.dir, "head")},
		{f.dir, filepath.Join(alias, "nested", "head")},
	} {
		if s, err := Create(pair[0], pair[1], f.key); err == nil {
			s.Close()
			t.Fatal(pair)
		}
	}
	s, err := Create(alias, f.cp, f.key)
	check(t, err)
	defer s.Close()
	check(t, os.Remove(alias))
	check(t, os.Symlink(filepath.Dir(f.cp), alias))
	if _, err := s.Append(sample(1)); err == nil {
		t.Fatal("redirected journal alias")
	}
}

func TestPrivateStorage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	f := setup(t)
	check(t, f.stream(t, true).Close())
	for _, path := range []string{f.dir, filepath.Dir(f.cp), f.cp, f.journal, filepath.Join(f.dir, "admin.lock")} {
		info, err := os.Stat(path)
		check(t, err)
		check(t, os.Chmod(path, info.Mode().Perm()|0040))
		f.reject(t, ErrInvalid)
		check(t, os.Chmod(path, info.Mode().Perm()))
	}
	check(t, os.Remove(f.cp))
	check(t, os.Link(f.journal, f.cp))
	f.reject(t, ErrInvalid)
	check(t, os.Remove(f.cp))
	check(t, os.Symlink(f.journal, f.cp))
	f.reject(t, ErrInvalid)
}

func TestSameSizeEdit(t *testing.T) {
	f := setup(t)
	s := f.stream(t, true)
	appendEvent(t, s, 1)
	before := read(t, f.cp)
	write(t, f.journal, strings.Replace(read(t, f.journal), "registered", "unverified", 1))
	if _, err := s.Append(sample(2)); !errors.Is(err, ErrCorrupt) {
		t.Fatal(err)
	}
	if read(t, f.cp) != before {
		t.Fatal("checkpoint advanced")
	}
}
