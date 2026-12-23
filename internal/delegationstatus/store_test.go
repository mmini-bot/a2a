package delegationstatus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

type disk struct {
	dir, path, journal string
	priv               ed25519.PrivateKey
}

func layout(t *testing.T) disk {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(t, err, nil)
	_, priv, err := ed25519.GenerateKey(nil)
	check(t, err, nil)
	dir := filepath.Join(root, "store")
	return disk{dir, filepath.Join(root, "anchor", "checkpoint"), filepath.Join(dir, "journal.jsonl"), priv}
}
func (d disk) create(t *testing.T) *Store {
	t.Helper()
	s, err := CreateStore(d.dir, d.path, d.priv, cfg)
	check(t, err, nil)
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func (d disk) open(t *testing.T, want error) *Store {
	t.Helper()
	s, err := OpenStore(d.dir, d.path, d.priv, cfg)
	check(t, err, want)
	if s != nil {
		t.Cleanup(func() { _ = s.Close() })
	}
	return s
}
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err, nil)
	return b
}
func write(t *testing.T, path string, b []byte) {
	t.Helper()
	check(t, os.WriteFile(path, b, 0600), nil)
}

func TestStoreLifecycle(t *testing.T) {
	d := layout(t)
	d.open(t, ErrMissing)
	_, err := CreateStore(d.dir, d.path, nil, cfg)
	check(t, err, ErrInvalid)
	s := d.create(t)
	_, err = CreateStore(d.dir, d.path, d.priv, cfg)
	check(t, err, os.ErrExist)
	d.open(t, ErrConflict)
	check(t, s.Close(), nil)
	check(t, s.Close(), ErrClosed)
	_, err = s.RegisterCredential(nil)
	check(t, err, ErrClosed)
	for _, e := range []error{s.RevokeID(""), s.RevokeKID(""), s.DisableAgent(""), s.SetRuleEnabled(false), s.SetHeads(Heads{})} {
		check(t, e, ErrClosed)
	}
	_, err = s.CopyHeads()
	check(t, err, ErrClosed)
	_, err = s.RevocationSequence()
	check(t, err, ErrClosed)
	_, err = s.StatusResponse(nil, nil, now)
	check(t, err, ErrClosed)
	_, err = s.SnapshotResponse(nil, nil, now)
	check(t, err, ErrClosed)
	s = d.open(t, nil)
	check(t, s.Close(), nil)
	bad := cfg
	bad.StatusKID = key("d")
	_, err = OpenStore(d.dir, d.path, d.priv, bad)
	check(t, err, ErrCorrupt)
	_, err = OpenStore(d.dir, d.path, layout(t).priv, cfg)
	check(t, err, ErrCorrupt)
	for _, path := range []string{d.path, d.journal} {
		b := read(t, path)
		check(t, os.Remove(path), nil)
		d.open(t, ErrMissing)
		write(t, path, b)
	}
}

func TestStorePaths(t *testing.T) {
	d := layout(t)
	for _, p := range []string{filepath.Join(d.dir, "checkpoint"), filepath.Join(d.dir, "sub", "checkpoint"), filepath.Join(filepath.Dir(d.dir), "checkpoint")} {
		_, err := CreateStore(d.dir, p, d.priv, cfg)
		check(t, err, ErrInvalid)
	}
	check(t, d.create(t).Close(), nil)
	if runtime.GOOS == "windows" {
		return
	}
	for _, p := range []string{d.dir, filepath.Dir(d.path), d.journal, d.path, d.path + ".lock"} {
		fi, err := os.Stat(p)
		check(t, err, nil)
		check(t, os.Chmod(p, fi.Mode().Perm()|0044), nil)
		d.open(t, ErrInvalid)
		check(t, os.Chmod(p, fi.Mode().Perm()), nil)
		check(t, os.Rename(p, p+".old"), nil)
		check(t, os.Symlink(p+".old", p), nil)
		d.open(t, ErrInvalid)
		check(t, os.Remove(p), nil)
		check(t, os.Rename(p+".old", p), nil)
	}
	check(t, os.Link(d.journal, d.journal+".alias"), nil)
	d.open(t, ErrInvalid)
}

func TestStoreAuthorityParity(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	a := setup(t)
	check(t, s.SetHeads(heads), nil)
	var records []*Record
	for i := 1; i <= 4; i++ {
		c := sample(i)
		if i == 4 {
			c.RosterSeq = 2
			c.RosterDigest = hash("e")
			c.CallerKID = key("f")
			c.SubjectAgent = "other"
		}
		records = append(records, register(t, a, c))
		_, err := s.RegisterCredential(raw(t, c))
		check(t, err, nil)
	}
	compare := func() {
		t.Helper()
		h, err := s.CopyHeads()
		check(t, err, nil)
		seq, err := s.RevocationSequence()
		check(t, err, nil)
		if h != a.CopyHeads() || seq != a.RevocationSequence() {
			t.Fatal("state differs")
		}
		before := s.head
		for _, r := range records {
			got, e := s.RegisterCredential(raw(t, r.CredentialV2))
			check(t, e, nil)
			if !reflect.DeepEqual(r, got) {
				t.Fatal("record differs")
			}
			q := query(r)
			q.RosterSeq, q.RosterDigest = h.RosterSeq, h.RosterDigest
			x, e := s.StatusResponse(context.Background(), &q, now)
			check(t, e, nil)
			y, e := a.StatusResponse(context.Background(), &q, now)
			check(t, e, nil)
			if !reflect.DeepEqual(x, y) {
				t.Fatal("status differs")
			}
		}
		if before != s.head {
			t.Fatal("duplicate registration appended")
		}
		q := snapshot()
		q.RosterSeq, q.RosterDigest = h.RosterSeq, h.RosterDigest
		x, e := s.SnapshotResponse(context.Background(), &q, now)
		check(t, e, nil)
		y, e := a.SnapshotResponse(context.Background(), &q, now)
		check(t, e, nil)
		if !reflect.DeepEqual(x, y) {
			t.Fatal("snapshot differs")
		}
	}
	restart := func() { compare(); check(t, s.Close(), nil); s = d.open(t, nil); compare() }
	restart()
	check(t, a.RevokeID(uuid(1)), nil)
	check(t, s.RevokeID(uuid(1)), nil)
	check(t, a.RevokeKID(key("c")), nil)
	check(t, s.RevokeKID(key("c")), nil)
	check(t, a.DisableAgent("caller"), nil)
	check(t, s.DisableAgent("caller"), nil)
	a.SetRuleEnabled(false)
	check(t, s.SetRuleEnabled(false), nil)
	restart()
	before := s.head
	check(t, s.RevokeID(uuid(1)), nil)
	check(t, s.RevokeKID(key("c")), nil)
	check(t, s.DisableAgent("caller"), nil)
	check(t, s.SetRuleEnabled(false), nil)
	for _, e := range []error{s.SetHeads(Heads{}), s.RevokeID("bad"), s.RevokeKID("bad"), s.DisableAgent("")} {
		check(t, e, ErrInvalid)
	}
	_, err := s.RegisterCredential(nil)
	check(t, err, ErrInvalid)
	c := sample(1)
	c.ActionDigest = hash("a")
	_, err = s.RegisterCredential(raw(t, c))
	check(t, err, ErrConflict)
	if before != s.head {
		t.Fatal("unexpected write")
	}
	a.SetRuleEnabled(true)
	check(t, s.SetRuleEnabled(true), nil)
	h := heads
	h.RosterSeq, h.RosterDigest = 2, hash("e")
	check(t, a.SetHeads(h), nil)
	check(t, s.SetHeads(h), nil)
	check(t, s.SetHeads(heads), ErrConflict)
	restart()
}

func TestStoreRecovery(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	old := read(t, d.path)
	check(t, s.SetHeads(heads), nil)
	check(t, s.RevokeID(uuid(1)), nil)
	head := s.head
	check(t, s.Close(), nil)
	journal, cp := read(t, d.journal), read(t, d.path)
	lines := bytes.SplitAfter(journal, []byte("\n"))
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	bad := func(b []byte, want error) {
		t.Helper()
		write(t, d.journal, b)
		d.open(t, want)
		if !bytes.Equal(b, read(t, d.journal)) || !bytes.Equal(cp, read(t, d.path)) {
			t.Fatal("failed recovery changed storage")
		}
	}
	bad(nil, ErrRollback)
	bad(journal[:len(journal)-1], ErrRollback)
	bad(join(lines[0], lines[1]), ErrRollback)
	bad(join(lines[0], lines[2]), ErrCorrupt)
	bad(join(lines[0], lines[2], lines[1]), ErrCorrupt)
	bad(join(lines[0], lines[1], lines[1], lines[2]), ErrCorrupt)
	bad(join(journal, []byte("bad\n")), ErrCorrupt)
	for _, line := range lines[:3] {
		var v signed[entry]
		check(t, json.Unmarshal(line, &v), nil)
		for i := 0; i < 5; i++ {
			w := v
			switch i {
			case 0:
				w.Body.Seq++
			case 1:
				w.Body.Prev = hash("e")
			case 2:
				w.Body.Kind = "other"
			case 3:
				w.Body.Payload = json.RawMessage("null")
			case 4:
				w.Sig = bytes.Clone(w.Sig)
				w.Sig[0] ^= 1
			}
			b, err := json.Marshal(w)
			check(t, err, nil)
			bad(bytes.Replace(journal, line, append(b, '\n'), 1), ErrCorrupt)
		}
	}
	for _, e := range []entry{
		{head.Count, head.Digest, "revoke_id", json.RawMessage(`"invalid"`)},
		{head.Count, head.Digest, "set_rule", json.RawMessage("null")},
		{head.Count, head.Digest, "bogus", json.RawMessage("true")},
		{head.Count, hash("a"), "set_rule", json.RawMessage("false")},
		{head.Count + 1, head.Digest, "set_rule", json.RawMessage("false")},
	} {
		b, err := sign(d.priv, journalPrefix, e)
		check(t, err, nil)
		bad(join(journal, b, []byte("\n")), ErrCorrupt)
	}
	write(t, d.journal, journal)
	for _, b := range [][]byte{nil, []byte("{"), append(bytes.Clone(cp), ' ')} {
		write(t, d.path, b)
		d.open(t, ErrCorrupt)
	}
	var v signed[checkpoint]
	check(t, json.Unmarshal(cp, &v), nil)
	v.Sig[0] ^= 1
	b, err := json.Marshal(v)
	check(t, err, nil)
	write(t, d.path, b)
	d.open(t, ErrCorrupt)
	head.Digest = hash("a")
	b, err = sign(d.priv, checkpointPrefix, head)
	check(t, err, nil)
	write(t, d.path, b)
	d.open(t, ErrRollback)
	write(t, d.path, old)
	write(t, d.journal, join(journal, []byte(`{"body":`)))
	s = d.open(t, nil)
	if !bytes.Equal(journal, read(t, d.journal)) || !bytes.Equal(cp, read(t, d.path)) {
		t.Fatal("repair differs")
	}
	check(t, s.Close(), nil)
}

func TestStoreSyncFailure(t *testing.T) {
	t.Run("journal", func(t *testing.T) { testStoreSyncFailure(t, true) })
	t.Run("checkpoint", func(t *testing.T) { testStoreSyncFailure(t, false) })
}

func testStoreSyncFailure(t *testing.T, journal bool) {
	d := layout(t)
	s := d.create(t)
	old := read(t, d.path)
	dir := filepath.Dir(d.path)
	if journal {
		dir = d.dir
	}
	restore := fsutil.InjectFileSyncFailure(dir, errors.New("injected"))
	err := s.RevokeID(uuid(1))
	restore()
	check(t, err, ErrStorage)
	check(t, s.SetHeads(heads), ErrClosed)
	_, err = s.StatusResponse(nil, nil, now)
	check(t, err, ErrClosed)
	if !bytes.Equal(old, read(t, d.path)) {
		t.Fatal("checkpoint advanced")
	}
	s = d.open(t, nil)
	seq, err := s.RevocationSequence()
	check(t, err, nil)
	if seq != 1 || bytes.Equal(old, read(t, d.path)) {
		t.Fatal("suffix lost")
	}
}

func TestStoreConcurrent(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	check(t, s.SetHeads(heads), nil)
	r := register(t, setup(t), sample(1))
	q, sq := query(r), snapshot()
	var wg sync.WaitGroup
	for i := 1; i <= 8; i++ {
		b := raw(t, sample(i))
		wg.Go(func() {
			_, e := s.RegisterCredential(b)
			if e != nil {
				t.Error(e)
			}
			if e = s.RevokeID(uuid(i)); e != nil {
				t.Error(e)
			}
		})
		wg.Go(func() {
			if e := s.SetHeads(heads); e != nil {
				t.Error(e)
			}
			if _, e := s.StatusResponse(context.Background(), &q, now); e != nil {
				t.Error(e)
			}
			if _, e := s.SnapshotResponse(context.Background(), &sq, now); e != nil {
				t.Error(e)
			}
		})
		wg.Go(func() {
			other, e := OpenStore(d.dir, d.path, d.priv, cfg)
			if other != nil {
				other.Close()
			}
			if !errors.Is(e, ErrConflict) {
				t.Errorf("lock: %v", e)
			}
		})
	}
	wg.Wait()
	check(t, s.Close(), nil)
	seq, err := d.open(t, nil).RevocationSequence()
	check(t, err, nil)
	if seq != 8 {
		t.Fatal(seq)
	}
}

func TestStoreLiveTamper(t *testing.T) {
	for _, journal := range []bool{true, false} {
		d := layout(t)
		s := d.create(t)
		check(t, s.SetHeads(heads), nil)
		path := d.path
		if journal {
			path = d.journal
		}
		b := read(t, path)
		b[len(b)/2] ^= 1
		write(t, path, b)
		q := snapshot()
		_, err := s.SnapshotResponse(context.Background(), &q, now)
		check(t, err, ErrStorage)
		check(t, s.RevokeID(uuid(1)), ErrClosed)
	}
}

func TestStoreRejectCreationLinks(t *testing.T) {
	for _, journal := range []bool{true, false} {
		d := layout(t)
		check(t, d.create(t).Close(), nil)
		path := d.path
		if journal {
			path = d.journal
		}
		alias := filepath.Join(filepath.Dir(path), ".tmp-123456789")
		check(t, os.Link(path, alias), nil)
		d.open(t, ErrInvalid)
		if !bytes.Equal(read(t, alias), read(t, path)) {
			t.Fatal("alias changed")
		}
	}
}

func TestStoreInterruptedCreation(t *testing.T) {
	d := layout(t)
	restore := fsutil.InjectFileSyncFailure(d.dir, errors.New("injected"))
	_, err := CreateStore(d.dir, d.path, d.priv, cfg)
	restore()
	check(t, err, ErrStorage)
	old := read(t, d.journal)
	d.open(t, ErrMissing)
	_, err = CreateStore(d.dir, d.path, d.priv, cfg)
	check(t, err, os.ErrExist)
	if !bytes.Equal(old, read(t, d.journal)) {
		t.Fatal("failed creation was reset")
	}
}

func TestStoreReplaceDuringPublication(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies replacement of the open journal")
	}
	d := layout(t)
	s := d.create(t)
	check(t, s.RevokeID(uuid(1)), nil)
	old := read(t, d.path)
	replacement := filepath.Join(d.dir, "replacement")
	write(t, replacement, read(t, d.journal))
	s.syncParent = func(dir string) (fsutil.Durability, error) {
		s.syncParent = fsutil.SyncDir
		check(t, os.Rename(replacement, d.journal), nil)
		if bytes.Equal(old, read(t, d.path)) {
			t.Fatal("checkpoint never advanced")
		}
		return fsutil.SyncDir(dir)
	}
	check(t, s.RevokeID(uuid(2)), ErrStorage)
	check(t, s.Close(), ErrClosed)
	if !bytes.Equal(old, read(t, d.path)) {
		t.Fatal("checkpoint was not restored")
	}
	seq, err := d.open(t, nil).RevocationSequence()
	check(t, err, nil)
	if seq != 1 {
		t.Fatalf("recovered sequence %d, want 1", seq)
	}
}

func TestStoreReplaceDuringCommit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies replacement of the open journal")
	}
	d := layout(t)
	s := d.create(t)
	old := read(t, d.path)
	replacement := filepath.Join(d.dir, "replacement")
	write(t, replacement, read(t, d.journal))
	appendEntry := s.a.beforeChange
	s.a.beforeChange = func(kind string, value any) error {
		if err := appendEntry(kind, value); err != nil {
			return err
		}
		return os.Rename(replacement, d.journal)
	}
	check(t, s.RevokeID(uuid(1)), ErrStorage)
	check(t, s.Close(), ErrClosed)
	if !bytes.Equal(old, read(t, d.path)) {
		t.Fatal("checkpoint advanced")
	}
	d.open(t, nil)
}

func TestPersistentLockAfterJournalReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies replacement of the open journal")
	}
	d := layout(t)
	s := d.create(t)
	write(t, d.journal+".new", read(t, d.journal))
	check(t, os.Rename(d.journal+".new", d.journal), nil)
	d.open(t, ErrConflict)
	check(t, s.Close(), nil)
	check(t, d.open(t, nil).Close(), nil)
	check(t, os.Link(d.path+".lock", d.path+".alias"), nil)
	d.open(t, ErrInvalid)
	check(t, os.Rename(d.path+".lock", d.path+".old"), nil)
	d.open(t, ErrMissing)
}

func TestCheckpointChangedBeforeRestore(t *testing.T) {
	for _, replace := range []bool{false, true} {
		d := layout(t)
		s := d.create(t)
		newer := []byte("another publisher")
		s.syncParent = func(string) (fsutil.Durability, error) {
			s.syncParent = fsutil.SyncDir
			if replace {
				write(t, d.path+".new", newer)
				check(t, os.Rename(d.path+".new", d.path), nil)
			} else {
				write(t, d.path, newer)
			}
			return 0, errors.New("directory sync failed")
		}
		check(t, s.RevokeID(uuid(1)), ErrStorage)
		if !bytes.Equal(read(t, d.path), newer) {
			t.Fatal("restoration overwrote another publication")
		}
	}
}

func TestCheckpointTempSubstitution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies replacement of an open file")
	}
	d := layout(t)
	s := d.create(t)
	old := read(t, d.path)
	var name string
	unrelated := []byte("unrelated")
	s.syncCheckpoint = func(f *os.File) error {
		name = f.Name()
		check(t, os.Rename(name, name+".saved"), nil)
		write(t, name, unrelated)
		return errors.New("file sync failed")
	}
	check(t, s.RevokeID(uuid(1)), ErrStorage)
	if !bytes.Equal(read(t, name), unrelated) || !bytes.Equal(read(t, d.path), old) {
		t.Fatal("failed publication changed unrelated file or checkpoint")
	}
	write(t, filepath.Join(d.dir, ".tmp-stale"), unrelated)
	d.open(t, nil)
}

func TestNestedStoreDirectories(t *testing.T) {
	d := layout(t)
	root := filepath.Dir(d.dir)
	d.dir = filepath.Join(root, "one", "two", "three")
	d.path = filepath.Join(root, "four", "five", "six", "checkpoint")
	if runtime.GOOS != "windows" {
		for _, parent := range []string{"one", "one", "four", "four"} {
			restore := fsutil.InjectDirSyncFailure(filepath.Join(root, parent), errors.New("sync failed"))
			_, err := CreateStore(d.dir, d.path, d.priv, cfg)
			restore()
			check(t, err, ErrStorage)
		}
	}
	check(t, d.create(t).Close(), nil)
	for _, dir := range []string{d.dir, filepath.Dir(d.path)} {
		for p := dir; p != root; p = filepath.Dir(p) {
			fi, err := os.Lstat(p)
			check(t, err, nil)
			if !fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
				t.Fatalf("invalid directory %s: %v", p, fi.Mode())
			}
		}
	}
	d.open(t, nil)
}

func TestCheckpointTempInPlaceTamperRejected(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	register(t, s.a, sample(1))
	orig := s.syncCheckpoint
	tampered := false
	s.syncCheckpoint = func(f *os.File) error {
		if err := orig(f); err != nil {
			return err
		}
		if !tampered {
			tampered = true
			if _, err := f.WriteAt(bytes.Repeat([]byte("x"), 16), 0); err != nil {
				return err
			}
		}
		return orig(f)
	}
	if err := s.RevokeID(uuid(100)); !errors.Is(err, ErrStorage) && !errors.Is(err, ErrCorrupt) {
		t.Fatalf("tampered temp accepted: %v", err)
	}
	if !tampered {
		t.Fatal("hook not exercised")
	}
	_ = s.Close()
}

func TestCheckpointPathSubstitutionRestoresPrevious(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	register(t, s.a, sample(1))
	if err := s.RevokeID(uuid(100)); err != nil {
		t.Fatal(err)
	}
	orig := s.renameCheckpoint
	swapped := false
	s.renameCheckpoint = func(old, new string) error {
		if !swapped {
			swapped = true
			if err := os.Remove(old); err != nil {
				return err
			}
			if err := os.WriteFile(old, []byte("unrelated"), 0600); err != nil {
				return err
			}
		}
		return orig(old, new)
	}
	if err := s.RevokeID(uuid(101)); !errors.Is(err, ErrCorrupt) && !errors.Is(err, ErrStorage) {
		t.Fatalf("substitution accepted: %v", err)
	}
	if !swapped {
		t.Fatal("hook not exercised")
	}
	_ = s.Close()
	s2 := d.open(t, nil)
	if seq, err := s2.RevocationSequence(); err != nil || seq < 1 {
		t.Fatalf("restored sequence: %d %v", seq, err)
	}
}

func TestPersistentSyncFailureBounded(t *testing.T) {
	d := layout(t)
	s := d.create(t)
	s.syncParent = func(string) (fsutil.Durability, error) { return 0, errors.New("persistent") }
	if err := s.RevokeID(uuid(200)); !errors.Is(err, ErrStorage) {
		t.Fatalf("persistent sync failure: %v", err)
	}
	_ = s.Close()
}

func TestRejectedNestedCreateLeavesNoDirectories(t *testing.T) {
	d := layout(t)
	dir := filepath.Join(filepath.Dir(d.dir), "missing")
	_, err := CreateStore(dir, filepath.Join(dir, "protected", "checkpoint"), d.priv, cfg)
	check(t, err, ErrInvalid)
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected missing journal directory, got %v", err)
	}
}

func TestCreateRejectsJournalLeafBeforeCreatingCheckpoint(t *testing.T) {
	d := layout(t)
	if err := os.MkdirAll(d.dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(d.dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, d.journal); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateStore(d.dir, d.path, d.priv, cfg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("symlink journal leaf: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(d.path)); !os.IsNotExist(err) {
		t.Fatalf("checkpoint directory was created: %v", err)
	}
	if _, err := os.Lstat(d.path + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("lock was created: %v", err)
	}
}
