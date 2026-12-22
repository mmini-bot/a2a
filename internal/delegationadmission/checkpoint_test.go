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
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func overwrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func checkCheckpoint(t *testing.T, dir string, seq uint64) {
	t.Helper()
	var cp checkpoint
	if err := json.Unmarshal(readBytes(t, checkpointFile(dir)), &cp); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(readBytes(t, filepath.Join(dir, "admission.journal"))))
	pub := testKey.Public().(ed25519.PublicKey)
	if cp.V != 1 || cp.Seq != seq || cp.Digest != digest || cp.KeyID != identity.Fingerprint(pub) {
		t.Fatalf("bad checkpoint %+v", cp)
	}
	msg := fmt.Sprintf(`{"digest":%q,"key_id":%q,"seq":%d,"v":1}`, digest, cp.KeyID, seq)
	sig, err := base64.StdEncoding.Strict().DecodeString(cp.Sig)
	if err != nil || !ed25519.Verify(pub, []byte(msg), sig) {
		t.Fatal("invalid checkpoint signature")
	}
}

func expectOpenError(t *testing.T, dir string, want error) {
	t.Helper()
	s, err := Open(dir, checkpointFile(dir), testKey)
	if s != nil || !errors.Is(err, want) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open error %v, want %v", err, want)
	}
}

func TestStorageLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	cp := checkpointFile(dir)
	journal := filepath.Join(dir, "admission.journal")
	for _, key := range []ed25519.PrivateKey{testKey[:32], make([]byte, 64)} {
		for _, fn := range []func(string, string, ed25519.PrivateKey) (*Store, error){Create, Open} {
			if _, err := fn(dir, cp, key); !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
		}
	}
	expectOpenError(t, dir, ErrMissing)
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "cp"), dir + "/sub/../cp"} {
		if _, err := Create(dir, path, testKey); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	s := createTestStore(t, dir)
	checkCheckpoint(t, dir, 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if os.Symlink(dir, alias) == nil {
		if _, err := Create(dir, filepath.Join(alias, "cp"), testKey); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{dir: 0700, journal: 0600, cp: 0600} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s: %v %v", path, info, err)
			}
		}
	}
	for _, path := range []string{journal, cp} {
		data := readBytes(t, path)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		expectOpenError(t, dir, ErrMissing)
		if _, err := Create(dir, cp, testKey); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		overwrite(t, path, data)
	}
}

func TestJournalEvidence(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	journal := s.file.Name()
	admitNew(t, s, sampleRecord(), 1)
	first := readBytes(t, journal)
	admitNew(t, s, sampleRecord(), 2)
	full := readBytes(t, journal)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"rollback": {first, ErrRollback},
		"torn":     {full[:len(full)-12], ErrRollback},
		"tamper":   {bytes.Replace(full, []byte("example"), []byte("Example"), 1), ErrCorrupt},
		"reorder":  {bytes.Join([][]byte{full[len(first):], first}, nil), ErrCorrupt},
		"delete":   {full[len(first):], ErrCorrupt},
	} {
		t.Run(name, func(t *testing.T) {
			overwrite(t, journal, tc.data)
			expectOpenError(t, dir, tc.want)
			if !bytes.Equal(readBytes(t, journal), tc.data) {
				t.Fatal("journal evidence changed")
			}
		})
	}
}

func TestCheckpointIntegrity(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	path := checkpointFile(dir)
	genesis := string(readBytes(t, path))
	var decoded checkpoint
	if err := json.Unmarshal([]byte(genesis), &decoded); err != nil {
		t.Fatal(err)
	}
	badSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	if _, err := Open(dir, path, other); !errors.Is(err, ErrCheckpoint) {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"unknown":      strings.Replace(genesis, "{", `{"a":0,`, 1),
		"duplicate":    strings.Replace(genesis, "{", `{"seq":0,`, 1),
		"case":         strings.Replace(genesis, "seq", "Seq", 1),
		"missing":      strings.Replace(genesis, `"seq":0,`, "", 1),
		"null":         strings.Replace(genesis, `"seq":0`, `"seq":null`, 1),
		"signature":    strings.Replace(genesis, decoded.Sig, badSig, 1),
		"noncanonical": strings.Replace(genesis, `"sig":"`, `"sig":"\n`, 1),
		"oversize":     genesis + strings.Repeat(" ", 4096),
		"malformed":    genesis[:len(genesis)-1],
	} {
		t.Run(name, func(t *testing.T) {
			overwrite(t, path, []byte(raw))
			expectOpenError(t, dir, ErrCheckpoint)
		})
	}
	overwrite(t, path, []byte(genesis))
	admitNew(t, s, sampleRecord(), 1)
	good := readBytes(t, path)
	for name, tc := range map[string]struct {
		field string
		value any
		want  error
	}{
		"key":     {"key_id", identity.Fingerprint(other.Public().(ed25519.PublicKey)), ErrCheckpoint},
		"version": {"v", 2, ErrCheckpoint},
		"future":  {"seq", 2, ErrRollback},
		"genesis": {"seq", 0, ErrCheckpoint},
		"digest":  {"digest", "sha256:" + strings.Repeat("0", 64), ErrCorrupt},
	} {
		t.Run(name, func(t *testing.T) {
			var fields map[string]any
			if err := json.Unmarshal(good, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, "sig")
			fields[tc.field] = tc.value
			msg, err := jcs.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			fields["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(testKey, msg))
			raw, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			overwrite(t, path, raw)
			expectOpenError(t, dir, tc.want)
		})
	}
}

func TestRecoverSuffix(t *testing.T) {
	for _, seq := range []int{0, 1} {
		t.Run(fmt.Sprint(seq), func(t *testing.T) {
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			path := checkpointFile(dir)
			if seq == 1 {
				admitNew(t, s, sampleRecord(), 1)
			}
			old := readBytes(t, path)
			if seq == 0 {
				admitNew(t, s, sampleRecord(), 1)
			}
			last := admitNew(t, s, sampleRecord(), 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			overwrite(t, path, old)
			for _, target := range []string{dir, filepath.Dir(path)} {
				failure := errors.New("sync failed")
				restore := fsutil.InjectFileSyncFailure(target, failure)
				_, err := Open(dir, path, testKey)
				restore()
				if !errors.Is(err, failure) || !bytes.Equal(old, readBytes(t, path)) {
					t.Fatalf("failed recovery: %v", err)
				}
			}
			for range 2 {
				reopened := openTestStore(t, dir)
				checkLookup(t, reopened, *last)
				checkCheckpoint(t, dir, 2)
			}
		})
	}
}

func TestCheckpointFailure(t *testing.T) {
	for _, mode := range []string{"retry", "append", "directory"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "directory" && runtime.GOOS == "windows" {
				t.Skip("no directory sync")
			}
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			parent := filepath.Dir(checkpointFile(dir))
			failure := errors.New("checkpoint sync failure")
			inject := fsutil.InjectFileSyncFailure
			if mode == "directory" {
				inject = fsutil.InjectDirSyncFailure
			}
			r := sampleRecord()
			restore := inject(parent, failure)
			_, _, err := s.Admit(r, time.Time{})
			restore()
			if !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if mode == "directory" {
				if _, _, err := s.Head(); err == nil || !strings.Contains(err.Error(), "checkpoint changed: reopen store") {
					t.Fatal(err)
				}
				keep := inject(parent, failure)
				_, err := Open(dir, checkpointFile(dir), testKey)
				keep()
				if !errors.Is(err, failure) {
					t.Fatalf("reopen accepted an unsettled checkpoint: %v", err)
				}
				s = openTestStore(t, dir)
			}
			r.Seq = 1
			checkLookup(t, s, r)
			if head, ok, err := s.Head(); err != nil || !ok || !reflect.DeepEqual(head, &r) {
				t.Fatalf("head %v %v", head, err)
			}
			if mode == "append" {
				admitNew(t, s, sampleRecord(), 2)
				checkCheckpoint(t, dir, 2)
				return
			}
			if mode == "retry" {
				restore := inject(parent, failure)
				_, _, err := s.Admit(r, time.Time{})
				restore()
				if !errors.Is(err, failure) {
					t.Fatal(err)
				}
			}
			if got, created, err := s.Admit(r, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &r) {
				t.Fatalf("retry %v %v %v", got, created, err)
			}
			checkCheckpoint(t, dir, 1)
		})
	}
}

func TestGenesisFailure(t *testing.T) {
	dir := privateTempDir(t)
	path := checkpointFile(dir)
	failure := errors.New("genesis sync")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(path), failure)
	_, err := Create(dir, path, testKey)
	restore()
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	createTestStore(t, dir)
}

func TestStaleCheckpoint(t *testing.T) {
	dir := privateTempDir(t)
	createTestStore(t, dir)
	a, b := openTestStore(t, dir), openTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, a, r, 1)
	q := queryFor(r)
	_, _, lookupErr := b.Lookup(r.Domain, r.OriginNode, r.RequestID)
	_, _, queryErr := b.ResolveQuery(&q)
	_, _, admitErr := b.Admit(sampleRecord(), time.Time{})
	for _, err := range []error{lookupErr, queryErr, admitErr} {
		if err == nil || !strings.Contains(err.Error(), "reopen store") {
			t.Fatal(err)
		}
	}
	path := checkpointFile(dir)
	saved := readBytes(t, path)
	overwrite(t, a.file.Name(), nil)
	if _, _, err := b.Admit(sampleRecord(), time.Time{}); err == nil || !strings.Contains(err.Error(), "admission checkpoint changed: reopen store") {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, readBytes(t, path)) || len(readBytes(t, a.file.Name())) != 0 {
		t.Fatal("stale write")
	}
	overwrite(t, path, []byte("{}"))
	if _, _, err := b.Head(); err == nil || !strings.Contains(err.Error(), "checkpoint changed") {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Head(); err == nil || !strings.Contains(err.Error(), "checkpoint changed") {
		t.Fatal(err)
	}
}

func TestConcurrentUniqueAdmissions(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	const n = 16
	results := make(chan *Record, n)
	for range n {
		go func() {
			r, created, err := s.Admit(sampleRecord(), time.Time{})
			if err != nil || !created {
				t.Errorf("Admit: %v %v", created, err)
			}
			results <- r
		}()
	}
	records := make(map[uint64]*Record)
	for range n {
		r := <-results
		if r != nil {
			records[r.Seq] = r
		}
	}
	checkCheckpoint(t, dir, n)
	reopened := openTestStore(t, dir)
	for i := uint64(1); i <= n; i++ {
		r := records[i]
		if r == nil {
			t.Fatalf("missing seq %d", i)
		}
		checkLookup(t, s, *r)
		checkLookup(t, reopened, *r)
	}
	if head, ok, err := reopened.Head(); err != nil || !ok || !reflect.DeepEqual(head, records[n]) {
		t.Fatalf("head %v %v", head, err)
	}
	q := queryFor(*records[n])
	conflict := q
	conflict.MsgID = records[1].MsgID
	for want, query := range map[string]delegationexchange.AdmissionQuery{
		delegationexchange.DecisionAdmitted: q,
		delegationexchange.DecisionConflict: conflict,
		delegationexchange.DecisionUnseen:   queryFor(sampleRecord()),
	} {
		if got, _, err := reopened.ResolveQuery(&query); err != nil || got != want {
			t.Fatalf("query %s want %s: %v", got, want, err)
		}
	}
}

func TestReplacedJournal(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	path := s.file.Name()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Skip(err)
	}
	overwrite(t, path, nil)
	if _, _, err := s.Admit(sampleRecord(), time.Time{}); err == nil || !strings.Contains(err.Error(), "reopen store") {
		t.Fatal(err)
	}
	checkCheckpoint(t, dir, 0)
}

func TestFailedAppendKeepsPrefix(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	admitNew(t, s, sampleRecord(), 1)
	failure := errors.New("journal sync failure")
	restore := fsutil.InjectFileSyncFailure(dir, failure)
	r := sampleRecord()
	_, _, err := s.Admit(r, time.Time{})
	restore()
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	checkCheckpoint(t, dir, 1)
	admitNew(t, s, r, 2)
	checkCheckpoint(t, dir, 2)
}

func TestStrictJournalRecords(t *testing.T) {
	goodDir := privateTempDir(t)
	s := createTestStore(t, goodDir)
	admitNew(t, s, sampleRecord(), 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	good := string(readBytes(t, filepath.Join(goodDir, "admission.journal")))
	mutations := map[string]string{
		"duplicate seq":       strings.Replace(good, `"seq":1`, `"seq":99,"seq":1`, 1),
		"unknown member":      strings.Replace(good, `{`, `{"x":1,`, 1),
		"wrong case member":   strings.Replace(good, `"seq":`, `"Seq":`, 1),
		"duplicate roster":    strings.Replace(good, `"roster_seq":7`, `"roster_seq":99,"roster_seq":7`, 1),
		"unknown head member": strings.Replace(good, `"heads":{`, `"heads":{"x":1,`, 1),
		"wrong case head":     strings.Replace(good, `"roster_seq"`, `"Roster_Seq"`, 1),
	}
	for name, line := range mutations {
		t.Run(name, func(t *testing.T) {
			if line == good {
				t.Fatal("mutation did not change the record")
			}
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(dir, "admission.journal")
			cpPath := checkpointFile(dir)
			cp := readBytes(t, cpPath)
			overwrite(t, journal, []byte(line))
			expectOpenError(t, dir, ErrCorrupt)
			if string(readBytes(t, journal)) != line || !bytes.Equal(readBytes(t, cpPath), cp) {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestStoragePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permission bits")
	}
	root := t.TempDir()
	loose := filepath.Join(root, "loose")
	if err := os.MkdirAll(loose, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0755); err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(root, "protected", "checkpoint")
	if _, err := Create(loose, cp, testKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("loose journal directory accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(loose, ".lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected create left a lock file: %v", err)
	}
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	cp = checkpointFile(dir)
	for _, tc := range []struct {
		path string
		mode os.FileMode
	}{
		{dir, 0755}, {filepath.Dir(cp), 0755}, {filepath.Join(dir, "admission.journal"), 0644},
		{checkpointFile(dir), 0644}, {filepath.Join(dir, ".lock"), 0644},
	} {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		old := info.Mode().Perm()
		if err := os.Chmod(tc.path, tc.mode); err != nil {
			t.Fatal(err)
		}
		expectOpenError(t, dir, ErrInvalid)
		if err := os.Chmod(tc.path, old); err != nil {
			t.Fatal(err)
		}
	}
}

func TestModifiedPrefixWithValidSuffix(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	admitNew(t, s, sampleRecord(), 1)
	cp1 := readBytes(t, checkpointFile(dir))
	journal1 := readBytes(t, filepath.Join(dir, "admission.journal"))
	admitNew(t, s, sampleRecord(), 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	full := readBytes(t, filepath.Join(dir, "admission.journal"))
	overwrite(t, checkpointFile(dir), cp1)
	modified := bytes.Replace(journal1, []byte("example"), []byte("Example"), 1)
	if bytes.Equal(modified, journal1) {
		t.Fatal("no field to mutate")
	}
	data := append(modified, full[len(journal1):]...)
	overwrite(t, filepath.Join(dir, "admission.journal"), data)
	expectOpenError(t, dir, ErrCorrupt)
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "admission.journal")), data) || !bytes.Equal(readBytes(t, checkpointFile(dir)), cp1) {
		t.Fatal("evidence changed")
	}
}

func TestUnreplayableRecordsRefused(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	for name, change := range map[string]func(*Record){
		"fractional receipt": func(r *Record) { r.Receipt = json.RawMessage(`{"score":0.5}`) },
		"large roster seq":   func(r *Record) { r.Heads.RosterSeq = 1 << 53 },
		"large policy seq":   func(r *Record) { r.Heads.PolicySeq = 1 << 53 },
	} {
		t.Run(name, func(t *testing.T) {
			r := sampleRecord()
			change(&r)
			if _, created, err := s.Admit(r, time.Time{}); created || !errors.Is(err, ErrInvalid) {
				t.Fatalf("Admit = %v, %v", created, err)
			}
		})
	}
	before := readBytes(t, filepath.Join(dir, "admission.journal"))
	if len(before) != 0 {
		t.Fatalf("rejected records were written: %d bytes", len(before))
	}
	admitNew(t, s, sampleRecord(), 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	verifyHead := openTestStore(t, dir)
	if h, ok, err := verifyHead.Head(); err != nil || !ok || h.Seq != 1 {
		t.Fatalf("reopen: %v %v %v", h, ok, err)
	}
}

func TestLooseLockRejectedBeforePublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permission bits")
	}
	dir := privateTempDir(t)
	parent := filepath.Dir(checkpointFile(dir))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".lock"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, ".lock"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(dir, checkpointFile(dir), testKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("loose lock accepted: %v", err)
	}
	for _, path := range []string{filepath.Join(dir, "admission.journal"), checkpointFile(dir)} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected create published %s: %v", path, err)
		}
	}
}
