package daemon

// Attach confinement on the daemon side (design v0.1 section 2.8): bytes in
// attach_data are stored without a path, and an operator path is confined to
// A2A_ATTACH_ROOT with one no-symlink walk.

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/attach"
	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestSendAttachDataStoresBlobWithoutPath(t *testing.T) {
	a, _ := l3Cluster(t)
	data := []byte("attachment bytes")
	resp, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file",
		AttachData: base64.StdEncoding.EncodeToString(data),
		AttachName: "note.txt",
	})
	if err != nil {
		t.Fatalf("send with attach_data: %v", err)
	}
	hash := blob.HashBytes(data)
	if !blob.Has(a.dataDir, hash) {
		t.Fatal("the blob was not stored")
	}
	out, ok := a.st.GetOut(resp.MsgID)
	if !ok {
		t.Fatal("no outbox row")
	}
	if len(out.BlobHashes) != 1 || out.BlobHashes[0] != hash {
		t.Fatalf("outbox blobs = %v, want [%s]", out.BlobHashes, hash)
	}
}

func TestSendAttachDataTooLargeIsRefused(t *testing.T) {
	a, _ := l3Cluster(t)
	data := make([]byte, attach.MaxBytes+1)
	resp, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file",
		AttachData: base64.StdEncoding.EncodeToString(data),
	})
	if resp != nil {
		t.Fatal("an oversize attach_data was accepted")
	}
	wantRefusal(t, err, localapi.CodeTooLarge)
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("%d rows queued for a refused attachment", len(rows))
	}
}

func TestSendAttachPathWithoutRootIsDisabled(t *testing.T) {
	a, _ := l3Cluster(t)
	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: path})
	wantRefusal(t, err, localapi.CodeAttachDenied)
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("%d rows queued for a refused attachment", len(rows))
	}
}

func TestSendAttachPathInsideRoot(t *testing.T) {
	root := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	path := filepath.Join(root, "note.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: path})
	if err != nil {
		t.Fatalf("send with a confined path: %v", err)
	}
	hash := blob.HashBytes([]byte("hello"))
	if out, _ := a.st.GetOut(resp.MsgID); len(out.BlobHashes) != 1 || out.BlobHashes[0] != hash {
		t.Fatalf("outbox blobs = %v, want [%s]", out.BlobHashes, hash)
	}
}

func TestSendAttachPathSymlinkIsRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: link})
	wantRefusal(t, err, localapi.CodeAttachDenied)
}

func TestSendL3AttachDataRefusedBeforeRead(t *testing.T) {
	a, _ := l3Cluster(t)
	_, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file", DataClass: "L3", Text: refBody(),
		AttachData: base64.StdEncoding.EncodeToString([]byte("secret bytes")),
	})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	if blob.Has(a.dataDir, blob.HashBytes([]byte("secret bytes"))) {
		t.Fatal("an L3 message stored its attachment")
	}
}

// The wire body must actually be the bytes: a response that echoed a path
// would make the test above pass while the daemon opened something else.

func TestSendAttachPathHardlinkIsRefused(t *testing.T) {
	root := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	body := filepath.Join(root, "note.txt")
	if err := os.WriteFile(body, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked.txt")
	if err := os.Link(body, link); err != nil {
		t.Fatal(err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: link})
	wantRefusal(t, err, localapi.CodeAttachDenied)
}

func TestSendAttachPathDotDotIsRefused(t *testing.T) {
	root := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	// filepath.Join would clean the .., so build the string by hand.
	raw := root + "/../" + filepath.Base(root) + "/note.txt"
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: raw})
	wantRefusal(t, err, localapi.CodeAttachDenied)
}

func TestSendAttachDataInvalidBase64Refused(t *testing.T) {
	a, _ := l3Cluster(t)
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", AttachData: "!!!"})
	wantRefusal(t, err, localapi.CodeBadRequest)
}

func TestSendPathAndDataRefused(t *testing.T) {
	root := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	path := filepath.Join(root, "note.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", Attach: path,
		AttachData: base64.StdEncoding.EncodeToString([]byte("hello"))})
	wantRefusal(t, err, localapi.CodeBadRequest)
}

func TestSendL3AttachPathRefusedBeforeOpen(t *testing.T) {
	root := t.TempDir()
	t.Setenv("A2A_ATTACH_ROOT", root)
	a, _ := l3Cluster(t)
	path := filepath.Join(root, "secret.bin")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sendL3(t, a, localapi.SendRequest{To: "b", Kind: "file", DataClass: "L3", Text: refBody(), Attach: path})
	wantRefusal(t, err, localapi.CodeL3PayloadForbidden)
	if blob.Has(a.dataDir, blob.HashBytes([]byte("secret"))) {
		t.Fatal("an L3 message stored its attachment")
	}
}

// Exactly 8 MiB is allowed: the base64 precheck must not reject the final
// padded group's two-byte overestimate.
func TestSendAttachDataAtMaxBytesIsAccepted(t *testing.T) {
	a, _ := l3Cluster(t)
	data := make([]byte, attach.MaxBytes)
	for i := range data {
		data[i] = byte(i)
	}
	resp, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file",
		AttachData: base64.StdEncoding.EncodeToString(data),
		AttachName: "max.bin",
	})
	if err != nil {
		t.Fatalf("send at exactly MaxBytes: %v", err)
	}
	if out, ok := a.st.GetOut(resp.MsgID); !ok || len(out.BlobHashes) != 1 || out.BlobHashes[0] != blob.HashBytes(data) {
		t.Fatalf("max-size attachment was not stored as one blob")
	}
}

// A maximum attachment may travel beside a maximum text field, even when every
// text byte JSON-escapes to six. Text this size is explicit: in normal use the
// dispatch convention limit (ARCH-383) refuses text above 8 KiB.
func TestSendMaxAttachWithMaxEscapedText(t *testing.T) {
	a, _ := l3Cluster(t)
	data := make([]byte, attach.MaxBytes)
	text := strings.Repeat("\x01", 256<<10)
	resp, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file", Text: text,
		AttachData: base64.StdEncoding.EncodeToString(data),
		AttachName: "max.bin", AllowLongText: true,
	})
	if err != nil {
		t.Fatalf("max attachment with max escaped text: %v", err)
	}
	if resp == nil {
		t.Fatal("no response")
	}
}
