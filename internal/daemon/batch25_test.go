package daemon

// Batch twenty-five: the record a daemon leaves at startup carries its own
// identity - pid, process start time, data directory, binary - so a later
// reader can check the process instead of trusting a file. It is replaced on
// every start, so a restart cannot leave an older record behind.

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/service"
)

func TestTheRunRecordCarriesTheProcessThatWroteIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	n := &Node{dataDir: dir}
	if err := n.writeRunFiles(ln.Addr()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "run", "instance.json"))
	if err != nil {
		t.Fatalf("the daemon wrote no run record: %v", err)
	}
	var rec service.RunRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("run/instance.json is not a record: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	start, err := service.ProcessStart(os.Getpid())
	if err != nil {
		t.Fatalf("this process's start time cannot be read: %v", err)
	}
	if rec.PID != os.Getpid() {
		t.Fatalf("the record names pid %d, want %d", rec.PID, os.Getpid())
	}
	if want := start.UTC().Format(time.RFC3339); rec.Started != want {
		t.Fatalf("the record names start time %q, want %q", rec.Started, want)
	}
	if rec.DataDir != dir || rec.Binary != exe || rec.APIAddr != ln.Addr().String() {
		t.Fatalf("the record = %+v, want the data directory, the binary and the API address", rec)
	}
	// The three facts a reader checks, all true here.
	if st := service.InspectRun(dir); !st.Live {
		t.Fatalf("the record the daemon just wrote is not live: %s", st.Why)
	}

	// A second start replaces it rather than trusting what is there.
	if err := service.WriteRunRecord(dir, service.RunRecord{PID: 1,
		Started: "2000-01-01T00:00:00Z", DataDir: dir, APIAddr: "127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if err := n.writeRunFiles(ln.Addr()); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(dir, "run", "instance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var again service.RunRecord
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	if again.PID != os.Getpid() || again.Started != rec.Started {
		t.Fatalf("the second start kept the older record: %+v", again)
	}
	// Nothing half-written is left beside the record.
	ents, err := os.ReadDir(filepath.Join(dir, "run"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		switch e.Name() {
		case "instance.json", "api.addr", "data_dir":
		default:
			t.Fatalf("the run directory holds %q, which no reader expects", e.Name())
		}
	}
}
