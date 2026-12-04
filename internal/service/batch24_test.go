package service

// Batch twenty-four, item A: a command that was given no --data-dir must
// describe the node that is actually there. The live daemon's own record beats
// the static registration, the static registration beats the unit's arguments,
// and a machine with no node at all says so in one line instead of describing
// an empty directory as a sick node.

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stagedInstance is a plan whose unit paths, default data directory and
// registrations all live under one temporary root, plus that root.
func stagedInstance(t *testing.T) (Plan, string) {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin", "a2a")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := Plan{OS: "linux", Prefix: filepath.Join(root, "root"), Home: "/home/tester", UID: 501, EUID: 0,
		Binary: bin, DataDir: filepath.Join(root, "data"), DefaultDataDir: filepath.Join(root, "default")}
	for _, d := range []string{p.DataDir, p.DefaultDataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A staged install talks to a fake supervisor: no real systemctl on the
	// build host is asked to enable a unit under a temporary root.
	sup, r := &fakeSupervisor{}, &fakeRunner{}
	r.reply = func(name string, args []string) (string, error) {
		switch name {
		case "systemctl":
			return sup.systemctl(p, args), nil
		case "launchctl":
			return sup.launchctl(p, args)
		}
		return "", nil
	}
	p.Runner = r
	return p, root
}

// writeLiveDaemon leaves the run files a running daemon leaves: the record of
// which process serves which directory, and the loopback address it answers
// on (batch twenty-five; the record carries the pid and the process start time
// because a file alone is not evidence of a live run). Nothing answers HTTP; a
// loopback listener is enough for "a process is there". This process is the
// one the record names, so the three liveness facts hold.
func writeLiveDaemon(t *testing.T, dir string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatalf("this test process's start time cannot be read (%v); the fixture cannot build a live record", err)
	}
	if err := WriteRunRecord(dir, RunRecord{
		PID:     os.Getpid(),
		Started: start.UTC().Format(time.RFC3339),
		DataDir: dir,
		Binary:  "/usr/local/bin/a2a",
		APIAddr: ln.Addr().String(),
	}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"data_dir": dir + "\n", "api.addr": ln.Addr().String() + "\n"} {
		if err := os.WriteFile(filepath.Join(run, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Three states, three messages: live, installed, nothing.
func TestResolveNamesTheLiveInstanceThenTheInstalledOneThenNothing(t *testing.T) {
	p, _ := stagedInstance(t)

	inst := Resolve(p)
	if inst.Source != SourceNone {
		t.Fatalf("an empty root resolved as %q at %q, want no instance", inst.Source, inst.Dir)
	}
	if inst.Note != "no installed instance found" {
		t.Fatalf("no instance says %q, want the one line \"no installed instance found\"", inst.Note)
	}

	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	inst = Resolve(p)
	if inst.Source != SourceInstalled || inst.Dir != p.DataDir {
		t.Fatalf("an installed node resolved as %q at %q, want the installed instance at %q", inst.Source, inst.Dir, p.DataDir)
	}
	if want := "using the installed instance at " + p.DataDir; inst.Note != want {
		t.Fatalf("the installed instance says %q, want %q", inst.Note, want)
	}

	writeLiveDaemon(t, p.DataDir)
	inst = Resolve(p)
	if inst.Source != SourceLive || inst.Dir != p.DataDir {
		t.Fatalf("a running daemon resolved as %q at %q, want the running instance at %q", inst.Source, inst.Dir, p.DataDir)
	}
	if want := "using the running instance at " + p.DataDir; inst.Note != want {
		t.Fatalf("the running instance says %q, want %q", inst.Note, want)
	}
}

// The live process wins when it and the static registration disagree: a
// record of a running daemon is evidence, a registration is a statement of
// intent.
func TestResolvePrefersTheLiveProcessOverTheInstalledRecord(t *testing.T) {
	p, _ := stagedInstance(t)
	if _, err := Install(p); err != nil {
		t.Fatal(err)
	}
	// Someone started a daemon by hand in the default directory, which no
	// unit names.
	writeLiveDaemon(t, p.DefaultDataDir)

	inst := Resolve(p)
	if inst.Source != SourceLive || inst.Dir != p.DefaultDataDir {
		t.Fatalf("resolved %q at %q, want the running instance at %q (the installed one is %q)",
			inst.Source, inst.Dir, p.DefaultDataDir, p.DataDir)
	}
	if strings.Contains(inst.Note, p.DataDir) {
		t.Fatalf("the note still describes the installed directory: %q", inst.Note)
	}
}

// service.json is the registration `service install` writes; a unit whose
// arguments name another directory is older evidence and loses to it.
func TestServiceRecordOutranksTheUnitArguments(t *testing.T) {
	p, root := stagedInstance(t)
	unitPath, err := p.UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	unitDir := filepath.Join(root, "from-the-unit")
	recordDir := filepath.Join(root, "from-the-record")
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	writeUnit(t, unitPath, "[Service]\nExecStart=/usr/local/bin/a2a daemon --data-dir "+systemdArg(unitDir)+"\n")
	if err := WriteRecord(p, unitPath, recordDir, time.Now()); err != nil {
		t.Fatal(err)
	}

	inst := Resolve(p)
	if inst.Source != SourceInstalled || inst.Dir != recordDir {
		t.Fatalf("resolved %q at %q, want the record's instance at %q", inst.Source, inst.Dir, recordDir)
	}
}

// Install records where it installed: in the unit, which already names the
// data directory, and in the small record beside it.
func TestInstallRecordsTheDataDirectoryBesideTheUnit(t *testing.T) {
	p2, _ := planFor(t, "linux", false)
	res, err := Install(p2)
	if err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), p2.DataDir) {
		t.Fatalf("the unit does not name the data directory it was installed for:\n%s", unit)
	}
	rec, ok := ReadRecord(res.Path)
	if !ok {
		t.Fatalf("install left no service record beside %s", res.Path)
	}
	if rec.Unit != res.Path || rec.DataDir != p2.DataDir {
		t.Fatalf("record = %+v, want unit %q and data directory %q", rec, res.Path, p2.DataDir)
	}
	if rec.Scope != "user" {
		t.Fatalf("record scope = %q, want user", rec.Scope)
	}
	if _, err := time.Parse(time.RFC3339, rec.InstalledAt); err != nil {
		t.Fatalf("install time %q is not RFC 3339: %v", rec.InstalledAt, err)
	}
}

// Uninstall takes the registration with the unit: a record that outlives its
// unit would resolve to a node that is not installed.
func TestUninstallRemovesTheServiceRecord(t *testing.T) {
	p, _ := planFor(t, "linux", false)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadRecord(res.Path); !ok {
		t.Fatal("fixture: install left no record")
	}
	if _, err := Uninstall(p); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadRecord(res.Path); ok {
		t.Fatalf("the record beside %s outlived its unit", res.Path)
	}
}

// A record is only evidence of a running daemon when its process is still
// there and something answers on the address in the record: a crashed daemon
// leaves both files behind.
func TestLiveDataDirNeedsAnAnsweringDaemon(t *testing.T) {
	dir := t.TempDir()
	writeLiveDaemon(t, dir)
	if got, ok := LiveDataDir(dir); !ok || got != dir {
		t.Fatalf("LiveDataDir = %q, %v; want %q, true", got, ok, dir)
	}
	// The address is closed (the listener's cleanup ran) but the files remain.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if err := os.WriteFile(filepath.Join(dir, "run", "api.addr"), []byte(addr+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The record carries the address it claims to answer on, so that is the
	// side that has to be rewritten (batch twenty-five).
	st := InspectRun(dir)
	rec := st.Record
	rec.APIAddr = addr
	if err := WriteRunRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if _, ok := LiveDataDir(dir); ok {
		t.Fatal("a run record with nothing answering on its address was reported live")
	}
	if st := InspectRun(dir); st.Live || !strings.Contains(st.Warning(), "nothing answers on "+addr) {
		t.Fatalf("a record whose address is closed said %q/%q; want not live and a warning naming the address",
			st.Why, st.Warning())
	}
}
