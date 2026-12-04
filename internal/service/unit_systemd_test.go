// The Linux unit files, asserted from a staged install in a temporary prefix.
// Nothing is loaded: the supervisor is a fake that records the commands. The
// platform asked for is a field of the plan, not the host, so this file runs on
// every build host.

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxUserUnitContents(t *testing.T) {
	p, r := planFor(t, "linux", false)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(p.Prefix, "home", "tester", ".config", "systemd", "user", "a2a.service")
	if res.Path != wantPath {
		t.Fatalf("path = %q, want %q", res.Path, wantPath)
	}
	if res.Kind != KindLinuxUser {
		t.Fatalf("kind = %q, want %q", res.Kind, KindLinuxUser)
	}
	b, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	for _, want := range []string{
		"[Unit]",
		"Description=a2a daemon (" + p.DataDir + ")",
		"ExecStart=" + p.Binary + " daemon --data-dir " + p.DataDir,
		"Restart=on-failure",
		"RestartSec=10",
		"RestartPreventExitStatus=78",
		"TimeoutStopSec=10",
		"KillSignal=SIGTERM",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("user unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "WantedBy=multi-user.target") {
		t.Error("a user unit must not be wanted by a system target")
	}
	if !r.called("systemctl --user daemon-reload") {
		t.Errorf("daemon-reload was not run; calls: %v", r.calls)
	}
	if !r.called("systemctl --user enable --now a2a.service") {
		t.Errorf("the unit was not enabled and started; calls: %v", r.calls)
	}
}

func TestLinuxSystemUnitContents(t *testing.T) {
	p, r := planFor(t, "linux", true)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(p.Prefix, "etc", "systemd", "system", "a2a.service")
	if res.Path != wantPath {
		t.Fatalf("path = %q, want %q", res.Path, wantPath)
	}
	unit := read(t, res.Path)
	if !strings.Contains(unit, "WantedBy=multi-user.target") {
		t.Errorf("system unit lacks WantedBy=multi-user.target:\n%s", unit)
	}
	if !r.called("systemctl daemon-reload") || !r.called("systemctl enable --now a2a.service") {
		t.Errorf("system unit was not handed to the system supervisor; calls: %v", r.calls)
	}
}

// A data directory with a space must survive systemd's parser, which splits on
// whitespace unless the argument is quoted.
func TestLinuxUnitQuotesAPathWithASpace(t *testing.T) {
	p, _ := planFor(t, "linux", true)
	p.DataDir = filepath.Join(filepath.Dir(p.DataDir), "a2a data")
	if err := os.MkdirAll(filepath.Join(p.DataDir, "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	unit := readRendered(t, p)
	if !strings.Contains(unit, `--data-dir "`+p.DataDir+`"`) {
		t.Fatalf("the path with a space is not quoted:\n%s", unit)
	}
}
