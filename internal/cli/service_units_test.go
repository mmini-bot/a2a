// a2a service through the command line, for the node that was installed in the
// other domain: the words an operator reads must say which unit was found, and
// uninstall must not guess between two.

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/service"
)

// stagedPaths is where the command will look for each unit under a staged
// prefix, in the test process's own domain.
func stagedPaths(prefix string) (user, system string) {
	home, _ := os.UserHomeDir()
	u, _ := service.Plan{OS: runtime.GOOS, Home: home, Prefix: prefix}.UnitPath()
	s, _ := service.Plan{OS: runtime.GOOS, System: true, Home: home, Prefix: prefix}.UnitPath()
	return u, s
}

func writeStagedFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The reported bug: a loaded --system unit and a plain `a2a service status`.
func TestServiceStatusNamesTheSystemUnitWithoutTheFlag(t *testing.T) {
	b := newServiceBench(t)
	_, system := stagedPaths(b.prefix)
	writeStagedFile(t, system)

	code, out, _ := runServiceCLI(t, "service", "status", "--prefix", b.prefix, "--data-dir", b.dd)
	if strings.Contains(out, "not installed") {
		t.Fatalf("a unit installed with --system is reported as not installed:\n%s", out)
	}
	if !strings.Contains(out, "unit: installed "+system) {
		t.Fatalf("status does not name the system unit it found:\n%s", out)
	}
	if !strings.Contains(out, "--system") {
		t.Fatalf("status does not say the unit is a --system install:\n%s", out)
	}
	if code == 0 {
		t.Fatalf("a unit that is not running exited 0:\n%s", out)
	}
}

func TestServiceStatusWithBothUnitsNamesBoth(t *testing.T) {
	b := newServiceBench(t)
	user, system := stagedPaths(b.prefix)
	writeStagedFile(t, user)
	writeStagedFile(t, system)

	code, out, errs := runServiceCLI(t, "service", "status", "--prefix", b.prefix, "--data-dir", b.dd)
	if code == 0 {
		t.Fatalf("two installed units exited 0:\n%s", out)
	}
	if !strings.Contains(out, "unit: installed "+user) || !strings.Contains(out, "unit: installed "+system) {
		t.Fatalf("status does not name both units:\n%s", out)
	}
	if !strings.Contains(out, "warning: two units are installed") {
		t.Fatalf("status does not warn about the pair:\n%s", out)
	}
	if !strings.Contains(errs, "two units are installed") {
		t.Fatalf("the exit message does not name the reason: %q", errs)
	}
}

func TestServiceUninstallRefusesToGuessBetweenTwoUnits(t *testing.T) {
	b := newServiceBench(t)
	user, system := stagedPaths(b.prefix)
	writeStagedFile(t, user)
	writeStagedFile(t, system)

	code, _, errs := runServiceCLI(t, "service", "uninstall", "--prefix", b.prefix, "--data-dir", b.dd)
	if code == 0 {
		t.Fatal("uninstall removed a unit without being told which one")
	}
	if !strings.Contains(errs, "two units are installed") {
		t.Fatalf("the refusal does not name the two units: %q", errs)
	}
	for _, path := range []string{user, system} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("a refusal removed %s: %v", path, err)
		}
	}
	// Naming one is enough, and it removes that one.
	code, out, errs := runServiceCLI(t, "service", "uninstall", "--system", "--prefix", b.prefix, "--data-dir", b.dd)
	if code != 0 || !strings.Contains(out, "unit: removed "+system) {
		t.Fatalf("uninstall --system exited %d: %s%s", code, out, errs)
	}
	if _, err := os.Stat(user); err != nil {
		t.Fatalf("uninstall --system removed the user unit too: %v", err)
	}
}
