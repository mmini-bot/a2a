// `service install --system` on macOS must be a real LaunchDaemon path, not a
// file nobody has ever loaded - and it must run as root (batch eighteen).
//
// Batch seventeen made the LaunchDaemon run as the invoking account, so the
// daemon would own the files it wrote. On a real node that configuration could
// reach nobody: macOS applied the Local Network privacy wall to the
// user-identity process, the peers sat at THEY_DIAL, and a cluster where nobody
// can dial is worse than one where the CLI is awkward. Root is the documented
// answer until the platform grants a daemon that permission without a human
// click; the CLI asks the daemon (operations.md 5.4), so root's files are no
// longer the operator's problem.

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDarwinSystemDaemonRunsAsRoot: the system unit runs as root, named
// explicitly, because a launchd job gets no Local Network permission prompt and
// the user-identity form cannot dial its peers. The invoking account must not
// appear anywhere in the unit.
func TestDarwinSystemDaemonRunsAsRoot(t *testing.T) {
	p, _ := planFor(t, "darwin", true)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	plist := read(t, res.Path)
	if !strings.Contains(plist, "<key>UserName</key>\n\t<string>root</string>") {
		t.Errorf("LaunchDaemon does not run as root:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>GroupName</key>\n\t<string>wheel</string>") {
		t.Errorf("LaunchDaemon does not name the wheel group:\n%s", plist)
	}
	if strings.Count(plist, "<string>root</string>") != 1 {
		t.Errorf("the unit names root somewhere other than UserName; only the account is root:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n\t\t\t<key>"+p.RunMarker()+"</key>\n\t\t\t<true/>\n\t\t</dict>\n\t</dict>") {
		t.Errorf("LaunchDaemon lost KeepAlive:\n%s", plist)
	}
	for _, want := range []string{
		filepath.Join(p.DataDir, "log", "a2a.out.log"),
		filepath.Join(p.DataDir, "log", "a2a.err.log"),
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchDaemon log path %q is not under the data directory:\n%s", want, plist)
		}
	}
}

// TestSystemInstallRefusesNonRootBeforeWriting: a --system install without root
// must name sudo and must not create the unit file or the data directory's log
// directory (no half-install).
func TestSystemInstallRefusesNonRootBeforeWriting(t *testing.T) {
	p, _ := planFor(t, "darwin", true)
	p.Prefix = "" // the real system path: the check must stop us before any write
	p.EUID = 1000
	// Point at a data directory that does not exist yet, so a log directory
	// appearing there proves a write happened before the refusal.
	p.DataDir = filepath.Join(t.TempDir(), "fresh-data")
	res, err := Install(p)
	if err == nil {
		t.Fatal("a non-root --system install was accepted")
	}
	if !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("refusal %q does not tell the operator to use sudo", err)
	}
	if _, statErr := os.Stat(res.Path); statErr == nil {
		t.Fatalf("the refused install wrote its unit at %s", res.Path)
	}
	if _, statErr := os.Stat(filepath.Join(p.DataDir, "log")); statErr == nil {
		t.Fatal("the refused install created the data directory's log/ directory")
	}
}

// TestUninstallSystemIsSymmetricWithInstall: the same plan removes exactly the
// file it wrote, stops the unit first, and reports not-installed the second
// time.
func TestUninstallSystemIsSymmetricWithInstall(t *testing.T) {
	p, r := planFor(t, "darwin", true)
	ins, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ins.Path); err != nil {
		t.Fatalf("install did not write %s: %v", ins.Path, err)
	}
	un, err := Uninstall(p)
	if err != nil {
		t.Fatal(err)
	}
	if un.Path != ins.Path {
		t.Fatalf("uninstall path %q != install path %q", un.Path, ins.Path)
	}
	if _, err := os.Stat(ins.Path); !os.IsNotExist(err) {
		t.Fatalf("the unit file survived uninstall (stat error %v)", err)
	}
	if !r.called("launchctl bootout system/org.a2a.daemon") {
		t.Fatalf("uninstall did not boot the system daemon out; calls: %v", r.calls)
	}
	if _, err := Uninstall(p); err == nil {
		t.Fatal("uninstalling twice did not report that nothing is installed")
	}
}

// TestNothingIsWrittenOutsideThePrefix: a staged install touches only the
// prefix and the node's data directory. This is what makes the test safe to run
// on a developer's Mac without polluting /Library or /etc.
func TestNothingIsWrittenOutsideThePrefix(t *testing.T) {
	for _, osName := range []string{"linux", "darwin"} {
		for _, system := range []bool{false, true} {
			p, _ := planFor(t, osName, system)
			root := filepath.Dir(p.Prefix) // planFor's temp root
			before := snapshot(t, root)
			if _, err := Install(p); err != nil {
				t.Fatalf("%s system=%v: %v", osName, system, err)
			}
			if _, err := Uninstall(p); err != nil {
				t.Fatalf("%s system=%v uninstall: %v", osName, system, err)
			}
			after := snapshot(t, root)
			for path := range after {
				if _, ok := before[path]; ok {
					continue
				}
				// New files are allowed only under the prefix or the data dir.
				if path == p.Prefix ||
					strings.HasPrefix(path, p.Prefix+string(filepath.Separator)) ||
					strings.HasPrefix(path, p.DataDir+string(filepath.Separator)) {
					continue
				}
				t.Errorf("%s system=%v wrote %s, which is outside the prefix and the data directory", osName, system, path)
			}
		}
	}
}

func snapshot(t *testing.T, root string) map[string]struct{} {
	t.Helper()
	out := map[string]struct{}{}
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil {
			out[path] = struct{}{}
		}
		return nil
	})
	return out
}
