// The macOS unit files, asserted from a staged install in a temporary prefix.
// Nothing is bootstrapped: the supervisor is a fake that records the commands.
// The platform asked for is a field of the plan, not the host this runs on, so
// this file runs on every build host: a macOS gate catches a broken Linux unit
// as well.

package service

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinUserAgentContents(t *testing.T) {
	p, r := planFor(t, "darwin", false)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(p.Prefix, "home", "tester", "Library", "LaunchAgents", "org.a2a.daemon.plist")
	if res.Path != wantPath {
		t.Fatalf("path = %q, want %q", res.Path, wantPath)
	}
	if res.Kind != KindDarwinUser {
		t.Fatalf("kind = %q, want %q", res.Kind, KindDarwinUser)
	}
	plist := read(t, res.Path)
	for _, want := range []string{
		"<key>Label</key>\n\t<string>org.a2a.daemon</string>",
		"<string>" + p.Binary + "</string>",
		"<string>daemon</string>",
		"<string>--data-dir</string>",
		"<string>" + p.DataDir + "</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n\t\t\t<key>" + p.RunMarker() + "</key>\n\t\t\t<true/>\n\t\t</dict>\n\t</dict>",
		"<key>StandardOutPath</key>\n\t<string>" + filepath.Join(p.DataDir, "log", "a2a.out.log") + "</string>",
		"<key>StandardErrorPath</key>\n\t<string>" + filepath.Join(p.DataDir, "log", "a2a.err.log") + "</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchAgent lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "<key>UserName</key>") {
		t.Error("a user LaunchAgent names an account; it must run as the installing user")
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "no route to host") {
		t.Fatalf("the user install did not warn about the Local Network failure; warnings: %v", res.Warnings)
	}
	if !r.called("launchctl bootstrap gui/501 " + res.Path) {
		t.Errorf("the agent was not bootstrapped into the user domain; calls: %v", r.calls)
	}
}

func TestDarwinSystemDaemonContents(t *testing.T) {
	p, r := planFor(t, "darwin", true)
	res, err := Install(p)
	if err != nil {
		t.Fatal(err)
	}
	wantPath := filepath.Join(p.Prefix, "Library", "LaunchDaemons", "org.a2a.daemon.plist")
	if res.Path != wantPath {
		t.Fatalf("path = %q, want %q", res.Path, wantPath)
	}
	if res.Kind != KindDarwinSyst {
		t.Fatalf("kind = %q, want %q", res.Kind, KindDarwinSyst)
	}
	plist := read(t, res.Path)
	for _, want := range []string{
		"<key>UserName</key>\n\t<string>root</string>",
		"<key>GroupName</key>\n\t<string>wheel</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n\t\t\t<key>" + p.RunMarker() + "</key>\n\t\t\t<true/>\n\t\t</dict>\n\t</dict>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchDaemon lacks %q:\n%s", want, plist)
		}
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("the system install warned: %v; it is the documented answer", res.Warnings)
	}
	if !r.called("launchctl bootstrap system " + res.Path) {
		t.Errorf("the daemon was not bootstrapped into the system domain; calls: %v", r.calls)
	}
}

// A requested stop is a clean exit, and launchd must not start the daemon again
// over it: KeepAlive follows the restart marker the daemon removes when it
// stops on purpose (batch twenty-two, item 7). Following the exit status is not
// enough, because launchd cannot skip one status: a configuration refusal
// (exit 78) is a non-zero exit and would be restarted into a loop nobody reads
// (batch twenty-nine, item 1).
func TestLaunchDaemonDoesNotRestartARequestedStop(t *testing.T) {
	p, _ := planFor(t, "darwin", true)
	plist := readRendered(t, p)
	if strings.Contains(plist, "<key>KeepAlive</key>\n\t<true/>") {
		t.Fatalf("KeepAlive is unconditional: a clean exit (a requested stop) restarts the daemon\n%s", plist)
	}
	if strings.Contains(plist, "SuccessfulExit") {
		t.Fatalf("KeepAlive follows the exit status, so exit 78 (a configuration refusal) is restarted\n%s", plist)
	}
	if !strings.Contains(plist, "<key>PathState</key>") || !strings.Contains(plist, "<key>"+p.RunMarker()+"</key>") {
		t.Fatalf("the LaunchDaemon does not watch the restart marker %s:\n%s", p.RunMarker(), plist)
	}
}
