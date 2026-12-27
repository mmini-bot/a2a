package cli

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// The subcommand list is part of the deliverable; changing it must be deliberate.
// `access` is the slice-2 addition (SPEC 7), and `approve` is the human's answer to an
// escalation (SPEC 8) - the one command slice 2 adds that a machine is not meant to
// run. It refuses without a terminal, so its presence in the list is not a way for an
// agent to grant itself anything: a command that granted by policy would be that, and
// no such command exists.
func TestSubcommandList(t *testing.T) {
	want := []string{"access", "ack", "agent", "approve", "audit", "blob", "cleanup", "complete", "credential", "daemon", "delegation", "doctor", "fleet", "health", "help",
		"inbox", "init", "keys", "mcp", "peers", "protected", "reach", "relay", "roster", "selftest", "send", "service", "status", "stop", "version", "whoami"}
	if got := Names(); !reflect.DeepEqual(got, want) {
		t.Fatalf("subcommands = %v, want %v", got, want)
	}
}

// No polling subcommand in the main design (SPEC Appendix A, D6).
func TestNoPollSubcommand(t *testing.T) {
	if _, ok := Lookup("poll"); ok {
		t.Fatal("poll must not be a main-design subcommand")
	}
}

// `roster derive` was advertised and never implemented; SPEC 2 now says so and
// the subcommand is gone. An unknown subcommand must fail as usage (exit 2),
// not as the old exit 10, and must not linger in the help summary.
func TestRosterDeriveRemoved(t *testing.T) {
	var out, errb bytes.Buffer
	if got := Run([]string{"roster", "derive", "--data-dir", t.TempDir()}, &out, &errb); got != ExitUsage {
		t.Fatalf("Run(roster derive) = %d, want %d (stderr %q)", got, ExitUsage, errb.String())
	}
	if !strings.Contains(errb.String(), `unknown roster subcommand "derive"`) {
		t.Fatalf("stderr = %q, want the unknown-subcommand refusal", errb.String())
	}
	c, ok := Lookup("roster")
	if !ok {
		t.Fatal("roster subcommand missing")
	}
	if strings.Contains(c.Summary, "derive") {
		t.Fatalf("roster help still advertises derive: %q", c.Summary)
	}
}

func TestCredentialIssueTTLBounds(t *testing.T) {
	cases := []struct{ ttl, want string }{
		{"0s", "--ttl must be at least 1s"},
		{"-1s", "--ttl must be at least 1s"},
		{"500ms", "--ttl must be at least 1s"},
		{"1500ms", "--ttl must be a whole number of seconds\n"},
		{"169h", "--ttl must be a whole number of seconds from 1s to 168h"},
		{"604801s", "--ttl must be a whole number of seconds from 1s to 168h"},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		args := []string{"credential", "issue", "--subject-node", "b", "--subject-agent", "w", "--scope", "message:read", "--ttl", c.ttl}
		if got := Run(args, &out, &errb); got != ExitUsage || !strings.Contains(errb.String(), c.want) {
			t.Errorf("ttl %s: code %d stderr %q, want %q", c.ttl, got, errb.String(), c.want)
		}
	}
}

func TestExitCodes(t *testing.T) {
	var out, errb bytes.Buffer
	empty := t.TempDir()
	cases := []struct {
		args []string
		code int
	}{
		{nil, ExitUsage},
		{[]string{"nope"}, ExitUsage},
		{[]string{"help"}, ExitOK},
		{[]string{"version"}, ExitOK},
		{[]string{"send", "--data-dir", empty, "--to", "b", "--text", "x"}, ExitNoDaemon},
		{[]string{"send", "--data-dir", empty}, ExitUsage},
		{[]string{"daemon", "--data-dir", empty}, ExitConfig}, // never creates a store
		{[]string{"mcp", "--nope"}, ExitUsage},
	}
	for _, c := range cases {
		out.Reset()
		errb.Reset()
		if got := Run(c.args, &out, &errb); got != c.code {
			t.Errorf("Run(%v) = %d, want %d (stderr %q)", c.args, got, c.code, errb.String())
		}
	}
}

func TestEveryCommandNamesASpecSection(t *testing.T) {
	for _, c := range Commands {
		if strings.TrimSpace(c.Spec) == "" || c.Summary == "" {
			t.Errorf("command %q lacks spec reference or summary", c.Name)
		}
	}
}
