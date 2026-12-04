package cli

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// The slice-1 subcommand list is part of the deliverable; changing it must be deliberate.
func TestSubcommandList(t *testing.T) {
	want := []string{"ack", "agent", "audit", "blob", "complete", "daemon", "delegation", "doctor", "fleet", "health", "help",
		"inbox", "init", "keys", "mcp", "peers", "reach", "roster", "selftest", "send", "service", "status", "stop", "version"}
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
