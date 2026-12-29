package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func runProtectedProbe(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("probe", stderr)
	rule := fs.String("rule", "", "installed rule id to probe")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *rule == "" {
		return usageErr("--rule RULE_ID is required")
	}
	c, err := client(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	var res localapi.ProtectedProbeResponse
	if err := c.Do("POST", "/local/v1/protected/probe",
		&localapi.ProtectedProbeRequest{RuleID: *rule}, &res); err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "rule_id: %s\n", res.RuleID)
	if res.Issuer != "" {
		fmt.Fprintf(stdout, "issuer: %s\n", res.Issuer)
	}
	if res.AudienceNode != "" {
		fmt.Fprintf(stdout, "audience_node: %s\n", res.AudienceNode)
	}
	fmt.Fprintf(stdout, "qualified: %t\n", res.Qualified)
	if res.Qualified {
		fmt.Fprintf(stdout, "protection: %s\n", res.Protection)
		if len(res.Freshness) > 0 {
			fmt.Fprintf(stdout, "freshness: %s\n", res.Freshness[0])
		}
		if len(res.ProtocolVersions) > 0 {
			fmt.Fprintf(stdout, "protocol_versions: %v\n", res.ProtocolVersions)
		}
		if len(res.CredentialVersions) > 0 {
			fmt.Fprintf(stdout, "credential_versions: %v\n", res.CredentialVersions)
		}
	}
	for _, d := range res.Diagnostics {
		fmt.Fprintf(stdout, "diagnostic: %s: %s\n", d.Code, d.Message)
		fmt.Fprintf(stderr, "probe: %s: %s\n", d.Code, d.Message)
	}
	return nil
}
