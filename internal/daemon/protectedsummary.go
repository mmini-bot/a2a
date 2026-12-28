package daemon

import (
	"net/http"

	"github.com/mmini-bot/a2a/internal/delegationcheck"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// apiProtectedSummary is GET /local/v1/protected/summary: the read-only
// operator view of the protected delegation node, shared with the CLI
// summary/check commands. It is operator-only (an agent-scoped bearer is
// refused like the other protected operator endpoints), takes no store or
// daemon lock and mutates nothing.
func (n *Node) apiProtectedSummary(r *http.Request) (any, error) {
	if err := operatorOnly(r, "protected summary"); err != nil {
		return nil, err
	}
	report, err := delegationcheck.Summary(n.dataDir)
	if err != nil {
		return nil, apiErr(localapi.CodeInternal, "protected summary unavailable")
	}
	return report, nil
}
