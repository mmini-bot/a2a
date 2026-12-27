package doctor

import (
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/publicgateway"
	"github.com/mmini-bot/a2a/internal/roster"
)

// checkPublicGateway validates the optional public_gateway block with the same
// rules the daemon applies at startup. It is a read-only configuration check:
// the live listener state is reported separately by the daemon's local health
// endpoint.
func checkPublicGateway(rep *Report, cfg *config.Config, dataDir string, rs *roster.Store) {
	const name = "public_gateway"
	if cfg == nil {
		rep.add(name, Unknown, "configuration is unavailable")
		return
	}
	if !cfg.PublicGateway.Enabled {
		rep.add(name, Pass, "public gateway disabled (default)")
		return
	}
	pg := cfg.PublicGateway
	err := publicgateway.Validate(&pg, publicgateway.Deps{
		DataDir: dataDir,
		Now:     time.Now(),
		RosterAgent: func(agent string) bool {
			if rs == nil {
				return false
			}
			r, _ := rs.Current()
			if r == nil {
				return false
			}
			rn, ok := r.Lookup(cfg.NodeID)
			return ok && rn.HasAgent(agent)
		},
	})
	if err != nil {
		rep.add(name, Fail, "public gateway configuration refused: %v", err)
		return
	}
	rep.add(name, Pass, "public gateway configuration valid (enabled); see daemon health for listener state")
}
