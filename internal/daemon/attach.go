package daemon

// Attach confinement on the daemon side (design v0.1 section 2.8). A path
// attachment is confined to A2A_ATTACH_ROOT and opened once, with no symlink
// followed; attach_data carries bytes the client already opened under its own
// root and never names a path here.

import (
	"log/slog"
	"os"

	"github.com/mmini-bot/a2a/internal/attach"
)

// attachPolicy is the daemon's resolved attachment roots. No roots means path
// attachments are disabled (fail closed), not "anywhere".
type attachPolicy struct {
	roots []attach.Root
}

// nodeAttachPolicy reads A2A_ATTACH_ROOT once at start-up. A root that does
// not resolve disables path attachments with a warning; it is never silently
// replaced by a looser value.
func nodeAttachPolicy(log *slog.Logger) attachPolicy {
	raw := attach.SplitList(os.Getenv("A2A_ATTACH_ROOT"))
	if len(raw) == 0 {
		return attachPolicy{}
	}
	roots, err := attach.ResolveRoots(raw)
	if err != nil {
		log.Warn("A2A_ATTACH_ROOT is unusable; path attachments are disabled", "err", err.Error())
		return attachPolicy{}
	}
	return attachPolicy{roots: roots}
}
