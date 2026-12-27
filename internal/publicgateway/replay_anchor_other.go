//go:build !linux && !darwin

package publicgateway

import "os"

// Without a native exchange, move the existing anchor onto tmp under the
// store and data-root locks. The root lock prevents first provisioning
// in any replay directory while the anchor name is absent.
func exchangeReplayAnchor(root *os.Root, tmp string) error {
	staged := tmp + ".new"
	if err := root.Link(tmp, staged); err != nil {
		return err
	}
	defer root.Remove(staged)
	if err := root.Rename(replayAnchorName, tmp); err != nil {
		return err
	}
	return root.Link(staged, replayAnchorName)
}

func exchangeAuditAnchor(root *os.Root, tmp string) error {
	staged := tmp + ".new"
	if err := root.Link(tmp, staged); err != nil {
		return err
	}
	defer root.Remove(staged)
	if err := root.Rename(auditAnchorName, tmp); err != nil {
		return err
	}
	return root.Link(staged, auditAnchorName)
}
