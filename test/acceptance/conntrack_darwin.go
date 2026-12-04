//go:build darwin

package acceptance

// startOSConnMonitor on macOS adds no OS-level sampler: T8 asserts on the
// connection records both daemons keep in-process (exact establish and close
// instants, GET /local/v1/conns), which needs no /proc and no lsof parsing.
func startOSConnMonitor(ports ...int) (osMonitor, string, error) {
	return nil, "none on darwin; daemons' in-process records are the measurement", nil
}
