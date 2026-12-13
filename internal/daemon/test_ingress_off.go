//go:build !a2atest

package daemon

import "net/http"

// registerTestIngress is a no-op in every build except the bench build. The
// replay route exists only in a binary compiled with -tags a2atest, so no
// environment variable can open an ingress path that skips peer authentication
// on a shipping daemon.
func registerTestIngress(mux *http.ServeMux, n *Node) {}
