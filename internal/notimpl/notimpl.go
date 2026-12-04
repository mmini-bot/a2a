// Package notimpl holds the sentinel error for behaviour that is named but not
// built yet (exit code 10).
package notimpl

import "errors"

// ErrNotImplemented marks behaviour that is not built yet.
var ErrNotImplemented = errors.New("not implemented yet")
