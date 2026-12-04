//go:build !linux && !darwin

package daemon

// maxRSSBytes is not measured on this OS; -1 says so.
func maxRSSBytes() int64 { return -1 }
