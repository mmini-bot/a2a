//go:build !linux

package acceptance

import "errors"

// procSample is one reading of a daemon's CPU and memory use.
type procSample struct {
	CPUSeconds float64
	RSSKiB     int64
}

// sampleProc is unavailable off Linux. The benchmark host is Linux; on any other
// platform the report omits the resource columns rather than printing zeros, which
// would read as "measured and near zero" instead of "not measured".
func sampleProc(pid int) (procSample, error) {
	return procSample{}, errors.New("resource sampling needs /proc: run the benchmarks on Linux")
}
