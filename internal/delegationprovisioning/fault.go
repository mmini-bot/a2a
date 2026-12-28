package delegationprovisioning

import "time"

// stagingNow is the clock used by staging reconciliation and pre-begin
// provisioning. Tests may replace it to advance past the challenge lifetime.
var stagingNow = func() time.Time { return time.Now().UTC() }

// InjectStagingClock replaces the staging clock and returns a restore function.
func InjectStagingClock(fn func() time.Time) (restore func()) {
	prev := stagingNow
	stagingNow = fn
	return func() { stagingNow = prev }
}

// InjectFaultAfterManifestAppend installs a fault seam that runs after a
// manifest entry is durable. The returned function restores the previous seam.
func InjectFaultAfterManifestAppend(fn func(Entry) error) (restore func()) {
	prev := faultAfterManifestAppend
	faultAfterManifestAppend = fn
	return func() { faultAfterManifestAppend = prev }
}

// InjectFaultAfterLifecycleEvent installs a fault seam that runs after the
// primary lifecycle_transition event is durable, before any accompanying
// extra event such as containment's integrity_failure event.
func InjectFaultAfterLifecycleEvent(fn func(Entry) error) (restore func()) {
	prev := faultAfterLifecycleEvent
	faultAfterLifecycleEvent = fn
	return func() { faultAfterLifecycleEvent = prev }
}
