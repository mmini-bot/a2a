//go:build !windows

package service

// No SCM exists on this platform, and pretending otherwise would be the worst
// kind of adapter: an install that says "loaded" on a supervisor that is not
// there. Every call answers ErrNoSCM, so `a2a daemon --service` and a
// `Plan{OS: "windows"}` without a fake SCM fail by name instead of silently
// doing nothing. The systemd and launchd units are not reached through this
// interface at all.
type noSCM struct{}

func (noSCM) Install(ServiceSpec) error { return ErrNoSCM }
func (noSCM) Update(ServiceSpec) error  { return ErrNoSCM }
func (noSCM) Query(string) (QueryState, error) {
	return QueryState{}, ErrNoSCM
}
func (noSCM) Start(string) error                { return ErrNoSCM }
func (noSCM) Stop(string) error                 { return ErrNoSCM }
func (noSCM) Delete(string) error               { return ErrNoSCM }
func (noSCM) SetStartType(string, string) error { return ErrNoSCM }
func (noSCM) Kill(string) (int, error)          { return 0, ErrNoSCM }
func (noSCM) Dispatch(string, func(Reporter, <-chan Control) int) (int, error) {
	return 0, ErrNoSCM
}

// RealSCM on this platform is the one that says there is none.
func RealSCM() SCM { return noSCM{} }
