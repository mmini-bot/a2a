// Package service is the contract between the daemon and the per-OS service
// units (SPEC 9). The units themselves are written by the cluster's agents;
// this package only defines what they must provide and call.
package service

import (
	"errors"
	"time"
)

// Contract values every unit must honour.
const (
	ExitRequestedStop = 0
	ExitConfigError   = 78 // do not restart
	StopTimeout       = 10 * time.Second
	RestartDelay      = 10 * time.Second
)

// Unit describes the per-OS service unit the adapters install.
type Unit struct {
	OS      string
	Kind    string
	Name    string
	Account string
	DataDir string
}

// Units lists the normative unit shape per OS.
var Units = []Unit{
	{"linux", "systemd system unit", "a2a.service", "a2a", "/var/lib/a2a"},
	{"darwin", "LaunchDaemon", "org.a2a.daemon", "_a2a", "/Library/Application Support/a2a"},
	{"windows", "SCM service, Automatic (Delayed Start)", "a2a", `NT SERVICE\a2a`, `C:\ProgramData\a2a`},
}

// ErrAdapterNotProvided means no per-OS adapter has been supplied yet.
var ErrAdapterNotProvided = errors.New("service adapter not provided (written by cluster agents)")

// Adapter is implemented per OS outside this repository's core.
type Adapter interface {
	Install(u Unit, binaryPath string) error
	Uninstall(u Unit) error
	Status(u Unit) (string, error)
}

// Registered is the adapter for the running OS, if any.
var Registered Adapter

// Install delegates to the registered adapter.
func Install(u Unit, binaryPath string) error {
	if Registered == nil {
		return ErrAdapterNotProvided
	}
	return Registered.Install(u, binaryPath)
}
