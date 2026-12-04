// Package config resolves the data directory and enforces the local-disk rule
// (SPEC 5): state lives on the internal system disk only, and the daemon stops
// with DATA_DIR_LOST rather than re-creating an empty store.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"a2a/internal/fsutil"
	"a2a/internal/ids"
)

// ErrDataDirLost is returned when the data directory's volume or marker changed.
var ErrDataDirLost = errors.New("DATA_DIR_LOST")

// DefaultDataDir returns the service data directory for an OS (SPEC 9).
func DefaultDataDir(goos string) string {
	switch goos {
	case "linux":
		return "/var/lib/a2a"
	case "darwin":
		return "/Library/Application Support/a2a"
	case "windows":
		return `C:\ProgramData\a2a`
	default:
		return ""
	}
}

// Current returns DefaultDataDir for the running OS.
func Current() string { return DefaultDataDir(runtime.GOOS) }

// Config is dataDir/config.json, written once by `a2a init`.
type Config struct {
	NodeID string `json:"node_id"`
	// Listen is the peer listener bind address; empty means no listener.
	Listen string `json:"listen"`
	// Advertise is the URL put in the roster for this node (empty: none).
	Advertise string `json:"advertise"`
	// APIAddr is the local API bind address; it must be loopback.
	APIAddr        string `json:"api_addr"`
	CoordinatorKey string `json:"coordinator_key"`
	Marker         string `json:"marker"`
	Volume         string `json:"volume"`
}

const (
	configFile = "config.json"
	markerFile = "a2a.marker"
)

// Init creates the data directory layout, marker and config. It refuses an
// existing config.
func Init(dataDir string, c *Config) error {
	if _, err := os.Stat(filepath.Join(dataDir, configFile)); err == nil {
		return errors.New("data directory already initialised")
	}
	if host, _, err := net.SplitHostPort(c.APIAddr); err != nil || !isLoopback(host) {
		return fmt.Errorf("local API address %q must be 127.0.0.1:<port>", c.APIAddr)
	}
	for _, d := range []string{"", "keys", "roster", "state", "blobs/sha256", "blobs/partial", "log", "run"} {
		if err := os.MkdirAll(filepath.Join(dataDir, d), 0o700); err != nil {
			return err
		}
	}
	c.Marker = ids.Random(16)
	if err := fsutil.WriteFileAtomic(filepath.Join(dataDir, markerFile), []byte(c.Marker+"\n"), 0o600); err != nil {
		return err
	}
	vol, err := volumeID(dataDir)
	if err != nil {
		return err
	}
	c.Volume = vol
	return fsutil.WriteJSONAtomic(filepath.Join(dataDir, configFile), c, 0o600)
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Load reads config.json. A missing file is DATA_DIR_LOST: the daemon never
// creates a store; only `a2a init` does.
func Load(dataDir string) (*Config, error) {
	var c Config
	if err := fsutil.ReadJSON(filepath.Join(dataDir, configFile), &c); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s has no config.json (run `a2a init` once; the daemon never re-creates a store)", ErrDataDirLost, dataDir)
		}
		return nil, err
	}
	return &c, nil
}

// CheckLocal verifies dataDir still carries its init marker on the volume it
// was initialised on.
func CheckLocal(dataDir string, c *Config) error {
	b, err := os.ReadFile(filepath.Join(dataDir, markerFile))
	if err != nil {
		return fmt.Errorf("%w: marker unreadable: %v", ErrDataDirLost, err)
	}
	if strings.TrimSpace(string(b)) != c.Marker {
		return fmt.Errorf("%w: marker changed", ErrDataDirLost)
	}
	vol, err := volumeID(dataDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDataDirLost, err)
	}
	if vol != c.Volume {
		return fmt.Errorf("%w: volume changed (%s, was %s)", ErrDataDirLost, vol, c.Volume)
	}
	return nil
}
