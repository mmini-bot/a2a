// Package config resolves the data directory and enforces the local-disk rule
// (SPEC 5): state lives on the internal system disk only, and the daemon stops
// with DATA_DIR_LOST rather than re-creating an empty store.
package config

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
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

// VaultConfig names the secrets-host pickup endpoint that can turn a signed
// export ticket into bytes. URL is the vault base URL and Aud is the audience
// string a ticket for that vault carries; both must be set before a holder can
// issue an export ticket. TTLSeconds is the short ticket lifetime (default 10m),
// always capped by the grant's own NotAfter.
type VaultConfig struct {
	URL        string `json:"url,omitempty"`
	Aud        string `json:"aud,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	// Pin is the optional sha256 SPKI pin of a private/self-signed vault TLS
	// certificate. When set, the holder's /health preflight verifies the vault
	// certificate against this pin instead of the system trust store.
	Pin string `json:"pin,omitempty"`
}

// RelayConfig selects the optional hub. Enabled false (the zero value) keeps
// the historical no-relay behaviour. Hub is the roster node id that stores
// sealed envelopes. It does not decrypt them.
type RelayConfig struct {
	Enabled bool   `json:"enabled,omitempty"`
	Hub     string `json:"hub,omitempty"`
}

// GoogleA2AConfig is the separate public A2A gateway. Listen empty disables it.
// TokenFile is the bearer outside clients must present. Agent is the local
// agent the gateway sends as. Peer is the default native recipient when a
// message does not name one.
type GoogleA2AConfig struct {
	Listen    string `json:"listen,omitempty"`
	Agent     string `json:"agent,omitempty"`
	TokenFile string `json:"token_file,omitempty"`
	Peer      string `json:"peer,omitempty"`
}

// Config is dataDir/config.json, written once by `a2a init`.
type Config struct {
	NodeID                       string `json:"node_id"`
	DelegationPolicyEnabled      bool   `json:"delegation_policy_enabled,omitempty"`
	DelegationPolicyKey          string `json:"delegation_policy_key,omitempty"`
	DelegationDomain             string `json:"delegation_domain,omitempty"`
	DelegationStatusEnabled      bool   `json:"delegation_status_enabled,omitempty"`
	DelegationStatusRuleID       string `json:"delegation_status_rule_id,omitempty"`
	DelegationIssuerEnabled      bool   `json:"delegation_issuer_enabled,omitempty"`
	DelegationIssuerRuleID       string `json:"delegation_issuer_rule_id,omitempty"`
	DelegationReceiverEnabled    bool   `json:"delegation_receiver_enabled,omitempty"`
	DelegationClockEnabled       bool   `json:"delegation_clock_enabled,omitempty"`
	DelegationClockUncertaintyMS int    `json:"delegation_clock_uncertainty_ms,omitempty"`
	ProtectionEnabled            bool   `json:"protection_enabled,omitempty"`
	// Listen is the peer listener bind address; empty means no listener.
	Listen string `json:"listen"`
	// Advertise is the URL put in the roster for this node (empty: none).
	Advertise string `json:"advertise"`
	// APIAddr is the local API bind address; it must be loopback.
	APIAddr string `json:"api_addr"`
	// CoordinatorKey is the Captain's public key ("captain" in a v2 roster
	// envelope); it is the one key a node cannot run without, and the only
	// one a v1 roster needs.
	CoordinatorKey string `json:"coordinator_key"`
	// MateKey and RecoveryKey are the other two keys of the v2 roster set:
	// the Mate's key and the offline recovery key. Empty means not pinned;
	// a v2 roster signed by a key this node does not pin is refused.
	MateKey     string `json:"mate_key,omitempty"`
	RecoveryKey string `json:"recovery_key,omitempty"`
	// CoordinatorKeyNext, MateKeyNext and RecoveryKeyNext are the declared
	// successors during a key rotation: a node accepts a roster signed by the
	// successor while both keys are pinned, and installing a roster the
	// successor signed retires the old key (roster/rotation.json). The
	// retirement record lives with the roster store, so these pins may be
	// cleaned up after the rotation completes; until they are, both keys are
	// accepted for stored history and only the successor signs new rosters.
	CoordinatorKeyNext string `json:"coordinator_key_next,omitempty"`
	MateKeyNext        string `json:"mate_key_next,omitempty"`
	RecoveryKeyNext    string `json:"recovery_key_next,omitempty"`
	// KeyRotationStart is when the successor keys were pinned (RFC 3339). The
	// key a successor replaces signs rosters for 24 hours from here; a missing
	// value means the window cannot be measured, and the old key is refused
	// (fail closed). A value that cannot be read refuses the start.
	KeyRotationStart string `json:"key_rotation_start,omitempty"`
	// RequireAgentKeys turns the migration fallback off (batch nineteen, part
	// B): with it set, a send as an agent that has no key of its own on this
	// host is refused instead of being signed by the host key. The default is
	// off so an existing host keeps working; `a2a doctor` names how many agents
	// are still on the host key either way.
	RequireAgentKeys bool `json:"require_agent_keys,omitempty"`
	// BackoffCapSec optionally lowers the direct-retry backoff ceiling from
	// the SPEC default of 300 s. Zero means 300 s; valid values are 1..300.
	BackoffCapSec int `json:"backoff_cap_sec,omitempty"`
	// InboxBacklogWarn is how old an unacknowledged inbox message may be
	// before `a2a doctor` warns about it, as a duration ("12h", "2h"). Empty
	// means half the protocol's message lifetime. The threshold is per node
	// because a node that is asked continuously can afford a short one and a
	// pure worker can use the deadline itself (batch twenty-four, item B).
	InboxBacklogWarn string `json:"inbox_backlog_warn,omitempty"`
	// Vault is the optional slice-2 export pickup endpoint. Empty means this
	// holder cannot issue export tickets: a redeem answers vault_unavailable and
	// does not spend the grant (fail closed, SPEC 7 / slice-2 decision A).
	Vault VaultConfig `json:"vault,omitempty"`
	// Relay is the optional hub. Enabled defaults to false. While it is false
	// this node never deposits or fetches, and the no-relay guarantees hold.
	Relay RelayConfig `json:"relay,omitempty"`
	// GoogleA2A is the optional legacy public-protocol gateway. It is
	// loopback-only and deprecated; non-loopback exposure requires
	// PublicGateway. An empty Listen leaves it off, which is the default.
	GoogleA2A GoogleA2AConfig `json:"google_a2a,omitempty"`
	// PublicGateway is the optional Stage 4.2 public A2A gateway. Its zero
	// value (or absent block) is completely off and does nothing.
	PublicGateway PublicGatewayConfig `json:"public_gateway,omitempty"`
	Marker        string              `json:"marker"`
	Volume        string              `json:"volume"`
}

// BackoffCap returns the configured direct-retry backoff ceiling (SPEC 3).
// Zero or an invalid value falls back to the 300 s protocol ceiling.
func (c *Config) BackoffCap() time.Duration {
	n := c.BackoffCapSec
	if n <= 0 || n > 300 {
		n = 300
	}
	return time.Duration(n) * time.Second
}

// Keyring returns the roster keys this node pins: the coordinator (captain)
// key, plus the mate and offline recovery keys when they are configured. A
// node with only the coordinator key can verify v1 rosters and nothing v2.
func (c *Config) Keyring() (roster.Keyring, error) {
	var kr roster.Keyring
	for _, k := range []struct {
		name string
		val  string
		dst  *ed25519.PublicKey
	}{
		{"coordinator_key", c.CoordinatorKey, &kr.Captain},
		{"mate_key", c.MateKey, &kr.Mate},
		{"recovery_key", c.RecoveryKey, &kr.Recovery},
		{"coordinator_key_next", c.CoordinatorKeyNext, &kr.CaptainNext},
		{"mate_key_next", c.MateKeyNext, &kr.MateNext},
		{"recovery_key_next", c.RecoveryKeyNext, &kr.RecoveryNext},
	} {
		if k.val == "" {
			continue
		}
		p, err := identity.ParseSignKey(k.val)
		if err != nil {
			return kr, fmt.Errorf("%s: %w", k.name, err)
		}
		*k.dst = p
	}
	if c.KeyRotationStart != "" {
		t, err := time.Parse(time.RFC3339, c.KeyRotationStart)
		if err != nil {
			return kr, fmt.Errorf("key_rotation_start %q is not an RFC 3339 time: %w", c.KeyRotationStart, err)
		}
		kr.RotationStart = t
	}
	return kr, nil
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
	if _, err := fsutil.WriteFileAtomic(filepath.Join(dataDir, markerFile), []byte(c.Marker+"\n"), 0o600); err != nil {
		return err
	}
	vol, err := volumeID(dataDir)
	if err != nil {
		return err
	}
	c.Volume = vol
	_, err = fsutil.WriteJSONAtomic(filepath.Join(dataDir, configFile), c, 0o600)
	return err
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
	for _, rule := range []struct {
		enabled bool
		id      string
		name    string
	}{{c.DelegationStatusEnabled, c.DelegationStatusRuleID, "delegation_status_rule_id"}, {c.DelegationIssuerEnabled, c.DelegationIssuerRuleID, "delegation_issuer_rule_id"}} {
		if rule.enabled {
			id := rule.id
			if len(id) == 0 || len(id) > 128 || strings.IndexFunc(id, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
				return nil, errors.New("invalid " + rule.name)
			}
		}
	}
	if c.DelegationPolicyEnabled {
		if _, err := c.PolicyPublicKey(); err != nil {
			return nil, err
		}
	}
	if c.DelegationReceiverEnabled && (!c.ProtectionEnabled || !c.DelegationPolicyEnabled) {
		return nil, errors.New("delegation_receiver_enabled requires protection_enabled and delegation_policy_enabled")
	}
	if c.DelegationClockEnabled && (c.DelegationClockUncertaintyMS < 1 || c.DelegationClockUncertaintyMS > 2000) {
		return nil, errors.New("delegation_clock_uncertainty_ms must be 1..2000 when delegation_clock_enabled is set")
	}
	if c.BackoffCapSec < 0 || c.BackoffCapSec > 300 {
		return nil, fmt.Errorf("backoff_cap_sec %d is outside 1..300", c.BackoffCapSec)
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
		// Older macOS builds recorded st_dev, which APFS can renumber across a
		// reboot. Keep those existing nodes working; new nodes record uuid:.
		if runtime.GOOS == "darwin" && strings.HasPrefix(c.Volume, "dev:") && strings.HasPrefix(vol, "uuid:") {
			return nil
		}
		return fmt.Errorf("%w: volume changed (%s, was %s)", ErrDataDirLost, vol, c.Volume)
	}
	return nil
}

// PolicyPublicKey parses the configured policy authority's canonical signing key.
func (c *Config) PolicyPublicKey() (ed25519.PublicKey, error) {
	pub, err := identity.ParseSignKey(c.DelegationPolicyKey)
	if err != nil || identity.SignKeyString(pub) != c.DelegationPolicyKey {
		return nil, fmt.Errorf("delegation_policy_key must be a canonical ed25519 public key")
	}
	return pub, nil
}
