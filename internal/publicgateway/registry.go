package publicgateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// RegistryFile is the protected local JSON document. Replace it atomically,
// increasing Revision on each change. An empty callers array revokes all.
// Caller and key identifiers use the same bounded syntax as gateway IDs.
// All members are required except those marked omitempty.
type RegistryFile struct {
	SchemaVersion int              `json:"schema_version"`
	Revision      uint64           `json:"revision"`
	Callers       []RegistryCaller `json:"callers"`
}

type RegistryCaller struct {
	CallerID            string        `json:"caller_id"`
	GatewayAgent        string        `json:"gateway_agent"`
	Enabled             bool          `json:"enabled"`
	Keys                []RegistryKey `json:"keys"`
	AllowedDestinations []Destination `json:"allowed_destinations"`
	DefaultDestination  *Destination  `json:"default_destination,omitempty"`
	Limits              CallerLimits  `json:"limits"`
}

// RegistryKey uses padded standard base64 and a half-open UTC millisecond
// interval. Up to two keys may coexist for rotation, each with its own expiry.
type RegistryKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Enabled   bool   `json:"enabled"`
	Revoked   bool   `json:"revoked"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

type Destination struct {
	Node  string `json:"node"`
	Agent string `json:"agent,omitempty"`
}

type CallerLimits struct {
	RatePerMinute      int `json:"rate_per_minute"`
	Burst              int `json:"burst"`
	MaxInflight        int `json:"max_inflight"`
	MaxTextBytes       int `json:"max_text_bytes"`
	MaxPending         int `json:"max_pending"`
	MaxDeadlineSeconds int `json:"max_deadline_seconds"`
}

func (l CallerLimits) valid(max config.PublicGatewayLimitsConfig) bool {
	return l.RatePerMinute > 0 && l.RatePerMinute <= max.RatePerCallerPerMinute &&
		l.Burst > 0 && l.Burst <= max.BurstPerCaller && l.Burst <= l.RatePerMinute &&
		l.MaxInflight > 0 && l.MaxInflight <= max.MaxInflightPerCaller &&
		l.MaxTextBytes > 0 && l.MaxTextBytes <= max.MaxTextBytes &&
		l.MaxPending > 0 && l.MaxPending <= max.MaxPendingPerCaller &&
		l.MaxDeadlineSeconds > 0 && l.MaxDeadlineSeconds <= max.MaxDeadlineSeconds
}

// Caller carries policy for later authorization, including a fresh roster
// check. No registry field can select a different envelope author.
type Caller struct {
	Principal, GatewayAgent, KeyID string
	Revision                       uint64
	AllowedDestinations            []Destination
	DefaultDestination             *Destination
	Limits                         CallerLimits
}

type registeredKey struct {
	caller     Caller
	public     ed25519.PublicKey
	enabled    bool
	start, end time.Time
}

type snapshot struct {
	revision uint64
	digest   [32]byte
	keys     map[string]registeredKey
	loaded   time.Time
}

var (
	ErrRegistryUnavailable = errors.New("public_gateway.auth.caller_registry_file: unavailable or stale")
	errInvalidRegistry     = errors.New("registry schema, caller policy or key is invalid")
)

const timestampLayout = "2006-01-02T15:04:05.000Z"

func timestamp(s string) (time.Time, bool) {
	if len(s) != len(timestampLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(timestampLayout, s)
	return t, err == nil && t.Year() > 0 && t.Format(timestampLayout) == s
}

func decodeBase64(s string, n int) []byte {
	if len(s) != base64.StdEncoding.EncodedLen(n) {
		return nil
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != n || base64.StdEncoding.EncodeToString(b) != s {
		return nil
	}
	return b
}

// Validate the public encoding at enrollment. RFC 8032 section 5.1.3 gives
// x^2 = (y^2-1)/(d*y^2+1). Reject noncanonical and off-curve encodings and
// points of order dividing eight (x=0, y=0, or the doubled point has y=0).
// Only public data enters this check. Signatures use crypto/ed25519.
func validPublicKey(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	b := [32]byte(key)
	b[31] &= 127
	slices.Reverse(b[:])
	y := new(big.Int).SetBytes(b[:])
	one := big.NewInt(1)
	p := new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	if y.Sign() == 0 || y.Cmp(p) >= 0 {
		return false
	}
	yy := new(big.Int).Mul(y, y)
	d := new(big.Int).ModInverse(big.NewInt(121666), p)
	d.Mul(d, big.NewInt(-121665))
	denom := new(big.Int).Mul(d, yy)
	denom.Add(denom, one)
	if denom.ModInverse(denom, p) == nil {
		return false
	}
	xx := new(big.Int).Sub(yy, one)
	xx.Mul(xx, denom)
	sum := new(big.Int).Add(xx, yy)
	return big.Jacobi(xx, p) == 1 && sum.Mod(sum, p).Sign() != 0
}

func readRegistry(root string, cfg config.PublicGatewayConfig) (*snapshot, error) {
	pinned, err := pinDataRoot(root)
	if err != nil {
		return nil, errUnsafeFile
	}
	defer pinned.Close()
	return readRegistryAt(pinned, cfg)
}

func readRegistryAt(dataRoot *pinnedRoot, cfg config.PublicGatewayConfig) (*snapshot, error) {
	if dataRoot == nil || dataRoot.root == nil {
		return nil, errUnsafeFile
	}
	rel, _, err := confinedRelative(dataRoot.abs, cfg.Auth.CallerRegistryFile)
	if err != nil {
		return nil, err
	}
	raw, err := readRegularAt(dataRoot.root, rel, privateState, 1<<20)
	if err != nil {
		return nil, errUnsafeFile
	}
	var doc RegistryFile
	if jcs.Unmarshal(raw, &doc) != nil || doc.SchemaVersion != 1 || doc.Revision == 0 || doc.Callers == nil ||
		!agenttok.ValidAgent(cfg.GatewayAgent) || cfg.GatewayAgent == agenttok.OperatorAgent {
		return nil, errInvalidRegistry
	}
	// Typed decoding alone collapses null and missing members into zero
	// values. Require an exact round trip, including all lifecycle booleans.
	canonical, err := jcs.Transform(raw)
	encoded, marshalErr := jcs.Marshal(doc)
	if err != nil || marshalErr != nil || !bytes.Equal(canonical, encoded) {
		return nil, errInvalidRegistry
	}
	s := &snapshot{revision: doc.Revision, digest: sha256.Sum256(canonical), keys: make(map[string]registeredKey)}
	ids := map[string]bool{}
	publicKeys := map[string]bool{}
	for _, c := range doc.Callers {
		if !validGatewayID(c.CallerID) || ids[c.CallerID] || c.GatewayAgent != cfg.GatewayAgent ||
			c.Keys == nil || len(c.Keys) > 2 || !c.Limits.valid(cfg.Limits) || len(c.AllowedDestinations) == 0 {
			return nil, errInvalidRegistry
		}
		ids[c.CallerID] = true
		allowed := map[Destination]bool{}
		for _, dest := range c.AllowedDestinations {
			if allowed[dest] || !identity.ValidNodeID(dest.Node) ||
				(dest.Agent != "" && (!agenttok.ValidAgent(dest.Agent) || dest.Agent == agenttok.OperatorAgent)) {
				return nil, errInvalidRegistry
			}
			allowed[dest] = true
		}
		if c.DefaultDestination != nil && !allowed[*c.DefaultDestination] {
			return nil, errInvalidRegistry
		}
		for _, k := range c.Keys {
			start, startOK := timestamp(k.NotBefore)
			end, endOK := timestamp(k.NotAfter)
			pub := decodeBase64(k.PublicKey, ed25519.PublicKeySize)
			if _, exists := s.keys[k.KeyID]; exists || !validGatewayID(k.KeyID) || publicKeys[k.PublicKey] ||
				!validPublicKey(pub) || !startOK || !endOK || !start.Before(end) {
				return nil, errInvalidRegistry
			}
			publicKeys[k.PublicKey] = true
			s.keys[k.KeyID] = registeredKey{
				caller: Caller{
					Principal:           "gateway-caller:" + c.CallerID,
					GatewayAgent:        cfg.GatewayAgent,
					KeyID:               k.KeyID,
					Revision:            doc.Revision,
					AllowedDestinations: c.AllowedDestinations,
					DefaultDestination:  c.DefaultDestination,
					Limits:              c.Limits,
				},
				public:  pub,
				enabled: c.Enabled && k.Enabled && !k.Revoked,
				start:   start,
				end:     end,
			}
		}
	}
	return s, nil
}

// Registry readers never wait on file I/O. Run must be scheduled by the local
// lifecycle owner. If it stops, even a previously valid snapshot expires.
type Registry struct {
	root             *pinnedRoot
	ownsRoot         bool
	cfg              config.PublicGatewayConfig
	now              func() time.Time
	interval, maxAge time.Duration
	mu               sync.Mutex
	closed           bool
	last             *snapshot
	current          atomic.Pointer[snapshot]
}

func NewRegistry(root string, cfg config.PublicGatewayConfig, now func() time.Time) (*Registry, error) {
	pinned, err := pinDataRoot(root)
	if err != nil {
		return nil, ErrRegistryUnavailable
	}
	r, err := newRegistryWithRoot(pinned, true, cfg, now)
	if err != nil {
		_ = pinned.Close()
		return nil, err
	}
	return r, nil
}

func newRegistryWithRoot(root *pinnedRoot, ownsRoot bool, cfg config.PublicGatewayConfig, now func() time.Time) (*Registry, error) {
	v := validator{cfg: &cfg}
	v.validateRevocation()
	v.validateLimits()
	if !cfg.Enabled || cfg.Auth.Mode != "signed_request" || len(v.problems) > 0 {
		return nil, ErrRegistryUnavailable
	}
	r := &Registry{root: root, ownsRoot: ownsRoot, cfg: cfg, now: clockOrDefault(now),
		interval: time.Duration(cfg.Revocation.ReloadIntervalSeconds) * time.Second,
		maxAge:   time.Duration(cfg.Revocation.MaxStalenessSeconds) * time.Second,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Registry) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.Reload()
		}
	}
}

// Reload is also the explicit local reload trigger. Keep the revision floor
// after a failure, but remove the serving snapshot immediately.
func (r *Registry) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.root == nil {
		r.current.Store(nil)
		return ErrRegistryUnavailable
	}
	start := r.now()
	s, err := readRegistryAt(r.root, r.cfg)
	age := r.now().Sub(start)
	if err != nil || age < 0 || age >= r.maxAge || (r.last != nil &&
		(start.Before(r.last.loaded) || s.revision < r.last.revision ||
			(s.revision == r.last.revision && s.digest != r.last.digest))) {
		r.current.Store(nil)
		return ErrRegistryUnavailable
	}
	s.loaded = start
	r.last = s
	r.current.Store(s)
	return nil
}

func (r *Registry) Ready() error {
	_, err := r.live(r.now())
	return err
}

// Revision reports the revision of the live registry snapshot. It returns
// false when no live snapshot is available, and is used by local lifecycle
// diagnostics and administrative audit events.
func (r *Registry) Revision() (uint64, bool) {
	if r == nil {
		return 0, false
	}
	s, err := r.live(r.now())
	if err != nil {
		return 0, false
	}
	return s.revision, true
}

func (r *Registry) live(now time.Time) (*snapshot, error) {
	s := r.current.Load()
	if s == nil || now.Before(s.loaded) || now.Sub(s.loaded) >= r.maxAge {
		return nil, ErrRegistryUnavailable
	}
	return s, nil
}

// Close stops this registry from serving its pinned root. A standalone
// registry also closes the root descriptor it owns; a shared root remains the
// authenticator's responsibility.
func (r *Registry) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	r.current.Store(nil)
	if r.ownsRoot && r.root != nil {
		return r.root.Close()
	}
	return nil
}

func (r *Registry) lookup(id string, now time.Time) (registeredKey, error) {
	s, err := r.live(now)
	if err != nil {
		return registeredKey{}, err
	}
	k, ok := s.keys[id]
	if !ok || !k.enabled || now.Before(k.start) || !now.Before(k.end) {
		return registeredKey{}, ErrUnauthorized
	}
	return k, nil
}
