package config

import (
	"encoding/json"
)

// PublicGatewaySchemaVersion is the only public_gateway schema version this
// build accepts. A different version refuses enablement rather than guessing.
const PublicGatewaySchemaVersion = 1

// PublicGatewayConfig is the optional public A2A gateway configuration. Its
// zero value (and an absent block) means the gateway is completely off: no
// listener, no socket, no background reload, no card, and no gateway audit
// events. Validation of an enabled block is in internal/publicgateway; this
// package only carries the schema so an invalid gateway block cannot stop the
// daemon from reading its configuration.
type PublicGatewayConfig struct {
	SchemaVersion  int                       `json:"schema_version,omitempty"`
	Enabled        bool                      `json:"enabled,omitempty"`
	GatewayID      string                    `json:"gateway_id,omitempty"`
	Listen         string                    `json:"listen,omitempty"`
	AdvertiseURL   string                    `json:"advertise_url,omitempty"`
	AllowedHosts   []string                  `json:"allowed_hosts,omitempty"`
	AllowedOrigins []string                  `json:"allowed_origins,omitempty"`
	GatewayAgent   string                    `json:"gateway_agent,omitempty"`
	Auth           PublicGatewayAuthConfig   `json:"auth,omitempty"`
	TLS            PublicGatewayTLSConfig    `json:"tls,omitempty"`
	Proxy          PublicGatewayProxyConfig  `json:"proxy,omitempty"`
	Revocation     PublicGatewayRevocation   `json:"revocation,omitempty"`
	Card           PublicGatewayCardConfig   `json:"card,omitempty"`
	Limits         PublicGatewayLimitsConfig `json:"limits,omitempty"`
	Audit          PublicGatewayAuditConfig  `json:"audit,omitempty"`
	parseErr       error
}

// PublicGatewayAuthConfig selects the caller authentication mode and the
// registry, clock, replay, and storage settings that go with it.
type PublicGatewayAuthConfig struct {
	Mode                  string `json:"mode,omitempty"`
	CallerRegistryFile    string `json:"caller_registry_file,omitempty"`
	MaxClockSkewSeconds   int    `json:"max_clock_skew_seconds,omitempty"`
	NonceRetentionSeconds int    `json:"nonce_retention_seconds,omitempty"`
	ReplayStoreDir        string `json:"replay_store_dir,omitempty"`
}

// PublicGatewayTLSConfig selects gateway-terminated TLS or a trusted reverse
// proxy with a restricted backend.
type PublicGatewayTLSConfig struct {
	Mode     string `json:"mode,omitempty"`
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
	// TrustRootsFile is an optional PEM bundle of trust anchors used to verify
	// the served chain at startup and reload. Empty uses the operating system
	// roots; private roots and self-signed certificates must be listed here
	// explicitly.
	TrustRootsFile string `json:"trust_roots_file,omitempty"`
	MinVersion     string `json:"min_version,omitempty"`
}

// PublicGatewayProxyConfig controls which sources may supply forwarded
// connection metadata.
type PublicGatewayProxyConfig struct {
	TrustedCIDRs               []string `json:"trusted_cidrs,omitempty"`
	RequireHTTPSForwardedProto bool     `json:"require_https_forwarded_proto,omitempty"`
	TrustForwardedFor          bool     `json:"trust_forwarded_for,omitempty"`
}

// PublicGatewayRevocation bounds how quickly a caller registry change takes
// effect and how long a cached registry may be used.
type PublicGatewayRevocation struct {
	ReloadIntervalSeconds int `json:"reload_interval_seconds,omitempty"`
	MaxStalenessSeconds   int `json:"max_staleness_seconds,omitempty"`
}

// PublicGatewayCardConfig controls the optional minimal public Agent Card.
type PublicGatewayCardConfig struct {
	Enabled bool   `json:"enabled,omitempty"`
	Name    string `json:"name,omitempty"`
}

// PublicGatewayAuditConfig controls the durable gateway decision stream. An
// enabled public gateway cannot turn audit off or allow sends to proceed when
// audit storage is unavailable.
type PublicGatewayAuditConfig struct {
	Enabled                 bool   `json:"enabled,omitempty"`
	EventStream             string `json:"event_stream,omitempty"`
	FailClosedOnUnavailable bool   `json:"fail_closed_on_unavailable,omitempty"`
}

// PublicGatewayLimitsConfig holds the operator-configurable resource budgets.
// Every value is validated against a fixed hard maximum in
// internal/publicgateway; the defaults below are the approved initial budgets.
type PublicGatewayLimitsConfig struct {
	MaxHeaderBytes                     int `json:"max_header_bytes,omitempty"`
	MaxBodyBytes                       int `json:"max_body_bytes,omitempty"`
	MaxTextBytes                       int `json:"max_text_bytes,omitempty"`
	MaxResponseBytes                   int `json:"max_response_bytes,omitempty"`
	MaxParts                           int `json:"max_parts,omitempty"`
	MaxContextIDBytes                  int `json:"max_context_id_bytes,omitempty"`
	ReadHeaderTimeoutSeconds           int `json:"read_header_timeout_seconds,omitempty"`
	ReadBodyTimeoutSeconds             int `json:"read_body_timeout_seconds,omitempty"`
	HandlerTimeoutSeconds              int `json:"handler_timeout_seconds,omitempty"`
	WriteTimeoutSeconds                int `json:"write_timeout_seconds,omitempty"`
	IdleTimeoutSeconds                 int `json:"idle_timeout_seconds,omitempty"`
	MaxConnections                     int `json:"max_connections,omitempty"`
	MaxInflightGlobal                  int `json:"max_inflight_global,omitempty"`
	MaxInflightPerCaller               int `json:"max_inflight_per_caller,omitempty"`
	RatePerCallerPerMinute             int `json:"rate_per_caller_per_minute,omitempty"`
	BurstPerCaller                     int `json:"burst_per_caller,omitempty"`
	RateUnauthenticatedPerSourcePerMin int `json:"rate_unauthenticated_per_source_per_minute,omitempty"`
	BurstUnauthenticatedPerSource      int `json:"burst_unauthenticated_per_source,omitempty"`
	MaxPendingPerCaller                int `json:"max_pending_per_caller,omitempty"`
	GatewayQueueSharePercent           int `json:"gateway_queue_share_percent,omitempty"`
	MaxDeadlineSeconds                 int `json:"max_deadline_seconds,omitempty"`
	DefaultDeadlineSeconds             int `json:"default_deadline_seconds,omitempty"`
}

// DefaultPublicGatewayLimits returns the approved initial numeric budgets from
// the Stage 4.2 design. An operator may tune each value within its fixed hard
// maximum.
func DefaultPublicGatewayLimits() PublicGatewayLimitsConfig {
	return PublicGatewayLimitsConfig{
		MaxHeaderBytes:                     16384,
		MaxBodyBytes:                       1048576,
		MaxTextBytes:                       8192,
		MaxResponseBytes:                   16384,
		MaxParts:                           8,
		MaxContextIDBytes:                  64,
		ReadHeaderTimeoutSeconds:           5,
		ReadBodyTimeoutSeconds:             10,
		HandlerTimeoutSeconds:              15,
		WriteTimeoutSeconds:                15,
		IdleTimeoutSeconds:                 30,
		MaxConnections:                     64,
		MaxInflightGlobal:                  32,
		MaxInflightPerCaller:               2,
		RatePerCallerPerMinute:             60,
		BurstPerCaller:                     10,
		RateUnauthenticatedPerSourcePerMin: 60,
		BurstUnauthenticatedPerSource:      20,
		MaxPendingPerCaller:                50,
		GatewayQueueSharePercent:           25,
		MaxDeadlineSeconds:                 3600,
		DefaultDeadlineSeconds:             300,
	}
}

// ParseError reports why the public_gateway block could not be decoded. It is
// deliberately not a configuration load error: a malformed gateway block
// disables the gateway and is reported by the gateway's own diagnostics, not
// by refusing the daemon's direct service.
func (c *PublicGatewayConfig) ParseError() error {
	if c == nil {
		return nil
	}
	return c.parseErr
}

// UnmarshalJSON decodes a public_gateway block without letting a malformed
// block fail the whole configuration. When decoding fails it keeps a
// best-effort enabled flag so an operator who tried to enable the gateway gets
// a refusal diagnostic, while a disabled block with stale partial fields stays
// silent.
func (c *PublicGatewayConfig) UnmarshalJSON(data []byte) error {
	type shape PublicGatewayConfig
	var decoded shape
	if err := json.Unmarshal(data, &decoded); err != nil {
		c.parseErr = err
		*c = PublicGatewayConfig{parseErr: err}
		var probe struct {
			Enabled json.RawMessage `json:"enabled"`
		}
		if jerr := json.Unmarshal(data, &probe); jerr == nil && len(probe.Enabled) > 0 {
			var enabled bool
			if berr := json.Unmarshal(probe.Enabled, &enabled); berr == nil {
				c.Enabled = enabled
			} else {
				// A malformed enabled value is an attempted enablement, not a
				// disabled block: report it rather than silently ignoring it.
				c.Enabled = true
			}
		}
		return nil
	}
	*c = PublicGatewayConfig(decoded)
	c.parseErr = nil
	return nil
}
