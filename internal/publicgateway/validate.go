// Package publicgateway validates the optional Stage 4.2 public A2A gateway
// configuration. Validation is separate from configuration loading: an invalid
// enabled public_gateway block disables only the gateway and never refuses the
// daemon's direct service.
package publicgateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
)

// Fixed hard implementation maxima. These cannot be raised by configuration;
// a value above its maximum refuses gateway enablement.
const (
	MaxHeaderBytes                    = 64 * 1024
	MaxBodyBytes                      = 4 * 1024 * 1024
	MaxTextBytes                      = 64 * 1024
	MaxResponseBytes                  = 64 * 1024
	MaxParts                          = 32
	MaxContextIDBytes                 = 64
	MaxTimeoutSeconds                 = 60
	MaxConnections                    = 256
	MaxInflightGlobal                 = 128
	MaxInflightPerCaller              = 16
	MaxRatePerMinute                  = 600
	MaxBurst                          = 50
	MaxPendingPerCaller               = 1000
	MaxQueueSharePercent              = 50
	MaxDeadlineSeconds                = 86400
	MaxClockSkewSeconds               = 60
	MinRevocationReloadSeconds        = 1
	MaxRevocationReloadSeconds        = 5
	MaxRevocationStalenessSeconds     = 30
	DefaultRevocationReloadSeconds    = 5
	DefaultRevocationStalenessSeconds = 30
)

// Diagnostic is one safe, field-level validation finding. It names the
// configuration field and a fixed reason, never a configuration value or
// secret material.
type Diagnostic struct {
	Field   string
	Code    string
	Message string
}

// ValidationError carries every diagnostic found in one validation pass.
type ValidationError struct {
	Problems []Diagnostic
}

func (e *ValidationError) Error() string {
	if e == nil || len(e.Problems) == 0 {
		return ""
	}
	parts := make([]string, 0, len(e.Problems))
	for _, p := range e.Problems {
		field := p.Field
		if field == "" {
			field = "config"
		}
		parts = append(parts, fmt.Sprintf("public_gateway.%s: %s (%s)", field, p.Message, p.Code))
	}
	return strings.Join(parts, "; ")
}

// HasField reports whether any diagnostic names field.
func (e *ValidationError) HasField(field string) bool {
	if e == nil {
		return false
	}
	for _, p := range e.Problems {
		if p.Field == field {
			return true
		}
	}
	return false
}

// Deps supplies the local facts validation needs that are not part of the
// configuration block itself.
type Deps struct {
	// DataDir is the approved local root for gateway files.
	DataDir string
	// Now is the certificate validity comparison time; zero means time.Now().
	Now time.Time
	// RosterAgent reports whether agent is assigned to the local node in the
	// currently accepted roster.
	RosterAgent func(agent string) bool
}

// Validate validates cfg. A nil or disabled configuration is valid and does
// nothing: partial or stale fields are neither inspected nor acted on.
func Validate(cfg *config.PublicGatewayConfig, deps Deps) error {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	now := deps.Now
	if now.IsZero() {
		now = time.Now()
	}
	v := &validator{cfg: cfg, deps: deps, now: now}
	v.validateSchema()
	v.validateIdentity()
	v.validateListenAndURL()
	v.validateGatewayAgent()
	v.validateAuth()
	v.validateTLSAndProxy()
	v.validateRevocation()
	v.validateCard()
	v.validateLimits()
	v.validateAudit()
	if len(v.problems) == 0 {
		return nil
	}
	return &ValidationError{Problems: v.problems}
}

type validator struct {
	cfg      *config.PublicGatewayConfig
	deps     Deps
	now      time.Time
	problems []Diagnostic
}

func (v *validator) add(field, code, message string) {
	v.problems = append(v.problems, Diagnostic{Field: field, Code: code, Message: message})
}

func (v *validator) validateSchema() {
	if err := v.cfg.ParseError(); err != nil {
		v.add("", "invalid_config_json", "public_gateway configuration could not be decoded")
	}
	if v.cfg.SchemaVersion != config.PublicGatewaySchemaVersion {
		v.add("schema_version", "unsupported_schema_version", "schema_version must be 1")
	}
}

func validGatewayID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '.' || r == '_' || r == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

func (v *validator) validateIdentity() {
	if !validGatewayID(v.cfg.GatewayID) {
		v.add("gateway_id", "invalid_gateway_id", "gateway_id must be 1-64 lowercase letters, digits, dot, underscore or dash, starting with a letter or digit")
	}
}

func validateHostAuthority(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || strings.ContainsAny(s, " \t\r\n@/?#\\*") || strings.ContainsRune(s, 0) {
		return false
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return false
		}
		ipText := s[1:end]
		ip := net.ParseIP(ipText)
		if ip == nil || !strings.Contains(ipText, ":") || ip.String() != ipText {
			return false
		}
		rest := s[end+1:]
		if rest == "" {
			return true
		}
		if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
			return false
		}
		return true
	}
	if strings.Count(s, ":") > 1 {
		return false
	}
	host := s
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host = s[:i]
		if !validPort(s[i+1:]) {
			return false
		}
	}
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String() == host
	}
	return validHostname(host)
}

func validPort(port string) bool {
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return false
	}
	return strconv.Itoa(n) == port
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 || host != strings.ToLower(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validateOrigin(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || s == "null" || s != strings.ToLower(s) || strings.ContainsAny(s, " \t\r\n*") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if !validateHostAuthority(u.Host) {
		return false
	}
	return s == u.Scheme+"://"+u.Host
}

func parseListen(s string) (host, port string, ok bool) {
	if s == "" || s != strings.TrimSpace(s) || strings.ContainsAny(s, " \t\r\n") || strings.ContainsRune(s, 0) {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || host == "*" {
		return "", "", false
	}
	if !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

func (v *validator) validateListenAndURL() {
	host, _, ok := parseListen(v.cfg.Listen)
	if !ok {
		v.add("listen", "invalid_listen", "listen must be an explicit host:port with a concrete host and a port other than zero")
	} else if strings.ContainsAny(host, "/?#@\\") {
		v.add("listen", "invalid_listen", "listen host must be a concrete host name or address")
	}

	allowed := map[string]bool{}
	if len(v.cfg.AllowedHosts) == 0 {
		v.add("allowed_hosts", "empty_allowed_hosts", "allowed_hosts must contain at least one normalized host authority")
	}
	for i, h := range v.cfg.AllowedHosts {
		if !validateHostAuthority(h) {
			v.add(fmt.Sprintf("allowed_hosts[%d]", i), "invalid_allowed_host", "allowed_hosts entries must be exact normalized host authorities with no wildcard, userinfo, or path")
			continue
		}
		allowed[h] = true
	}
	for i, origin := range v.cfg.AllowedOrigins {
		if !validateOrigin(origin) {
			v.add(fmt.Sprintf("allowed_origins[%d]", i), "invalid_allowed_origin", "allowed_origins entries must be exact scheme://host[:port] origins with no wildcard, null, userinfo, or path")
		}
	}

	raw := v.cfg.AdvertiseURL
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, " \t\r\n") || !strings.HasPrefix(raw, "https://") {
		v.add("advertise_url", "invalid_advertise_url", "advertise_url must be an absolute https URL with no credentials, query, or fragment")
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		v.add("advertise_url", "invalid_advertise_url", "advertise_url must be an absolute https URL with no credentials, query, or fragment")
		return
	}
	if !validateHostAuthority(u.Host) {
		v.add("advertise_url", "invalid_advertise_url", "advertise_url host must be an exact normalized host authority")
		return
	}
	if len(v.cfg.AllowedHosts) > 0 && !allowed[u.Host] {
		v.add("advertise_url", "advertise_host_not_allowed", "advertise_url host must match an entry in allowed_hosts")
	}
}

func (v *validator) validateGatewayAgent() {
	agent := v.cfg.GatewayAgent
	if !agenttok.ValidAgent(agent) || agent == agenttok.OperatorAgent {
		v.add("gateway_agent", "invalid_gateway_agent", "gateway_agent must name a dedicated non-operator agent, not the host or operator")
		return
	}
	if v.deps.RosterAgent == nil || !v.deps.RosterAgent(agent) {
		v.add("gateway_agent", "gateway_agent_not_in_roster", "gateway_agent must be assigned to the local node in the accepted roster")
	}
	if _, err := identity.LoadAgentKey(v.deps.DataDir, agent); err != nil {
		v.add("gateway_agent", "gateway_agent_key_missing", "gateway_agent must have its own enrolled, bound agent key")
	}
}

func (v *validator) validateAuth() {
	a := v.cfg.Auth
	if a.Mode != "signed_request" {
		v.add("auth.mode", "unsupported_auth_mode", "auth.mode must be signed_request")
	}
	if err := validateCallerRegistry(v.deps.DataDir, a.CallerRegistryFile); err != nil {
		v.add("auth.caller_registry_file", "invalid_caller_registry", err.Error())
	}
	if a.MaxClockSkewSeconds <= 0 {
		v.add("auth.max_clock_skew_seconds", "not_positive", "auth.max_clock_skew_seconds must be positive")
	} else if a.MaxClockSkewSeconds > MaxClockSkewSeconds {
		v.add("auth.max_clock_skew_seconds", "exceeds_hard_maximum", "auth.max_clock_skew_seconds must not exceed 60")
	}
	if a.NonceRetentionSeconds <= 0 {
		v.add("auth.nonce_retention_seconds", "not_positive", "auth.nonce_retention_seconds must be positive")
	} else if a.MaxClockSkewSeconds > 0 && v.cfg.Limits.HandlerTimeoutSeconds > 0 {
		minimum := 2*a.MaxClockSkewSeconds + v.cfg.Limits.HandlerTimeoutSeconds
		if a.NonceRetentionSeconds < minimum {
			v.add("auth.nonce_retention_seconds", "nonce_retention_too_short",
				"auth.nonce_retention_seconds must be at least twice auth.max_clock_skew_seconds plus limits.handler_timeout_seconds")
		}
	}
	replayPath, err := resolveUnder(v.deps.DataDir, a.ReplayStoreDir)
	if err != nil {
		v.add("auth.replay_store_dir", "invalid_replay_store_dir", "auth.replay_store_dir "+err.Error())
	} else {
		if registryPath, rerr := resolveUnder(v.deps.DataDir, a.CallerRegistryFile); rerr == nil && replayPath == registryPath {
			v.add("auth.replay_store_dir", "invalid_replay_store_dir", "auth.replay_store_dir must differ from auth.caller_registry_file")
		}
		if info, serr := os.Stat(replayPath); serr == nil {
			if !info.IsDir() {
				v.add("auth.replay_store_dir", "invalid_replay_store_dir", "auth.replay_store_dir must be a directory")
			}
		} else if !os.IsNotExist(serr) {
			v.add("auth.replay_store_dir", "invalid_replay_store_dir", "auth.replay_store_dir cannot be inspected")
		}
	}
}

func validateCallerRegistry(root, path string) error {
	resolved, err := resolveUnder(root, path)
	if err != nil {
		return err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		if os.IsNotExist(err) {
			return errors.New("must name an existing file beneath the data directory")
		}
		return errors.New("cannot be inspected")
	}
	if !info.Mode().IsRegular() {
		return errors.New("must name a regular file")
	}
	if err := fileOwnedByCurrentUser(resolved, info); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return errors.New("must have mode 0600 so group and other cannot read it")
	}
	f, err := os.Open(resolved)
	if err != nil {
		return errors.New("must be readable by the daemon account")
	}
	var one [1]byte
	_, rerr := f.Read(one[:])
	_ = f.Close()
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return errors.New("must be readable by the daemon account")
	}
	return nil
}

func (v *validator) validateTLSAndProxy() {
	t := v.cfg.TLS
	if t.MinVersion != "" && t.MinVersion != "1.2" && t.MinVersion != "1.3" {
		v.add("tls.min_version", "invalid_tls_min_version", "tls.min_version must be 1.2 or 1.3")
	}
	switch t.Mode {
	case "gateway":
		v.validateGatewayTLS(t)
	case "reverse_proxy":
		v.validateReverseProxy(t)
	default:
		v.add("tls.mode", "unsupported_tls_mode", "tls.mode must be gateway or reverse_proxy")
	}

	// Validate any configured proxy CIDRs in every mode; a forwarded-metadata
	// trust flag without a trusted source is a configuration mistake.
	validCIDRs := 0
	for i, raw := range v.cfg.Proxy.TrustedCIDRs {
		field := fmt.Sprintf("proxy.trusted_cidrs[%d]", i)
		if !validCanonicalCIDR(raw) {
			v.add(field, "invalid_trusted_cidr", "proxy.trusted_cidrs entries must be canonical CIDRs that do not cover all addresses")
			continue
		}
		validCIDRs++
	}
	if t.Mode == "gateway" && (v.cfg.Proxy.RequireHTTPSForwardedProto || v.cfg.Proxy.TrustForwardedFor) && validCIDRs == 0 {
		v.add("proxy.trusted_cidrs", "trusted_cidrs_required", "proxy.trusted_cidrs must be nonempty when forwarded metadata trust is enabled")
	}
}

func (v *validator) validateGatewayTLS(t config.PublicGatewayTLSConfig) {
	certPath, err := resolveTLSFile(v.deps.DataDir, t.CertFile)
	if err != nil {
		v.add("tls.cert_file", "invalid_tls_cert_file", "tls.cert_file "+err.Error())
	}
	keyPath, keyErr := resolveTLSFile(v.deps.DataDir, t.KeyFile)
	if keyErr != nil {
		v.add("tls.key_file", "invalid_tls_key_file", "tls.key_file "+keyErr.Error())
	}
	if err != nil || keyErr != nil {
		return
	}
	certInfo, cerr := readableRegular(certPath)
	if cerr != nil {
		v.add("tls.cert_file", "invalid_tls_cert_file", "tls.cert_file must be an existing readable regular file")
	}
	keyInfo, kerr := readableRegular(keyPath)
	if kerr != nil {
		v.add("tls.key_file", "invalid_tls_key_file", "tls.key_file must be an existing readable regular file")
	} else if runtime.GOOS != "windows" && keyInfo.Mode().Perm()&0o077 != 0 {
		v.add("tls.key_file", "insecure_tls_key_permissions", "tls.key_file permissions must exclude group and other access")
	}
	if cerr != nil || kerr != nil {
		return
	}
	_ = certInfo
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		v.add("tls.cert_file", "invalid_tls_cert_file", "tls.cert_file is not readable")
		return
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		v.add("tls.key_file", "invalid_tls_key_file", "tls.key_file is not readable")
		return
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		v.add("tls.cert_file", "tls_material_invalid", "tls.cert_file and tls.key_file must be valid, matching TLS material")
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		v.add("tls.cert_file", "tls_material_invalid", "tls.cert_file must contain a valid certificate")
		return
	}
	if v.now.Before(leaf.NotBefore) {
		v.add("tls.cert_file", "tls_cert_not_yet_valid", "tls.cert_file is not yet valid")
	} else if v.now.After(leaf.NotAfter) {
		v.add("tls.cert_file", "tls_cert_expired", "tls.cert_file is expired")
	}
}

func (v *validator) validateReverseProxy(_ config.PublicGatewayTLSConfig) {
	if len(v.cfg.Proxy.TrustedCIDRs) == 0 {
		v.add("proxy.trusted_cidrs", "trusted_cidrs_required", "reverse_proxy mode requires at least one trusted CIDR")
	}
	host, _, ok := parseListen(v.cfg.Listen)
	if !ok {
		return
	}
	if !isLocalBackendHost(host) {
		v.add("listen", "proxy_backend_not_local", "reverse_proxy mode requires a loopback or private backend listen address")
	}
}

func isLocalBackendHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func validCanonicalCIDR(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, " \t\r\n*") {
		return false
	}
	_, network, err := net.ParseCIDR(raw)
	if err != nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if ones == 0 || (bits != 32 && bits != 128) {
		return false
	}
	return network.String() == raw
}

func (v *validator) validateRevocation() {
	r := v.cfg.Revocation
	reloadOK := true
	if r.ReloadIntervalSeconds < MinRevocationReloadSeconds || r.ReloadIntervalSeconds > MaxRevocationReloadSeconds {
		reloadOK = false
		v.add("revocation.reload_interval_seconds", "out_of_range", "revocation.reload_interval_seconds must be 1..5")
	}
	if r.MaxStalenessSeconds <= 0 || r.MaxStalenessSeconds > MaxRevocationStalenessSeconds {
		v.add("revocation.max_staleness_seconds", "out_of_range", "revocation.max_staleness_seconds must be 1..30")
	} else if reloadOK && r.MaxStalenessSeconds < r.ReloadIntervalSeconds {
		v.add("revocation.max_staleness_seconds", "below_reload_interval", "revocation.max_staleness_seconds must be at least revocation.reload_interval_seconds")
	}
}

func (v *validator) validateCard() {
	if !v.cfg.Card.Enabled {
		return
	}
	name := v.cfg.Card.Name
	if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) || len([]rune(name)) > 128 || strings.ContainsAny(name, "\x00\r\n\t") {
		v.add("card.name", "invalid_card_name", "card.name must be a bounded non-empty single-line name when the card is enabled")
	}
}

func (v *validator) validateLimits() {
	l := v.cfg.Limits
	type limit struct {
		field string
		value int
		max   int
	}
	specs := []limit{
		{"limits.max_header_bytes", l.MaxHeaderBytes, MaxHeaderBytes},
		{"limits.max_body_bytes", l.MaxBodyBytes, MaxBodyBytes},
		{"limits.max_text_bytes", l.MaxTextBytes, MaxTextBytes},
		{"limits.max_response_bytes", l.MaxResponseBytes, MaxResponseBytes},
		{"limits.max_parts", l.MaxParts, MaxParts},
		{"limits.max_context_id_bytes", l.MaxContextIDBytes, MaxContextIDBytes},
		{"limits.read_header_timeout_seconds", l.ReadHeaderTimeoutSeconds, MaxTimeoutSeconds},
		{"limits.read_body_timeout_seconds", l.ReadBodyTimeoutSeconds, MaxTimeoutSeconds},
		{"limits.handler_timeout_seconds", l.HandlerTimeoutSeconds, MaxTimeoutSeconds},
		{"limits.write_timeout_seconds", l.WriteTimeoutSeconds, MaxTimeoutSeconds},
		{"limits.idle_timeout_seconds", l.IdleTimeoutSeconds, MaxTimeoutSeconds},
		{"limits.max_connections", l.MaxConnections, MaxConnections},
		{"limits.max_inflight_global", l.MaxInflightGlobal, MaxInflightGlobal},
		{"limits.max_inflight_per_caller", l.MaxInflightPerCaller, MaxInflightPerCaller},
		{"limits.rate_per_caller_per_minute", l.RatePerCallerPerMinute, MaxRatePerMinute},
		{"limits.burst_per_caller", l.BurstPerCaller, MaxBurst},
		{"limits.rate_unauthenticated_per_source_per_minute", l.RateUnauthenticatedPerSourcePerMin, MaxRatePerMinute},
		{"limits.burst_unauthenticated_per_source", l.BurstUnauthenticatedPerSource, MaxBurst},
		{"limits.max_pending_per_caller", l.MaxPendingPerCaller, MaxPendingPerCaller},
		{"limits.gateway_queue_share_percent", l.GatewayQueueSharePercent, MaxQueueSharePercent},
		{"limits.max_deadline_seconds", l.MaxDeadlineSeconds, MaxDeadlineSeconds},
		{"limits.default_deadline_seconds", l.DefaultDeadlineSeconds, MaxDeadlineSeconds},
	}
	for _, s := range specs {
		if s.value <= 0 {
			v.add(s.field, "not_positive", s.field+" must be positive")
		} else if s.value > s.max {
			v.add(s.field, "exceeds_hard_maximum", fmt.Sprintf("%s must not exceed %d", s.field, s.max))
		}
	}
	if l.MaxTextBytes > 0 && l.MaxBodyBytes > 0 && l.MaxTextBytes > l.MaxBodyBytes {
		v.add("limits.max_text_bytes", "limit_inconsistent", "limits.max_text_bytes must not exceed limits.max_body_bytes")
	}
	if l.MaxInflightPerCaller > 0 && l.MaxInflightGlobal > 0 && l.MaxInflightPerCaller > l.MaxInflightGlobal {
		v.add("limits.max_inflight_per_caller", "limit_inconsistent", "limits.max_inflight_per_caller must not exceed limits.max_inflight_global")
	}
	if l.BurstPerCaller > 0 && l.RatePerCallerPerMinute > 0 && l.BurstPerCaller > l.RatePerCallerPerMinute {
		v.add("limits.burst_per_caller", "limit_inconsistent", "limits.burst_per_caller must not exceed limits.rate_per_caller_per_minute")
	}
	if l.BurstUnauthenticatedPerSource > 0 && l.RateUnauthenticatedPerSourcePerMin > 0 && l.BurstUnauthenticatedPerSource > l.RateUnauthenticatedPerSourcePerMin {
		v.add("limits.burst_unauthenticated_per_source", "limit_inconsistent", "limits.burst_unauthenticated_per_source must not exceed limits.rate_unauthenticated_per_source_per_minute")
	}
	if l.DefaultDeadlineSeconds > 0 && l.MaxDeadlineSeconds > 0 && l.DefaultDeadlineSeconds > l.MaxDeadlineSeconds {
		v.add("limits.default_deadline_seconds", "limit_inconsistent", "limits.default_deadline_seconds must not exceed limits.max_deadline_seconds")
	}
}

func (v *validator) validateAudit() {
	a := v.cfg.Audit
	if !a.Enabled {
		v.add("audit.enabled", "audit_required", "audit.enabled must be true for an enabled public gateway")
	}
	if !a.FailClosedOnUnavailable {
		v.add("audit.fail_closed_on_unavailable", "audit_fail_closed_required", "audit.fail_closed_on_unavailable must be true for an enabled public gateway")
	}
	if !validGatewayID(a.EventStream) {
		v.add("audit.event_stream", "invalid_event_stream", "audit.event_stream must be a canonical bounded stream name")
	} else if err := checkAuditWritable(filepath.Join(v.deps.DataDir, "log")); err != nil {
		v.add("audit.event_stream", "audit_stream_unavailable", err.Error())
	}
}

func checkAuditWritable(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return errors.New("audit stream directory must exist and be a directory")
	}
	f, err := os.CreateTemp(dir, ".gateway-audit-probe-*")
	if err != nil {
		return errors.New("audit stream directory is not writable")
	}
	name := f.Name()
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return errors.New("audit stream directory is not durable")
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return errors.New("audit stream directory is not durable")
	}
	if err := os.Remove(name); err != nil {
		return errors.New("audit stream directory is not writable")
	}
	return nil
}

func readableRegular(path string) (os.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("not found")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("not readable")
	}
	var one [1]byte
	_, rerr := f.Read(one[:])
	_ = f.Close()
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return nil, errors.New("not readable")
	}
	return info, nil
}

func resolveTLSFile(root, p string) (string, error) {
	if p == "" || p != strings.TrimSpace(p) || strings.ContainsRune(p, 0) {
		return "", errors.New("must be a non-empty file path")
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	return resolveUnder(root, p)
}

func resolveUnder(root, p string) (string, error) {
	if p == "" || p != strings.TrimSpace(p) || strings.ContainsRune(p, 0) {
		return "", errors.New("must be a non-empty path beneath the data directory")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil || rootAbs == "" {
		return "", errors.New("must resolve beneath the data directory")
	}
	target := p
	if !filepath.IsAbs(target) {
		target = filepath.Join(rootAbs, target)
	}
	target = filepath.Clean(target)
	if !pathWithin(rootAbs, target) {
		return "", errors.New("must resolve beneath the data directory")
	}
	evalRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", errors.New("must resolve beneath a readable data directory")
	}
	check := target
	for {
		if _, lerr := os.Lstat(check); lerr == nil {
			break
		} else if !os.IsNotExist(lerr) {
			return "", errors.New("cannot be inspected")
		}
		parent := filepath.Dir(check)
		if parent == check {
			return "", errors.New("must resolve beneath the data directory")
		}
		check = parent
	}
	evalExisting, err := filepath.EvalSymlinks(check)
	if err != nil {
		return "", errors.New("cannot be resolved")
	}
	remainder, rerr := filepath.Rel(check, target)
	if rerr != nil {
		return "", errors.New("cannot be resolved")
	}
	resolved := filepath.Join(evalExisting, remainder)
	if !pathWithin(evalRoot, resolved) {
		return "", errors.New("must resolve beneath the data directory")
	}
	return target, nil
}

func pathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}
