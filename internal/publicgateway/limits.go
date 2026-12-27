package publicgateway

import (
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

// EffectiveLimits resolves the operator-configured limits to the bounded values
// the gateway actually enforces. Missing or invalid values fall back to the
// approved defaults or are clamped to the fixed hard maxima; a missing value
// never means unlimited. The final listener and every gateway building block
// share this one resolver.
func EffectiveLimits(cfg config.PublicGatewayConfig) config.PublicGatewayLimitsConfig {
	return effectiveLimits(cfg.Limits)
}

// ServerTimeouts is the bounded transport timeout and connection budget the
// final gateway listener applies to its own http.Server. It is derived from
// the same validated configuration every other gateway layer uses.
type ServerTimeouts struct {
	ReadHeaderTimeout time.Duration
	ReadBodyTimeout   time.Duration
	HandlerTimeout    time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	MaxBodyBytes      int
	MaxConnections    int
}

// EffectiveTimeouts resolves the configured timeout, header, body and
// connection budgets. Every value is positive and bounded by the fixed hard
// implementation maxima, including when the configuration block omitted it.
func EffectiveTimeouts(cfg config.PublicGatewayConfig) ServerTimeouts {
	l := effectiveLimits(cfg.Limits)
	return ServerTimeouts{
		ReadHeaderTimeout: time.Duration(l.ReadHeaderTimeoutSeconds) * time.Second,
		ReadBodyTimeout:   time.Duration(l.ReadBodyTimeoutSeconds) * time.Second,
		HandlerTimeout:    time.Duration(l.HandlerTimeoutSeconds) * time.Second,
		WriteTimeout:      time.Duration(l.WriteTimeoutSeconds) * time.Second,
		IdleTimeout:       time.Duration(l.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:    l.MaxHeaderBytes,
		MaxBodyBytes:      l.MaxBodyBytes,
		MaxConnections:    l.MaxConnections,
	}
}

// DeadlinePolicy is the validated default and maximum native message deadline
// for one caller. Resolve applies the section 6.3 rules: an explicit deadline
// must be in the future with a minimum lead, must not exceed the caller or
// configured maximum, and an absent deadline becomes the configured default
// clamped to the caller maximum.
type DeadlinePolicy struct {
	DefaultSeconds int
	MaxSeconds     int
}

// DefaultDeadlineSeconds is the fixed minimum explicit deadline lead.
const DefaultDeadlineSeconds = GatewayMinDeadlineSeconds

// NewDeadlinePolicy builds the deadline bounds for cfg and caller. A caller
// limit of zero is treated as unset and does not raise the configured bound.
func NewDeadlinePolicy(cfg config.PublicGatewayConfig, caller CallerLimits) DeadlinePolicy {
	l := effectiveLimits(cfg.Limits)
	maxSeconds := l.MaxDeadlineSeconds
	if caller.MaxDeadlineSeconds > 0 && caller.MaxDeadlineSeconds < maxSeconds {
		maxSeconds = caller.MaxDeadlineSeconds
	}
	def := l.DefaultDeadlineSeconds
	if caller.MaxDeadlineSeconds > 0 && caller.MaxDeadlineSeconds < def {
		def = caller.MaxDeadlineSeconds
	}
	if def > maxSeconds {
		def = maxSeconds
	}
	if def < GatewayMinDeadlineSeconds {
		def = GatewayMinDeadlineSeconds
	}
	return DeadlinePolicy{DefaultSeconds: def, MaxSeconds: maxSeconds}
}

// Resolve validates requested or default deadline against the policy at now.
// The returned whole-second duration is rounded down conservatively and never
// extends past the validated deadline or configured maximum.
func (p DeadlinePolicy) Resolve(now time.Time, requested time.Time, hasRequested bool) (time.Time, int64, *APIError) {
	if now.IsZero() || p.MaxSeconds < GatewayMinDeadlineSeconds {
		return time.Time{}, 0, errUnavailable("limits_invalid")
	}
	maxDuration := time.Duration(p.MaxSeconds) * time.Second
	minDeadline := now.Truncate(time.Millisecond).Add(time.Duration(GatewayMinDeadlineSeconds) * time.Second)
	if hasRequested {
		if requested.IsZero() || requested.Before(minDeadline) || requested.After(now.Add(maxDuration)) {
			return time.Time{}, 0, errInvalidRequest("invalid_deadline")
		}
		seconds := int64(requested.Sub(now) / time.Second)
		if seconds < GatewayMinDeadlineSeconds || seconds > int64(p.MaxSeconds) {
			return time.Time{}, 0, errInvalidRequest("invalid_deadline")
		}
		return requested, seconds, nil
	}
	def := p.DefaultSeconds
	if def < GatewayMinDeadlineSeconds {
		def = GatewayMinDeadlineSeconds
	}
	if def > p.MaxSeconds {
		def = p.MaxSeconds
	}
	if def < GatewayMinDeadlineSeconds {
		return time.Time{}, 0, errUnavailable("limits_invalid")
	}
	return now.Add(time.Duration(def) * time.Second), int64(def), nil
}
