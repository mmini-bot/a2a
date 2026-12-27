package doctor

import (
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
)

func gatewayCheck(rep *Report) Check {
	for _, c := range rep.Checks {
		if c.Name == "public_gateway" {
			return c
		}
	}
	return Check{}
}

func TestPublicGatewayDoctorCheckDefaultOffAndInvalid(t *testing.T) {
	t.Run("disabled is a pass with no noise", func(t *testing.T) {
		rep := &Report{}
		cfg := &config.Config{PublicGateway: config.PublicGatewayConfig{Enabled: false, SchemaVersion: 99}}
		checkPublicGateway(rep, cfg, t.TempDir(), nil)
		c := gatewayCheck(rep)
		if c.Status != Pass || !strings.Contains(c.Detail, "disabled") {
			t.Fatalf("disabled public gateway check = %+v", c)
		}
	})
	t.Run("invalid enabled config fails safely without values", func(t *testing.T) {
		rep := &Report{}
		const secret = "SECRET-GATEWAY-VALUE-123"
		cfg := &config.Config{PublicGateway: config.PublicGatewayConfig{
			Enabled: true, SchemaVersion: 2, GatewayID: secret,
		}}
		checkPublicGateway(rep, cfg, t.TempDir(), nil)
		c := gatewayCheck(rep)
		if c.Status != Fail {
			t.Fatalf("invalid public gateway check = %+v, want fail", c)
		}
		if !strings.Contains(c.Detail, "schema_version") {
			t.Fatalf("invalid detail does not name the field: %s", c.Detail)
		}
		if strings.Contains(c.Detail, secret) {
			t.Fatalf("invalid detail echoed a configuration value: %s", c.Detail)
		}
	})
}
