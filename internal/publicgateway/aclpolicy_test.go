package publicgateway

import (
	"strings"
	"testing"
)

func TestGatewayACEClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		aceType uint8
		want    gatewayACETreatment
	}{
		{"access_allowed", 0x0, gatewayACEGrant},
		{"access_denied", 0x1, gatewayACEIgnore},
		{"system_audit", 0x2, gatewayACEIgnore},
		{"system_alarm", 0x3, gatewayACEIgnore},
		{"access_allowed_compound", 0x4, gatewayACEUnsupported},
		{"access_allowed_object", 0x5, gatewayACEUnsupported},
		{"access_denied_object", 0x6, gatewayACEIgnore},
		{"system_audit_object", 0x7, gatewayACEIgnore},
		{"system_alarm_object", 0x8, gatewayACEIgnore},
		{"access_allowed_callback", 0x9, gatewayACEUnsupported},
		{"access_denied_callback", 0xA, gatewayACEIgnore},
		{"access_allowed_callback_object", 0xB, gatewayACEUnsupported},
		{"access_denied_callback_object", 0xC, gatewayACEIgnore},
		{"system_audit_callback", 0xD, gatewayACEIgnore},
		{"system_alarm_callback", 0xE, gatewayACEIgnore},
		{"system_audit_callback_object", 0xF, gatewayACEIgnore},
		{"system_alarm_callback_object", 0x10, gatewayACEIgnore},
		{"system_mandatory_label", 0x11, gatewayACEIgnore},
		{"system_resource_attribute", 0x12, gatewayACEIgnore},
		{"system_scoped_policy", 0x13, gatewayACEIgnore},
		{"unknown_future_type", 0x7F, gatewayACEUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := gatewayClassifyACE(tc.aceType); got != tc.want {
				t.Fatalf("gatewayClassifyACE(%#x) = %v, want %v", tc.aceType, got, tc.want)
			}
		})
	}
}

func TestGatewayACLVerdict(t *testing.T) {
	const (
		ownerSID = "S-1-5-21-1000"
		usersSID = "S-1-5-32-545"
	)
	for _, tc := range []struct {
		name   string
		owner  string
		grants []gatewayACLGrant
		want   string
	}{
		{"no_grants", ownerSID, nil, ""},
		{"trusted_accounts", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true, Write: true},
			{Trustee: gatewaySystemTrustee, Read: true, Write: true},
			{Trustee: gatewayAdminsTrustee, Read: true, Write: true},
		}, ""},
		{"trusted_accounts_read_only", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true},
			{Trustee: gatewaySystemTrustee, Read: true},
			{Trustee: gatewayAdminsTrustee, Read: true},
		}, ""},
		{"outsider_read_only", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true, Write: true},
			{Trustee: usersSID, Read: true},
		}, "BUILTIN\\Users"},
		{"inherited_outsider_read_only", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true, Write: true},
			{Trustee: usersSID, Read: true},
		}, "BUILTIN\\Users"},
		{"inherited_trusted_read_only", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true},
			{Trustee: gatewaySystemTrustee, Read: true},
		}, ""},
		{"outsider_write", ownerSID, []gatewayACLGrant{
			{Trustee: gatewaySystemTrustee, Write: true},
			{Trustee: usersSID, Write: true},
		}, "BUILTIN\\Users"},
		{"conditional_allow_entry_fails_closed", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Read: true, Write: true},
			{Trustee: usersSID, Read: true, Unsupported: true},
		}, "cannot verify safely"},
		{"unsupported_allow_entry_for_owner_fails_closed", ownerSID, []gatewayACLGrant{
			{Trustee: ownerSID, Unsupported: true},
		}, "cannot verify safely"},
		{"grant_without_access_bits", ownerSID, []gatewayACLGrant{
			{Trustee: usersSID},
		}, ""},
		{"multiple_outsiders_named_in_order", ownerSID, []gatewayACLGrant{
			{Trustee: "S-1-1-0", Read: true},
			{Trustee: usersSID, Write: true},
		}, "BUILTIN\\Users, Everyone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := gatewayACLVerdict(tc.owner, tc.grants)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected refusal: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verdict error = %v, want substring %q", err, tc.want)
			}
		})
	}
}
