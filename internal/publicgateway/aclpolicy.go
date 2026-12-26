package publicgateway

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Gateway private material is stricter than operator secrets: no trustee other
// than the owner, SYSTEM or Administrators may hold either read or write
// access. The decision is kept platform-independent so it can be table-tested
// everywhere; owner_windows.go supplies the DACL grants read from a file
// handle.
const (
	gatewaySystemTrustee = "S-1-5-18"
	gatewayAdminsTrustee = "S-1-5-32-544"
)

type gatewayACLGrant struct {
	Trustee string
	Read    bool
	Write   bool
	// Unsupported marks an access-allowed entry whose scope or condition the
	// gateway cannot evaluate from its SID and access mask alone, such as a
	// conditional callback or object-specific entry. The verdict fails closed.
	Unsupported bool
}

// gatewayACETreatment is how the gateway policy handles one Windows ACE type.
type gatewayACETreatment int

const (
	gatewayACEIgnore gatewayACETreatment = iota
	gatewayACEGrant
	gatewayACEUnsupported
)

// gatewayClassifyACE maps a Windows ACE type from winnt.h to the policy's
// handling. Only ACCESS_ALLOWED_ACE_TYPE is a direct unconditional grant.
// Deny, audit, alarm, mandatory-label, resource-attribute, and scoped-policy
// entries cannot grant access to the file itself. Access-allowed compound,
// object, and callback entries can grant access under conditions this policy
// does not inspect, and unknown types are treated the same way: fail closed.
func gatewayClassifyACE(aceType uint8) gatewayACETreatment {
	switch aceType {
	case 0x0: // ACCESS_ALLOWED_ACE_TYPE
		return gatewayACEGrant
	case 0x1, // ACCESS_DENIED_ACE_TYPE
		0x2,  // SYSTEM_AUDIT_ACE_TYPE
		0x3,  // SYSTEM_ALARM_ACE_TYPE
		0x6,  // ACCESS_DENIED_OBJECT_ACE_TYPE
		0x7,  // SYSTEM_AUDIT_OBJECT_ACE_TYPE
		0x8,  // SYSTEM_ALARM_OBJECT_ACE_TYPE
		0xA,  // ACCESS_DENIED_CALLBACK_ACE_TYPE
		0xC,  // ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
		0xD,  // SYSTEM_AUDIT_CALLBACK_ACE_TYPE
		0xE,  // SYSTEM_ALARM_CALLBACK_ACE_TYPE
		0xF,  // SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE
		0x10, // SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE
		0x11, // SYSTEM_MANDATORY_LABEL_ACE_TYPE
		0x12, // SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
		0x13: // SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
		return gatewayACEIgnore
	default:
		// 0x4 ACCESS_ALLOWED_COMPOUND_ACE_TYPE, 0x5
		// ACCESS_ALLOWED_OBJECT_ACE_TYPE, 0x9
		// ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 0xB
		// ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, and future unknown types.
		return gatewayACEUnsupported
	}
}

func gatewayTrusteeName(sid string) string {
	switch sid {
	case gatewaySystemTrustee:
		return "NT AUTHORITY\\SYSTEM"
	case gatewayAdminsTrustee:
		return "BUILTIN\\Administrators"
	case "S-1-5-32-545":
		return "BUILTIN\\Users"
	case "S-1-5-32-546":
		return "BUILTIN\\Guests"
	case "S-1-1-0":
		return "Everyone"
	case "S-1-5-11":
		return "NT AUTHORITY\\Authenticated Users"
	case "S-1-5-4":
		return "NT AUTHORITY\\INTERACTIVE"
	}
	return sid
}

func gatewayACLVerdict(owner string, grants []gatewayACLGrant) error {
	seen := map[string]bool{}
	var outsiders []string
	for _, g := range grants {
		if g.Unsupported {
			return errors.New("the access control list contains an access-allowed entry of a type the gateway cannot verify safely")
		}
		if !g.Read && !g.Write {
			continue
		}
		if g.Trustee == owner || g.Trustee == gatewaySystemTrustee || g.Trustee == gatewayAdminsTrustee {
			continue
		}
		name := gatewayTrusteeName(g.Trustee)
		if !seen[name] {
			seen[name] = true
			outsiders = append(outsiders, name)
		}
	}
	if len(outsiders) == 0 {
		return nil
	}
	sort.Strings(outsiders)
	return fmt.Errorf("the access control list grants read or write access to %s, which is neither the owner, SYSTEM nor Administrators",
		strings.Join(outsiders, ", "))
}
