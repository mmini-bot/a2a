package secretfile

// The rule for a Windows access control list, kept in a file with no build
// constraint on purpose: the Windows call that reads a DACL is compiled only
// on Windows, but the decision it feeds is a table test on every platform. A
// rule that only Windows can exercise is a rule nobody checks.

import (
	"fmt"
	"sort"
	"strings"
)

// The trustees a secret file may grant write access to. Everyone else with
// write access - Users, Everyone, Authenticated Users, a named account - is a
// local principal who can rewrite the credential, which is the whole failure.
const (
	systemTrustee = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	adminsTrustee = "S-1-5-32-544" // BUILTIN\Administrators
)

// aclGrant is one access-allowed entry reduced to the two facts the decision
// needs: who, and whether the entry grants write. It is the seam between the
// Windows call that reads a DACL and aclVerdict, so the decision is testable
// without Windows.
type aclGrant struct {
	Trustee string // an SID in string form
	Write   bool
}

// trusteeName is what an operator sees instead of a SID, for the well-known
// ones; anything else is printed as its SID, which is still exact.
func trusteeName(sid string) string {
	switch sid {
	case systemTrustee:
		return "NT AUTHORITY\\SYSTEM"
	case adminsTrustee:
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

// aclVerdict answers the Windows question from the grants: fail when any
// trustee outside the owner, SYSTEM and Administrators has write access, and
// pass with the trustee list as the evidence otherwise.
func aclVerdict(owner string, grants []aclGrant) (string, error) {
	var outsiders []string
	writers := 0
	for _, g := range grants {
		if !g.Write {
			continue
		}
		writers++
		if g.Trustee == owner || g.Trustee == systemTrustee || g.Trustee == adminsTrustee {
			continue
		}
		outsiders = append(outsiders, trusteeName(g.Trustee))
	}
	if len(outsiders) > 0 {
		sort.Strings(outsiders)
		return "", fmt.Errorf("the access control list grants write access to %s, which is neither the owner, SYSTEM nor Administrators",
			strings.Join(outsiders, ", "))
	}
	return fmt.Sprintf("owner, SYSTEM and Administrators only (%d entries grant write access)", writers), nil
}
