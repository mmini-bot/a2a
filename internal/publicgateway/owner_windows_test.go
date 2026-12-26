//go:build windows

package publicgateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

type testACLEntry struct {
	sid   *windows.SID
	mask  windows.ACCESS_MASK
	flags uint32
}

func currentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil {
		t.Fatalf("current user SID: %v", err)
	}
	return user.User.Sid
}

func wellKnownSID(t *testing.T, kind windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(kind)
	if err != nil {
		t.Fatalf("well-known SID %d: %v", kind, err)
	}
	return sid
}

func buildDACL(t *testing.T, entries []testACLEntry) *windows.ACL {
	t.Helper()
	explicit := make([]windows.EXPLICIT_ACCESS, 0, len(entries))
	sids := make([]*windows.SID, 0, len(entries))
	for _, entry := range entries {
		sids = append(sids, entry.sid)
		explicit = append(explicit, windows.EXPLICIT_ACCESS{
			AccessPermissions: entry.mask,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       entry.flags,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(entry.sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(explicit, nil)
	runtime.KeepAlive(sids)
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

func applyACL(t *testing.T, path string, owner *windows.SID, entries []testACLEntry, protected bool) {
	t.Helper()
	acl := buildDACL(t, entries)
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if protected {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil); err != nil {
		t.Fatalf("set DACL: %v", err)
	}
	if owner != nil {
		setOwner(t, path, owner)
	}
}

func setOwner(t *testing.T, path string, owner *windows.SID) {
	t.Helper()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Fatalf("set owner: %v", err)
	}
}

func checkPathProtection(t *testing.T, path string, kind fileKind) error {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return checkFileProtection(f, info, kind)
}

func TestGatewayACLTrustedAccountsAccepted(t *testing.T) {
	owner := currentUserSID(t)
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	path := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	applyACL(t, path, owner, []testACLEntry{
		{sid: owner, mask: windows.GENERIC_ALL},
		{sid: system, mask: windows.GENERIC_ALL},
		{sid: admins, mask: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE},
	}, true)
	if err := checkPathProtection(t, path, privateKey); err != nil {
		t.Fatalf("trusted-account ACL refused: %v", err)
	}
}

func TestGatewayACLOutsiderReadOnlyAndWriteRejected(t *testing.T) {
	owner := currentUserSID(t)
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	for _, tc := range []struct {
		name string
		mask windows.ACCESS_MASK
	}{
		{"ordinary_read_only", windows.FILE_GENERIC_READ},
		{"read_data", windows.FILE_READ_DATA},
		{"write", windows.FILE_WRITE_DATA},
		{"generic_write", windows.GENERIC_WRITE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "private.key")
			if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			applyACL(t, path, owner, []testACLEntry{
				{sid: owner, mask: windows.GENERIC_ALL},
				{sid: system, mask: windows.GENERIC_ALL},
				{sid: admins, mask: windows.GENERIC_ALL},
				{sid: users, mask: tc.mask},
			}, true)
			err := checkPathProtection(t, path, privateKey)
			if !errors.Is(err, errUnsafeFile) || !strings.Contains(err.Error(), "BUILTIN\\Users") {
				t.Fatalf("outsider grant returned %v, want unsafe-file Users refusal", err)
			}
		})
	}
}

func TestGatewayACLInheritedOutsiderGrantRejected(t *testing.T) {
	owner := currentUserSID(t)
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	parent := filepath.Join(t.TempDir(), "gateway")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	applyACL(t, parent, owner, []testACLEntry{
		{sid: owner, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: system, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: admins, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: users, mask: windows.FILE_GENERIC_READ, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
	}, true)
	path := filepath.Join(parent, "private.key")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setOwner(t, path, owner)
	err := checkPathProtection(t, path, privateKey)
	if !errors.Is(err, errUnsafeFile) || !strings.Contains(err.Error(), "BUILTIN\\Users") {
		t.Fatalf("inherited outsider grant returned %v, want unsafe-file Users refusal", err)
	}
}

func TestGatewayACLInheritedTrustedAccountsAccepted(t *testing.T) {
	owner := currentUserSID(t)
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	parent := filepath.Join(t.TempDir(), "gateway")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	applyACL(t, parent, owner, []testACLEntry{
		{sid: owner, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: system, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: admins, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
	}, true)
	path := filepath.Join(parent, "private.key")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	setOwner(t, path, owner)
	if err := checkPathProtection(t, path, privateKey); err != nil {
		t.Fatalf("inherited trusted-account ACL refused: %v", err)
	}
}

func TestGatewayACLDirectoryProtection(t *testing.T) {
	owner := currentUserSID(t)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	dir := filepath.Join(t.TempDir(), "gateway")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	applyACL(t, dir, owner, []testACLEntry{
		{sid: owner, mask: windows.GENERIC_ALL, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
		{sid: users, mask: windows.FILE_GENERIC_READ, flags: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT},
	}, true)
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	err = checkDirectoryProtection(f, info)
	if !errors.Is(err, errUnsafeFile) || !strings.Contains(err.Error(), "BUILTIN\\Users") {
		t.Fatalf("directory outsider grant returned %v, want unsafe-file Users refusal", err)
	}
}

func TestGatewayDACLGrantsACEHandling(t *testing.T) {
	owner := currentUserSID(t)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	acl := buildDACL(t, []testACLEntry{{sid: users, mask: windows.FILE_GENERIC_READ}})
	grants, err := gatewayDACLGrants(acl)
	if err != nil || len(grants) != 1 {
		t.Fatalf("read-only grants = %v, %v", grants, err)
	}
	if grants[0].Trustee != users.String() || !grants[0].Read || grants[0].Write || grants[0].Unsupported {
		t.Fatalf("read-only grant = %+v", grants[0])
	}
	if err := gatewayACLVerdict(owner.String(), grants); err == nil {
		t.Fatal("verdict accepted read-only outsider grant")
	}

	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	// INHERITED_ACE applies to the file itself and must still be evaluated.
	ace.Header.AceFlags = windows.INHERITED_ACE
	grants, err = gatewayDACLGrants(acl)
	if err != nil || len(grants) != 1 || !grants[0].Read || grants[0].Unsupported {
		t.Fatalf("inherited grant = %v, %v", grants, err)
	}
	// INHERIT_ONLY_ACE does not apply to the file itself and is skipped.
	ace.Header.AceFlags = windows.INHERIT_ONLY_ACE
	grants, err = gatewayDACLGrants(acl)
	if err != nil || len(grants) != 0 {
		t.Fatalf("inherit-only grant = %v, %v", grants, err)
	}

	for _, aceType := range []uint8{0x4, 0x5, 0x9, 0xB, 0x7F} {
		t.Run(fmt.Sprintf("unsupported_ace_type_%#x", aceType), func(t *testing.T) {
			synthetic := buildDACL(t, []testACLEntry{{sid: users, mask: windows.FILE_GENERIC_READ}})
			var entry *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(synthetic, 0, &entry); err != nil {
				t.Fatal(err)
			}
			entry.Header.AceType = aceType
			entry.Header.AceFlags = 0
			grants, err := gatewayDACLGrants(synthetic)
			if err != nil {
				t.Fatalf("classification: %v", err)
			}
			if len(grants) != 1 || !grants[0].Unsupported {
				t.Fatalf("type %#x grants = %+v, want one unsupported grant", aceType, grants)
			}
			if err := gatewayACLVerdict(owner.String(), grants); err == nil {
				t.Fatalf("verdict accepted unsupported ACE type %#x", aceType)
			}
		})
	}

	writeACL := buildDACL(t, []testACLEntry{{sid: users, mask: windows.FILE_WRITE_DATA}})
	grants, err = gatewayDACLGrants(writeACL)
	if err != nil || len(grants) != 1 || !grants[0].Write || grants[0].Read {
		t.Fatalf("write grant = %+v, %v", grants, err)
	}
}
