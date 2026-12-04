//go:build windows

package secretfile

// Windows' answer, in the platform's own terms: an explicit access control
// list on the file, applied through golang.org/x/sys/windows so a failure is an
// error we can report instead of a string an operator has to parse out of
// icacls.
//
// The mode os.Stat reports there is 0666 for an ordinary file and os.Chmod does
// not map to an ACL, so a mode check on this platform can only ever say
// "writable by everyone". That is why the check below reads the DACL and why
// nothing here falls back to the mode.

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// nativePlatform is the Windows answer: the file's DACL is the protection.
func nativePlatform() Platform {
	return Platform{Name: windowsPlatform, Apply: windowsApply, Check: windowsCheck}
}

// writeAccess is what lets a trustee rewrite the file: its data or attributes,
// the ACL itself, the owner, deletion, or all of it. Read and execute are
// deliberately not here - the rule is about who can change the token, not who
// can read it (the daemon's group reads the operator token by design on Unix,
// and on Windows the operator's ACL is owner-only).
const writeAccess uint32 = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
	windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | windows.DELETE |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// windowsApply replaces the file's DACL with one that grants full access to the
// owner, SYSTEM and Administrators and to nobody else, and marks it protected
// so no inheritable entry from the parent directory is added back.
func windowsApply(path string, perm os.FileMode) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%w: the owner of %s could not be read: %v", ErrNoAnswer, path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%w: the owner of %s could not be read: %v", ErrNoAnswer, path, err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("%w: the SYSTEM sid could not be built: %v", ErrNoAnswer, err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("%w: the Administrators sid could not be built: %v", ErrNoAnswer, err)
	}
	entries := []windows.EXPLICIT_ACCESS{
		grantAll(owner),
		grantAll(system),
		grantAll(admins),
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("%w: the access control list of %s could not be built: %v", ErrNoAnswer, path, err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
	if err != nil {
		return fmt.Errorf("%w: the access control list of %s could not be applied: %v", ErrNoAnswer, path, err)
	}
	return nil
}

// grantAll is one ACE: full control for one SID, no inheritance.
func grantAll(sid *windows.SID) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// windowsCheck reads the file's DACL and hands the decision to aclVerdict,
// which is the same rule on every platform (aclpolicy.go).
func windowsCheck(path string) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", fmt.Errorf("%w: the access control list of %s could not be read: %v", ErrNoAnswer, path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", fmt.Errorf("%w: the owner of %s could not be read: %v", ErrNoAnswer, path, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil {
		return "", fmt.Errorf("%w: the access control list of %s could not be read: %v", ErrNoAnswer, path, err)
	}
	if dacl == nil || defaulted {
		// A null or defaulted DACL is not "no entries": Windows reads it as
		// full control for everyone. That is the least protected state there
		// is, and it is an answer, not an unavailable one.
		return "", fmt.Errorf("%s grants every user full control: its access control list is empty or was never set", path)
	}
	grants := make([]aclGrant, 0, dacl.AceCount)
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return "", fmt.Errorf("%w: entry %d of the access control list of %s could not be read: %v",
				ErrNoAnswer, i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue // a deny entry grants nothing
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		grants = append(grants, aclGrant{
			Trustee: sid.String(),
			Write:   uint32(ace.Mask)&writeAccess != 0,
		})
	}
	return aclVerdict(owner.String(), grants)
}
