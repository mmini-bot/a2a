//go:build windows

package publicgateway

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	gatewayReadAccess uint32 = windows.FILE_READ_DATA | windows.FILE_READ_EA | windows.FILE_READ_ATTRIBUTES |
		windows.FILE_GENERIC_READ | windows.GENERIC_READ | windows.GENERIC_ALL
	gatewayWriteAccess uint32 = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.GENERIC_WRITE | windows.GENERIC_ALL
)

func checkFileProtection(f *os.File, _ os.FileInfo, kind fileKind) error {
	if kind == publicCertificate {
		return nil
	}
	return checkHandleProtection(f)
}

func checkDirectoryProtection(f *os.File, _ os.FileInfo) error {
	return checkHandleProtection(f)
}

func checkHandleProtection(f *os.File) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return errUnsafeFile
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errUnsafeFile
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || !owner.Equals(user.User.Sid) {
		return errUnsafeFile
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		return errUnsafeFile
	}
	grants, err := gatewayDACLGrants(dacl)
	if err != nil {
		return err
	}
	if err := gatewayACLVerdict(owner.String(), grants); err != nil {
		return fmt.Errorf("%w: %v", errUnsafeFile, err)
	}
	return nil
}

// gatewayDACLGrants reduces one DACL to the grants the policy evaluates. An
// INHERIT_ONLY_ACE does not apply to the file itself and is skipped; an
// INHERITED_ACE does apply and is included. Unsupported access-allowed types
// become an Unsupported grant so the verdict fails closed.
func gatewayDACLGrants(dacl *windows.ACL) ([]gatewayACLGrant, error) {
	if dacl == nil {
		return nil, errUnsafeFile
	}
	grants := make([]gatewayACLGrant, 0, dacl.AceCount)
	for i := 0; i < int(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return nil, errUnsafeFile
		}
		switch gatewayClassifyACE(ace.Header.AceType) {
		case gatewayACEGrant:
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			// An ACCESS_ALLOWED_ACE holds a header, mask, and at least the
			// eight-byte SID header. Refuse a truncated entry rather than read
			// past it.
			if ace.Header.AceSize < 16 {
				return nil, errUnsafeFile
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			mask := uint32(ace.Mask)
			grants = append(grants, gatewayACLGrant{
				Trustee: sid.String(),
				Read:    mask&gatewayReadAccess != 0,
				Write:   mask&gatewayWriteAccess != 0,
			})
		case gatewayACEUnsupported:
			grants = append(grants, gatewayACLGrant{Unsupported: true})
		case gatewayACEIgnore:
		}
	}
	return grants, nil
}
