//go:build windows

package attach

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows walk is the NT-name equivalent of openat(O_NOFOLLOW): every
// component is opened relative to the handle of the component already checked,
// with FILE_OPEN_REPARSE_POINT so the handle names a reparse point itself
// instead of following it. The attribute check then refuses it. An
// intermediate symlink, junction or mount point is therefore never traversed:
// there is no path string to re-resolve between the check and the read.
//
// The volume root is the one name opened by full path, because it is operator
// configuration, not caller input. Everything below it is one component at a
// time, and the handle returned to the caller is the one that was checked.

const (
	dirAccess  uint32 = windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	fileAccess uint32 = windows.FILE_READ_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

	dirOptions  uint32 = windows.FILE_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT
	leafOptions uint32 = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_SEQUENTIAL_ONLY

	walkShare uint32 = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
)

// openRoot opens the root directory and returns the handle every walk descends
// from. It walks from the volume root one component at a time, relative to the
// parent handle, so a reparse point anywhere above the root is refused rather
// than resolved again.
func openRoot(path string) (*os.File, error) {
	vol, rest, err := splitDrive(path)
	if err != nil {
		return nil, err
	}
	rp, uerr := windows.UTF16PtrFromString(vol + `\`)
	if uerr != nil {
		return nil, fmt.Errorf("%w: %v", ErrDenied, uerr)
	}
	h, cerr := windows.CreateFile(rp, dirAccess, walkShare, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if cerr != nil {
		return nil, cerr
	}
	for _, part := range splitRel(rest) {
		if !plainComponent(part) {
			windows.CloseHandle(h)
			return nil, fmt.Errorf("%w: root has a relative or unusual component", ErrDenied)
		}
		nh, oerr := ntRelative(h, part, dirAccess, dirOptions)
		windows.CloseHandle(h)
		if oerr != nil {
			return nil, oerr
		}
		h = nh
	}
	if err := mustBeDirectory(h); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// openConfined walks rel below the already-open root, one NtCreateFile call
// per component with RootDirectory set to the checked parent handle. Every
// intermediate component must be a real directory; the leaf must be a regular
// file with one link. The returned descriptor is the handle that was checked.
func openConfined(root *os.File, rel string, max int64) (*os.File, error) {
	parts := splitRel(rel)
	if len(parts) == 0 {
		return nil, ErrDenied
	}
	cur := windows.Handle(root.Fd())
	var opened windows.Handle
	for i, part := range parts {
		if !plainComponent(part) {
			if opened != 0 {
				windows.CloseHandle(opened)
			}
			return nil, ErrDenied
		}
		last := i == len(parts)-1
		access, options := dirAccess, dirOptions
		if last {
			access, options = fileAccess, leafOptions
		}
		h, err := ntRelative(cur, part, access, options)
		if opened != 0 {
			windows.CloseHandle(opened)
		}
		if err != nil {
			return nil, err
		}
		if last {
			return checkedLeafHandle(h, part, max)
		}
		if err := mustBeDirectory(h); err != nil {
			windows.CloseHandle(h)
			return nil, err
		}
		opened = h
		cur = h
	}
	return nil, ErrDenied
}

// ntRelative is openat for the NT namespace: NtCreateFile with RootDirectory
// set to parent and ObjectName naming one component.
func ntRelative(parent windows.Handle, name string, access, options uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    us,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, access, &oa, &iosb, nil, 0, walkShare,
		windows.FILE_OPEN, options, 0, 0); err != nil {
		return 0, ntStatusErr(err)
	}
	return h, nil
}

// ntStatusErr turns the not-found statuses into os.ErrNotExist so that OpenMax
// can tell "absent here" (try the next root) from "refused here" (stop).
func ntStatusErr(err error) error {
	switch err {
	case windows.STATUS_OBJECT_NAME_NOT_FOUND, windows.STATUS_OBJECT_PATH_NOT_FOUND, windows.STATUS_NO_SUCH_FILE:
		return os.ErrNotExist
	}
	return err
}

func handleInfo(h windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(h, &info)
	return info, err
}

// mustBeDirectory is the intermediate rule: a directory, and not a reparse
// point (opened with FILE_OPEN_REPARSE_POINT, a junction or symlink names
// itself, so its attributes still carry the reparse flag).
func mustBeDirectory(h windows.Handle) error {
	info, err := handleInfo(h)
	if err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: directory is a reparse point", ErrDenied)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("%w: not a directory", ErrDenied)
	}
	return nil
}

// checkedLeafHandle applies the inode rules the walk cannot express: not a
// reparse point, not a directory, exactly one link, and the caller's size
// ceiling when it set one.
func checkedLeafHandle(h windows.Handle, name string, max int64) (*os.File, error) {
	info, err := handleInfo(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: leaf is a reparse point", ErrDenied)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: not a regular file", ErrDenied)
	}
	if info.NumberOfLinks != 1 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: file has %d links", ErrDenied, info.NumberOfLinks)
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if max > 0 && size > uint64(max) {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%w: file is larger than %d bytes", ErrDenied, max)
	}
	return os.NewFile(uintptr(h), name), nil
}

// splitDrive splits an absolute drive path into its volume ("C:") and the rest
// below the volume root. UNC paths and device paths are refused: walking them
// component by component from an open root handle is a different problem, and
// an attach root is a local directory in every deployment that uses one.
func splitDrive(path string) (vol, rest string, err error) {
	p := path
	// EvalSymlinks can hand back a \\?\ prefix for long or unusual paths.
	if strings.HasPrefix(p, `\\?\`) {
		p = p[4:]
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
		return "", "", fmt.Errorf("%w: a UNC or device path is not a usable attach root", ErrDenied)
	}
	if len(p) < 3 || p[1] != ':' || (p[2] != '\\' && p[2] != '/') {
		return "", "", fmt.Errorf("%w: root is not an absolute drive path", ErrDenied)
	}
	c := p[0]
	if !(('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z')) {
		return "", "", fmt.Errorf("%w: root is not an absolute drive path", ErrDenied)
	}
	return strings.ToUpper(p[:1]) + ":", p[3:], nil
}

func splitRel(rel string) []string {
	if rel == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(rel, "/", `\`), `\`)
}

// plainComponent reports whether part is a name the walk may pass to
// NtCreateFile. The refusals are the Win32 name games that could make the
// string the caller wrote mean a different object than the one opened: ADS
// ("name:stream"), trailing dots and spaces (Win32 strips them, NT does not),
// reserved device names, and any separator or control byte.
func plainComponent(part string) bool {
	if part == "" || part == "." || part == ".." {
		return false
	}
	if strings.ContainsAny(part, `\/:*?"<>|`) {
		return false
	}
	if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
		return false
	}
	for _, r := range part {
		if r < 0x20 {
			return false
		}
	}
	base := part
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	up := strings.ToUpper(base)
	switch up {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if len(up) == 4 && (strings.HasPrefix(up, "COM") || strings.HasPrefix(up, "LPT")) && up[3] >= '1' && up[3] <= '9' {
		return false
	}
	return true
}

func closeRoot(r *Root) {
	if r.dir != nil {
		r.dir.Close()
		r.dir = nil
	}
}
