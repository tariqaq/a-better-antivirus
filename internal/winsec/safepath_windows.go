package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrReparsePoint is returned when any component of a path is an NTFS junction,
// symlink, or other reparse point.
var ErrReparsePoint = errors.New("path contains a reparse point (junction or symlink)")

const (
	objCaseInsensitive = 0x00000040

	fileOpen = 1

	fileDirectoryFile         = 0x00000001
	fileSynchronousIoNonalert = 0x00000020
	fileNonDirectoryFile      = 0x00000040
	fileOpenForBackupIntent   = 0x00004000
	fileOpenReparsePoint      = 0x00200000

	fileAttributeDirectory    = 0x00000010
	fileAttributeReparsePoint = 0x00000400

	fileShareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

	AccessReadControl    = 0x00020000
	AccessSystemSecurity = 0x01000000
)

func ntErr(err error) error {
	if err == nil {
		return nil
	}
	var st windows.NTStatus
	if errors.As(err, &st) {
		return st.Errno()
	}
	return err
}

func ntOpenRelative(parent windows.Handle, name string, access uint32, disposition uint32, options uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    us,
		Attributes:    objCaseInsensitive,
	}
	var iosb windows.IO_STATUS_BLOCK
	var h windows.Handle
	err = windows.NtCreateFile(&h, access, &oa, &iosb, nil, windows.FILE_ATTRIBUTE_NORMAL, fileShareAll, disposition, options, 0, 0)
	if err != nil {
		return 0, ntErr(err)
	}
	return h, nil
}

func checkNoReparse(h windows.Handle, requireDir bool) (windows.ByHandleFileInformation, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fi, err
	}
	if fi.FileAttributes&fileAttributeReparsePoint != 0 {
		return fi, ErrReparsePoint
	}
	if requireDir && fi.FileAttributes&fileAttributeDirectory == 0 {
		return fi, fmt.Errorf("expected directory")
	}
	return fi, nil
}

func splitDrivePath(path string) (root string, parts []string, err error) {
	clean := filepath.Clean(path)
	vol := filepath.VolumeName(clean)
	if len(vol) != 2 || vol[1] != ':' {
		return "", nil, fmt.Errorf("unsupported path %q: expected drive-letter path", path)
	}
	rest := strings.TrimPrefix(clean[len(vol):], `\`)
	if rest == "" {
		return vol + `\`, nil, nil
	}
	for _, seg := range strings.Split(rest, `\`) {
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return vol + `\`, parts, nil
}

func openParentNoReparse(path string) (windows.Handle, string, error) {
	root, parts, err := splitDrivePath(path)
	if err != nil {
		return 0, "", err
	}
	if len(parts) == 0 {
		return 0, "", fmt.Errorf("path %q has no leaf component", path)
	}
	rootPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, "", err
	}
	cur, err := windows.CreateFile(rootPtr, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, fileShareAll,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, "", err
	}
	opts := uint32(fileDirectoryFile | fileOpenReparsePoint | fileSynchronousIoNonalert | fileOpenForBackupIntent)
	for _, seg := range parts[:len(parts)-1] {
		next, err := ntOpenRelative(cur, seg, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, fileOpen, opts)
		windows.CloseHandle(cur)
		if err != nil {
			return 0, "", err
		}
		if _, err := checkNoReparse(next, true); err != nil {
			windows.CloseHandle(next)
			return 0, "", err
		}
		cur = next
	}
	return cur, parts[len(parts)-1], nil
}

func openLeafNoReparse(path string, access uint32, options uint32) (windows.Handle, error) {
	root, parts, err := splitDrivePath(path)
	if err != nil {
		return 0, err
	}
	if len(parts) == 0 {
		rootPtr, err := windows.UTF16PtrFromString(root)
		if err != nil {
			return 0, err
		}
		return windows.CreateFile(rootPtr, access, fileShareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	}
	parent, leaf, err := openParentNoReparse(path)
	if err != nil {
		return 0, err
	}
	h, err := ntOpenRelative(parent, leaf, access, fileOpen, options)
	windows.CloseHandle(parent)
	if err != nil {
		return 0, err
	}
	if _, err := checkNoReparse(h, false); err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// OpenNoReparse opens an existing file or directory without following any
// NTFS reparse points (junctions or symlinks) along the path.
func OpenNoReparse(path string, access uint32, extraOptions uint32) (windows.Handle, error) {
	opts := uint32(fileOpenReparsePoint|fileSynchronousIoNonalert|fileOpenForBackupIntent) | extraOptions
	return openLeafNoReparse(path, access, opts)
}

// OpenFileNoReparse opens an existing non-directory file without following
// any NTFS reparse points along the path.
func OpenFileNoReparse(path string, access uint32, extraOptions uint32) (windows.Handle, error) {
	opts := uint32(fileNonDirectoryFile|fileOpenReparsePoint|fileSynchronousIoNonalert|fileOpenForBackupIntent) | extraOptions
	return openLeafNoReparse(path, access, opts)
}

// OpenFileNoReparseAsync opens an existing non-directory file for overlapped
// (asynchronous) I/O without following any NTFS reparse points.
func OpenFileNoReparseAsync(path string, access uint32) (windows.Handle, error) {
	opts := uint32(fileNonDirectoryFile | fileOpenReparsePoint | fileOpenForBackupIntent)
	return openLeafNoReparse(path, access|windows.FILE_READ_ATTRIBUTES, opts)
}

// StatNoReparse returns file info for path without following reparse points.
func StatNoReparse(path string) (os.FileInfo, error) {
	h, err := OpenNoReparse(path, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, 0)
	if err != nil {
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &fi)
	windows.CloseHandle(h)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o644)
	if fi.FileAttributes&fileAttributeDirectory != 0 {
		mode = os.ModeDir | 0o755
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	modTime := time.Unix(0, fi.LastWriteTime.Nanoseconds())
	return safeFileInfo{
		name:    filepath.Base(path),
		size:    size,
		mode:    mode,
		modTime: modTime,
	}, nil
}

type safeFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
}

func (fi safeFileInfo) Name() string       { return fi.name }
func (fi safeFileInfo) Size() int64        { return fi.size }
func (fi safeFileInfo) Mode() os.FileMode  { return fi.mode }
func (fi safeFileInfo) ModTime() time.Time { return fi.modTime }
func (fi safeFileInfo) IsDir() bool        { return fi.mode.IsDir() }
func (fi safeFileInfo) Sys() any           { return nil }
