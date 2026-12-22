//go:build windows

package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Dir holds an open *os.Root directory handle on Windows plus an optional non-delete-shared
// pinHandle so the Windows kernel prevents renaming, deleting, or replacing the anchored
// directory (or any of its ancestors) while Dir is open.
type Dir struct {
	root      *os.Root
	pinHandle syscall.Handle
	path      string
	origPath  string
}

func windowsLongPath(abs string) string {
	if strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\\.\`) {
		return abs
	}
	if len(abs) < 248 {
		return abs
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(abs, `\\`)
	}
	return `\\?\` + abs
}

func hasWindowsTrailingSpaceOrDot(name string) bool {
	return strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".")
}

func openPinnedDirHandle(dir string, expected fs.FileInfo) (syscall.Handle, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	abs = filepath.Clean(abs)
	// Filesystem volume roots (e.g. C:\ or \\server\share) cannot be renamed or deleted.
	if filepath.Dir(abs) == abs {
		return syscall.InvalidHandle, nil
	}
	winPath := windowsLongPath(abs)
	p, err := syscall.UTF16PtrFromString(winPath)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	// Request FILE_LIST_DIRECTORY (non-zero data access so Windows IoCheckShareAccess
	// actively enforces share modes) while omitting FILE_SHARE_DELETE so Windows refuses
	// any rename, delete, or replacement of dir or its ancestors while this handle is open.
	h, err := syscall.CreateFile(
		p,
		syscall.FILE_LIST_DIRECTORY,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, err
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = syscall.CloseHandle(h)
		return syscall.InvalidHandle, fmt.Errorf("refusing symlink or non-directory %s", dir)
	}
	if expected != nil {
		pinfo, err := os.Lstat(winPath)
		if err != nil || pinfo.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || !pinfo.IsDir() || !os.SameFile(expected, pinfo) {
			_ = syscall.CloseHandle(h)
			return syscall.InvalidHandle, fmt.Errorf("directory %s changed concurrently", dir)
		}
	}
	return h, nil
}

func OpenDir(dir string) (*Dir, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	rinfo, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	pin, err := openPinnedDirHandle(dir, rinfo)
	if err != nil {
		r.Close()
		return nil, err
	}
	return &Dir{root: r, pinHandle: pin, path: dir, origPath: dir}, nil
}

func OpenDirNoFollow(canonDir, origDir string) (*Dir, error) {
	linfo, err := os.Lstat(canonDir)
	if err != nil {
		return nil, fmt.Errorf("stat directory %s: %w", canonDir, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode()&os.ModeIrregular != 0 || !linfo.IsDir() {
		return nil, fmt.Errorf("refusing symlink or non-directory %s", canonDir)
	}
	r, err := os.OpenRoot(canonDir)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", canonDir, err)
	}
	rinfo, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	if !rinfo.IsDir() || !os.SameFile(linfo, rinfo) {
		r.Close()
		return nil, fmt.Errorf("directory %s changed concurrently", canonDir)
	}
	pin, err := openPinnedDirHandle(canonDir, rinfo)
	if err != nil {
		r.Close()
		return nil, err
	}
	return &Dir{root: r, pinHandle: pin, path: canonDir, origPath: origDir}, nil
}

func (d *Dir) Path() string     { return d.path }
func (d *Dir) OrigPath() string { return d.origPath }

// Stat returns FileInfo for this retained directory handle.
func (d *Dir) Stat() (fs.FileInfo, error) {
	if d == nil || d.root == nil {
		return nil, os.ErrClosed
	}
	return d.root.Stat(".")
}

// SameAsPath reports whether path currently refers (without following symlinks) to the
// exact same directory held by d.root.
func (d *Dir) SameAsPath(path string) bool {
	if d == nil || d.root == nil {
		return false
	}
	rinfo, err := d.root.Stat(".")
	if err != nil {
		return false
	}
	pinfo, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if pinfo.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 || !pinfo.IsDir() {
		return false
	}
	return os.SameFile(rinfo, pinfo)
}

func (d *Dir) Close() error {
	if d == nil {
		return nil
	}
	var firstErr error
	if d.pinHandle != 0 && d.pinHandle != syscall.InvalidHandle {
		if err := syscall.CloseHandle(d.pinHandle); err != nil {
			firstErr = err
		}
		d.pinHandle = syscall.InvalidHandle
	}
	if d.root != nil {
		r := d.root
		d.root = nil
		if err := r.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// StartCommand verifies that d.path is still pinned to the exact same directory identity
// (enforced by d.pinHandle omitting FILE_SHARE_DELETE) and starts cmd inside d.path.
func (d *Dir) StartCommand(cmd *exec.Cmd) error {
	if d == nil || d.root == nil {
		return os.ErrClosed
	}
	if !d.SameAsPath(d.path) {
		return fmt.Errorf("directory %s changed concurrently", d.path)
	}
	cmd.Dir = d.path
	return cmd.Start()
}

func (d *Dir) OpenSubdirNoFollow(name string) (*Dir, bool, error) {
	if d == nil || d.root == nil {
		return nil, false, os.ErrClosed
	}
	if hasWindowsTrailingSpaceOrDot(name) {
		return nil, false, fmt.Errorf("Windows trailing dot/space directory %q cannot be safely traversed via Win32", name)
	}
	curInfo, _ := d.root.Stat(".")
	linfo, err := d.root.Lstat(name)
	if err != nil {
		return nil, false, err
	}
	if linfo.Mode()&fs.ModeSymlink != 0 || linfo.Mode()&fs.ModeIrregular != 0 {
		return nil, true, fmt.Errorf("refusing to traverse symlink or irregular path %q", name)
	}
	if !linfo.IsDir() {
		return nil, false, fmt.Errorf("not a directory %q: %w", name, syscall.ENOTDIR)
	}
	if curInfo != nil && os.SameFile(curInfo, linfo) {
		return nil, false, fmt.Errorf("directory %q resolves to parent directory", name)
	}
	sub, err := d.root.OpenRoot(name)
	if err != nil {
		return nil, false, err
	}
	sinfo, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, false, err
	}
	if curInfo != nil && os.SameFile(curInfo, sinfo) {
		sub.Close()
		return nil, false, fmt.Errorf("directory %q resolves to parent directory", name)
	}
	if !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
		sub.Close()
		return nil, true, fmt.Errorf("directory %q changed or redirected via symlink", name)
	}
	return &Dir{root: sub, pinHandle: syscall.InvalidHandle, path: filepath.Join(d.path, name)}, false, nil
}

func (d *Dir) ReadEntries() ([]Entry, error) {
	selfInfo, _ := d.root.Stat(".")
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	for _, name := range names {
		// Win32 strips trailing spaces and dots from path components, which makes a
		// directory named " " resolve back to "." (infinite recursion) and "foo." / "foo "
		// fail Lstat. Report these explicitly as uninspectable entries so the scanner fails closed.
		if strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
			out = append(out, Entry{
				Name: name,
				Kind: EntryOther,
				Err:  fmt.Errorf("Windows trailing dot/space path %q cannot be safely inspected via Win32", name),
			})
			continue
		}
		info, err := d.root.Lstat(name)
		if err != nil {
			out = append(out, Entry{Name: name, Kind: EntryOther, Err: err})
			continue
		}
		if selfInfo != nil && os.SameFile(selfInfo, info) {
			out = append(out, Entry{
				Name: name,
				Kind: EntryOther,
				Err:  fmt.Errorf("path %q resolves to its parent directory", name),
			})
			continue
		}
		mode := info.Mode()
		switch {
		case mode&fs.ModeSymlink != 0 || mode&fs.ModeIrregular != 0:
			out = append(out, Entry{Name: name, Kind: EntrySymlink, Mode: mode})
		case info.IsDir():
			out = append(out, Entry{Name: name, Kind: EntryDir, Mode: mode})
		case mode.IsRegular():
			out = append(out, Entry{
				Name:       name,
				Kind:       EntryRegular,
				Mode:       mode,
				Size:       info.Size(),
				Executable: true,
			})
		default:
			out = append(out, Entry{Name: name, Kind: EntryOther, Mode: mode})
		}
	}
	return out, nil
}

func (d *Dir) OpenFileReadOnly(rel string) (*os.File, error) {
	if d == nil || d.root == nil {
		return nil, os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return nil, err
	}

	cur := d
	owned := false
	defer func() {
		if owned && cur != nil {
			_ = cur.Close()
		}
	}()

	for _, part := range parts[:len(parts)-1] {
		next, _, err := cur.OpenSubdirNoFollow(part)
		if err != nil {
			return nil, err
		}
		if owned {
			_ = cur.Close()
		}
		cur = next
		owned = true
	}

	leaf := parts[len(parts)-1]
	if hasWindowsTrailingSpaceOrDot(leaf) {
		return nil, fmt.Errorf("Windows trailing dot/space path %q cannot be safely opened via Win32", leaf)
	}
	linfo, err := cur.root.Lstat(leaf)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&fs.ModeSymlink != 0 || linfo.Mode()&fs.ModeIrregular != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to follow symlink or non-regular file %s", rel)
	}
	f, err := cur.root.OpenFile(leaf, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		f.Close()
		return nil, fmt.Errorf("file %s changed or redirected via symlink", rel)
	}
	return f, nil
}

// IsSymlink reports whether rel or any parent component of rel inside d is a symlink or
// junction, inspected strictly handle-relative through os.Root.
func (d *Dir) IsSymlink(rel string) bool {
	if d == nil || d.root == nil {
		return false
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return false
	}
	cur := d
	owned := false
	defer func() {
		if owned && cur != nil {
			_ = cur.Close()
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		next, isSym, err := cur.OpenSubdirNoFollow(part)
		if err != nil {
			return isSym
		}
		if owned {
			_ = cur.Close()
		}
		cur = next
		owned = true
	}
	leaf := parts[len(parts)-1]
	if hasWindowsTrailingSpaceOrDot(leaf) {
		return false
	}
	info, err := cur.root.Lstat(leaf)
	return err == nil && (info.Mode()&fs.ModeSymlink != 0 || info.Mode()&fs.ModeIrregular != 0)
}

// Readlink reads the target of the symlink at rel while stepping and kernel-pinning
// the verified parent directory handle (omitting FILE_SHARE_DELETE) so no ancestor or
// intermediate directory can be renamed or replaced during the metadata read.
func (d *Dir) Readlink(rel string) (string, error) {
	if d == nil || d.root == nil {
		return "", os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return "", err
	}
	cur := d
	owned := false
	defer func() {
		if owned && cur != nil {
			_ = cur.Close()
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		next, _, err := cur.OpenSubdirNoFollow(part)
		if err != nil {
			return "", err
		}
		if owned {
			_ = cur.Close()
		}
		cur = next
		owned = true
	}
	leaf := parts[len(parts)-1]
	if hasWindowsTrailingSpaceOrDot(leaf) {
		return "", fmt.Errorf("Windows trailing dot/space path %q cannot be safely inspected via Win32", leaf)
	}
	linfo, err := cur.root.Lstat(leaf)
	if err != nil {
		return "", err
	}
	if linfo.Mode()&fs.ModeSymlink == 0 {
		return "", fmt.Errorf("not a symlink: %s", rel)
	}
	curInfo, err := cur.Stat()
	if err != nil {
		return "", err
	}
	pin, err := openPinnedDirHandle(cur.Path(), curInfo)
	if err != nil {
		return "", err
	}
	if pin != syscall.InvalidHandle {
		defer syscall.CloseHandle(pin)
	}
	if !cur.SameAsPath(cur.Path()) {
		return "", fmt.Errorf("parent directory %s changed concurrently", cur.Path())
	}
	target, err := os.Readlink(filepath.Join(cur.Path(), leaf))
	if err != nil {
		return "", err
	}
	if !cur.SameAsPath(cur.Path()) {
		return "", fmt.Errorf("parent directory %s changed concurrently", cur.Path())
	}
	return target, nil
}

// OpenReportFile opens or creates a regular file without truncating existing contents.
func (d *Dir) OpenReportFile(rel string) (*os.File, error) {
	if d == nil || d.root == nil {
		return nil, os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return nil, err
	}

	cur := d
	owned := false
	defer func() {
		if owned && cur != nil {
			_ = cur.Close()
		}
	}()

	dirParts := parts[:len(parts)-1]
	base := parts[len(parts)-1]

	for _, part := range dirParts {
		next, _, err := cur.OpenSubdirNoFollow(part)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if mkErr := cur.root.Mkdir(part, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					return nil, fmt.Errorf("mkdir %q: %w", part, mkErr)
				}
				next, _, err = cur.OpenSubdirNoFollow(part)
			}
			if err != nil {
				return nil, fmt.Errorf("open output directory %q: %w", part, err)
			}
		}
		if owned {
			_ = cur.Close()
		}
		cur = next
		owned = true
	}

	if hasWindowsTrailingSpaceOrDot(base) {
		return nil, fmt.Errorf("Windows trailing dot/space path %q cannot be safely written via Win32", base)
	}
	linfo, err := cur.root.Lstat(base)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f, err := cur.root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return nil, err
		}
		finfo, err := f.Stat()
		if err != nil || !finfo.Mode().IsRegular() {
			f.Close()
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("refusing to write report to non-regular file %s", base)
		}
		return f, nil
	}

	if linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode()&os.ModeIrregular != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to write report to symlink or non-regular file %s", base)
	}
	f, err := cur.root.OpenFile(base, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		f.Close()
		return nil, fmt.Errorf("output file %s changed or redirected via symlink", base)
	}
	return f, nil
}
