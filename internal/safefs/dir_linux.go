//go:build linux

package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"unsafe"
)

var fchdirMu sync.Mutex

// Dir holds an open Linux directory file descriptor alongside a matching *os.Root
// handle so all traversal, enumeration, metadata inspection, reads, and report
// writes run strictly relative to verified directory handles.
type Dir struct {
	root     *os.Root
	fd       int
	path     string
	origPath string
}

func sameDirFDAndRoot(fd int, r *os.Root) bool {
	if fd < 0 || r == nil {
		return false
	}
	rinfo, err := r.Stat(".")
	if err != nil || !rinfo.IsDir() {
		return false
	}
	want, ok := rinfo.Sys().(*syscall.Stat_t)
	if !ok || want == nil {
		return false
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	return st.Dev == want.Dev && st.Ino == want.Ino
}

// OpenDir opens dir as a directory handle (following symlinks on the root itself if any).
func OpenDir(dir string) (*Dir, error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if !sameDirFDAndRoot(fd, r) {
		_ = r.Close()
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("directory %s changed concurrently", dir)
	}
	return &Dir{root: r, fd: fd, path: dir, origPath: dir}, nil
}

// OpenDirNoFollow opens a canonicalized directory without following a symlink at canonDir.
func OpenDirNoFollow(canonDir, origDir string) (*Dir, error) {
	fd, err := syscall.Open(canonDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", canonDir, err)
	}
	r, err := os.OpenRoot(canonDir)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("open directory %s: %w", canonDir, err)
	}
	if !sameDirFDAndRoot(fd, r) {
		_ = r.Close()
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("directory %s changed concurrently", canonDir)
	}
	return &Dir{root: r, fd: fd, path: canonDir, origPath: origDir}, nil
}

func (d *Dir) Path() string     { return d.path }
func (d *Dir) OrigPath() string { return d.origPath }

// Stat returns FileInfo for this retained directory handle via fstat on d.root.
func (d *Dir) Stat() (fs.FileInfo, error) {
	if d == nil || d.fd < 0 || d.root == nil {
		return nil, os.ErrClosed
	}
	return d.root.Stat(".")
}

// SameAsPath reports whether path currently refers (without following symlinks) to the
// exact same directory inode held by d.fd.
func (d *Dir) SameAsPath(path string) bool {
	if d == nil || d.fd < 0 {
		return false
	}
	var stFD, stPath syscall.Stat_t
	if err := syscall.Fstat(d.fd, &stFD); err != nil {
		return false
	}
	if err := syscall.Lstat(path, &stPath); err != nil {
		return false
	}
	if stPath.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	return stFD.Dev == stPath.Dev && stFD.Ino == stPath.Ino
}

func (d *Dir) Close() error {
	if d == nil {
		return nil
	}
	var firstErr error
	if d.fd >= 0 {
		if err := syscall.Close(d.fd); err != nil {
			firstErr = err
		}
		d.fd = -1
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

// StartCommand starts cmd with its working directory bound directly to d.fd (via
// /proc/self/fd/<fd>, or an atomic fchdir fallback when procfs is absent) so even if
// the directory pathname is moved or replaced on disk, the child still runs inside the
// exact retained directory inode.
func (d *Dir) StartCommand(cmd *exec.Cmd) error {
	if d == nil || d.fd < 0 {
		return os.ErrClosed
	}
	procFD := fmt.Sprintf("/proc/self/fd/%d", d.fd)
	if _, err := os.Stat(procFD); err == nil {
		cmd.Dir = procFD
		return cmd.Start()
	}
	fchdirMu.Lock()
	defer fchdirMu.Unlock()
	savedFD, err := syscall.Open(".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(savedFD)
	if err := syscall.Fchdir(d.fd); err != nil {
		return err
	}
	cmd.Dir = ""
	startErr := cmd.Start()
	restoreErr := syscall.Fchdir(savedFD)
	if startErr != nil {
		return startErr
	}
	if restoreErr != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return restoreErr
	}
	return nil
}

// OpenSubdirNoFollow opens one child directory relative to d.fd and d.root without
// following symlinks or opening FIFOs/sockets/devices, verifying S_IFDIR and inode identity.
func (d *Dir) OpenSubdirNoFollow(name string) (*Dir, bool, error) {
	if d == nil || d.fd < 0 || d.root == nil {
		return nil, false, os.ErrClosed
	}
	linfo, err := d.root.Lstat(name)
	if err != nil {
		return nil, false, err
	}
	if linfo.Mode()&fs.ModeSymlink != 0 || linfo.Mode()&fs.ModeIrregular != 0 {
		return nil, true, syscall.ELOOP
	}
	if !linfo.IsDir() {
		return nil, false, syscall.ENOTDIR
	}
	fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if err == syscall.ELOOP {
			return nil, true, err
		}
		return nil, false, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		_ = syscall.Close(fd)
		return nil, false, syscall.ENOTDIR
	}
	subRoot, err := d.root.OpenRoot(name)
	if err != nil {
		_ = syscall.Close(fd)
		if errors.Is(err, syscall.ELOOP) {
			return nil, true, err
		}
		return nil, false, err
	}
	if !sameDirFDAndRoot(fd, subRoot) {
		_ = subRoot.Close()
		_ = syscall.Close(fd)
		return nil, true, fmt.Errorf("directory %q changed concurrently", name)
	}
	return &Dir{root: subRoot, fd: fd, path: filepath.Join(d.path, name)}, false, nil
}

// ReadEntries enumerates child names strictly through d.fd via Readdirnames (avoiding
// Go 1.24 File.ReadDir's pathname-based lstat fallback on DT_UNKNOWN filesystems) and
// inspects every child strictly relative to d.root via Lstat (fstatat with AT_SYMLINK_NOFOLLOW)
// without opening sockets, FIFOs, devices, or unreadable mode-0000 files.
func (d *Dir) ReadEntries() ([]Entry, error) {
	if d == nil || d.fd < 0 || d.root == nil {
		return nil, os.ErrClosed
	}
	listFD, err := syscall.Openat(d.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(listFD), d.path)
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]Entry, 0, len(names))
	for _, name := range names {
		info, err := d.root.Lstat(name)
		if err != nil {
			out = append(out, Entry{Name: name, Kind: EntryOther, Err: err})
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
				Executable: mode&0o111 != 0,
			})
		default:
			out = append(out, Entry{Name: name, Kind: EntryOther, Mode: mode})
		}
	}
	return out, nil
}

// OpenFileReadOnly opens rel inside d by stepping component-by-component with openat + O_NOFOLLOW
// and O_NONBLOCK on the leaf, rejecting symlinks and non-regular files (directories, FIFOs,
// sockets, devices) via fstat on the opened descriptor.
func (d *Dir) OpenFileReadOnly(rel string) (*os.File, error) {
	if d == nil || d.fd < 0 {
		return nil, os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return nil, err
	}

	curFD := d.fd
	owned := false
	defer func() {
		if owned && curFD >= 0 {
			_ = syscall.Close(curFD)
		}
	}()

	for _, part := range parts[:len(parts)-1] {
		nextFD, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		if owned {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		owned = true
	}

	leaf := parts[len(parts)-1]
	fd, err := syscall.Openat(curFD, leaf, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("refusing to open non-regular file %s", rel)
	}
	return os.NewFile(uintptr(fd), filepath.Join(d.path, rel)), nil
}

// IsSymlink reports whether rel or any parent component of rel inside d is a symlink,
// inspected strictly handle-relative via os.Root.Lstat without opening sockets/FIFOs/devices/0000 files.
func (d *Dir) IsSymlink(rel string) bool {
	if d == nil || d.fd < 0 || d.root == nil {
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
	info, err := cur.root.Lstat(parts[len(parts)-1])
	return err == nil && (info.Mode()&fs.ModeSymlink != 0 || info.Mode()&fs.ModeIrregular != 0)
}

// Readlink reads the target of the symlink at rel strictly relative to d.fd using
// component-by-component openat(O_NOFOLLOW) and readlinkat(2), without pathname resolution.
func (d *Dir) Readlink(rel string) (string, error) {
	if d == nil || d.fd < 0 {
		return "", os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return "", err
	}
	curFD := d.fd
	owned := false
	defer func() {
		if owned && curFD >= 0 {
			_ = syscall.Close(curFD)
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		nextFD, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
		if owned {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		owned = true
	}
	leafBytes, err := syscall.BytePtrFromString(parts[len(parts)-1])
	if err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, _, errno := syscall.Syscall6(
		syscall.SYS_READLINKAT,
		uintptr(curFD),
		uintptr(unsafe.Pointer(leafBytes)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0, 0,
	)
	if errno != 0 {
		return "", errno
	}
	if int(n) >= len(buf) {
		return "", fmt.Errorf("symlink target exceeds %d bytes", len(buf))
	}
	return string(buf[:n]), nil
}

// CreateReportFile creates or truncates rel inside d using handle-relative openat/mkdirat
// with O_NOFOLLOW at every component and deferred Truncate(0) after verifying IsRegular.
func (d *Dir) CreateReportFile(rel string) (*os.File, error) {
	if d == nil || d.fd < 0 {
		return nil, os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return nil, err
	}

	curFD := d.fd
	owned := false
	defer func() {
		if owned && curFD >= 0 {
			_ = syscall.Close(curFD)
		}
	}()

	dirParts := parts[:len(parts)-1]
	base := parts[len(parts)-1]

	for _, part := range dirParts {
		nextFD, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == syscall.ENOENT {
			if mkErr := syscall.Mkdirat(curFD, part, 0o755); mkErr != nil && mkErr != syscall.EEXIST {
				return nil, fmt.Errorf("mkdir %q: %w", part, mkErr)
			}
			nextFD, err = syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		if err != nil {
			return nil, fmt.Errorf("open output directory %q: %w", part, err)
		}
		if owned {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		owned = true
	}

	fd, err := syscall.Openat(curFD, base, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.path, rel))
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("refusing to write report to non-regular file %s", base)
	}
	if err := f.Truncate(0); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
