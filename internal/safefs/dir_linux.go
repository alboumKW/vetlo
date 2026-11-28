//go:build linux

package safefs

import (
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

// Dir holds an open Linux directory file descriptor so all traversal, enumeration,
// reads, and report writes run strictly relative to verified directory handles.
type Dir struct {
	fd       int
	path     string
	origPath string
}

// OpenDir opens dir as a directory handle (following symlinks on the root itself if any).
func OpenDir(dir string) (*Dir, error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &Dir{fd: fd, path: dir, origPath: dir}, nil
}

// OpenDirNoFollow opens a canonicalized directory without following a symlink at canonDir.
func OpenDirNoFollow(canonDir, origDir string) (*Dir, error) {
	fd, err := syscall.Open(canonDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", canonDir, err)
	}
	return &Dir{fd: fd, path: canonDir, origPath: origDir}, nil
}

func (d *Dir) Path() string     { return d.path }
func (d *Dir) OrigPath() string { return d.origPath }

// Stat returns FileInfo for this retained directory handle via fstat on d.fd.
func (d *Dir) Stat() (fs.FileInfo, error) {
	if d == nil || d.fd < 0 {
		return nil, os.ErrClosed
	}
	dupFD, err := syscall.Openat(d.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), d.path)
	info, err := f.Stat()
	_ = f.Close()
	return info, err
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
	return stFD.Dev == stPath.Dev && stFD.Ino == stPath.Ino
}

func (d *Dir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	fd := d.fd
	d.fd = -1
	return syscall.Close(fd)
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
	return restoreErr
}

// OpenSubdirNoFollow opens one child directory relative to d.fd using O_NOFOLLOW|O_NONBLOCK
// and verifies S_IFDIR via fstat, never blocking on FIFOs and reporting symlinks via isSymlink.
func (d *Dir) OpenSubdirNoFollow(name string) (*Dir, bool, error) {
	fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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
	return &Dir{fd: fd, path: filepath.Join(d.path, name)}, false, nil
}

// ReadEntries enumerates child names strictly through d.fd via Readdirnames (avoiding
// Go 1.24 File.ReadDir's pathname-based lstat fallback on DT_UNKNOWN filesystems) and
// inspects every child strictly relative to d.fd using openat + O_NOFOLLOW|O_NONBLOCK.
func (d *Dir) ReadEntries() ([]Entry, error) {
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
		fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			if err == syscall.ELOOP {
				out = append(out, Entry{Name: name, Kind: EntrySymlink, Mode: fs.ModeSymlink})
			} else if err == syscall.EACCES {
				// Distinguish an unreadable directory from an unreadable file strictly via d.fd:
				// Linux checks O_DIRECTORY before inode permissions, returning ENOTDIR for non-dirs
				// and EACCES for unreadable directories.
				dfd, dirErr := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
				if dirErr == nil {
					_ = syscall.Close(dfd)
					out = append(out, Entry{Name: name, Kind: EntryDir, Mode: fs.ModeDir})
				} else if dirErr == syscall.EACCES {
					out = append(out, Entry{Name: name, Kind: EntryDir, Mode: fs.ModeDir, Err: dirErr})
				} else if dirErr == syscall.ELOOP {
					out = append(out, Entry{Name: name, Kind: EntrySymlink, Mode: fs.ModeSymlink})
				} else {
					// Unreadable / execute-only file: preserve error and mark executable so hook/security checks fail closed.
					out = append(out, Entry{Name: name, Kind: EntryRegular, Executable: true, Size: 1, Err: err})
				}
			} else {
				out = append(out, Entry{Name: name, Kind: EntryOther, Err: err})
			}
			continue
		}
		var st syscall.Stat_t
		statErr := syscall.Fstat(fd, &st)
		_ = syscall.Close(fd)
		if statErr != nil {
			out = append(out, Entry{Name: name, Kind: EntryOther, Err: statErr})
			continue
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			out = append(out, Entry{Name: name, Kind: EntryDir, Mode: fs.ModeDir})
		case syscall.S_IFREG:
			out = append(out, Entry{
				Name:       name,
				Kind:       EntryRegular,
				Mode:       fs.FileMode(st.Mode & 0o777),
				Size:       st.Size,
				Executable: st.Mode&0o111 != 0,
			})
		default:
			out = append(out, Entry{Name: name, Kind: EntryOther})
		}
	}
	return out, nil
}

// OpenFileReadOnly opens rel inside d by stepping component-by-component with openat + O_NOFOLLOW
// and O_NONBLOCK on the leaf, rejecting symlinks (including in-tree relative symlinks) and never blocking on FIFOs.
func (d *Dir) OpenFileReadOnly(rel string) (*os.File, error) {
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
	return os.NewFile(uintptr(fd), filepath.Join(d.path, rel)), nil
}

// IsSymlink reports whether rel or any parent component of rel inside d is a symlink,
// inspected strictly handle-relative without following symlinks or blocking on FIFOs.
func (d *Dir) IsSymlink(rel string) bool {
	parts, err := splitRelPath(rel)
	if err != nil {
		return false
	}
	curFD := d.fd
	owned := false
	defer func() {
		if owned && curFD >= 0 {
			_ = syscall.Close(curFD)
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		nextFD, err := syscall.Openat(curFD, part, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return err == syscall.ELOOP
		}
		var st syscall.Stat_t
		if statErr := syscall.Fstat(nextFD, &st); statErr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = syscall.Close(nextFD)
			return false
		}
		if owned {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		owned = true
	}
	fd, err := syscall.Openat(curFD, parts[len(parts)-1], syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err == syscall.ELOOP
	}
	_ = syscall.Close(fd)
	return false
}

// Readlink reads the target of the symlink at rel strictly relative to d.fd using
// component-by-component openat(O_NOFOLLOW) and readlinkat(2), without pathname resolution.
func (d *Dir) Readlink(rel string) (string, error) {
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
