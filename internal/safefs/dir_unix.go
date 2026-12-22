//go:build !windows && !linux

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
	"sync"
	"syscall"
)

var fchdirMu sync.Mutex

// Dir holds an open *os.Root directory handle (plus a matching directory FD for child
// command fchdir binding) on Darwin/BSD so all traversal, enumeration, reads, git
// commands, and report writes execute strictly relative to the verified directory handle.
type Dir struct {
	root     *os.Root
	dirFD    int
	path     string
	origPath string
}

func dirWithDot(dir string) string {
	trimmed := strings.TrimRight(dir, "/")
	if trimmed == "" {
		return "/."
	}
	return trimmed + "/."
}

func sameStatFD(fd int, info fs.FileInfo) bool {
	want, ok := info.Sys().(*syscall.Stat_t)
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

// OpenDir opens dir as a directory handle without blocking on a FIFO.
func OpenDir(dir string) (*Dir, error) {
	dot := dirWithDot(dir)
	r, err := os.OpenRoot(dot)
	if err != nil {
		return nil, err
	}
	rinfo, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, err
	}
	fd, err := syscall.Open(dot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		r.Close()
		return nil, err
	}
	if !sameStatFD(fd, rinfo) {
		_ = syscall.Close(fd)
		r.Close()
		return nil, fmt.Errorf("directory %s changed concurrently", dir)
	}
	return &Dir{root: r, dirFD: fd, path: dir, origPath: dir}, nil
}

// OpenDirNoFollow opens canonDir without following a symlink and without blocking on a FIFO.
func OpenDirNoFollow(canonDir, origDir string) (*Dir, error) {
	linfo, err := os.Lstat(canonDir)
	if err != nil {
		return nil, fmt.Errorf("stat directory %s: %w", canonDir, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode()&os.ModeIrregular != 0 || !linfo.IsDir() {
		return nil, fmt.Errorf("refusing symlink or non-directory %s", canonDir)
	}
	dot := dirWithDot(canonDir)
	r, err := os.OpenRoot(dot)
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
	fd, err := syscall.Open(dot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		r.Close()
		return nil, err
	}
	if !sameStatFD(fd, rinfo) || !sameStatFD(fd, linfo) {
		_ = syscall.Close(fd)
		r.Close()
		return nil, fmt.Errorf("directory %s changed concurrently", canonDir)
	}
	return &Dir{root: r, dirFD: fd, path: canonDir, origPath: origDir}, nil
}

func (d *Dir) Path() string     { return d.path }
func (d *Dir) OrigPath() string { return d.origPath }

// Stat returns FileInfo for this retained directory handle via fstat.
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
	if d.dirFD >= 0 {
		if err := syscall.Close(d.dirFD); err != nil {
			firstErr = err
		}
		d.dirFD = -1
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

// StartCommand starts cmd with its working directory bound to d.dirFD via fchdir under
// a brief mutex so the child inherits the exact retained directory vnode without
// pathname resolution.
func (d *Dir) StartCommand(cmd *exec.Cmd) error {
	if d == nil || d.dirFD < 0 {
		return os.ErrClosed
	}
	fchdirMu.Lock()
	defer fchdirMu.Unlock()
	savedFD, err := syscall.Open(".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(savedFD)
	if err := syscall.Fchdir(d.dirFD); err != nil {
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

// OpenSubdirNoFollow opens one child directory relative to d.root using "name/." so
// Go's doInRoot opens name with O_DIRECTORY (failing immediately with ENOTDIR if name
// became a FIFO), then verifies os.SameFile against handle-relative Lstat.
func (d *Dir) OpenSubdirNoFollow(name string) (*Dir, bool, error) {
	if d == nil || d.root == nil {
		return nil, false, os.ErrClosed
	}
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
	sub, err := d.root.OpenRoot(name + "/.")
	if err != nil {
		return nil, false, err
	}
	sinfo, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, false, err
	}
	if !sinfo.IsDir() || !os.SameFile(linfo, sinfo) {
		sub.Close()
		return nil, true, fmt.Errorf("directory %q changed or redirected via symlink", name)
	}
	return &Dir{root: sub, dirFD: -1, path: filepath.Join(d.path, name)}, false, nil
}

// ReadEntries enumerates children strictly through d.root and inspects each entry
// handle-relative via Lstat (fstatat with AT_SYMLINK_NOFOLLOW).
func (d *Dir) ReadEntries() ([]Entry, error) {
	f, err := d.root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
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

func (d *Dir) OpenFileReadOnly(rel string) (*os.File, error) {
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
	linfo, err := cur.root.Lstat(leaf)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&fs.ModeSymlink != 0 || linfo.Mode()&fs.ModeIrregular != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to follow symlink or non-regular file %s", rel)
	}
	f, err := cur.root.OpenFile(leaf, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
// irregular link, inspected strictly handle-relative without blocking on FIFOs.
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
	info, err := cur.root.Lstat(parts[len(parts)-1])
	return err == nil && (info.Mode()&fs.ModeSymlink != 0 || info.Mode()&fs.ModeIrregular != 0)
}

// Readlink reads the target of the symlink at rel strictly relative to a verified parent
// directory handle (via OpenSubdirNoFollow + fchdir to parent FD + single-component Readlink).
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
	linfo, err := cur.root.Lstat(leaf)
	if err != nil {
		return "", err
	}
	if linfo.Mode()&fs.ModeSymlink == 0 {
		return "", fmt.Errorf("not a symlink: %s", rel)
	}
	parentF, err := cur.root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer parentF.Close()

	fchdirMu.Lock()
	defer fchdirMu.Unlock()
	savedFD, err := syscall.Open(".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(savedFD)
	if err := syscall.Fchdir(int(parentF.Fd())); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, rlErr := syscall.Readlink(leaf, buf)
	restoreErr := syscall.Fchdir(savedFD)
	if rlErr != nil {
		return "", rlErr
	}
	if restoreErr != nil {
		return "", restoreErr
	}
	if n >= len(buf) {
		return "", fmt.Errorf("symlink target exceeds %d bytes", len(buf))
	}
	return string(buf[:n]), nil
}

// OpenReportFile opens or creates a regular file without truncating existing contents.
func (d *Dir) OpenReportFile(rel string) (*os.File, error) {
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

	linfo, err := cur.root.Lstat(base)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f, err := cur.root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NONBLOCK, 0o644)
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
	f, err := cur.root.OpenFile(base, os.O_WRONLY|syscall.O_NONBLOCK, 0)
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
