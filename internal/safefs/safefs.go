package safefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// EntryKind classifies a directory entry inspected handle-relative without following symlinks.
type EntryKind int

const (
	EntryRegular EntryKind = iota
	EntryDir
	EntrySymlink
	EntryOther
)

// Entry describes one child inside a retained Dir handle.
type Entry struct {
	Name       string
	Kind       EntryKind
	Mode       fs.FileMode
	Size       int64
	Executable bool
	Err        error
}

func splitRelPath(rel string) ([]string, error) {
	if rel == "" {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	if strings.IndexByte(rel, 0) >= 0 {
		return nil, fmt.Errorf("invalid relative path %q: contains NUL byte", rel)
	}
	if filepath.VolumeName(rel) != "" || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("invalid absolute or volume path %q", rel)
	}
	slash := filepath.ToSlash(rel)
	if strings.HasPrefix(slash, "/") {
		return nil, fmt.Errorf("invalid absolute path %q", rel)
	}
	slash = strings.TrimPrefix(slash, "./")
	if slash == "" {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	parts := strings.Split(slash, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid path component %q in %q", part, rel)
		}
	}
	return parts, nil
}

// SameFile reports whether two paths inside d open one regular file, as different spellings
// of a name do on a case-insensitive filesystem.
func (d *Dir) SameFile(a, b string) bool {
	var infos [2]fs.FileInfo
	for i, rel := range []string{a, b} {
		f, err := d.OpenFileReadOnly(rel)
		if err != nil {
			return false
		}
		infos[i], err = f.Stat()
		_ = f.Close()
		if err != nil {
			return false
		}
	}
	return os.SameFile(infos[0], infos[1])
}
