package safefs

import (
	"fmt"
	"io/fs"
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
