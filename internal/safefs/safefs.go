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
	cleaned := filepath.ToSlash(filepath.Clean(rel))
	parts := strings.Split(cleaned, "/")
	if len(parts) == 0 {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid path component %q in %q", part, rel)
		}
	}
	return parts, nil
}
