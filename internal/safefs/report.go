package safefs

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// SameReportDestination compares existing files by identity and missing ones by
// their nearest existing parent and remaining path. The caller must still compare
// opened file handles before truncation because the tree can change during a scan.
func SameReportDestination(a *Dir, aRel string, b *Dir, bRel string) (bool, error) {
	left, err := a.locateReport(aRel)
	if err != nil {
		return false, err
	}
	if left.parent != a {
		defer left.parent.Close()
	}
	right, err := b.locateReport(bRel)
	if err != nil {
		return false, err
	}
	if right.parent != b {
		defer right.parent.Close()
	}
	if left.file != nil || right.file != nil {
		return left.file != nil && right.file != nil && os.SameFile(left.file, right.file), nil
	}
	if !strings.EqualFold(left.tail, right.tail) {
		return false, nil
	}
	leftInfo, err := left.parent.Stat()
	if err != nil {
		return false, err
	}
	rightInfo, err := right.parent.Stat()
	if err != nil || !os.SameFile(leftInfo, rightInfo) {
		return false, err
	}
	if left.tail == right.tail {
		return true, nil
	}
	// Only two absent, case-variant names in the same directory need a probe.
	// Case sensitivity can vary by directory even on a single volume.
	id := rand.Text()
	name := ".vetlo-" + id
	root := left.parent.root
	if err := root.Mkdir(name, 0o700); err != nil {
		return false, err
	}
	_, statErr := root.Lstat(".VETLO-" + id)
	if err := root.Remove(name); err != nil {
		return false, err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		return false, nil
	}
	return statErr == nil, statErr
}

type reportLocation struct {
	parent *Dir
	tail   string
	file   os.FileInfo
}

func (d *Dir) locateReport(rel string) (reportLocation, error) {
	if d == nil || d.root == nil {
		return reportLocation{}, os.ErrClosed
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return reportLocation{}, err
	}
	cur := d
	for len(parts) > 1 {
		next, _, err := cur.OpenSubdirNoFollow(parts[0])
		if errors.Is(err, os.ErrNotExist) {
			return reportLocation{parent: cur, tail: filepath.Join(parts...)}, nil
		}
		if cur != d {
			cur.Close()
		}
		if err != nil {
			return reportLocation{}, err
		}
		cur, parts = next, parts[1:]
	}
	info, err := cur.root.Lstat(parts[0])
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		if cur != d {
			cur.Close()
		}
		return reportLocation{}, err
	}
	return reportLocation{parent: cur, tail: parts[0], file: info}, nil
}
