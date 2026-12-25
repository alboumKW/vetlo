package safefs

// LinkFinder answers IsSymlink for many paths inside one Dir. IsSymlink opens every directory
// from the root again, which is slow when each prefix of a deep path is checked. A LinkFinder
// keeps the directories of the last path open instead, and remembers the directories it has
// opened. It is not safe for concurrent use, and it does not notice later changes.
type LinkFinder struct {
	root  *Dir
	names []string        // components of the last path, none of which is a symlink
	dirs  []*Dir          // the open directory for each name, or nil if it is not a directory
	known map[string]bool // paths that are directories and not symlinks
}

// NewLinkFinder returns a finder for paths inside d. The caller closes it before d.
func NewLinkFinder(d *Dir) *LinkFinder {
	return &LinkFinder{root: d, known: map[string]bool{}}
}

// IsSymlink gives the same answer as Dir.IsSymlink.
func (f *LinkFinder) IsSymlink(rel string) bool {
	if f.known[rel] {
		return false
	}
	parts, err := splitRelPath(rel)
	if err != nil {
		return false
	}
	n := 0
	for n < len(f.names) && n < len(parts) && f.names[n] == parts[n] {
		n++
	}
	if n == len(parts) {
		return false
	}
	f.keep(n)
	for ; n < len(parts); n++ {
		parent := f.root
		if n > 0 {
			parent = f.dirs[n-1]
		}
		var dir *Dir
		if parent != nil {
			var isLink bool
			if dir, isLink, _ = parent.OpenSubdirNoFollow(parts[n]); isLink {
				return true
			}
		}
		f.names = append(f.names, parts[n])
		f.dirs = append(f.dirs, dir)
	}
	if f.dirs[n-1] != nil {
		f.known[rel] = true
	}
	return false
}

// keep closes all directories but the first n.
func (f *LinkFinder) keep(n int) {
	for _, d := range f.dirs[n:] {
		_ = d.Close()
	}
	f.names, f.dirs = f.names[:n], f.dirs[:n]
}

// Close closes the directories that f holds open.
func (f *LinkFinder) Close() { f.keep(0) }
