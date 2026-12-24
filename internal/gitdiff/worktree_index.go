package gitdiff

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/safefs"
)

// Git can report a deletion or rename when a path was removed from the
// index and regenerated on disk. Its original path still has a baseline.
func reconcileUntracked(rx repoExec, base string, changed []changedFile, untracked []string) ([]changedFile, error) {
	if len(untracked) == 0 {
		return changed, nil
	}
	pending := make(map[string]bool, len(untracked))
	for _, p := range untracked {
		pending[p] = true
	}
	out := make([]changedFile, 0, len(changed)+len(untracked))
	for _, ch := range changed {
		if err := rx.ctx.Err(); err != nil {
			return nil, err
		}
		if (ch.status == "D" || ch.status == "R") && pending[ch.oldPath] {
			delete(pending, ch.oldPath)
			if !matchesWorkingTreeFile(rx, base, ch.oldPath) {
				out = append(out, changedFile{status: "M", oldPath: ch.oldPath, newPath: ch.oldPath})
			}
			if ch.status == "D" {
				continue
			}
			// The destination is now an addition, as it would be after git add.
			ch.status, ch.oldPath = "A", ch.newPath
		}
		delete(pending, ch.newPath)
		out = append(out, ch)
	}
	for _, p := range untracked {
		if pending[p] {
			out = append(out, changedFile{status: "A", newPath: p})
		}
	}
	return out, rx.ctx.Err()
}

// Suppress an index-only removal only when a bounded comparison proves
// the regular file is unchanged. Leave all other cases to normal scanning.
func matchesWorkingTreeFile(rx repoExec, base, name string) bool {
	limit := int64(maxDiffFileBytes)
	if lockfile.IsSupportedLockfile(name) {
		limit = maxDiffLockfileBytes
	}
	ent, err := inspectGitTreeEntry(rx.ctx, rx.repoDir, base, name)
	if err != nil || ent.kind != gitTreeEntryRegular || ent.size > limit {
		return false
	}
	f, err := rx.repoDir.OpenFileReadOnly(filepath.FromSlash(name))
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != ent.size {
		return false
	}
	if (info.Mode()&0o100 != 0) != (ent.mode == "100755") {
		return false
	}
	before, err := readGitBlob(rx, base, name, ent.oid, limit)
	if err != nil {
		return false
	}
	after, err := io.ReadAll(io.LimitReader(f, ent.size+1))
	return err == nil && bytes.Equal(before, after)
}

func (idx *repoFileIndex) indexWorkingTree(rx repoExec, staged, untracked []byte, deleted, paths map[string]bool) error {
	var parent workTreeParent
	defer parent.close()
	for i, buf := range [][]byte{staged, untracked} {
		for len(buf) > 0 {
			if err := rx.ctx.Err(); err != nil {
				return err
			}
			entry, rest, _ := bytes.Cut(buf, []byte{0})
			buf = rest
			submodule := false
			if i == 0 {
				// Only staged entries have mode, object ID and stage metadata.
				meta, name, ok := bytes.Cut(entry, []byte{'\t'})
				if !ok || len(meta) == 0 {
					continue
				}
				submodule = bytes.HasPrefix(meta, []byte("160000 "))
				entry = name
			}
			p := string(entry)
			if p == "" || paths[p] || deleted[p] || strings.HasSuffix(p, "/") {
				continue
			}
			isSym, err := parent.isSymlink(rx, p)
			if err != nil {
				return err
			}
			paths[p] = true
			if submodule {
				idx.submoduleSet[p] = true
			}
			if isSym {
				idx.symlinkSet[p] = true
			} else if !submodule {
				idx.fileSet[p] = true
			}
		}
	}
	return rx.ctx.Err()
}

// Git usually lists siblings together. Keep just their verified parent open
// and inspect each leaf through that handle, including staged symlinks that
// have been replaced on disk. File reads still start at the repository root.
type workTreeParent struct {
	prefix string
	dir    *safefs.Dir
}

func (p *workTreeParent) close() {
	if p.dir != nil {
		_ = p.dir.Close()
		*p = workTreeParent{}
	}
}

func (p *workTreeParent) isSymlink(rx repoExec, name string) (bool, error) {
	root := rx.repoDir
	split := strings.LastIndexByte(name, '/') + 1
	if split == 0 || filepath.ToSlash(name) != name || filepath.VolumeName(name) != "" {
		p.close()
		return root.IsSymlink(name), nil
	}
	prefix := name[:split]
	if prefix != p.prefix {
		p.close()
		for rest := prefix; rest != ""; {
			if err := rx.ctx.Err(); err != nil {
				return false, err
			}
			part, tail, _ := strings.Cut(rest, "/")
			if part == "" || part == "." || part == ".." {
				p.close()
				return root.IsSymlink(name), nil
			}
			cur := p.dir
			if cur == nil {
				cur = root
			}
			next, isSym, err := cur.OpenSubdirNoFollow(part)
			p.close()
			if err != nil {
				return isSym, nil
			}
			p.dir = next
			rest = tail
		}
		p.prefix = prefix
	}
	return p.dir.IsSymlink(name[split:]), nil
}
