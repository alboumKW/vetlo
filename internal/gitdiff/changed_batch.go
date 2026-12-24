package gitdiff

import (
	"context"
	"path"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/scanner"
)

// A comparison needs only changed paths and their pnpm selectors from the
// recursive tree listings. Keep the read order separate from tree order.
type diffBlobBatch struct {
	ids    map[string]map[string]string
	window []manifestQueueItem
	batch  manifestBatch
}

func isPNPMSelector(p string) bool {
	name := path.Base(p)
	return strings.EqualFold(name, "package.json") || strings.EqualFold(name, ".npmrc")
}

func newDiffBlobBatch(ctx context.Context, base, head string, changed []changedFile) (*diffBlobBatch, error) {
	b := &diffBlobBatch{ids: map[string]map[string]string{base: {}, head: {}}}
	for _, ch := range changed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if isPNPMSelector(ch.oldPath) {
			b.wantSelectors(base, head, ch.oldPath)
		}
		if ch.newPath != ch.oldPath && isPNPMSelector(ch.newPath) {
			b.wantSelectors(base, head, ch.newPath)
		}
		if ch.status == "D" {
			switch strings.ToLower(path.Base(ch.oldPath)) {
			case ".npmrc", ".yarnrc", ".yarnrc.yml", "pyproject.toml":
				b.ids[base][ch.oldPath] = ""
			}
		} else if shouldScanDiffPath(ch.newPath) || scanner.IsSecurityRelevant(ch.newPath) || lockfile.IsSupportedLockfile(ch.newPath) {
			b.ids[head][ch.newPath] = ""
			if ch.status != "A" {
				b.ids[base][ch.oldPath] = ""
			}
		}
	}
	return b, nil
}

func (b *diffBlobBatch) wantSelectors(base, head, p string) {
	for _, name := range []string{"package.json", ".npmrc", ".pnpmfile.cjs", ".pnpmfile.mjs"} {
		sibling := siblingPath(p, name)
		b.ids[base][sibling] = ""
		b.ids[head][sibling] = ""
	}
}

// An empty value after ls-tree means no file at that path (possibly a
// directory). Leave special, malformed or duplicate entries to literal lookup.
func (b *diffBlobBatch) record(ref, p string, metadata []byte) {
	ids := b.ids[ref]
	previous, wanted := ids[p]
	if !wanted {
		return
	}
	oid := regularBlobOID(metadata)
	if previous != "" || oid == "" {
		delete(ids, p)
		return
	}
	ids[p] = oid
}

func (b *diffBlobBatch) absent(ref, p string) bool {
	if b == nil {
		return false
	}
	oid, known := b.ids[ref][p]
	return known && oid == ""
}

// Each selector directory or changed file needs at most four reads, including
// the sibling package.json used to filter pnpm 11 .npmrc findings.
const diffBatchWindow = maxManifestBatchItems / 4

func (b *diffBlobBatch) add(ref, p string) {
	if oid := b.ids[ref][p]; oid != "" {
		b.window = append(b.window, manifestQueueItem{path: p, oid: oid})
	}
}

func (b *diffBlobBatch) selectors(base, head string, dirs []string) {
	b.window = b.window[:0]
	for _, dir := range dirs[:min(len(dirs), diffBatchWindow)] {
		for _, name := range []string{"package.json", ".npmrc"} {
			p := joinDirPath(dir, name)
			b.add(base, p)
			b.add(head, p)
		}
	}
}

func (b *diffBlobBatch) changes(base, head string, changed []changedFile) {
	b.window = b.window[:0]
	for _, ch := range changed[:min(len(changed), diffBatchWindow)] {
		if ch.status != "D" {
			b.add(head, ch.newPath)
		}
		if ch.status != "A" {
			b.add(base, ch.oldPath)
		}
		if ch.status != "D" && strings.EqualFold(path.Base(ch.newPath), ".npmrc") {
			p := siblingPath(ch.newPath, "package.json")
			b.add(head, p)
			b.add(base, p)
		}
	}
}

func (b *diffBlobBatch) remaining(ref, p string) []manifestQueueItem {
	oid := b.ids[ref][p]
	if oid != "" {
		for i, m := range b.window {
			if m.oid == oid && m.path == p {
				return b.window[i:]
			}
		}
	}
	return nil
}
