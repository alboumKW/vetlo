package gitdiff

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/safefs"
	"github.com/alboumKW/vetlo/internal/scanner"
)

// cargoBuildDiff looks at the build scripts that Cargo.toml files select at head. The
// per-file pass scans a changed build.rs. This adds changes to a script with another name,
// and unchanged files that the diff turns into a build script.
type cargoBuildDiff struct {
	rx                     repoExec
	base, head             string
	touched, modified      map[string]bool
	symlinks, baseSymlinks map[string]bool
	submodules             map[string]bool
	loadIndex              func() *repoFileIndex
	reported               []finding.Finding

	index        *repoFileIndex
	touchedLinks map[string]bool // changed symlinks, in lower case
	selected     []cargoSelection
	inBase       map[string]bool // files that were already a build script in the base
	covered      map[string]bool // files that have a VLT014 finding
	out          []finding.Finding
}

type cargoSelection struct {
	manifest string
	script   string
	isNew    bool // the diff made the manifest, or a symlink on the way, select this file
}

func splitCargoManifests(in []manifestQueueItem) (hooks, cargo []manifestQueueItem) {
	for _, m := range in {
		if scanner.IsCargoManifest(m.path) {
			cargo = append(cargo, m)
		} else {
			hooks = append(hooks, m)
		}
	}
	return hooks, cargo
}

func isFileMissing(err error) bool {
	return errors.Is(err, ErrFileNotFound) || errors.Is(err, os.ErrNotExist)
}

func (d *cargoBuildDiff) run(manifests []manifestQueueItem) []finding.Finding {
	var links []string
	d.touchedLinks = map[string]bool{}
	for p := range d.symlinks {
		if d.touched[p] {
			d.touchedLinks[strings.ToLower(p)] = true
		} else if scanner.IsCargoManifest(p) { // the per-file pass reports a changed link
			links = append(links, p)
		}
	}
	sort.Strings(links)
	if len(links)+len(manifests) == 0 {
		return nil
	}
	if d.head == "" {
		d.rx.links = safefs.NewLinkFinder(d.rx.repoDir)
		defer d.rx.links.Close()
	}
	d.inBase = map[string]bool{}
	d.covered = map[string]bool{}
	for _, f := range d.reported {
		if f.RuleID == "VLT014" {
			d.covered[f.File] = true
		}
	}

	var batch manifestBatch
	for i, m := range manifests {
		if d.rx.ctx.Err() != nil {
			return nil
		}
		data, err := batch.read(d.rx, d.head, manifests[i:])
		if err != nil {
			if !d.modified[m.path] && !isFileMissing(err) {
				d.cover(m.path, m.path, err.Error())
			}
			continue
		}
		var old []byte
		if d.modified[m.path] {
			old = d.readBase(m.path)
		}
		d.selectScripts(m.path, data, old, d.modified[m.path])
	}
	for _, link := range links {
		d.linkedManifest(link)
	}
	if len(d.selected) > 0 && d.requireIndex(d.selected[0].manifest) {
		d.scanSelected()
	}
	return d.out
}

// readBase returns nil when the file has no baseline to compare with.
func (d *cargoBuildDiff) readBase(p string) []byte {
	if d.base == "" || d.baseSymlinks[p] {
		return nil
	}
	data, err := readFileAt(d.rx, d.base, p, maxDiffFileBytes)
	if err != nil {
		return nil
	}
	return data
}

func (d *cargoBuildDiff) requireIndex(manifest string) bool {
	if d.index == nil {
		d.index = d.loadIndex()
	}
	if d.index.loadErr != nil {
		d.cover(manifest, manifest, d.index.loadErr.Error())
	}
	return d.index.loadErr == nil
}

func (d *cargoBuildDiff) cover(manifest, file, reason string) {
	if d.covered[file] {
		return
	}
	d.covered[file] = true
	d.out = append(d.out, finding.Finding{
		RuleID:      "VLT014",
		Severity:    finding.SeverityHigh,
		Category:    "coverage",
		Title:       "Cargo build script could not be inspected",
		Detail:      fmt.Sprintf("%s; build script of %s", lockfile.RedactErrorText(reason), manifest),
		File:        file,
		Fingerprint: "cargo-build-script:" + manifest + "|" + file,
	})
}

func (d *cargoBuildDiff) selectScripts(manifest string, data, old []byte, changed bool) {
	var before []scanner.CargoBuildScript
	if changed {
		before = scanner.ExtractCargoBuildScripts(manifest, old)
	}
	for _, s := range scanner.ExtractCargoBuildScripts(manifest, data) {
		if s.Implicit && !changed {
			d.inBase[s.Path] = true // the per-file pass scans it when it changes
			continue
		}
		isNew := changed && !slices.ContainsFunc(before, func(b scanner.CargoBuildScript) bool { return b.Path == s.Path })
		d.selected = append(d.selected, cargoSelection{manifest: manifest, script: s.Path, isNew: isNew})
	}
}

// linkedManifest reads a symlinked Cargo.toml through its target. Cargo resolves the build
// key against the directory of the link.
func (d *cargoBuildDiff) linkedManifest(link string) {
	if d.rx.ctx.Err() != nil || !d.requireIndex(link) {
		return
	}
	targets, relinked, unsafe := d.resolve(link)
	if unsafe != "" {
		d.cover(link, link, unsafe)
	}
	for _, target := range targets {
		data, err := readFileAt(d.rx, d.head, target, maxDiffFileBytes)
		if err != nil {
			if !isFileMissing(err) {
				d.cover(link, link, err.Error())
			}
			continue
		}
		changed := relinked || d.modified[target]
		var old []byte
		if changed && !relinked {
			old = d.readBase(target)
		}
		d.selectScripts(link, data, old, changed)
		if changed {
			for _, f := range diffFindings(scanner.ScanFile(link, old), scanner.ScanFile(link, data)) {
				if f.RuleID == "VLT014" {
					d.out = append(d.out, f)
				}
			}
		}
	}
}

// resolve returns the regular files a path can mean: with exact names, as on Linux, and with
// letter case ignored, as on Windows and macOS. relinked says that the diff changed a symlink
// on the way, or that too many files match to compare the path with the base.
func (d *cargoBuildDiff) resolve(p string) (files []string, relinked bool, unsafe string) {
	for dir := path.Clean(p); dir != "."; dir = path.Dir(dir) {
		relinked = relinked || d.touchedLinks[strings.ToLower(dir)]
	}
	for _, fold := range []bool{false, true} {
		if fold && strings.Contains(p, `\`) {
			continue // the manifest reader also returns this path with slashes
		}
		resolved, links, reason := resolveHookTargetInRepo(d.rx, d.head, d.symlinks, d.index.symlinkByLower, d.index.prefixesByLower, p, fold)
		for _, l := range links {
			relinked = relinked || d.touched[l]
		}
		if reason != "" {
			unsafe = reason
		}
		if resolved == "" {
			continue
		}
		variants := d.index.filesByLower[strings.ToLower(resolved)]
		if len(variants) > scanner.MaxCargoCaseVariants {
			variants, relinked, unsafe = nil, true, scanner.ErrCargoCaseVariants.Error()
		}
		files = append(files, variants...)
		// A working tree on a case-insensitive filesystem opens any spelling of a name, but it
		// does not have two variants.
		sameFile := d.head == "" && len(variants) == 1 && d.rx.repoDir.SameFile(filepath.FromSlash(variants[0]), filepath.FromSlash(resolved))
		if !sameFile && !slices.Contains(variants, resolved) {
			files = append(files, resolved)
		}
	}
	sort.Strings(files)
	return slices.Compact(files), relinked, unsafe
}

func (d *cargoBuildDiff) scanSelected() {
	uses := map[string]cargoSelection{}
	for _, s := range d.selected {
		if d.rx.ctx.Err() != nil {
			return
		}
		files, relinked, unsafe := d.resolve(s.script)
		s.isNew = s.isNew || relinked
		if unsafe != "" && s.isNew {
			d.cover(s.manifest, path.Clean(s.script), unsafe)
		}
		for _, file := range files {
			for dir := file; dir != "." && s.isNew; dir = path.Dir(dir) {
				if d.submodules[dir] {
					d.cover(s.manifest, path.Clean(s.script), "the script is inside a git submodule")
				}
			}
			if !s.isNew {
				d.inBase[file] = true
				if !d.modified[file] {
					continue
				}
			}
			use, ok := uses[file]
			if !ok {
				use = s
			}
			use.isNew = use.isNew || s.isNew
			uses[file] = use
		}
	}

	known := map[string]bool{}
	for _, f := range d.reported {
		known[findingKey(f)] = true
	}
	files := make([]string, 0, len(uses))
	for file := range uses {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		use := uses[file]
		use.isNew = use.isNew && !d.inBase[file]
		if !use.isNew && !d.modified[file] {
			continue
		}
		data, err := readFileAt(d.rx, d.head, file, maxDiffFileBytes)
		if err != nil {
			if !isFileMissing(err) { // Cargo cannot compile a missing script either
				d.cover(use.manifest, file, err.Error())
			}
			continue
		}
		var old []finding.Finding
		if !use.isNew {
			old = scanner.ScanCargoBuildScript(file, d.readBase(file))
		}
		for _, f := range diffFindings(old, scanner.ScanCargoBuildScript(file, data)) {
			if !known[findingKey(f)] {
				f.Detail += "; build script of " + use.manifest
				d.out = append(d.out, f)
			}
		}
	}
}
