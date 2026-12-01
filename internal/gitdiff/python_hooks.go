package gitdiff

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/scanner"
)

const (
	// maxExpandedPythonHookRefs caps cumulative concrete HookRefs produced while expanding
	// Python module, package, archive-root, and search-path references across an entire diff.
	maxExpandedPythonHookRefs = 2048
	// maxSearchPathSymlinkResolutions caps nested symlink resolutions under Hatchling
	// search-paths entries across an entire diff to keep git object-store work bounded.
	maxSearchPathSymlinkResolutions = 64
)

// extractPythonArtifactStem extracts the CPython module stem from a filename basename if
// fileName is a loadable Python module artifact: `<stem>.py`, `<stem>.pyw`, `<stem>.pyc`,
// `<stem>.so`, `<stem>.pyd`, or `<stem>.<abi>.(so|pyd)`. Returns ("", false) for non-module files.
// Always splits fileName before lowercasing the extension so Unicode byte-length changes
// during strings.ToLower (e.g. U+212A Kelvin sign or U+0130 dotted I) never misalign offsets.
func extractPythonArtifactStem(fileName string) (string, bool) {
	if fileName == "" {
		return "", false
	}
	if len(fileName) > 3 && strings.EqualFold(fileName[len(fileName)-3:], ".py") {
		return fileName[:len(fileName)-3], true
	}
	if len(fileName) > 4 && strings.EqualFold(fileName[len(fileName)-4:], ".pyc") {
		return fileName[:len(fileName)-4], true
	}
	if len(fileName) > 4 && strings.EqualFold(fileName[len(fileName)-4:], ".pyw") {
		// Windows importlib SOURCE_SUFFIXES = ['.py', '.pyw'].
		return fileName[:len(fileName)-4], true
	}
	dot := strings.IndexByte(fileName, '.')
	if dot <= 0 {
		return "", false
	}
	ext := strings.ToLower(fileName[dot:])
	if ext == ".so" || ext == ".pyd" {
		return fileName[:dot], true
	}
	if strings.HasSuffix(ext, ".so") || strings.HasSuffix(ext, ".pyd") {
		// ABI-tagged extension module: `<stem>.<abi>.so` / `<stem>.<abi>.pyd`.
		var tag string
		if strings.HasSuffix(ext, ".so") {
			tag = strings.TrimSuffix(ext[1:], ".so")
		} else {
			tag = strings.TrimSuffix(ext[1:], ".pyd")
		}
		if tag == "" || strings.Contains(tag, "/") {
			return "", false
		}
		return fileName[:dot], true
	}
	return "", false
}

func isAnyPythonModuleArtifact(fileName string) bool {
	_, ok := extractPythonArtifactStem(fileName)
	return ok
}

// extractPycacheBytecodeDirAndStem recognizes PEP 3147 bytecode files at
// `<dir>/__pycache__/<stem>.<cache_tag>[.opt-N].pyc` (or root `__pycache__/<stem>.<tag>.pyc`)
// and returns the logical module parent directory and module stem.
func extractPycacheBytecodeDirAndStem(p string) (modDir, stem string, ok bool) {
	dir, base := splitPythonTargetParentAndStem(p)
	if len(base) <= 4 || !strings.EqualFold(base[len(base)-4:], ".pyc") {
		return "", "", false
	}
	if strings.EqualFold(dir, "__pycache__") {
		modDir = ""
	} else if slash := strings.LastIndexByte(dir, '/'); slash >= 0 && strings.EqualFold(dir[slash+1:], "__pycache__") {
		modDir = dir[:slash]
	} else {
		return "", "", false
	}
	withoutExt := base[:len(base)-4]
	dot := strings.IndexByte(withoutExt, '.')
	if dot <= 0 || dot+1 >= len(withoutExt) {
		return "", "", false
	}
	return normalizePythonDirKey(modDir), withoutExt[:dot], true
}

func isPyProjectScriptRef(ref scanner.HookRef) bool {
	return !ref.PythonModule && !ref.PythonPackageOnly && !ref.PythonSearchDir && !ref.PythonArchiveRoot &&
		strings.EqualFold(path.Base(ref.Manifest), "pyproject.toml") &&
		len(ref.TargetPath) > 3 && strings.EqualFold(ref.TargetPath[len(ref.TargetPath)-3:], ".py")
}

func isPythonExecCandidatePath(p string) bool {
	if p == "" {
		return false
	}
	base := path.Base(p)
	if isAnyPythonModuleArtifact(base) {
		return true
	}
	lower := strings.ToLower(base)
	return strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".pyz") || strings.HasSuffix(lower, ".pyzw") || strings.HasSuffix(lower, ".whl") || strings.HasSuffix(lower, ".egg")
}

// hasPythonExecCandidateUnderDir reports whether any touched, deleted, or symlinked path
// under manifestDir (or anywhere in the repository when manifestDir is root) could be
// loaded or executed by an untouched unparseable pyproject.toml.
func hasPythonExecCandidateUnderDir(manifestDir string, touchedFiles, deletedFiles, symlinkSet map[string]bool) bool {
	dir := normalizePythonDirKey(manifestDir)
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	underDir := func(p string) bool {
		if prefix == "" {
			return true
		}
		return p == dir || strings.HasPrefix(p, prefix)
	}
	for p := range symlinkSet {
		if underDir(p) && (touchedFiles[p] || deletedFiles[p]) {
			return true
		}
	}
	for p := range touchedFiles {
		if underDir(p) && isPythonExecCandidatePath(p) {
			return true
		}
	}
	for p := range deletedFiles {
		if underDir(p) && isPythonExecCandidatePath(p) {
			return true
		}
	}
	return false
}

func splitPythonTargetParentAndStem(targetPath string) (string, string) {
	if slash := strings.LastIndexByte(targetPath, '/'); slash >= 0 {
		return targetPath[:slash], targetPath[slash+1:]
	}
	return "", targetPath
}

func normalizePythonDirKey(dir string) string {
	if dir == "." {
		return ""
	}
	return dir
}

type pyDirStemKey struct {
	dir  string
	stem string
}

// pythonHookResolver pre-indexes touched, deleted, and symlink candidates ONCE per diff
// by exact (dir, stem) and ancestor directory, and enforces diff-wide expansion and
// symlink-resolution budgets across all manifests.
type pythonHookResolver struct {
	allCandSet                    map[string]bool
	allCandLower                  map[string][]string
	byDirStem                     map[pyDirStemKey][]string
	byDirStemLower                map[pyDirStemKey][]string
	byPycacheDirStem              map[pyDirStemKey][]string
	byPycacheDirStemLower         map[pyDirStemKey][]string
	pyArtifactsByAncestorDir      map[string][]string
	pyArtifactsByAncestorDirLower map[string][]string
	headSymsByAncestorDir         map[string][]string
	headSymsByAncestorDirLower    map[string][]string
	baseSymsByAncestorDir         map[string][]string
	baseSymsByAncestorDirLower    map[string][]string

	expandedCount      int
	capExceeded        bool
	symlinkResolutions int
	symlinkCapExceeded bool
}

func indexPathUnderAncestors(p string, byAnc, byAncLower map[string][]string) {
	// Every non-empty path is a descendant of repo root ("").
	byAnc[""] = append(byAnc[""], p)
	byAncLower[""] = append(byAncLower[""], p)
	cur := p
	for {
		slash := strings.LastIndexByte(cur, '/')
		if slash <= 0 {
			break
		}
		cur = cur[:slash]
		byAnc[cur] = append(byAnc[cur], p)
		byAncLower[strings.ToLower(cur)] = append(byAncLower[strings.ToLower(cur)], p)
	}
}

func newPythonHookResolver(
	touchedFiles map[string]bool,
	deletedFiles map[string]bool,
	symlinkSet map[string]bool,
	baseSymlinkSet map[string]bool,
) *pythonHookResolver {
	est := len(touchedFiles) + len(deletedFiles) + len(symlinkSet)
	r := &pythonHookResolver{
		allCandSet:                    make(map[string]bool, est),
		allCandLower:                  make(map[string][]string),
		byDirStem:                     make(map[pyDirStemKey][]string),
		byDirStemLower:                make(map[pyDirStemKey][]string),
		byPycacheDirStem:              make(map[pyDirStemKey][]string),
		byPycacheDirStemLower:         make(map[pyDirStemKey][]string),
		pyArtifactsByAncestorDir:      make(map[string][]string),
		pyArtifactsByAncestorDirLower: make(map[string][]string),
		headSymsByAncestorDir:         make(map[string][]string),
		headSymsByAncestorDirLower:    make(map[string][]string),
		baseSymsByAncestorDir:         make(map[string][]string),
		baseSymsByAncestorDirLower:    make(map[string][]string),
	}

	var pyArtifacts []string
	indexCand := func(p string) {
		if p == "" || r.allCandSet[p] {
			return
		}
		r.allCandSet[p] = true
		lp := strings.ToLower(p)
		r.allCandLower[lp] = append(r.allCandLower[lp], p)
		addedArtifact := false
		d, base := splitPythonTargetParentAndStem(p)
		if stem, ok := extractPythonArtifactStem(base); ok {
			d = normalizePythonDirKey(d)
			k := pyDirStemKey{dir: d, stem: stem}
			r.byDirStem[k] = append(r.byDirStem[k], p)
			kl := pyDirStemKey{dir: strings.ToLower(d), stem: strings.ToLower(stem)}
			r.byDirStemLower[kl] = append(r.byDirStemLower[kl], p)
			pyArtifacts = append(pyArtifacts, p)
			addedArtifact = true
		}
		if modDir, pycStem, ok := extractPycacheBytecodeDirAndStem(p); ok {
			k := pyDirStemKey{dir: modDir, stem: pycStem}
			r.byDirStem[k] = append(r.byDirStem[k], p)
			r.byPycacheDirStem[k] = append(r.byPycacheDirStem[k], p)
			kl := pyDirStemKey{dir: strings.ToLower(modDir), stem: strings.ToLower(pycStem)}
			r.byDirStemLower[kl] = append(r.byDirStemLower[kl], p)
			r.byPycacheDirStemLower[kl] = append(r.byPycacheDirStemLower[kl], p)
			if !addedArtifact {
				pyArtifacts = append(pyArtifacts, p)
			}
		}
	}
	for p := range touchedFiles {
		indexCand(p)
	}
	for p := range deletedFiles {
		indexCand(p)
	}
	headSymlinks := make([]string, 0, len(symlinkSet))
	for p := range symlinkSet {
		indexCand(p)
		headSymlinks = append(headSymlinks, p)
	}
	sort.Strings(headSymlinks)
	for _, s := range headSymlinks {
		indexPathUnderAncestors(s, r.headSymsByAncestorDir, r.headSymsByAncestorDirLower)
	}

	if baseSymlinkSet != nil {
		baseSymlinks := make([]string, 0, len(baseSymlinkSet))
		for p := range baseSymlinkSet {
			indexCand(p)
			baseSymlinks = append(baseSymlinks, p)
		}
		sort.Strings(baseSymlinks)
		for _, s := range baseSymlinks {
			indexPathUnderAncestors(s, r.baseSymsByAncestorDir, r.baseSymsByAncestorDirLower)
		}
	}

	sort.Strings(pyArtifacts)
	for _, p := range pyArtifacts {
		indexPathUnderAncestors(p, r.pyArtifactsByAncestorDir, r.pyArtifactsByAncestorDirLower)
	}
	for k := range r.byDirStem {
		sort.Strings(r.byDirStem[k])
	}
	for k := range r.byDirStemLower {
		sort.Strings(r.byDirStemLower[k])
	}
	for k := range r.byPycacheDirStem {
		sort.Strings(r.byPycacheDirStem[k])
	}
	for k := range r.byPycacheDirStemLower {
		sort.Strings(r.byPycacheDirStemLower[k])
	}
	return r
}

func (r *pythonHookResolver) pyArtifactsUnder(dir string, ci bool) []string {
	dir = normalizePythonDirKey(dir)
	if ci {
		return r.pyArtifactsByAncestorDirLower[strings.ToLower(dir)]
	}
	return r.pyArtifactsByAncestorDir[dir]
}

func (r *pythonHookResolver) symlinksUnder(dir string, isBase, ci bool) []string {
	dir = normalizePythonDirKey(dir)
	if isBase {
		if ci {
			return r.baseSymsByAncestorDirLower[strings.ToLower(dir)]
		}
		return r.baseSymsByAncestorDir[dir]
	}
	if ci {
		return r.headSymsByAncestorDirLower[strings.ToLower(dir)]
	}
	return r.headSymsByAncestorDir[dir]
}

// resolve expands PythonModule, PythonPackageOnly, PythonSearchDir, and PythonArchiveRoot
// HookRefs into concrete repository target paths against both head and base snapshots,
// sharing candidate indexes and cumulative expansion/symlink budgets across all manifests.
func (r *pythonHookResolver) resolve(
	rx repoExec,
	headRef string,
	effectiveBase string,
	symlinkSet map[string]bool,
	symlinkByLower map[string][]string,
	trackedPrefixesByLower map[string][]string,
	baseSymlinkSet map[string]bool,
	baseSymlinkByLower map[string][]string,
	refs []scanner.HookRef,
	findings *[]finding.Finding,
	seenHookTargets map[string]bool,
) []scanner.HookRef {
	hasPyRef := false
	for _, ref := range refs {
		if ref.PythonModule || ref.PythonPackageOnly || ref.PythonSearchDir || ref.PythonArchiveRoot || isPyProjectScriptRef(ref) {
			hasPyRef = true
			break
		}
	}
	if !hasPyRef {
		return refs
	}

	out := make([]scanner.HookRef, 0, len(refs))

	emitLimit := func(ref scanner.HookRef, key, title, detail string) {
		if seenHookTargets[key] {
			return
		}
		seenHookTargets[key] = true
		*findings = append(*findings, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       title,
			Detail:      detail,
			File:        ref.Manifest,
			Fingerprint: key,
		})
	}

	emitConcrete := func(baseRef scanner.HookRef, targetPath string, added map[string]bool) {
		if r.capExceeded || targetPath == "" || targetPath == "." {
			return
		}
		key := targetPath
		if baseRef.CaseInsensitive {
			key = "ci:" + strings.ToLower(targetPath)
		}
		if added[key] {
			return
		}
		if r.expandedCount >= maxExpandedPythonHookRefs {
			r.capExceeded = true
			emitLimit(
				baseRef,
				"py-hook-expand-limit",
				"Python build-hook target expansion exceeded safety limit",
				fmt.Sprintf("%s (%s) exceeded diff-wide limit of %d candidate Python hook targets; review targets manually", baseRef.Manifest, baseRef.HookName, maxExpandedPythonHookRefs),
			)
			return
		}
		added[key] = true
		r.expandedCount++
		c := baseRef
		c.TargetPath = targetPath
		c.PythonModule = false
		c.PythonPackageOnly = false
		c.PythonSearchDir = false
		c.PythonArchiveRoot = false
		out = append(out, c)
	}

	emitUnsafe := func(ref scanner.HookRef, checkPath, reason string) {
		covKey := "py-hook-symlink:" + ref.Manifest + "|" + checkPath
		if seenHookTargets[covKey] {
			return
		}
		seenHookTargets[covKey] = true
		*findings = append(*findings, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       fmt.Sprintf("Python hook target %s traverses a symlink that could not be verified safely", checkPath),
			Detail:      fmt.Sprintf("referenced by %s (%s): %s", ref.Manifest, ref.HookName, reason),
			File:        checkPath,
			Fingerprint: covKey,
		})
	}

	resolveDirAt := func(snapRef string, syms map[string]bool, symsLower, prefLower map[string][]string, dirPath string, ci bool) (string, []string, string) {
		if dirPath == "" || dirPath == "." {
			return "", nil, ""
		}
		return resolveHookTargetInRepo(rx, snapRef, syms, symsLower, prefLower, dirPath, ci)
	}

	scanDirForStem := func(ref scanner.HookRef, resolvedDir, stem string, added map[string]bool) {
		if r.capExceeded || stem == "" {
			return
		}
		dirKey := normalizePythonDirKey(resolvedDir)
		var matches []string
		if ref.CaseInsensitive {
			matches = r.byDirStemLower[pyDirStemKey{dir: strings.ToLower(dirKey), stem: strings.ToLower(stem)}]
		} else {
			matches = r.byDirStem[pyDirStemKey{dir: dirKey, stem: stem}]
		}
		for _, p := range matches {
			if r.capExceeded {
				return
			}
			emitConcrete(ref, p, added)
		}
	}

	scanDirForPycacheStem := func(ref scanner.HookRef, resolvedDir, stem string, added map[string]bool) {
		if r.capExceeded || stem == "" {
			return
		}
		dirKey := normalizePythonDirKey(resolvedDir)
		var matches []string
		if ref.CaseInsensitive {
			matches = r.byPycacheDirStemLower[pyDirStemKey{dir: strings.ToLower(dirKey), stem: strings.ToLower(stem)}]
		} else {
			matches = r.byPycacheDirStem[pyDirStemKey{dir: dirKey, stem: stem}]
		}
		for _, p := range matches {
			if r.capExceeded {
				return
			}
			emitConcrete(ref, p, added)
		}
	}

	checkPycacheSymlink := func(ref scanner.HookRef, resolvedDir, snapRef string, syms map[string]bool, symsLower, prefLower map[string][]string, added map[string]bool) {
		if r.capExceeded {
			return
		}
		dirKey := normalizePythonDirKey(resolvedDir)
		pycachePath := "__pycache__"
		if dirKey != "" {
			pycachePath = dirKey + "/__pycache__"
		}
		hasSym := syms[pycachePath]
		if !hasSym && ref.CaseInsensitive && symsLower != nil {
			hasSym = len(symsLower[strings.ToLower(pycachePath)]) > 0
		}
		if !hasSym {
			return
		}
		_, links, unsafe := resolveDirAt(snapRef, syms, symsLower, prefLower, pycachePath, ref.CaseInsensitive)
		for _, lnk := range links {
			emitConcrete(ref, lnk, added)
		}
		if unsafe != "" {
			emitUnsafe(ref, pycachePath, unsafe)
		}
	}

	// emitSearchPathArchives watches the sys.path entry itself (catching ZIP/wheel/egg
	// archives directly on sys.path via zipimport) plus any proper ancestor path prefix that
	// is a file or symlink candidate (catching zipimport subpaths like `vendor/deps.zip/subdir`).
	emitSearchPathArchives := func(ref scanner.HookRef, resolvedDir string, added map[string]bool) {
		resolvedDir = normalizePythonDirKey(resolvedDir)
		if resolvedDir == "" {
			return
		}
		emitConcrete(ref, resolvedDir, added)
		cur := resolvedDir
		for {
			slash := strings.LastIndexByte(cur, '/')
			if slash <= 0 {
				break
			}
			cur = cur[:slash]
			if ref.CaseInsensitive {
				for _, match := range r.allCandLower[strings.ToLower(cur)] {
					emitConcrete(ref, match, added)
				}
			} else if r.allCandSet[cur] {
				emitConcrete(ref, cur, added)
			}
		}
	}

	scanSearchDirSymlinks := func(
		ref scanner.HookRef,
		resolvedDir string,
		snapRef string,
		isBase bool,
		symsMap map[string]bool,
		symsLower map[string][]string,
		prefLower map[string][]string,
		added map[string]bool,
	) {
		if r.capExceeded || r.symlinkCapExceeded {
			return
		}
		matchingSyms := r.symlinksUnder(resolvedDir, isBase, ref.CaseInsensitive)
		for _, sym := range matchingSyms {
			if r.capExceeded {
				return
			}
			// Always watch the symlink entry itself (catches creation, deletion, or retargeting).
			emitConcrete(ref, sym, added)
			if r.symlinkResolutions >= maxSearchPathSymlinkResolutions {
				r.symlinkCapExceeded = true
				emitLimit(
					ref,
					"py-search-symlink-limit",
					"Python search-path nested symlink count exceeded safety limit",
					fmt.Sprintf("%s (%s) exceeded diff-wide limit of %d nested search-path symlinks; review targets manually", ref.Manifest, ref.HookName, maxSearchPathSymlinkResolutions),
				)
				return
			}
			r.symlinkResolutions++
			symTarget, symLinks, symUnsafe := resolveHookTargetInRepo(rx, snapRef, symsMap, symsLower, prefLower, sym, ref.CaseInsensitive)
			for _, lnk := range symLinks {
				emitConcrete(ref, lnk, added)
			}
			if symUnsafe != "" {
				emitUnsafe(ref, sym, symUnsafe)
				continue
			}
			// Note: symTarget == "" with symUnsafe == "" means sym resolved cleanly to the
			// repository root (e.g. `vendor/sub -> ..`), so watch all Python artifacts under root!
			if symTarget != "" {
				emitConcrete(ref, symTarget, added)
			}
			for _, p := range r.pyArtifactsUnder(symTarget, ref.CaseInsensitive) {
				if r.capExceeded {
					return
				}
				emitConcrete(ref, p, added)
			}
			// Fail closed if another symlink sits beneath the resolved directory target.
			targetLabel := symTarget
			if targetLabel == "" {
				targetLabel = "."
			}
			for _, nestedSym := range r.symlinksUnder(symTarget, isBase, ref.CaseInsensitive) {
				if nestedSym != sym {
					emitUnsafe(ref, nestedSym, fmt.Sprintf("nested symlink under search-path symlink %s -> %s", sym, targetLabel))
					break
				}
			}
		}
	}

	scanSearchDir := func(
		ref scanner.HookRef,
		resolvedDir string,
		snapRef string,
		isBase bool,
		symsMap map[string]bool,
		symsLower map[string][]string,
		prefLower map[string][]string,
		scanArtifacts bool,
		added map[string]bool,
	) {
		if r.capExceeded {
			return
		}
		if scanArtifacts {
			emitSearchPathArchives(ref, resolvedDir, added)
			for _, p := range r.pyArtifactsUnder(resolvedDir, ref.CaseInsensitive) {
				if r.capExceeded {
					return
				}
				emitConcrete(ref, p, added)
			}
		}
		scanSearchDirSymlinks(ref, resolvedDir, snapRef, isBase, symsMap, symsLower, prefLower, added)
	}

	for _, ref := range refs {
		if isPyProjectScriptRef(ref) {
			out = append(out, ref)
			if r.capExceeded {
				continue
			}
			added := map[string]bool{}
			parentDir, baseName := splitPythonTargetParentAndStem(ref.TargetPath)
			stem := baseName[:len(baseName)-3]
			headParent, headPLinks, pUnsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, parentDir, ref.CaseInsensitive)
			for _, lnk := range headPLinks {
				emitConcrete(ref, lnk, added)
			}
			if pUnsafe == "" {
				scanDirForPycacheStem(ref, headParent, stem, added)
				checkPycacheSymlink(ref, headParent, headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				baseParent, basePLinks, bUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, parentDir, ref.CaseInsensitive)
				for _, lnk := range basePLinks {
					emitConcrete(ref, lnk, added)
				}
				if bUnsafe == "" {
					if baseParent != headParent {
						scanDirForPycacheStem(ref, baseParent, stem, added)
					}
					checkPycacheSymlink(ref, baseParent, effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, added)
				}
			}
			continue
		}
		if !ref.PythonModule && !ref.PythonPackageOnly && !ref.PythonSearchDir && !ref.PythonArchiveRoot {
			out = append(out, ref)
			continue
		}
		if r.capExceeded {
			continue
		}
		added := map[string]bool{}

		switch {
		case ref.PythonArchiveRoot:
			headDir, headLinks, unsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ref.CaseInsensitive)
			for _, lnk := range headLinks {
				emitConcrete(ref, lnk, added)
			}
			if unsafe != "" {
				emitUnsafe(ref, ref.TargetPath, unsafe)
			} else {
				emitSearchPathArchives(ref, headDir, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				baseDir, baseLinks, baseUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, ref.TargetPath, ref.CaseInsensitive)
				for _, lnk := range baseLinks {
					emitConcrete(ref, lnk, added)
				}
				if baseUnsafe == "" && baseDir != headDir {
					emitSearchPathArchives(ref, baseDir, added)
				}
			}

		case ref.PythonSearchDir:
			headDir, headLinks, unsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ref.CaseInsensitive)
			for _, lnk := range headLinks {
				emitConcrete(ref, lnk, added)
			}
			if unsafe != "" {
				emitUnsafe(ref, ref.TargetPath, unsafe)
			} else {
				scanSearchDir(ref, headDir, headRef, false, symlinkSet, symlinkByLower, trackedPrefixesByLower, true, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				baseDir, baseLinks, baseUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, ref.TargetPath, ref.CaseInsensitive)
				for _, lnk := range baseLinks {
					emitConcrete(ref, lnk, added)
				}
				if baseUnsafe == "" {
					scanSearchDir(ref, baseDir, effectiveBase, true, baseSymlinkSet, baseSymlinkByLower, nil, baseDir != headDir, added)
				}
			}

		case ref.PythonPackageOnly:
			headDir, headLinks, unsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ref.CaseInsensitive)
			for _, lnk := range headLinks {
				emitConcrete(ref, lnk, added)
			}
			if unsafe != "" {
				emitUnsafe(ref, ref.TargetPath, unsafe)
			} else {
				scanDirForStem(ref, headDir, "__init__", added)
				checkPycacheSymlink(ref, headDir, headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				baseDir, baseLinks, bUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, ref.TargetPath, ref.CaseInsensitive)
				for _, lnk := range baseLinks {
					emitConcrete(ref, lnk, added)
				}
				if bUnsafe == "" {
					if baseDir != headDir {
						scanDirForStem(ref, baseDir, "__init__", added)
					}
					checkPycacheSymlink(ref, baseDir, effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, added)
				}
			}

		case ref.PythonModule:
			parentDir, stem := splitPythonTargetParentAndStem(ref.TargetPath)
			// 1. Direct module artifact (`<parentDir>/<stem>.(py|pyc|so|pyd|<abi>.so|<abi>.pyd)` and `__pycache__`).
			headParent, headPLinks, pUnsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, parentDir, ref.CaseInsensitive)
			for _, lnk := range headPLinks {
				emitConcrete(ref, lnk, added)
			}
			if pUnsafe != "" {
				emitUnsafe(ref, parentDir, pUnsafe)
			} else {
				scanDirForStem(ref, headParent, stem, added)
				checkPycacheSymlink(ref, headParent, headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				baseParent, basePLinks, bUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, parentDir, ref.CaseInsensitive)
				for _, lnk := range basePLinks {
					emitConcrete(ref, lnk, added)
				}
				if bUnsafe == "" {
					if baseParent != headParent {
						scanDirForStem(ref, baseParent, stem, added)
					}
					checkPycacheSymlink(ref, baseParent, effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, added)
				}
			}
			// 2. Package directory form (`<parentDir>/<stem>/__init__.(py|pyc|so|pyd|<abi>.so|<abi>.pyd)` and `__pycache__`).
			headPkg, headPkgLinks, pkgUnsafe := resolveDirAt(headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ref.CaseInsensitive)
			for _, lnk := range headPkgLinks {
				emitConcrete(ref, lnk, added)
			}
			if pkgUnsafe != "" {
				emitUnsafe(ref, ref.TargetPath, pkgUnsafe)
			} else {
				scanDirForStem(ref, headPkg, "__init__", added)
				checkPycacheSymlink(ref, headPkg, headRef, symlinkSet, symlinkByLower, trackedPrefixesByLower, added)
			}
			if baseSymlinkSet != nil && effectiveBase != "" {
				basePkg, basePkgLinks, bUnsafe := resolveDirAt(effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, ref.TargetPath, ref.CaseInsensitive)
				for _, lnk := range basePkgLinks {
					emitConcrete(ref, lnk, added)
				}
				if bUnsafe == "" {
					if basePkg != headPkg {
						scanDirForStem(ref, basePkg, "__init__", added)
					}
					checkPycacheSymlink(ref, basePkg, effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, added)
				}
			}
		}
	}

	return out
}

// diffPyProjectSiblingActivations detects manifest-only changes to pyproject.toml (add,
// modify, move, or delete) that activate a pre-existing sibling pdm_build.py or setup.py,
// or redirect/activate an existing [tool.setuptools.dynamic] attr via package-dir,
// packages.find.where, or backend selection.
func diffPyProjectSiblingActivations(
	rx repoExec,
	headRef string,
	effectiveBase string,
	symlinkSet map[string]bool,
	manifestPath string,
	oldPath string,
	status string,
	baseData []byte,
	baseReadErr error,
	headData []byte,
) []finding.Finding {
	if !strings.EqualFold(path.Base(manifestPath), "pyproject.toml") {
		return nil
	}

	// Implicit state when no pyproject.toml exists: pip falls back to legacy setuptools
	// (running setup.py if present), and PDM default pdm_build.py is inactive.
	implicitNoManifest := scanner.PyProjectActivationState{
		OK:               true,
		SetupPyActive:    true,
		SetuptoolsActive: true,
	}

	var baseState, headState scanner.PyProjectActivationState
	switch status {
	case "D":
		headState = implicitNoManifest
		if baseReadErr != nil {
			// Deletion loop does not run the generic modified-file missing-object check,
			// so always emit HIGH VLT014 when the deleted baseline manifest is unavailable.
			return []finding.Finding{{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Baseline pyproject.toml could not be read for Python build activation check",
				Detail:   fmt.Sprintf("could not inspect removed %s at %s (%s)", oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
				File:     manifestPath,
			}}
		}
		if len(baseData) > 0 {
			baseState = scanner.ExtractPyProjectBackendActivations(oldPath, baseData)
		} else {
			baseState = implicitNoManifest
		}
	case "A":
		baseState = implicitNoManifest
		headState = scanner.ExtractPyProjectBackendActivations(manifestPath, headData)
		if !headState.OK {
			// Head scan already emitted VLT014.
			return nil
		}
	default:
		headState = scanner.ExtractPyProjectBackendActivations(manifestPath, headData)
		if !headState.OK {
			return nil
		}
		if oldPath == manifestPath {
			if baseReadErr != nil {
				if isMissingGitObjectError(baseReadErr) {
					return nil
				}
				return []finding.Finding{{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    "Baseline pyproject.toml could not be read for Python build activation check",
					Detail:   fmt.Sprintf("could not inspect baseline %s at %s (%s)", oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
					File:     manifestPath,
				}}
			}
			if len(baseData) > 0 {
				baseState = scanner.ExtractPyProjectBackendActivations(oldPath, baseData)
			} else {
				baseState = implicitNoManifest
			}
		} else {
			// Renamed onto pyproject.toml from a different path: manifestPath had no pyproject.toml at base.
			baseState = implicitNoManifest
		}
	}

	var out []finding.Finding

	// 1. Default sibling pdm_build.py activation.
	if headState.PDMDefaultHookActive && (!baseState.OK || !baseState.PDMDefaultHookActive) {
		sib := siblingPath(manifestPath, "pdm_build.py")
		exists, isSym, err := pathExistsAtHead(rx, headRef, sib, symlinkSet)
		if err != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Could not verify sibling pdm_build.py during PDM activation check",
				Detail:   fmt.Sprintf("failed to inspect %s: %s", sib, lockfile.RedactErrorText(err.Error())),
				File:     manifestPath,
			})
		} else if isSym {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "pyproject.toml activated symlinked default pdm_build.py hook",
				Detail:      fmt.Sprintf("sibling %s is a symlink and cannot be verified safely", sib),
				File:        manifestPath,
				Fingerprint: "pyproject:pdm-default-hook-symlink:" + manifestPath,
			})
		} else if exists {
			if !baseState.OK {
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Baseline pyproject.toml could not be parsed to verify pdm_build.py activation",
					Detail:      fmt.Sprintf("sibling %s is active at head and baseline %s had malformed build configuration", sib, oldPath),
					File:        manifestPath,
					Fingerprint: "pyproject:pdm-default-hook-base-err:" + manifestPath,
				})
			} else {
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityHigh,
					Title:       "pyproject.toml activated default pdm_build.py build hook",
					Detail:      fmt.Sprintf("removing custom-hook or switching build-backend to PDM activates existing %s during Python build", sib),
					File:        manifestPath,
					Hook:        "tool.pdm.build.custom-hook",
					Fingerprint: "pyproject:pdm-default-hook-activated:" + manifestPath,
				})
			}
		}
	}

	// 2. Existing sibling setup.py activation (switching to setuptools, removing build-system /
	// build-backend, deleting or moving pyproject.toml, or enabling PDM run-setuptools).
	if headState.SetupPyActive && (!baseState.OK || !baseState.SetupPyActive) {
		sib := siblingPath(manifestPath, "setup.py")
		exists, isSym, err := pathExistsAtHead(rx, headRef, sib, symlinkSet)
		if err != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Could not verify sibling setup.py during Python backend activation check",
				Detail:   fmt.Sprintf("failed to inspect %s: %s", sib, lockfile.RedactErrorText(err.Error())),
				File:     manifestPath,
			})
		} else if isSym {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "pyproject.toml change activated symlinked setup.py build script",
				Detail:      fmt.Sprintf("sibling %s is a symlink and cannot be verified safely", sib),
				File:        manifestPath,
				Fingerprint: "pyproject:setup-py-symlink:" + manifestPath,
			})
		} else if exists {
			if !baseState.OK {
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Baseline pyproject.toml could not be parsed to verify setup.py activation",
					Detail:      fmt.Sprintf("sibling %s is active at head and baseline %s had malformed build configuration", sib, oldPath),
					File:        manifestPath,
					Fingerprint: "pyproject:setup-py-base-err:" + manifestPath,
				})
			} else {
				reason := "changing build-backend or build configuration activates existing"
				if status == "D" {
					reason = "deleting or moving pyproject.toml falls back to legacy setuptools and activates existing"
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityHigh,
					Title:       "pyproject.toml change activated existing setup.py build script",
					Detail:      fmt.Sprintf("%s %s during Python build", reason, sib),
					File:        manifestPath,
					Hook:        "build-system.build-backend",
					Fingerprint: "pyproject:setup-py-activated:" + manifestPath,
				})
			}
		}
	}

	// 3. Setuptools package-dir / packages.find.where redirect or backend activation of existing [tool.setuptools.dynamic] attr.
	if status != "D" && headState.SetuptoolsActive && len(headState.SetuptoolsDynAttr) > 0 {
		if !baseState.OK {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Baseline pyproject.toml could not be parsed to verify setuptools dynamic attr mapping",
				Detail:      fmt.Sprintf("head %s configures [tool.setuptools.dynamic] attr and baseline %s had malformed build configuration", manifestPath, oldPath),
				File:        manifestPath,
				Fingerprint: "pyproject:setuptools-dyn-base-err:" + manifestPath,
			})
		} else if !baseState.SetuptoolsActive || baseState.SetuptoolsPkgDirDigest != headState.SetuptoolsPkgDirDigest {
			fields := make([]string, 0, len(headState.SetuptoolsDynAttr))
			for fld := range headState.SetuptoolsDynAttr {
				fields = append(fields, fld)
			}
			sort.Strings(fields)
			for _, fld := range fields {
				if _, existed := baseState.SetuptoolsDynAttr[fld]; !existed {
					continue
				}
				reason := "changed setuptools package discovery (package-dir / packages.find.where) for existing"
				if !baseState.SetuptoolsActive {
					reason = "switched build-backend to setuptools, activating existing"
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityHigh,
					Title:       "pyproject.toml redirected or activated existing setuptools dynamic attribute",
					Detail:      fmt.Sprintf("%s [tool.setuptools.dynamic.%s] attr (may execute a different committed module during metadata prep)", reason, fld),
					File:        manifestPath,
					Hook:        "tool.setuptools.dynamic." + fld,
					Fingerprint: "pyproject:setuptools-dynamic-redirect:" + manifestPath + ":" + fld + ":" + headState.SetuptoolsPkgDirDigest,
				})
			}
		}
	}

	return out
}
