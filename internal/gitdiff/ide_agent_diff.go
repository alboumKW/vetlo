package gitdiff

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/safefs"
	"github.com/alboumKW/vetlo/internal/scanner"
)

const maxActivatedVSCodeWorkspaceFolders = 64

// activatedVSCodeFoldersState holds the bounded set of newly added workspace folders
// prepared once before the main diff scan loop so baseline-subtraction checks run in
// O(1) per manifest and activation scanning stays bounded.
type activatedVSCodeFoldersState struct {
	dirs         []string
	folderKeySet map[string]bool
	overflow     bool
	totalCount   int
}

func isVSCodeWorkspaceRelPath(relPath string) bool {
	return strings.HasSuffix(strings.ToLower(path.Base(relPath)), ".code-workspace")
}

// precollectActivatedVSCodeWorkspaceFolders runs BEFORE the main diff scan loop so
// manifests inside newly added workspace folders suppress baseline subtraction even
// when those manifests also receive a comment-only edit in the same diff.
func precollectActivatedVSCodeWorkspaceFolders(rx repoExec, effectiveBase, headRef, status, oldPath, newPath string, symlinkSet, activated map[string]bool) {
	if status == "D" || newPath == "" {
		return
	}
	if symlinkSet[newPath] || (headRef == "" && rx.repoDir != nil && rx.repoDir.IsSymlink(newPath)) {
		return
	}
	headData, err := readFileAt(rx, headRef, newPath, maxDiffFileBytes)
	if err != nil || len(headData) == 0 {
		return
	}
	var baseData []byte
	if status != "A" && oldPath == newPath && effectiveBase != "" {
		baseData, _ = readFileAt(rx, effectiveBase, oldPath, maxDiffFileBytes)
	}
	collectActivatedVSCodeWorkspaceFolders(status, oldPath, newPath, baseData, headData, activated)
}

func collectActivatedVSCodeWorkspaceFolders(status, oldPath, newPath string, baseData, headData []byte, activated map[string]bool) {
	headFolders, _, headErr := scanner.ExtractVSCodeWorkspaceFolders(newPath, headData)
	if headErr != nil || len(headFolders) == 0 {
		return
	}
	baseSet := map[string]bool{}
	if status != "A" && oldPath == newPath && len(baseData) > 0 {
		if baseFolders, _, baseErr := scanner.ExtractVSCodeWorkspaceFolders(oldPath, baseData); baseErr == nil {
			for _, f := range baseFolders {
				baseSet[f] = true
			}
		}
	}
	for _, dir := range headFolders {
		if !baseSet[dir] {
			activated[dir] = true
		}
	}
}

func finalizeActivatedVSCodeFolders(activated map[string]bool) activatedVSCodeFoldersState {
	if len(activated) == 0 {
		return activatedVSCodeFoldersState{}
	}
	dirs := make([]string, 0, len(activated))
	for d := range activated {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	state := activatedVSCodeFoldersState{
		totalCount: len(dirs),
	}
	if len(dirs) > maxActivatedVSCodeWorkspaceFolders {
		state.overflow = true
		dirs = dirs[:maxActivatedVSCodeWorkspaceFolders]
	}
	state.dirs = dirs
	state.folderKeySet = make(map[string]bool, len(dirs))
	for _, d := range dirs {
		state.folderKeySet[normalizeActivatedFolderKey(d)] = true
	}
	return state
}

// isActivatedVSCodeFolderManifest reports in O(1) time whether relPath is a
// .vscode/{tasks,settings,mcp}.json manifest directly inside a newly activated
// workspace folder (failing closed when the folder count exceeded the safety cap).
func isActivatedVSCodeFolderManifest(relPath string, state activatedVSCodeFoldersState) bool {
	if len(state.folderKeySet) == 0 && !state.overflow {
		return false
	}
	folder, ok := vsCodeManifestFolderLower(relPath)
	if !ok {
		return false
	}
	if state.overflow {
		return true
	}
	return state.folderKeySet[folder]
}

func normalizeActivatedFolderKey(dir string) string {
	d := strings.TrimPrefix(strings.TrimRight(filepath.ToSlash(dir), "/"), "./")
	if d == "" || d == "." {
		return ""
	}
	return strings.ToLower(d)
}

// vsCodeManifestFolderLower returns the lowercase parent folder ("" for repo root)
// if relPath is `<folder>/.vscode/{tasks.json,settings.json,mcp.json}` (case-insensitive).
func vsCodeManifestFolderLower(relPath string) (string, bool) {
	lower := strings.ToLower(filepath.ToSlash(strings.TrimPrefix(relPath, "./")))
	base := path.Base(lower)
	if base != "tasks.json" && base != "settings.json" && base != "mcp.json" {
		return "", false
	}
	parent := path.Dir(lower)
	if path.Base(parent) != ".vscode" {
		return "", false
	}
	folder := path.Dir(parent)
	if folder == "." {
		return "", true
	}
	return folder, true
}

// pathComponentTrie matches any lowercase path prefix in strictly O(len(path)) time
// by hashing each path component at most once instead of rehashing growing prefixes.
type pathComponentTrie struct {
	children  map[string]*pathComponentTrie
	exactPath string
}

func buildPathComponentTrie(paths map[string]bool) *pathComponentTrie {
	if len(paths) == 0 {
		return nil
	}
	root := &pathComponentTrie{}
	for p := range paths {
		lower := strings.ToLower(strings.TrimPrefix(strings.TrimRight(filepath.ToSlash(p), "/"), "./"))
		if lower == "" || lower == "." {
			continue
		}
		cur := root
		start := 0
		for start < len(lower) {
			end := strings.IndexByte(lower[start:], '/')
			if end < 0 {
				end = len(lower)
			} else {
				end += start
			}
			seg := lower[start:end]
			start = end + 1
			if seg == "" || seg == "." {
				continue
			}
			if cur.children == nil {
				cur.children = map[string]*pathComponentTrie{}
			}
			nxt := cur.children[seg]
			if nxt == nil {
				nxt = &pathComponentTrie{}
				cur.children[seg] = nxt
			}
			cur = nxt
		}
		if cur.exactPath == "" || p < cur.exactPath {
			cur.exactPath = p
		}
	}
	return root
}

func (t *pathComponentTrie) firstPrefix(lowerPath string) (string, bool) {
	if t == nil || lowerPath == "" || lowerPath == "." {
		return "", false
	}
	cur := t
	start := 0
	for start < len(lowerPath) {
		end := strings.IndexByte(lowerPath[start:], '/')
		if end < 0 {
			end = len(lowerPath)
		} else {
			end += start
		}
		seg := lowerPath[start:end]
		start = end + 1
		if seg == "" || seg == "." {
			continue
		}
		nxt := cur.children[seg]
		if nxt == nil {
			return "", false
		}
		cur = nxt
		if cur.exactPath != "" {
			return cur.exactPath, true
		}
	}
	return "", false
}

// findWorkTreeSymlinkOnPath walks clean component-by-component from root in O(depth)
// time and O(1) memory without re-splitting prefixes, returning the first symlinked
// component along clean (if any).
func findWorkTreeSymlinkOnPath(root *safefs.Dir, clean string) (string, bool) {
	if root == nil || clean == "" || clean == "." {
		return "", false
	}
	cur := root
	owned := false
	defer func() {
		if owned && cur != nil {
			_ = cur.Close()
		}
	}()
	start := 0
	for start < len(clean) {
		end := strings.IndexByte(clean[start:], '/')
		if end < 0 {
			end = len(clean)
		} else {
			end += start
		}
		seg := clean[start:end]
		start = end + 1
		if seg == "" || seg == "." {
			continue
		}
		next, isSym, err := cur.OpenSubdirNoFollow(seg)
		if isSym {
			return clean[:end], true
		}
		if err != nil {
			return "", false
		}
		if owned {
			_ = cur.Close()
		}
		cur = next
		owned = true
	}
	return "", false
}

func inspectActivatedVSCodeWorkspaceFolders(rx repoExec, headRef string, symlinkSet, submoduleSet, modifiedFiles map[string]bool, state activatedVSCodeFoldersState) []finding.Finding {
	if len(state.dirs) == 0 && !state.overflow {
		return nil
	}
	workTreeRoot := rx.repoDir
	var out []finding.Finding
	if state.overflow {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Activated workspace folder count exceeded safety limit",
			Detail:   fmt.Sprintf("workspace diff activated %d folders (limit %d); inspect remaining folders manually", state.totalCount, maxActivatedVSCodeWorkspaceFolders),
		})
	}

	// Build O(N) lookup indexes ONCE so activation checks scale linearly with repository
	// size, folder count, and path depth (component tries hash each segment once).
	symTrie := buildPathComponentTrie(symlinkSet)
	subTrie := buildPathComponentTrie(submoduleSet)

	manifestsByFolderLower := map[string][]string{}
	addIndexedPath := func(p string) {
		if folder, ok := vsCodeManifestFolderLower(p); ok {
			manifestsByFolderLower[folder] = append(manifestsByFolderLower[folder], p)
		}
	}
	if headRef != "" {
		if lsOut, err := rx.runGit("ls-tree", "-r", "--name-only", "-z", headRef); err == nil {
			for _, raw := range bytes.Split(lsOut, []byte{0}) {
				if len(raw) > 0 {
					addIndexedPath(filepath.ToSlash(string(raw)))
				}
			}
		}
	} else {
		seen := map[string]bool{}
		for _, args := range [][]string{{"ls-files", "-z"}, {"ls-files", "--others", "--exclude-standard", "-z"}} {
			if lsOut, err := rx.runGit(args...); err == nil {
				for _, raw := range bytes.Split(lsOut, []byte{0}) {
					if len(raw) == 0 {
						continue
					}
					p := filepath.ToSlash(string(raw))
					if !seen[p] {
						seen[p] = true
						addIndexedPath(p)
					}
				}
			}
		}
	}
	for k := range manifestsByFolderLower {
		sort.Strings(manifestsByFolderLower[k])
	}

	seenManifest := map[string]bool{}
	seenCov := map[string]bool{}
	addCov := func(file, title, detail string) {
		key := file + "\x00" + title
		if seenCov[key] {
			return
		}
		seenCov[key] = true
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    title,
			Detail:   detail,
			File:     file,
		})
	}

	for _, dir := range state.dirs {
		// Walk ancestor components of lowerClean through component tries in O(len(dir))
		// time (hashing each path segment at most once, immune to Unicode byte-length
		// changes) to catch any symlink or git submodule along the workspace root path.
		clean := strings.TrimPrefix(strings.TrimRight(filepath.ToSlash(dir), "/"), "./")
		blockedByOpaque := false
		if clean != "" && clean != "." {
			lowerClean := strings.ToLower(clean)
			if symPath, isSym := symTrie.firstPrefix(lowerClean); isSym {
				addCov(symPath, "Activated workspace folder traverses symlink",
					"workspace folders[] now includes "+dir+", which traverses symlink "+symPath+"; inspect manually")
				blockedByOpaque = true
			} else if subPath, isSub := subTrie.firstPrefix(lowerClean); isSub {
				addCov(subPath, "Activated workspace folder traverses git submodule",
					"workspace folders[] now includes "+dir+", which traverses git submodule "+subPath+"; inspect manually")
				blockedByOpaque = true
			} else if headRef == "" && workTreeRoot != nil {
				if symPath, isSym := findWorkTreeSymlinkOnPath(workTreeRoot, clean); isSym {
					addCov(symPath, "Activated workspace folder traverses symlink",
						"workspace folders[] now includes "+dir+", which traverses symlink "+symPath+"; inspect manually")
					blockedByOpaque = true
				}
			}
		}
		if blockedByOpaque {
			continue
		}

		prefix := ""
		if dir != "." && dir != "" {
			prefix = dir + "/"
		}
		vsDir := prefix + ".vscode"
		lowerVSDir := strings.ToLower(vsDir)

		if symPath, isSym := symTrie.firstPrefix(lowerVSDir); isSym {
			addCov(symPath, "Activated symlinked .vscode directory in workspace folder could not be inspected",
				"workspace folders[] now includes "+dir+", whose .vscode directory is a symlink; inspect manually")
			continue
		}
		if headRef == "" && workTreeRoot != nil {
			if symPath, isSym := findWorkTreeSymlinkOnPath(workTreeRoot, vsDir); isSym {
				addCov(symPath, "Activated symlinked .vscode directory in workspace folder could not be inspected",
					"workspace folders[] now includes "+dir+", whose .vscode directory is a symlink; inspect manually")
				continue
			}
		}
		if subPath, isSub := subTrie.firstPrefix(lowerVSDir); isSub {
			addCov(subPath, "Activated .vscode directory is a git submodule",
				"workspace folders[] now includes "+dir+", whose .vscode directory is a git submodule; inspect manually")
			continue
		}

		folderKey := normalizeActivatedFolderKey(dir)
		candidates := append([]string(nil), manifestsByFolderLower[folderKey]...)
		if headRef == "" && workTreeRoot != nil {
			candSeen := map[string]bool{}
			for _, c := range candidates {
				candSeen[c] = true
			}
			for _, name := range []string{"tasks.json", "settings.json", "mcp.json"} {
				p := prefix + ".vscode/" + name
				if candSeen[p] {
					continue
				}
				if workTreeRoot.IsSymlink(p) {
					candSeen[p] = true
					candidates = append(candidates, p)
				} else if f, err := workTreeRoot.OpenFileReadOnly(filepath.FromSlash(p)); err == nil {
					_ = f.Close()
					candSeen[p] = true
					candidates = append(candidates, p)
				}
			}
			sort.Strings(candidates)
		}

		for _, mPath := range candidates {
			if seenManifest[mPath] || modifiedFiles[mPath] {
				continue
			}
			seenManifest[mPath] = true

			isSym := symlinkSet[mPath]
			if !isSym && headRef == "" && workTreeRoot != nil {
				isSym = workTreeRoot.IsSymlink(mPath)
			}
			if isSym {
				addCov(mPath, fmt.Sprintf("Activated symlinked %s could not be inspected", path.Base(mPath)),
					"workspace folders[] now includes "+dir+"; inspect symlink target manually")
				continue
			}

			data, readErr := readFileAt(rx, headRef, mPath, maxDiffFileBytes)
			if readErr != nil {
				if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, ErrFileNotFound) {
					continue
				}
				addCov(mPath, fmt.Sprintf("Activated %s could not be read safely", path.Base(mPath)),
					lockfile.RedactErrorText(readErr.Error()))
				continue
			}
			out = append(out, scanner.ScanFile(mPath, data)...)
		}
	}
	return out
}
