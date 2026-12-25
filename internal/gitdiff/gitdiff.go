package gitdiff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/safefs"
	"github.com/alboumKW/vetlo/internal/scanner"
)

const (
	maxDiffFileBytes      = 2 * 1024 * 1024
	maxDiffLockfileBytes  = 25 * 1024 * 1024
	maxGitMetaStdoutBytes = 32 * 1024 * 1024
	maxGitStderrBytes     = 64 * 1024
	defaultGitCmdTimeout  = 30 * time.Second
	defaultDiffTimeout    = 90 * time.Second
)

// repoExec threads an explicit caller context and retained *safefs.Dir handle
// through internal gitdiff helpers without global mutable state.
type repoExec struct {
	ctx     context.Context
	repoDir *safefs.Dir
	blobs   *diffBlobBatch
	links   *safefs.LinkFinder // optional, for a caller that resolves many working-tree paths
}

func newRepoExec(ctx context.Context, repoDir *safefs.Dir) repoExec {
	if ctx == nil {
		ctx = context.Background()
	}
	return repoExec{ctx: ctx, repoDir: repoDir}
}

func (rx repoExec) isSymlink(rel string) bool {
	if rx.links != nil {
		return rx.links.IsSymlink(rel)
	}
	return rx.repoDir.IsSymlink(rel)
}

func (rx repoExec) runGit(args ...string) ([]byte, error) {
	return runGitInDirCtx(rx.ctx, rx.repoDir, maxGitMetaStdoutBytes, args...)
}

func (rx repoExec) runGitBounded(maxBytes int64, args ...string) ([]byte, error) {
	return runGitInDirCtx(rx.ctx, rx.repoDir, maxBytes, args...)
}

func gitHooksNullPath() string {
	if runtime.GOOS == "windows" {
		return "NUL"
	}
	return "/dev/null"
}

func hardenedGitArgs(args ...string) []string {
	safe := make([]string, 0, 12+len(args))
	safe = append(safe,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath="+gitHooksNullPath(),
		"-c", "protocol.allow=never",
		"-c", "core.sshCommand=false",
		"-c", "credential.helper=",
		"-c", "diff.external=",
	)
	return append(safe, args...)
}

func hardenedGitEnv(baseEnv []string) []string {
	out := make([]string, 0, len(baseEnv)+3)
	for _, kv := range baseEnv {
		key := kv
		if eq := strings.IndexByte(kv, '='); eq >= 0 {
			key = kv[:eq]
		}
		if strings.EqualFold(key, "GIT_TERMINAL_PROMPT") ||
			strings.EqualFold(key, "GIT_NO_LAZY_FETCH") ||
			strings.EqualFold(key, "GIT_ALLOW_PROTOCOL") {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
	)
}

// ErrMissingGitObject is returned when a referenced Git object (such as a blob in a
// partial/promisor clone) cannot be read offline with lazy fetching disabled.
var ErrMissingGitObject = errors.New("git object unavailable offline")

func isMissingGitObjectError(err error) bool {
	return errors.Is(err, ErrMissingGitObject)
}

func looksLikeMissingGitObjectStderr(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"bad file",
		"missing blob object",
		"missing tree object",
		"missing object",
		"unable to read",
		"promisor",
		"lazy fetch",
		"could not fetch",
		"transport '",
		"protocol",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// limitedBuffer captures at most max bytes so noisy subprocess stderr cannot exhaust memory.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	origLen := len(p)
	if l.max <= 0 {
		l.truncated = true
		return origLen, nil
	}
	rem := l.max - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		l.truncated = true
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.TrimSpace(l.buf.String())
	if l.truncated && s != "" {
		return s + " (stderr truncated)"
	}
	return s
}

// limitedAbortWriter buffers at most max bytes of subprocess stdout and cancels the
// subprocess context immediately upon overflow while discarding excess bytes so cmd.Wait
// and cmd.WaitDelay always remain bounded.
type limitedAbortWriter struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int64
	exceeded bool
	cancel   context.CancelFunc
}

func (w *limitedAbortWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	var cancelFn context.CancelFunc
	w.mu.Lock()
	if w.exceeded {
		w.mu.Unlock()
		return origLen, nil
	}
	rem := w.max - int64(w.buf.Len())
	if int64(len(p)) > rem {
		w.exceeded = true
		cancelFn = w.cancel
		w.cancel = nil
		w.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		return origLen, nil
	}
	_, _ = w.buf.Write(p)
	w.mu.Unlock()
	return origLen, nil
}

func (w *limitedAbortWriter) Exceeded() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exceeded
}

func (w *limitedAbortWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	b := w.buf.Bytes()
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

type DiffResult struct {
	NewFindings          []finding.Finding
	NewPackages          []lockfile.Package
	ChangedFiles         []string
	Lockfiles            []string
	UnsupportedLockfiles []string
	ResolvedBaseRef      string
	PolicyBaseRef        string
	RepoRoot             string
	RepoDir              *safefs.Dir
}

// Close releases the retained repository directory handle held by DiffResult.
func (r *DiffResult) Close() error {
	if r == nil || r.RepoDir == nil {
		return nil
	}
	d := r.RepoDir
	r.RepoDir = nil
	return d.Close()
}

type ParsedRange struct {
	Base     string
	Head     string
	ThreeDot bool
}

// ParseRange splits "base..head" or "base...head" into base, head, and three-dot mode.
// When ".." or "..." is present with an empty right-hand side, Head defaults to "HEAD".
// If raw has no dots, base is raw and head is empty (meaning working tree).
func ParseRange(raw string) (ParsedRange, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ParsedRange{Base: "HEAD"}, nil
	}
	var r ParsedRange
	if idx := strings.Index(raw, "..."); idx >= 0 {
		head := strings.TrimSpace(raw[idx+3:])
		if head == "" {
			head = "HEAD"
		}
		r = ParsedRange{
			Base:     strings.TrimSpace(raw[:idx]),
			Head:     head,
			ThreeDot: true,
		}
	} else if idx := strings.Index(raw, ".."); idx >= 0 {
		head := strings.TrimSpace(raw[idx+2:])
		if head == "" {
			head = "HEAD"
		}
		r = ParsedRange{
			Base: strings.TrimSpace(raw[:idx]),
			Head: head,
		}
	} else {
		r = ParsedRange{Base: raw}
	}
	if err := validateRef(r.Base); err != nil {
		return r, err
	}
	if r.Head != "" {
		if err := validateRef(r.Head); err != nil {
			return r, err
		}
	}
	return r, nil
}

func validateRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("empty git ref")
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid git ref %q: refs must not start with '-'", ref)
	}
	if strings.ContainsAny(ref, "\x00\n\r") {
		return fmt.Errorf("invalid git ref %q: contains control characters", ref)
	}
	return nil
}

// RepoTopLevel returns the canonical root directory of the git repository containing dir.
func RepoTopLevel(dir string) (string, error) {
	return RepoTopLevelContext(context.Background(), dir)
}

// RepoTopLevelContext resolves the git repository root honoring ctx's deadline.
func RepoTopLevelContext(ctx context.Context, dir string) (string, error) {
	out, err := runGitCtx(ctx, dir, maxGitMetaStdoutBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("resolve git repository root: %w", err)
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

// ErrFileNotFound is returned by ReadFileAtRef when the requested path does not exist at ref.
var ErrFileNotFound = errors.New("file not found at ref")

// ReadFileAtRef reads a file from the given git ref (used e.g. to load trusted base .vetlo.json),
// distinguishing a missing file (ErrFileNotFound) from unreadable, symlinked, or oversized blobs.
func ReadFileAtRef(repoRoot, ref, relPath string) ([]byte, error) {
	canonRepo := repoRoot
	if evalRepo, err := filepath.EvalSymlinks(repoRoot); err == nil {
		canonRepo = evalRepo
	}
	repoDir, err := safefs.OpenDirNoFollow(canonRepo, repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repository root %s: %w", repoRoot, err)
	}
	defer repoDir.Close()
	return ReadFileAtRefInDir(repoDir, ref, relPath)
}

// ReadFileAtRefInDir reads a file from ref bound to the retained repository directory handle
// repoDir, verifying repository directory identity before and after each git invocation.
func ReadFileAtRefInDir(repoDir *safefs.Dir, ref, relPath string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultGitCmdTimeout)
	defer cancel()
	return ReadFileAtRefInDirContext(ctx, repoDir, ref, relPath)
}

// ReadFileAtRefInDirContext reads a file from ref bound to repoDir within ctx's deadline.
func ReadFileAtRefInDirContext(ctx context.Context, repoDir *safefs.Dir, ref, relPath string) ([]byte, error) {
	if repoDir == nil {
		return nil, fmt.Errorf("verified repository handle unavailable")
	}
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	slashPath := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	rx := newRepoExec(ctx, repoDir)
	return readFileAt(rx, ref, slashPath, maxDiffFileBytes)
}

// OpenRepo resolves the git repository root for dir and returns a verified retained
// *safefs.Dir handle bound to that checkout.
func OpenRepo(dir string) (*safefs.Dir, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultGitCmdTimeout)
	defer cancel()
	return OpenRepoContext(ctx, dir)
}

// OpenRepoContext resolves the git repository root for dir within ctx's deadline.
func OpenRepoContext(ctx context.Context, dir string) (*safefs.Dir, error) {
	repoRoot, err := RepoTopLevelContext(ctx, dir)
	if err != nil {
		return nil, err
	}
	canonRepo := repoRoot
	if evalRepo, evalErr := filepath.EvalSymlinks(repoRoot); evalErr == nil {
		canonRepo = evalRepo
	}
	repoDir, err := safefs.OpenDirNoFollow(canonRepo, repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repository root %s: %w", repoRoot, err)
	}
	return repoDir, nil
}

// Analyze inspects only files changed between base and head (or working tree if head == "")
// and returns newly added/updated packages and newly introduced static findings.
func Analyze(dir string, rng ParsedRange) (DiffResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultDiffTimeout)
	defer cancel()
	repoDir, err := OpenRepoContext(ctx, dir)
	if err != nil {
		return DiffResult{}, err
	}
	res, err := AnalyzeDirContext(ctx, repoDir, rng)
	if err != nil {
		_ = repoDir.Close()
		return DiffResult{}, err
	}
	res.RepoDir = repoDir
	return res, nil
}

// AnalyzeDirContext inspects changed files strictly bound to workTreeRoot within ctx's deadline.
func AnalyzeDirContext(ctx context.Context, workTreeRoot *safefs.Dir, rng ParsedRange) (DiffResult, error) {
	var res DiffResult
	if workTreeRoot == nil {
		return res, fmt.Errorf("verified repository handle unavailable")
	}
	if err := validateRef(rng.Base); err != nil {
		return res, err
	}
	if rng.Head != "" {
		if err := validateRef(rng.Head); err != nil {
			return res, err
		}
	}
	rx := newRepoExec(ctx, workTreeRoot)
	res.RepoRoot = workTreeRoot.Path()

	effectiveBase := rng.Base
	if rng.ThreeDot {
		headTarget := rng.Head
		if headTarget == "" {
			headTarget = "HEAD"
		}
		mb, err := rx.runGit("merge-base", "--", rng.Base, headTarget)
		if err != nil {
			return res, fmt.Errorf("resolve merge-base for %s...%s: %w", rng.Base, headTarget, err)
		}
		effectiveBase = strings.TrimSpace(string(mb))
	}
	res.ResolvedBaseRef = effectiveBase
	res.PolicyBaseRef = rng.Base

	changed, err := listChangedFiles(rx, effectiveBase, rng.Head)
	if err != nil {
		return res, err
	}

	// Include untracked non-ignored files when auditing the working tree.
	if rng.Head == "" {
		untracked, err := listUntrackedFiles(rx)
		if err != nil {
			return res, err
		}
		changed, err = reconcileUntracked(rx, effectiveBase, changed, untracked)
		if err != nil {
			return res, err
		}
	}

	// Batch symlink and submodule lookup (one ls-tree or ls-files -s call instead of one per file).
	var symlinkSet, submoduleSet map[string]bool
	var treeManifests []manifestQueueItem
	var baseSymlinkSet map[string]bool
	if rng.Head != "" {
		if len(changed) > 0 {
			rx.blobs, err = newDiffBlobBatch(rx.ctx, effectiveBase, rng.Head, changed)
			if err != nil {
				return res, err
			}
		}
		symlinkSet, submoduleSet, treeManifests, err = listTreeSpecialEntriesAtRef(rx, rng.Head, len(changed) > 0)
		if err != nil {
			return res, fmt.Errorf("inspect tree entries at %s: %w", rng.Head, err)
		}
		if len(changed) > 0 {
			baseSymlinkSet, _, _, err = listTreeSpecialEntriesAtRef(rx, effectiveBase, false)
			if err != nil {
				return res, fmt.Errorf("inspect baseline tree entries at %s: %w", effectiveBase, err)
			}
		}
	} else {
		symlinkSet, submoduleSet, err = listWorkingTreeSpecialEntries(rx)
		if err != nil {
			return res, fmt.Errorf("inspect working tree index entries: %w", err)
		}
		// Reconcile index symlink entries against live disk state so a staged symlink replaced
		// on disk by a regular file (which may diff as M against a regular baseline) or deleted
		// is never treated as a symlink, while untracked working-tree symlinks are included.
		for p := range symlinkSet {
			if err := rx.ctx.Err(); err != nil {
				return res, err
			}
			if !workTreeRoot.IsSymlink(p) {
				delete(symlinkSet, p)
			}
		}
		for _, ch := range changed {
			if err := rx.ctx.Err(); err != nil {
				return res, err
			}
			if ch.status != "D" && ch.newPath != "" && workTreeRoot.IsSymlink(ch.newPath) {
				symlinkSet[ch.newPath] = true
			}
		}
	}

	modifiedFiles := make(map[string]bool, len(changed))
	deletedFiles := make(map[string]bool)
	touchedFiles := make(map[string]bool, len(changed))
	activatedCargoTOMLs := make(map[string]bool)
	activatedPNPMFiles := make(map[string]bool)
	activatedWSFolders := make(map[string]bool)
	touchedNPMLockDirs := make(map[string]bool)
	touchedCargoDirs := make(map[string]bool)
	touchedPNPMSelectorDirs := make(map[string]string)
	npmLockModified := make(map[string]bool)
	npmLockDeleted := make(map[string]bool)
	reportedLockSymlink := make(map[string]bool)
	scannedNPMLockUni := make(map[string]bool)
	reportedNPMLockReadErr := make(map[string]bool)

	recordPNPMSelectorDir := func(p string) {
		if isPNPMSelector(p) {
			d := path.Dir(p)
			if _, exists := touchedPNPMSelectorDirs[d]; !exists {
				touchedPNPMSelectorDirs[d] = p
			}
		}
	}

	// Pre-collect precedence-activation transitions, touched npm lockfile directories
	// (including lockfile-named ancestor directories such as `npm-shrinkwrap.json/keep`),
	// and touched `.cargo/` directories BEFORE scanning any changed file so Git diff
	// ordering never hides a sibling activation or source-replacement removal.
	for _, ch := range changed {
		if ch.oldPath != "" {
			recordTouchedNPMLockDirs(ch.oldPath, touchedNPMLockDirs)
			recordPNPMSelectorDir(ch.oldPath)
			if isNPMLockfileName(ch.oldPath) && (ch.status == "D" || (ch.status == "R" && ch.oldPath != ch.newPath)) {
				npmLockDeleted[ch.oldPath] = true
			}
			if isCargoConfigFile(ch.oldPath) {
				touchedCargoDirs[path.Dir(ch.oldPath)] = true
			}
		}
		if ch.newPath != "" && ch.status != "D" {
			recordTouchedNPMLockDirs(ch.newPath, touchedNPMLockDirs)
			recordPNPMSelectorDir(ch.newPath)
			if isNPMLockfileName(ch.newPath) {
				npmLockModified[ch.newPath] = true
			}
			if isCargoConfigFile(ch.newPath) {
				touchedCargoDirs[path.Dir(ch.newPath)] = true
			}
			if isVSCodeWorkspaceRelPath(ch.newPath) {
				precollectActivatedVSCodeWorkspaceFolders(rx, effectiveBase, rng.Head, ch.status, ch.oldPath, ch.newPath, symlinkSet, activatedWSFolders)
			}
		}
		if ch.status == "D" || (ch.status == "R" && ch.oldPath != "" && ch.oldPath != ch.newPath) {
			if ch.oldPath != "" {
				lowerOld := strings.ToLower(ch.oldPath)
				if lowerOld == ".cargo/config" || strings.HasSuffix(lowerOld, "/.cargo/config") {
					activatedCargoTOMLs[ch.oldPath+".toml"] = true
				}
				if path.Base(ch.oldPath) == ".pnpmfile.mjs" {
					activatedPNPMFiles[siblingPath(ch.oldPath, ".pnpmfile.cjs")] = true
				}
			}
		}
	}

	// Reconcile effective pnpm hook selection for any directory where package.json or .npmrc
	// was added, modified, or removed (handling pnpm 11 dropping .npmrc pnpmfile=, removal of
	// an .npmrc pnpmfile= override activating a default hook, and newly added pinned package.json).
	if len(touchedPNPMSelectorDirs) > 0 {
		pDirs := make([]string, 0, len(touchedPNPMSelectorDirs))
		for d := range touchedPNPMSelectorDirs {
			pDirs = append(pDirs, d)
		}
		sort.Strings(pDirs)
		for i, dir := range pDirs {
			if err := rx.ctx.Err(); err != nil {
				return res, err
			}
			if rx.blobs != nil && i%diffBatchWindow == 0 {
				rx.blobs.selectors(effectiveBase, rng.Head, pDirs[i:])
			}
			triggerFile := touchedPNPMSelectorDirs[dir]
			pkgPath := joinDirPath(dir, "package.json")
			npmrcPath := joinDirPath(dir, ".npmrc")

			var baseMaj, headMaj int
			var baseHas, headHas bool
			reportPNPMMissing := func(filePath string, readErr error) {
				if !isMissingGitObjectError(readErr) {
					return
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Package manager config could not be read offline from git object store",
					Detail:      lockfile.RedactErrorText(readErr.Error()),
					File:        filePath,
					Fingerprint: "pnpm-selector-missing-obj:" + filePath,
				})
			}
			if effectiveBase != "" && !rx.blobs.absent(effectiveBase, pkgPath) {
				if bd, err := readFileAt(rx, effectiveBase, pkgPath, maxDiffFileBytes); err == nil && len(bd) > 0 {
					baseMaj, baseHas = extractPNPMMajorVersion(bd)
				} else if err != nil {
					reportPNPMMissing(pkgPath, err)
				}
			}
			if ex, isSym, err := pathExistsAtHead(rx, rng.Head, pkgPath, symlinkSet); err == nil && ex && !isSym {
				if hd, err := readFileAt(rx, rng.Head, pkgPath, maxDiffFileBytes); err == nil && len(hd) > 0 {
					headMaj, headHas = extractPNPMMajorVersion(hd)
				} else if err != nil {
					reportPNPMMissing(pkgPath, err)
				}
			} else if err != nil {
				reportPNPMMissing(pkgPath, err)
			}

			var basePF, headPF string
			var basePFUncertain, headPFUncertain bool
			if effectiveBase != "" && !rx.blobs.absent(effectiveBase, npmrcPath) {
				if bd, err := readFileAt(rx, effectiveBase, npmrcPath, maxDiffFileBytes); err == nil && len(bd) > 0 {
					basePF, basePFUncertain = scanner.ExtractNPMRCPNPMFile(bd)
				} else if err != nil {
					reportPNPMMissing(npmrcPath, err)
				}
			}
			if ex, isSym, err := pathExistsAtHead(rx, rng.Head, npmrcPath, symlinkSet); err == nil && ex && !isSym {
				if hd, err := readFileAt(rx, rng.Head, npmrcPath, maxDiffFileBytes); err == nil && len(hd) > 0 {
					headPF, headPFUncertain = scanner.ExtractNPMRCPNPMFile(hd)
				} else if err != nil {
					reportPNPMMissing(npmrcPath, err)
				}
			} else if err != nil {
				reportPNPMMissing(npmrcPath, err)
			}

			pkgChanged := baseHas != headHas || baseMaj != headMaj
			npmrcChanged := basePF != headPF || basePFUncertain != headPFUncertain
			if !pkgChanged && !npmrcChanged {
				continue
			}
			allowUnpinned := npmrcChanged && !baseHas && !headHas
			baseHook, baseUncertain, _ := selectedPNPMHookAt(rx, effectiveBase, dir, baseMaj, baseHas, nil, allowUnpinned)
			headHook, headUncertain, headReason := selectedPNPMHookAt(rx, rng.Head, dir, headMaj, headHas, symlinkSet, allowUnpinned)
			if headUncertain {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Active pnpmfile could not be determined after configuration change",
					Detail:      headReason,
					File:        triggerFile,
					Fingerprint: "pnpm-hook-head-uncertain:" + triggerFile,
				})
			} else if headHook != "" && (baseUncertain || headHook != baseHook) {
				activatedPNPMFiles[headHook] = true
			}
		}
	}

	activatedWSState := finalizeActivatedVSCodeFolders(activatedWSFolders)

	for i, ch := range changed {
		if err := rx.ctx.Err(); err != nil {
			return res, err
		}
		if rx.blobs != nil && i%diffBatchWindow == 0 {
			rx.blobs.changes(effectiveBase, rng.Head, changed[i:])
		}
		// Handle deletion AND rename-away of security-relevant files/lockfiles/policy.
		if ch.status == "D" || (ch.status == "R" && ch.oldPath != "" && ch.oldPath != ch.newPath) {
			if ch.oldPath != "" {
				deletedFiles[ch.oldPath] = true
				touchedFiles[ch.oldPath] = true
			}
			if lockfile.IsUnsupportedLockfile(ch.oldPath) && (ch.status == "D" || !lockfile.IsUnsupportedLockfile(ch.newPath)) {
				res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, ch.oldPath)
			}
			if lockfile.IsSupportedLockfile(ch.oldPath) && !isNPMLockfileName(ch.oldPath) {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Lockfile removed or moved in diff",
					Detail:        "removing or moving a lockfile changes dependency pinning and cooldown coverage",
					File:          ch.oldPath,
					CoverageCheck: "lockfiles",
				})
			}
			if strings.EqualFold(path.Base(ch.oldPath), ".vetlo.json") && (ch.status == "D" || !strings.EqualFold(path.Base(ch.newPath), ".vetlo.json")) {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT013",
					Severity: finding.SeverityHigh,
					Title:    "Supply-chain policy file (.vetlo.json) deleted or moved in diff",
					Detail:   "verify this policy removal is intentional",
					File:     ch.oldPath,
				})
			}
			if strings.EqualFold(path.Base(ch.oldPath), ".npmrc") && effectiveBase != "" {
				baseData, baseReadErr := readFileAt(rx, effectiveBase, ch.oldPath, maxDiffFileBytes)
				if baseReadErr != nil {
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Category: "coverage",
						Title:    "Baseline .npmrc could not be read for scope-removal check",
						Detail:   fmt.Sprintf("could not inspect removed %s at %s (%s)", ch.oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
						File:     ch.oldPath,
					})
				} else if len(baseData) > 0 {
					baseNPMRC := scanner.ScanFile(ch.oldPath, baseData)
					res.NewFindings = append(res.NewFindings, diffRemovedPrivateNPMRCScopes(ch.oldPath, nil, baseNPMRC, nil)...)
					res.NewFindings = append(res.NewFindings, diffNPMRCIgnoreScripts(ch.oldPath, baseData, nil)...)
				}
			}
			if (strings.EqualFold(path.Base(ch.oldPath), ".yarnrc.yml") || strings.EqualFold(path.Base(ch.oldPath), ".yarnrc")) && effectiveBase != "" {
				isYML := strings.EqualFold(path.Base(ch.oldPath), ".yarnrc.yml")
				baseData, baseReadErr := readFileAt(rx, effectiveBase, ch.oldPath, maxDiffFileBytes)
				if baseReadErr != nil {
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Category: "coverage",
						Title:    "Baseline Yarn config could not be read for registry-removal check",
						Detail:   fmt.Sprintf("could not inspect removed %s at %s (%s)", ch.oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
						File:     ch.oldPath,
					})
				} else if len(baseData) > 0 {
					res.NewFindings = append(res.NewFindings, diffRemovedYarnRegistries(ch.oldPath, baseData, nil, isYML)...)
					if isYML {
						res.NewFindings = append(res.NewFindings, diffYarnRCYMLActivationRemovals(ch.oldPath, baseData, nil)...)
					}
				}
			}
			if strings.EqualFold(path.Base(ch.oldPath), "pyproject.toml") && effectiveBase != "" {
				stillExists := false
				if ch.status != "D" {
					exists, isSym, err := pathExistsAtHead(rx, rng.Head, ch.oldPath, symlinkSet)
					stillExists = err == nil && (exists || isSym)
				}
				if !stillExists {
					baseData, baseReadErr := readFileAt(rx, effectiveBase, ch.oldPath, maxDiffFileBytes)
					res.NewFindings = append(res.NewFindings, diffPyProjectSiblingActivations(rx, rng.Head, effectiveBase, symlinkSet, ch.oldPath, ch.oldPath, "D", baseData, baseReadErr, nil)...)
					if baseReadErr == nil && len(baseData) > 0 {
						res.NewFindings = append(res.NewFindings, diffRemovedPoetrySources(ch.oldPath, baseData, nil)...)
					}
				}
			}
			if ch.status == "D" {
				continue
			}
		}

		res.ChangedFiles = append(res.ChangedFiles, ch.newPath)
		modifiedFiles[ch.newPath] = true
		touchedFiles[ch.newPath] = true

		if strings.EqualFold(path.Base(ch.newPath), ".vetlo.json") {
			res.NewFindings = append(res.NewFindings, finding.Finding{
				RuleID:   "VLT013",
				Severity: finding.SeverityHigh,
				Title:    "Supply-chain policy file (.vetlo.json) added or modified in diff",
				Detail:   "review policy changes carefully; diff mode evaluates against base-branch policy",
				File:     ch.newPath,
			})
		}

		// Catch git submodules (mode 160000 commit) BEFORE extension filtering so nested
		// submodule additions or commit-pointer updates are never silently skipped.
		isSubmodule := submoduleSet[ch.newPath]
		if isSubmodule && rng.Head == "" && ch.status == "T" {
			if workTreeRoot.IsSymlink(ch.newPath) {
				isSubmodule = false
			} else if f, openErr := workTreeRoot.OpenFileReadOnly(filepath.FromSlash(ch.newPath)); openErr == nil {
				_ = f.Close()
				isSubmodule = false
			}
		}
		if isSubmodule {
			if lockfile.IsUnsupportedLockfile(ch.newPath) {
				res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, ch.newPath)
			}
			res.NewFindings = append(res.NewFindings, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Git submodule added or modified in diff",
				Detail:      "vetlo does not inspect nested git submodule contents; review submodule commit and contents manually",
				File:        ch.newPath,
				Fingerprint: "submodule:" + ch.newPath,
			})
			continue
		}

		// Catch symlinked directories/files (e.g. .vscode -> .config/dev, git mode 120000)
		// BEFORE filtering by extension.
		isSym := false
		if rng.Head == "" {
			if ch.status == "T" {
				isSym = workTreeRoot.IsSymlink(ch.newPath)
			} else {
				isSym = workTreeRoot.IsSymlink(ch.newPath) || symlinkSet[ch.newPath]
			}
		} else {
			isSym = symlinkSet[ch.newPath]
		}
		if isSym {
			if lockfile.IsUnsupportedLockfile(ch.newPath) {
				res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, ch.newPath)
			}
			isLockSym := lockfile.IsSupportedLockfile(ch.newPath)
			if scanner.IsSecurityRelevantSymlink(ch.newPath) || isLockSym {
				reportedLockSymlink[ch.newPath] = true
				covCheck := "static"
				if isLockSym {
					covCheck = "lockfiles"
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Symlinked security-relevant path added or modified in diff",
					Detail:        "vetlo does not follow symlinks; inspect symlink target manually",
					File:          ch.newPath,
					CoverageCheck: covCheck,
				})
			}
			continue
		}

		if lockfile.IsUnsupportedLockfile(ch.newPath) {
			res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, ch.newPath)
			continue
		}

		if isNPMLockfileName(ch.newPath) {
			// Scan every changed/added npm lockfile (both package-lock.json and npm-shrinkwrap.json)
			// for new hidden Unicode findings before applying shrinkwrap precedence to dependency diffs.
			headData, readErr := readFileAt(rx, rng.Head, ch.newPath, maxDiffLockfileBytes)
			if readErr != nil {
				reportedNPMLockReadErr[ch.newPath] = true
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "Changed lockfile could not be read safely",
					Detail:        lockfile.RedactErrorText(readErr.Error()),
					File:          ch.newPath,
					CoverageCheck: "lockfiles",
				})
			} else {
				scannedNPMLockUni[ch.newPath] = true
				if headUni := scanner.ScanHiddenUnicode(ch.newPath, headData); len(headUni) > 0 {
					var baseUni []finding.Finding
					if ch.status != "A" && ch.oldPath == ch.newPath && effectiveBase != "" {
						if bd, rdErr := readFileAt(rx, effectiveBase, ch.oldPath, maxDiffLockfileBytes); rdErr == nil && len(bd) > 0 {
							baseUni = scanner.ScanHiddenUnicode(ch.newPath, bd)
						}
					}
					res.NewFindings = append(res.NewFindings, diffFindings(baseUni, headUni)...)
				}
			}
			// Dependency comparison is handled per directory in deterministic snapshot-precedence order below.
			continue
		}

		isLock := lockfile.IsSupportedLockfile(ch.newPath)
		isSec := scanner.IsSecurityRelevant(ch.newPath)
		if !isLock && !isSec && !shouldScanDiffPath(ch.newPath) {
			continue
		}

		limit := int64(maxDiffFileBytes)
		if isLock {
			limit = int64(maxDiffLockfileBytes)
		}

		headData, err := readFileAt(rx, rng.Head, ch.newPath, limit)
		if err != nil {
			if isLock || isSec || isMissingGitObjectError(err) {
				title := "Changed security-relevant file could not be read safely"
				if !isLock && !isSec {
					title = "Changed file could not be read offline from git object store"
				}
				covCheck := "static"
				if isLock {
					covCheck = "lockfiles"
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         title,
					Detail:        lockfile.RedactErrorText(err.Error()),
					File:          ch.newPath,
					CoverageCheck: covCheck,
				})
			}
			continue
		}

		if isLock {
			res.Lockfiles = append(res.Lockfiles, ch.newPath)
			baseLockPath := ""
			if ch.status != "A" && ch.oldPath == ch.newPath && lockfile.IsSupportedLockfile(ch.oldPath) {
				baseLockPath = ch.oldPath
			}
			headUni := scanner.ScanHiddenUnicode(ch.newPath, headData)
			headPkgs, err := lockfile.Parse(ch.newPath, headData)
			if err != nil {
				if len(headUni) > 0 {
					var baseUni []finding.Finding
					if baseLockPath != "" && effectiveBase != "" {
						if bd, rdErr := readFileAt(rx, effectiveBase, baseLockPath, limit); rdErr == nil && len(bd) > 0 {
							baseUni = scanner.ScanHiddenUnicode(ch.newPath, bd)
						}
					}
					res.NewFindings = append(res.NewFindings, diffFindings(baseUni, headUni)...)
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Changed lockfile could not be parsed",
					Detail:        err.Error(),
					File:          ch.newPath,
					CoverageCheck: "lockfiles",
				})
				continue
			}

			var basePkgs []lockfile.Package
			var baseData []byte
			if baseLockPath != "" {
				basePkgs, baseData, res.NewFindings = loadBaselineLockfile(rx, effectiveBase, baseLockPath, ch.newPath, limit, res.NewFindings)
			}
			if len(headUni) > 0 {
				var baseUni []finding.Finding
				if len(baseData) > 0 {
					baseUni = scanner.ScanHiddenUnicode(ch.newPath, baseData)
				}
				res.NewFindings = append(res.NewFindings, diffFindings(baseUni, headUni)...)
			}
			if len(basePkgs) > 0 && len(headPkgs) == 0 && !lockfile.IsDependencyFreeGoFile(ch.newPath, headData) {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Lockfile had packages at base but parsed 0 packages at head",
					Detail:        fmt.Sprintf("base had %d package(s); verify lockfile was not truncated or reformatted to evade inspection", len(basePkgs)),
					File:          ch.newPath,
					CoverageCheck: "lockfiles",
				})
				continue
			}
			if detail, changed := lockfile.YarnChecksumFormatChange(basePkgs, headPkgs); changed {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "yarn.lock checksum format changed, same-version checksums could not be compared",
					Detail:        detail,
					File:          ch.newPath,
					CoverageCheck: "lockfiles",
				})
			}
			if detail, found := lockfile.YarnUnlockedDependencies(basePkgs, headPkgs); found {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "yarn.lock gained dependencies without a locked version",
					Detail:        detail,
					File:          ch.newPath,
					CoverageCheck: "lockfiles",
				})
			}
			added := lockfile.DiffAddedOrUpdated(basePkgs, headPkgs)
			res.NewPackages = append(res.NewPackages, added...)
			continue
		}

		// Cargo ignores .cargo/config.toml when a sibling .cargo/config exists at head.
		if isCargoConfigTOMLPath(ch.newPath) {
			sibCargo := siblingPath(ch.newPath, "config")
			sibExists, sibSym, sibErr := pathExistsAtHead(rx, rng.Head, sibCargo, symlinkSet)
			if sibErr == nil && sibExists && !sibSym {
				continue
			}
		}

		var baseData []byte
		var baseReadErr error
		isYarnConfigDiff := (strings.EqualFold(path.Base(ch.newPath), ".yarnrc.yml") || strings.EqualFold(path.Base(ch.newPath), ".yarnrc")) && ch.oldPath == ch.newPath
		if ch.status != "A" && ch.oldPath != "" {
			baseData, baseReadErr = readFileAt(rx, effectiveBase, ch.oldPath, limit)
			if baseReadErr != nil && isMissingGitObjectError(baseReadErr) && !(strings.EqualFold(path.Base(ch.newPath), ".npmrc") && ch.oldPath == ch.newPath) && !isYarnConfigDiff {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    "Baseline file could not be read offline from git object store",
					Detail:   fmt.Sprintf("could not inspect baseline %s at %s (%s)", ch.oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
					File:     ch.newPath,
				})
			}
		}

		headFindings := scanner.ScanFile(ch.newPath, headData)
		var baseFindings []finding.Finding
		// Only subtract pre-existing findings when the file stayed at the SAME path and
		// was not previously shadowed (e.g. .cargo/config.toml activated by deleting .cargo/config,
		// or .pnpmfile.cjs activated by deleting .pnpmfile.mjs).
		if ch.oldPath == ch.newPath && len(baseData) > 0 && !activatedCargoTOMLs[ch.newPath] && !activatedPNPMFiles[ch.newPath] && !isActivatedVSCodeFolderManifest(ch.newPath, activatedWSState) {
			baseFindings = scanner.ScanFile(ch.oldPath, baseData)
		}
		if strings.EqualFold(path.Base(ch.newPath), ".npmrc") {
			// pnpm 11 stopped reading `pnpmfile=` from .npmrc: when sibling package.json
			// positively pins pnpm >= 11, filter out inactive direct `pnpmfile` VLT008 findings.
			filterPNPM11NPMRC := func(ref string, syms map[string]bool, in []finding.Finding) []finding.Finding {
				if len(in) == 0 {
					return in
				}
				pkgSib := siblingPath(ch.newPath, "package.json")
				if ex, isSym, exErr := pathExistsAtHead(rx, ref, pkgSib, syms); exErr == nil && ex && !isSym {
					if pkgData, rdErr := readFileAt(rx, ref, pkgSib, maxDiffFileBytes); rdErr == nil && len(pkgData) > 0 {
						if maj, has := extractPNPMMajorVersion(pkgData); has && maj >= 11 {
							out := make([]finding.Finding, 0, len(in))
							for _, f := range in {
								if f.RuleID == "VLT008" && strings.EqualFold(f.Hook, "pnpmfile") {
									continue
								}
								out = append(out, f)
							}
							return out
						}
					}
				}
				return in
			}
			headFindings = filterPNPM11NPMRC(rng.Head, symlinkSet, headFindings)
			if effectiveBase != "" {
				baseFindings = filterPNPM11NPMRC(effectiveBase, nil, baseFindings)
			}
		}
		if strings.EqualFold(path.Base(ch.newPath), ".npmrc") && ch.status != "A" && ch.oldPath == ch.newPath {
			if baseReadErr != nil {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    "Baseline .npmrc could not be read for scope-removal check",
					Detail:   fmt.Sprintf("could not inspect baseline %s at %s (%s)", ch.oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
					File:     ch.newPath,
				})
			} else {
				if len(baseFindings) > 0 {
					res.NewFindings = append(res.NewFindings, diffRemovedPrivateNPMRCScopes(ch.newPath, headData, baseFindings, headFindings)...)
				}
				if len(baseData) > 0 {
					res.NewFindings = append(res.NewFindings, diffNPMRCIgnoreScripts(ch.newPath, baseData, headData)...)
				}
			}
		}
		if isYarnConfigDiff && ch.status != "A" {
			isYML := strings.EqualFold(path.Base(ch.newPath), ".yarnrc.yml")
			if baseReadErr != nil {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    "Baseline Yarn config could not be read for registry-removal check",
					Detail:   fmt.Sprintf("could not inspect baseline %s at %s (%s)", ch.oldPath, effectiveBase, lockfile.RedactErrorText(baseReadErr.Error())),
					File:     ch.newPath,
				})
			} else if len(baseData) > 0 {
				res.NewFindings = append(res.NewFindings, diffRemovedYarnRegistries(ch.newPath, baseData, headData, isYML)...)
				if isYML {
					res.NewFindings = append(res.NewFindings, diffYarnRCYMLActivationRemovals(ch.newPath, baseData, headData)...)
				}
			}
		}
		if strings.EqualFold(path.Base(ch.newPath), "pyproject.toml") {
			res.NewFindings = append(res.NewFindings, diffPyProjectSiblingActivations(rx, rng.Head, effectiveBase, symlinkSet, ch.newPath, ch.oldPath, ch.status, baseData, baseReadErr, headData)...)
			if ch.status != "A" && ch.oldPath == ch.newPath && baseReadErr == nil && len(baseData) > 0 {
				res.NewFindings = append(res.NewFindings, diffRemovedPoetrySources(ch.newPath, baseData, headData)...)
			}
		}
		if len(headFindings) == 0 {
			continue
		}
		res.NewFindings = append(res.NewFindings, diffFindings(baseFindings, headFindings)...)
	}

	rx.blobs = nil

	// Reconcile npm lockfiles per directory in deterministic snapshot-precedence order
	// (non-empty regular npm-shrinkwrap.json overrides sibling package-lock.json), preserving
	// exact Git path casing (e.g. Package-Lock.json) and reporting case-collision ambiguity.
	if len(touchedNPMLockDirs) > 0 {
		npmDirs := make([]string, 0, len(touchedNPMLockDirs))
		for d := range touchedNPMLockDirs {
			npmDirs = append(npmDirs, d)
		}
		sort.Strings(npmDirs)
		for _, d := range npmDirs {
			headSnap := inspectNPMLockDirAt(rx, rng.Head, d)
			var baseSnap npmLockDirSnapshot
			if effectiveBase != "" {
				baseSnap = inspectNPMLockDirAt(rx, effectiveBase, d)
			}

			swPath := headSnap.swPath
			if swPath == "" {
				swPath = baseSnap.swPath
			}
			if swPath == "" {
				swPath = joinDirPath(d, "npm-shrinkwrap.json")
			}
			pkgPath := headSnap.pkgPath
			if pkgPath == "" {
				pkgPath = baseSnap.pkgPath
			}
			if pkgPath == "" {
				pkgPath = joinDirPath(d, "package-lock.json")
			}

			headSW, headSWErr := headSnap.swState, headSnap.swErr
			headPkg, headPkgErr := headSnap.pkgState, headSnap.pkgErr
			baseSW, baseSWErr := baseSnap.swState, baseSnap.swErr
			basePkg, basePkgErr := baseSnap.pkgState, baseSnap.pkgErr

			headSWIndeterminate := false
			switch headSW {
			case npmFileAmbiguous:
				headSWIndeterminate = true
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "Multiple case-variant npm-shrinkwrap.json entries exist at head",
					Detail:        fmt.Sprintf("ambiguous shrinkwrap paths (%s); inspect effective npm lockfile manually", strings.Join(headSnap.swAmbig, ", ")),
					File:          swPath,
					CoverageCheck: "lockfiles",
				})
			case npmFileNonRegular:
				headSWIndeterminate = true
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "Non-regular npm-shrinkwrap.json makes lockfile selection indeterminate",
					Detail:        fmt.Sprintf("%s is not a regular file at head; inspect effective npm lockfile manually", swPath),
					File:          swPath,
					CoverageCheck: "lockfiles",
				})
			case npmFileErr:
				headSWIndeterminate = true
				errMsg := "unreadable entry"
				if headSWErr != nil {
					errMsg = lockfile.RedactErrorText(headSWErr.Error())
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Category:      "coverage",
					Title:         "Head npm-shrinkwrap.json lookup failed",
					Detail:        fmt.Sprintf("could not inspect %s (%s)", swPath, errMsg),
					File:          swPath,
					CoverageCheck: "lockfiles",
				})
			case npmFileSymlink:
				headSWIndeterminate = true
				if !reportedLockSymlink[swPath] {
					reportedLockSymlink[swPath] = true
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Symlinked npm-shrinkwrap.json at head could not be inspected",
						Detail:        "vetlo does not follow symlinks; inspect " + swPath + " manually",
						File:          swPath,
						CoverageCheck: "lockfiles",
					})
				}
			}

			if headSW != npmFileEffective {
				switch headPkg {
				case npmFileAmbiguous:
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Multiple case-variant package-lock.json entries exist at head",
						Detail:        fmt.Sprintf("ambiguous lockfile paths (%s); inspect effective npm lockfile manually", strings.Join(headSnap.pkgAmbig, ", ")),
						File:          pkgPath,
						CoverageCheck: "lockfiles",
					})
				case npmFileNonRegular:
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Non-regular package-lock.json could not be inspected",
						Detail:        fmt.Sprintf("%s is not a regular file at head; inspect manually", pkgPath),
						File:          pkgPath,
						CoverageCheck: "lockfiles",
					})
				case npmFileErr:
					errMsg := "unreadable entry"
					if headPkgErr != nil {
						errMsg = lockfile.RedactErrorText(headPkgErr.Error())
					}
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Head package-lock.json lookup failed",
						Detail:        fmt.Sprintf("could not inspect %s (%s)", pkgPath, errMsg),
						File:          pkgPath,
						CoverageCheck: "lockfiles",
					})
				case npmFileSymlink:
					if !reportedLockSymlink[pkgPath] {
						reportedLockSymlink[pkgPath] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Category:      "coverage",
							Title:         "Symlinked package-lock.json at head could not be inspected",
							Detail:        "vetlo does not follow symlinks; inspect " + pkgPath + " manually",
							File:          pkgPath,
							CoverageCheck: "lockfiles",
						})
					}
				}
			}

			headLockPath := ""
			if headSW == npmFileEffective {
				headLockPath = headSnap.swPath
			} else if headPkg == npmFileEffective || headPkg == npmFileEmpty {
				headLockPath = headSnap.pkgPath
			} else if headSW == npmFileEmpty {
				headLockPath = headSnap.swPath
			}

			baseLockPath := ""
			baseIndeterminate := false
			if effectiveBase != "" {
				switch baseSW {
				case npmFileAmbiguous, npmFileSymlink, npmFileNonRegular, npmFileErr:
					baseIndeterminate = true
					reportFile := swPath
					if headLockPath != "" {
						reportFile = headLockPath
					}
					detail := fmt.Sprintf("baseline %s at %s is a symlink, non-regular, or ambiguous entry; same-version source swaps cannot be diffed safely", swPath, effectiveBase)
					if baseSWErr != nil {
						detail = fmt.Sprintf("could not inspect baseline %s at %s (%s)", swPath, effectiveBase, lockfile.RedactErrorText(baseSWErr.Error()))
					}
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Baseline npm-shrinkwrap.json could not be inspected for diff comparison",
						Detail:        detail,
						File:          reportFile,
						CoverageCheck: "lockfiles",
					})
				case npmFileEffective:
					baseLockPath = baseSnap.swPath
				default:
					switch basePkg {
					case npmFileAmbiguous, npmFileSymlink, npmFileNonRegular, npmFileErr:
						baseIndeterminate = true
						reportFile := pkgPath
						if headLockPath != "" {
							reportFile = headLockPath
						}
						detail := fmt.Sprintf("baseline %s at %s is a symlink, non-regular, or ambiguous entry; same-version source swaps cannot be diffed safely", pkgPath, effectiveBase)
						if basePkgErr != nil {
							detail = fmt.Sprintf("could not inspect baseline %s at %s (%s)", pkgPath, effectiveBase, lockfile.RedactErrorText(basePkgErr.Error()))
						}
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Category:      "coverage",
							Title:         "Baseline package-lock.json could not be inspected for diff comparison",
							Detail:        detail,
							File:          reportFile,
							CoverageCheck: "lockfiles",
						})
					case npmFileEffective, npmFileEmpty:
						baseLockPath = baseSnap.pkgPath
					}
				}
			}

			if baseLockPath != "" && headLockPath == "" && (npmLockDeleted[baseLockPath] || !headSWIndeterminate) {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Lockfile removed or moved in diff",
					Detail:        "removing or moving a lockfile changes dependency pinning and cooldown coverage",
					File:          baseLockPath,
					CoverageCheck: "lockfiles",
				})
				continue
			}

			// Evaluate BOTH case-insensitive (Windows/macOS) and exact-case (Linux/POSIX)
			// lockfile selections when they differ (e.g. an unchanged mixed-case
			// `Npm-Shrinkwrap.json` beside a changed lowercase `package-lock.json`).
			type lockPair struct {
				basePath string
				headPath string
			}
			pairs := []lockPair{}
			seenPair := map[lockPair]bool{}
			addPair := func(bp, hp string) {
				if hp == "" {
					return
				}
				lp := lockPair{basePath: bp, headPath: hp}
				if !seenPair[lp] {
					seenPair[lp] = true
					pairs = append(pairs, lp)
				}
			}
			addPair(baseLockPath, headLockPath)

			exactHeadLock := exactCaseNPMLockSelection(headSnap)
			exactBaseLock := ""
			if effectiveBase != "" && !baseIndeterminate {
				exactBaseLock = exactCaseNPMLockSelection(baseSnap)
			}
			// Report removal separately for exact-case Linux selection (e.g. case-only rename
			// `package-lock.json` -> `Package-Lock.json` removes Linux dependency pinning).
			if exactBaseLock != "" && exactHeadLock == "" && !headSWIndeterminate && headLockPath != "" {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Lockfile removed or moved in diff",
					Detail:        fmt.Sprintf("exact-case Linux lockfile %s is no longer present at head; case-only rename removes Linux dependency pinning", exactBaseLock),
					File:          exactBaseLock,
					CoverageCheck: "lockfiles",
				})
			}
			if exactHeadLock != "" {
				addPair(exactBaseLock, exactHeadLock)
			}

			for _, lp := range pairs {
				needsDiff := npmLockModified[lp.headPath] || lp.headPath != lp.basePath || baseIndeterminate || headSWIndeterminate
				if !needsDiff {
					continue
				}
				headData, readErr := readFileAt(rx, rng.Head, lp.headPath, maxDiffLockfileBytes)
				if readErr != nil {
					if !reportedNPMLockReadErr[lp.headPath] {
						reportedNPMLockReadErr[lp.headPath] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Category:      "coverage",
							Title:         "Changed lockfile could not be read safely",
							Detail:        lockfile.RedactErrorText(readErr.Error()),
							File:          lp.headPath,
							CoverageCheck: "lockfiles",
						})
					}
					continue
				}
				res.Lockfiles = append(res.Lockfiles, lp.headPath)
				var headUni []finding.Finding
				if !scannedNPMLockUni[lp.headPath] {
					headUni = scanner.ScanHiddenUnicode(lp.headPath, headData)
				}
				headPkgs, parseErr := lockfile.Parse(lp.headPath, headData)
				if parseErr != nil {
					if !scannedNPMLockUni[lp.headPath] {
						scannedNPMLockUni[lp.headPath] = true
						if len(headUni) > 0 {
							var baseUni []finding.Finding
							if lp.basePath != "" && lp.basePath == lp.headPath && effectiveBase != "" {
								if bd, rdErr := readFileAt(rx, effectiveBase, lp.basePath, maxDiffLockfileBytes); rdErr == nil && len(bd) > 0 {
									baseUni = scanner.ScanHiddenUnicode(lp.headPath, bd)
								}
							}
							res.NewFindings = append(res.NewFindings, diffFindings(baseUni, headUni)...)
						}
					}
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Category:      "coverage",
						Title:         "Changed lockfile could not be parsed",
						Detail:        parseErr.Error(),
						File:          lp.headPath,
						CoverageCheck: "lockfiles",
					})
					continue
				}
				var basePkgs []lockfile.Package
				var baseData []byte
				if lp.basePath != "" {
					basePkgs, baseData, res.NewFindings = loadBaselineLockfile(rx, effectiveBase, lp.basePath, lp.headPath, maxDiffLockfileBytes, res.NewFindings)
				}
				if !scannedNPMLockUni[lp.headPath] {
					scannedNPMLockUni[lp.headPath] = true
					if len(headUni) > 0 {
						var baseUni []finding.Finding
						if lp.basePath != "" && lp.basePath == lp.headPath && len(baseData) > 0 {
							baseUni = scanner.ScanHiddenUnicode(lp.headPath, baseData)
						}
						res.NewFindings = append(res.NewFindings, diffFindings(baseUni, headUni)...)
					}
				}
				if len(basePkgs) > 0 && len(headPkgs) == 0 {
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Lockfile had packages at base but parsed 0 packages at head",
						Detail:        fmt.Sprintf("base %s had %d package(s); verify %s was not truncated or reformatted to evade inspection", lp.basePath, len(basePkgs), lp.headPath),
						File:          lp.headPath,
						CoverageCheck: "lockfiles",
					})
					continue
				}
				res.NewPackages = append(res.NewPackages, lockfile.DiffAddedOrUpdated(basePkgs, headPkgs)...)
			}
		}
	}

	// Compare effective inherited Cargo source replacements (`[source.<name>].replace-with`)
	// across base and head for every touched `.cargo/` directory (walking up ancestor `.cargo/`
	// directories within the repo, matching Cargo's configuration hierarchy).
	if len(touchedCargoDirs) > 0 && effectiveBase != "" {
		cargoDirs := make([]string, 0, len(touchedCargoDirs))
		for d := range touchedCargoDirs {
			cargoDirs = append(cargoDirs, d)
		}
		sort.Strings(cargoDirs)
		for _, d := range cargoDirs {
			baseEff, basePrimary, baseUncertain, baseReason := loadEffectiveCargoSourceReplacementsAt(rx, effectiveBase, d, nil)
			headEff, headPrimary, headUncertain, headReason := loadEffectiveCargoSourceReplacementsAt(rx, rng.Head, d, symlinkSet)
			reportFile := headPrimary
			if reportFile == "" {
				reportFile = basePrimary
			}
			if reportFile == "" {
				reportFile = joinDirPath(d, "config.toml")
			}
			if baseUncertain {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Baseline Cargo config hierarchy could not be inspected for source-replacement comparison",
					Detail:      baseReason,
					File:        reportFile,
					Fingerprint: "cargo-base-hier-uncertain:" + d,
				})
				continue
			}
			if headUncertain {
				if len(baseEff) > 0 {
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:      "VLT014",
						Severity:    finding.SeverityHigh,
						Category:    "coverage",
						Title:       "Head Cargo config hierarchy could not be inspected for source-replacement comparison",
						Detail:      headReason,
						File:        reportFile,
						Fingerprint: "cargo-head-hier-uncertain:" + d,
					})
				}
				continue
			}
			// Enrich direct [source.<name>].replace-with findings in this .cargo directory
			// with the effective terminal head destination URL (following transitive
			// replace-with chains across the Cargo config hierarchy). Reset to the alias
			// when the terminal destination is unresolved, cyclic, or non-URL so an
			// intermediate approved mirror can never suppress an unapproved terminal source.
			for idx := range res.NewFindings {
				f := &res.NewFindings[idx]
				if f.RuleID != "VLT004" || path.Dir(f.File) != d || !strings.HasPrefix(f.Fingerprint, "cargo:source.") {
					continue
				}
				rest := strings.TrimPrefix(f.Fingerprint, "cargo:source.")
				eq := strings.IndexByte(rest, '=')
				if eq <= 0 || !strings.HasSuffix(strings.ToLower(rest[:eq]), ".replace-with") {
					continue
				}
				srcName := rest[:eq-len(".replace-with")]
				if hr, ok := headEff[srcName]; ok {
					if hr.destRawURL != "" {
						f.Source = lockfile.SourceOriginLabel(hr.destRawURL)
						f.RawSource = hr.destRawURL
					} else {
						// No confirmed terminal URL (e.g. local directory, unresolved, or cyclic):
						// clear Source/RawSource so an alias named like an approved URL cannot
						// bypass allow_registries policy filtering.
						f.Source = ""
						f.RawSource = ""
					}
				}
			}
			res.NewFindings = append(res.NewFindings, diffEffectiveCargoSourceReplacements(reportFile, baseEff, headEff)...)
		}
	}

	// If extensionless .cargo/config was deleted or renamed away, inspect any unchanged
	// sibling .cargo/config.toml at head because Cargo now activates it.
	if len(activatedCargoTOMLs) > 0 {
		tomlPaths := make([]string, 0, len(activatedCargoTOMLs))
		for p := range activatedCargoTOMLs {
			if !modifiedFiles[p] {
				tomlPaths = append(tomlPaths, p)
			}
		}
		sort.Strings(tomlPaths)
		for _, tomlPath := range tomlPaths {
			isSym := false
			if rng.Head == "" {
				isSym = workTreeRoot.IsSymlink(tomlPath) || symlinkSet[tomlPath]
			} else {
				isSym = symlinkSet[tomlPath]
			}
			if isSym {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Title:    "Activated symlinked Cargo config could not be inspected",
					Detail:   "removing .cargo/config activated symlinked " + tomlPath + "; inspect manually",
					File:     tomlPath,
				})
				continue
			}
			headData, readErr := readFileAt(rx, rng.Head, tomlPath, maxDiffFileBytes)
			if readErr != nil {
				// Absence of sibling .cargo/config.toml is normal; only report real read/size/lookup errors.
				if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, ErrFileNotFound) {
					continue
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Title:    "Activated Cargo config could not be read safely",
					Detail:   lockfile.RedactErrorText(readErr.Error()),
					File:     tomlPath,
				})
				continue
			}
			res.NewFindings = append(res.NewFindings, scanner.ScanFile(tomlPath, headData)...)
		}
	}

	// If .pnpmfile.mjs was deleted/renamed away OR packageManager crossed the pnpm 10 <-> 11
	// boundary, inspect the newly activated unchanged pnpmfile (.pnpmfile.cjs or .pnpmfile.mjs).
	if len(activatedPNPMFiles) > 0 {
		pnpmPaths := make([]string, 0, len(activatedPNPMFiles))
		for p := range activatedPNPMFiles {
			if !modifiedFiles[p] {
				pnpmPaths = append(pnpmPaths, p)
			}
		}
		sort.Strings(pnpmPaths)
		for _, pnpmPath := range pnpmPaths {
			isSym := false
			if rng.Head == "" {
				isSym = workTreeRoot.IsSymlink(pnpmPath) || symlinkSet[pnpmPath]
			} else {
				isSym = symlinkSet[pnpmPath]
			}
			if isSym {
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    fmt.Sprintf("Activated symlinked %s could not be inspected", path.Base(pnpmPath)),
					Detail:   "precedence change activated symlinked " + pnpmPath + "; inspect manually",
					File:     pnpmPath,
				})
				continue
			}
			headData, readErr := readFileAt(rx, rng.Head, pnpmPath, maxDiffFileBytes)
			if readErr != nil {
				if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, ErrFileNotFound) {
					continue
				}
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    fmt.Sprintf("Activated %s could not be read safely", path.Base(pnpmPath)),
					Detail:   lockfile.RedactErrorText(readErr.Error()),
					File:     pnpmPath,
				})
				continue
			}
			scanned := scanner.ScanFile(pnpmPath, headData)
			if len(scanned) > 0 {
				res.NewFindings = append(res.NewFindings, scanned...)
			} else {
				// Configured custom pnpmfile path (e.g. .npmrc `pnpmfile=tools/hooks.cjs`)
				// does not match default `.pnpmfile.*` filenames, so emit VLT008 directly.
				res.NewFindings = append(res.NewFindings, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Configured pnpmfile %s activated by packageManager switch", pnpmPath),
					Detail:      "pnpm loads and executes the configured pnpmfile during install; inspect before running pnpm install",
					File:        pnpmPath,
					Fingerprint: "pnpmfile-activated:" + pnpmPath,
				})
			}
		}
	}

	if len(activatedWSState.dirs) > 0 || activatedWSState.overflow {
		res.NewFindings = append(res.NewFindings, inspectActivatedVSCodeWorkspaceFolders(rx, rng.Head, symlinkSet, submoduleSet, modifiedFiles, activatedWSState)...)
	}

	// Surface edits, deletions, renames, or symlink retargets affecting repository-local
	// script files executed by existing automatic hooks (even when the manifest itself was
	// untouched or the diff only deletes a file, e.g. changing Node extension resolution).
	if len(touchedFiles) > 0 {
		if effectiveBase != "" && baseSymlinkSet == nil {
			bs, _, _, err := listTreeSpecialEntriesAtRef(rx, effectiveBase, false)
			if err != nil {
				return res, fmt.Errorf("inspect baseline tree entries at %s: %w", effectiveBase, err)
			}
			baseSymlinkSet = bs
		}
		reportedVLT014 := map[string]bool{}
		for _, f := range res.NewFindings {
			if f.RuleID == "VLT014" && f.File != "" {
				reportedVLT014[f.File] = true
			}
		}

		manifestQueue, discoveryFindings, err := listHookManifests(rx, rng.Head, symlinkSet, treeManifests)
		if ctxErr := rx.ctx.Err(); ctxErr != nil {
			return res, ctxErr
		}
		if err != nil {
			res.NewFindings = append(res.NewFindings, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Could not enumerate existing hook manifests for script-edit analysis",
				Detail:   lockfile.RedactErrorText(err.Error()),
			})
		}
		for _, df := range discoveryFindings {
			if df.File != "" && reportedVLT014[df.File] {
				continue
			}
			reportedVLT014[df.File] = true
			res.NewFindings = append(res.NewFindings, df)
		}
		manifestQueue, cargoManifests := splitCargoManifests(manifestQueue)

		touchedByLower := buildLowerIndex(rx.ctx, touchedFiles)
		deletedByLower := buildLowerIndex(rx.ctx, deletedFiles)
		wtDeletedOnly := map[string]bool{}
		for p := range deletedFiles {
			if !modifiedFiles[p] {
				wtDeletedOnly[p] = true
			}
		}
		symlinkByLower := buildLowerIndex(rx.ctx, symlinkSet)
		var baseSymlinkByLower map[string][]string
		if baseSymlinkSet != nil {
			baseSymlinkByLower = buildLowerIndex(rx.ctx, baseSymlinkSet)
		}
		if err := rx.ctx.Err(); err != nil {
			return res, err
		}
		var trackedByLower map[string][]string
		var trackedPrefixesByLower map[string][]string
		var headFileIdx repoFileIndex
		var baseFileIdx repoFileIndex
		ensureTrackedIndex := func() {
			if headFileIdx.loaded {
				return
			}
			headFileIdx = loadRepoFileIndex(rx, rng.Head, wtDeletedOnly)
			if headFileIdx.loadErr == nil {
				trackedByLower = headFileIdx.allByLower
				trackedPrefixesByLower = headFileIdx.prefixesByLower
				if rng.Head == "" {
					symlinkByLower = headFileIdx.symlinkByLower
				}
			}
		}
		ensureBaseFileIndex := func() *repoFileIndex {
			if effectiveBase == "" {
				return nil
			}
			if !baseFileIdx.loaded {
				baseFileIdx = loadRepoFileIndex(rx, effectiveBase, nil)
			}
			return &baseFileIdx
		}

		seenHookTargets := map[string]bool{}
		dirPkgCache := map[dirPkgCacheKey]nodeDirPkgMeta{}
		scopeCache := map[pkgScopeCacheKey]nodePkgScopeMeta{}
		var pyHookResolver *pythonHookResolver

		seenDynamicYarnEnv := map[string]bool{}
		for _, m := range manifestQueue {
			if strings.EqualFold(path.Base(m.path), ".env.yarn") {
				seenDynamicYarnEnv[m.path] = true
			}
		}
		const maxDynamicYarnEnvFiles = 64
		dynamicYarnEnvCount := 0
		dynamicYarnEnvOverflow := false
		var baseDynamicYarnEnvLoaded bool
		var baseDynamicYarnEnv map[string]bool
		ensureBaseDynamicYarnEnv := func() map[string]bool {
			if baseDynamicYarnEnvLoaded {
				return baseDynamicYarnEnv
			}
			baseDynamicYarnEnvLoaded = true
			baseDynamicYarnEnv = map[string]bool{}
			if effectiveBase == "" {
				return baseDynamicYarnEnv
			}
			bIdx := ensureBaseFileIndex()
			if bIdx == nil || bIdx.loadErr != nil {
				return baseDynamicYarnEnv
			}
			baseQueue := make([]manifestQueueItem, 0, 8)
			seenBaseEnv := map[string]bool{}
			for p := range bIdx.fileSet {
				lb := strings.ToLower(path.Base(p))
				if lb == ".yarnrc.yml" || lb == ".env.yarn" {
					baseQueue = append(baseQueue, manifestQueueItem{path: p})
					if lb == ".env.yarn" {
						seenBaseEnv[p] = true
					}
				}
			}
			sort.Slice(baseQueue, func(i, j int) bool { return baseQueue[i].path < baseQueue[j].path })
			baseDynCount := 0
			for bqi := 0; bqi < len(baseQueue); bqi++ {
				bp := baseQueue[bqi].path
				bIsDyn := baseQueue[bqi].isYarnDotEnv
				bData, bErr := readFileAt(rx, effectiveBase, bp, maxDiffFileBytes)
				if bErr != nil || len(bData) == 0 {
					continue
				}
				var bRefs []scanner.HookRef
				if bIsDyn {
					bRefs, _ = scanner.ExtractYarnDotEnvHookRefs(bp, bData)
				} else {
					bRefs, _ = scanner.ExtractHookRefsWithOptions(bp, bData, scanner.HookExtractOptions{DeferDelegatedBunCheck: true})
				}
				for _, r := range bRefs {
					if r.Trigger != "Yarn injectEnvironmentFiles" &&
						r.Trigger != "Yarn env injectEnvironmentFiles" &&
						!(r.Trigger == "Yarn environment file" && !strings.EqualFold(path.Base(r.TargetPath), ".env.yarn")) {
						continue
					}
					if scanner.HasAmbiguousYarnEnvPath(r.TargetPath) {
						continue
					}
					ci := r.CaseInsensitive || !strings.Contains(r.TargetPath, `\`)
					resolved, _, unsafe := resolveHookTargetInRepo(rx, effectiveBase, bIdx.symlinkSet, bIdx.symlinkByLower, bIdx.prefixesByLower, r.TargetPath, ci)
					if unsafe != "" || resolved == "" {
						continue
					}
					var baseMatches []string
					if ci {
						baseMatches = append(baseMatches, bIdx.filesByLower[strings.ToLower(resolved)]...)
						sort.Strings(baseMatches)
					} else if bIdx.fileSet[resolved] {
						baseMatches = []string{resolved}
					}
					for _, actualBase := range baseMatches {
						if seenBaseEnv[actualBase] {
							continue
						}
						if baseDynCount >= maxDynamicYarnEnvFiles {
							break
						}
						seenBaseEnv[actualBase] = true
						baseDynamicYarnEnv[actualBase] = true
						baseDynCount++
						baseQueue = append(baseQueue, manifestQueueItem{path: actualBase, isYarnDotEnv: true})
					}
				}
			}
			return baseDynamicYarnEnv
		}

		var batch manifestBatch
		for qi := 0; qi < len(manifestQueue); qi++ {
			if err := rx.ctx.Err(); err != nil {
				return res, err
			}
			manifestPath := manifestQueue[qi].path
			isDynamicYarnEnv := manifestQueue[qi].isYarnDotEnv
			// Skip shadowed .cargo/config.toml ONLY when sibling .cargo/config actually exists
			// at head (checking the retained working-tree handle for unstaged deletions).
			if !isDynamicYarnEnv && isCargoConfigTOMLPath(manifestPath) {
				sibCargo := siblingPath(manifestPath, "config")
				if sibExists, sibSym, sibErr := pathExistsAtHead(rx, rng.Head, sibCargo, symlinkSet); sibErr == nil && sibExists && !sibSym {
					continue
				}
			}
			data, readErr := batch.read(rx, rng.Head, manifestQueue[qi:])
			if readErr != nil {
				if rng.Head == "" && errors.Is(readErr, os.ErrNotExist) {
					continue
				}
				if !reportedVLT014[manifestPath] {
					reportedVLT014[manifestPath] = true
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Category: "coverage",
						Title:    "Existing hook manifest could not be inspected for script edits",
						Detail:   lockfile.RedactErrorText(readErr.Error()),
						File:     manifestPath,
					})
				}
				continue
			}
			extractOpts := scanner.HookExtractOptions{DeferDelegatedBunCheck: true}
			var composeFiles []string
			var composeService string
			var isCompose bool
			if !isDynamicYarnEnv {
				if cf, cs, ic, composeCfgErr := scanner.ExtractDevcontainerComposeConfig(manifestPath, data); ic {
					composeFiles, composeService, isCompose = cf, cs, ic
					if composeCfgErr != nil {
						extractOpts.ComposeMountErr = composeCfgErr
					} else {
						mounts, mErr := loadComposeServiceMountsAtHead(rx, rng.Head, symlinkSet, composeFiles, composeService)
						extractOpts.ComposeMounts = mounts
						extractOpts.ComposeMountErr = mErr
						extractOpts.HasComposeMounts = mErr == nil
					}
				}
			}
			var refs []scanner.HookRef
			var parseErr error
			if isDynamicYarnEnv {
				// Scan newly activated or modified custom Yarn injected env files (e.g. PR 1 adds
				// `.env.local` with NODE_OPTIONS, PR 2 adds `injectEnvironmentFiles: [.env.local]`).
				baseActive := ensureBaseDynamicYarnEnv()
				wasActiveAtBase := baseActive[manifestPath]
				if !wasActiveAtBase || modifiedFiles[manifestPath] {
					headEnvFindings := scanner.ScanYarnEnvFile(manifestPath, data)
					var newEnvFindings []finding.Finding
					if wasActiveAtBase && effectiveBase != "" {
						if baseEnvData, bErr := readFileAt(rx, effectiveBase, manifestPath, maxDiffFileBytes); bErr == nil {
							baseEnvFindings := scanner.ScanYarnEnvFile(manifestPath, baseEnvData)
							newEnvFindings = diffFindings(baseEnvFindings, headEnvFindings)
						} else {
							newEnvFindings = headEnvFindings
						}
					} else {
						newEnvFindings = headEnvFindings
					}
					for _, ef := range newEnvFindings {
						if ef.RuleID == "VLT014" && reportedVLT014[manifestPath] {
							continue
						}
						if ef.RuleID == "VLT014" {
							reportedVLT014[manifestPath] = true
						}
						res.NewFindings = append(res.NewFindings, ef)
					}
				}
				refs, parseErr = scanner.ExtractYarnDotEnvHookRefs(manifestPath, data)
			} else {
				refs, parseErr = scanner.ExtractHookRefsWithOptions(manifestPath, data, extractOpts)
			}
			if parseErr != nil {
				suppressPreexistingPyProject := false
				if !isDynamicYarnEnv && !modifiedFiles[manifestPath] && effectiveBase != "" &&
					strings.EqualFold(path.Base(manifestPath), "pyproject.toml") {
					if baseManifestData, bErr := readFileAt(rx, effectiveBase, manifestPath, maxDiffFileBytes); bErr == nil && bytes.Equal(baseManifestData, data) {
						manifestDir := path.Dir(manifestPath)
						if !hasPythonExecCandidateUnderDir(manifestDir, touchedFiles, deletedFiles, symlinkSet) {
							suppressPreexistingPyProject = true
						}
					}
				}
				if !suppressPreexistingPyProject && !reportedVLT014[manifestPath] {
					reportedVLT014[manifestPath] = true
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Category: "coverage",
						Title:    "Existing hook manifest could not be fully analyzed for script edits",
						Detail:   lockfile.RedactErrorText(parseErr.Error()),
						File:     manifestPath,
					})
				}
				if len(refs) == 0 {
					continue
				}
			}
			// Recursively enqueue custom Yarn injected env files (e.g. `.env.custom` configured
			// by `injectEnvironmentFiles` or `YARN_INJECT_ENVIRONMENT_FILES`) so preloads and
			// scripts referenced inside unchanged custom env files are also watched. Resolve
			// case-insensitively across NTFS/APFS/ext4 and fail closed on case collisions.
			var extraConstraintsRefs []scanner.HookRef
			seenConstraintsTarget := map[string]bool{}
			for _, ref := range refs {
				if ref.Trigger == "Yarn constraints config" || ref.Trigger == "Yarn env constraints config" {
					seenConstraintsTarget[strings.ToLower(ref.TargetPath)] = true
				}
			}
			constraintsExpanded := false
			for _, ref := range refs {
				if !constraintsExpanded && (ref.Trigger == "Yarn constraints config" || ref.Trigger == "Yarn env constraints config") {
					constraintsExpanded = true
					// Nested Yarn Berry projects (e.g. `apps/x/yarn.config.cjs`) inherit
					// `enableConstraintsChecks: true` from ancestor `.yarnrc.yml` files.
					manifestDir := path.Dir(manifestPath)
					if manifestDir == "." {
						manifestDir = ""
					}
					manifestDirLow := strings.ToLower(manifestDir)
					var touchedConstraints []string
					for tp := range touchedFiles {
						if !strings.EqualFold(path.Base(tp), "yarn.config.cjs") {
							continue
						}
						if manifestDirLow != "" && !strings.HasPrefix(strings.ToLower(tp), manifestDirLow+"/") {
							continue
						}
						if seenConstraintsTarget[strings.ToLower(tp)] {
							continue
						}
						touchedConstraints = append(touchedConstraints, tp)
					}
					sort.Strings(touchedConstraints)
					for _, tp := range touchedConstraints {
						seenConstraintsTarget[strings.ToLower(tp)] = true
						extraConstraintsRefs = append(extraConstraintsRefs, scanner.HookRef{
							RuleID:          "VLT008",
							Trigger:         ref.Trigger,
							HookName:        ref.HookName,
							TargetPath:      tp,
							NodeModule:      true,
							CaseInsensitive: true,
						})
					}
				}
				if ref.Trigger != "Yarn injectEnvironmentFiles" &&
					ref.Trigger != "Yarn env injectEnvironmentFiles" &&
					!(ref.Trigger == "Yarn environment file" && !strings.EqualFold(path.Base(ref.TargetPath), ".env.yarn")) {
					continue
				}
				if scanner.HasAmbiguousYarnEnvPath(ref.TargetPath) {
					covKey := "yarn-env-win-alias:" + manifestPath + "|" + strings.ToLower(ref.TargetPath)
					if !reportedVLT014[covKey] {
						reportedVLT014[covKey] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:      "VLT014",
							Severity:    finding.SeverityHigh,
							Category:    "coverage",
							Title:       "Yarn injected environment file uses ambiguous path alias",
							Detail:      fmt.Sprintf("referenced by %s: target uses a Windows path alias or non-ASCII filename", manifestPath),
							File:        manifestPath,
							Fingerprint: covKey,
						})
					}
					continue
				}
				ensureTrackedIndex()
				if err := rx.ctx.Err(); err != nil {
					return res, err
				}
				if headFileIdx.loadErr != nil {
					covKey := "yarn-env-index:" + manifestPath
					if !reportedVLT014[covKey] {
						reportedVLT014[covKey] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:      "VLT014",
							Severity:    finding.SeverityHigh,
							Category:    "coverage",
							Title:       "Yarn injected environment files could not be indexed safely",
							Detail:      lockfile.RedactErrorText(headFileIdx.loadErr.Error()),
							File:        manifestPath,
							Fingerprint: covKey,
						})
					}
					continue
				}
				ci := ref.CaseInsensitive || !strings.Contains(ref.TargetPath, `\`)
				resolvedEnv, _, unsafeReason := resolveHookTargetInRepo(rx, rng.Head, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ci)
				if unsafeReason != "" {
					covKey := "yarn-env-resolve:" + manifestPath + "|" + ref.TargetPath
					if !reportedVLT014[covKey] {
						reportedVLT014[covKey] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:      "VLT014",
							Severity:    finding.SeverityHigh,
							Category:    "coverage",
							Title:       "Yarn injected environment file could not be resolved safely",
							Detail:      fmt.Sprintf("referenced by %s: %s", manifestPath, lockfile.RedactErrorText(unsafeReason)),
							File:        manifestPath,
							Fingerprint: covKey,
						})
					}
					continue
				}
				if resolvedEnv == "" {
					continue
				}
				lowEnv := strings.ToLower(resolvedEnv)
				if syms := headFileIdx.symlinkByLower[lowEnv]; len(syms) > 0 {
					sortedSyms := append([]string(nil), syms...)
					sort.Strings(sortedSyms)
					if !reportedVLT014[sortedSyms[0]] {
						reportedVLT014[sortedSyms[0]] = true
						res.NewFindings = append(res.NewFindings, finding.Finding{
							RuleID:   "VLT014",
							Severity: finding.SeverityHigh,
							Category: "coverage",
							Title:    "Symlinked Yarn injected environment file could not be inspected",
							Detail:   "vetlo does not follow symlinks; inspect injected environment file manually",
							File:     sortedSyms[0],
						})
					}
				}
				var actualPaths []string
				if ci {
					actualPaths = append(actualPaths, headFileIdx.filesByLower[lowEnv]...)
					sort.Strings(actualPaths)
					if len(actualPaths) > 1 {
						colKey := "yarn-env-case-collision:" + manifestPath + "|" + lowEnv
						if !reportedVLT014[colKey] {
							reportedVLT014[colKey] = true
							res.NewFindings = append(res.NewFindings, finding.Finding{
								RuleID:      "VLT014",
								Severity:    finding.SeverityHigh,
								Category:    "coverage",
								Title:       "Case-colliding Yarn injected environment files detected",
								Detail:      fmt.Sprintf("referenced by %s: multiple tracked paths match %q case-insensitively (%s)", manifestPath, resolvedEnv, strings.Join(actualPaths, ", ")),
								File:        manifestPath,
								Fingerprint: colKey,
							})
						}
					}
				} else if headFileIdx.fileSet[resolvedEnv] {
					actualPaths = []string{resolvedEnv}
				}
				if len(actualPaths) == 0 && rng.Head == "" {
					actualPaths = []string{resolvedEnv}
				}
				for _, actualPath := range actualPaths {
					if seenDynamicYarnEnv[actualPath] {
						continue
					}
					ex, isSym, exErr := pathExistsAtHead(rx, rng.Head, actualPath, symlinkSet)
					if exErr != nil {
						if !reportedVLT014[actualPath] {
							reportedVLT014[actualPath] = true
							res.NewFindings = append(res.NewFindings, finding.Finding{
								RuleID:   "VLT014",
								Severity: finding.SeverityHigh,
								Category: "coverage",
								Title:    "Yarn injected environment file could not be inspected",
								Detail:   lockfile.RedactErrorText(exErr.Error()),
								File:     actualPath,
							})
						}
						continue
					}
					if isSym {
						if !reportedVLT014[actualPath] {
							reportedVLT014[actualPath] = true
							res.NewFindings = append(res.NewFindings, finding.Finding{
								RuleID:   "VLT014",
								Severity: finding.SeverityHigh,
								Category: "coverage",
								Title:    "Symlinked Yarn injected environment file could not be inspected",
								Detail:   "vetlo does not follow symlinks; inspect injected environment file manually",
								File:     actualPath,
							})
						}
						continue
					}
					if !ex {
						continue
					}
					if dynamicYarnEnvCount >= maxDynamicYarnEnvFiles {
						if !dynamicYarnEnvOverflow {
							dynamicYarnEnvOverflow = true
							res.NewFindings = append(res.NewFindings, finding.Finding{
								RuleID:      "VLT014",
								Severity:    finding.SeverityHigh,
								Category:    "coverage",
								Title:       "Yarn injected environment file expansion exceeded safety limit",
								Detail:      fmt.Sprintf("more than %d custom Yarn injected env files referenced; inspect remaining env files manually", maxDynamicYarnEnvFiles),
								File:        manifestPath,
								Fingerprint: "yarn-env-expansion-limit:" + manifestPath,
							})
						}
						continue
					}
					seenDynamicYarnEnv[actualPath] = true
					dynamicYarnEnvCount++
					manifestQueue = append(manifestQueue, manifestQueueItem{path: actualPath, isYarnDotEnv: true})
				}
			}
			if len(extraConstraintsRefs) > 0 {
				refs = append(refs, extraConstraintsRefs...)
			}
			// pnpm 11 stopped reading `pnpmfile=` from .npmrc: when a sibling package.json
			// positively pins pnpm >= 11, drop inactive .npmrc pnpmfile hook refs so editing
			// an obsolete custom file does not produce a false VLT008.
			if strings.EqualFold(path.Base(manifestPath), ".npmrc") && len(refs) > 0 {
				pkgSibling := siblingPath(manifestPath, "package.json")
				if ex, isSym, exErr := pathExistsAtHead(rx, rng.Head, pkgSibling, symlinkSet); exErr == nil && ex && !isSym {
					if pkgData, rdErr := readFileAt(rx, rng.Head, pkgSibling, maxDiffFileBytes); rdErr == nil && len(pkgData) > 0 {
						if headMaj, headHas := extractPNPMMajorVersion(pkgData); headHas && headMaj >= 11 {
							filtered := refs[:0]
							for _, r := range refs {
								if strings.EqualFold(r.HookName, "pnpmfile") {
									continue
								}
								filtered = append(filtered, r)
							}
							refs = filtered
						}
					}
				}
			}
			// Expand package.json scripts delegated by existing VS Code tasks or devcontainer
			// lifecycle hooks so edits to either the named script body or its local targets surface.
			var headDelegated map[string]delegatedScriptIdentity
			if isCompose && effectiveBase != "" && extractOpts.HasComposeMounts {
				headDelegated = map[string]delegatedScriptIdentity{}
			}
			refs = expandDelegatedPackageScriptRefs(rx, effectiveBase, rng.Head, symlinkSet, baseSymlinkSet, ensureTrackedIndex, &headFileIdx, ensureBaseFileIndex, refs, touchedFiles, touchedByLower, &res.NewFindings, seenHookTargets, headDelegated)
			// Resolve Node module hooks against base and head snapshots so only active entry
			// points (and execution-relevant manifest/scope selector changes) are watched.
			refs = resolveNodeModuleRefs(rx, ensureTrackedIndex, &headFileIdx, ensureBaseFileIndex, refs, dirPkgCache, scopeCache, &res.NewFindings, seenHookTargets)
			if err := rx.ctx.Err(); err != nil {
				return res, err
			}
			// Resolve Python module, archive-root, and search-path hooks against base and head
			// snapshots using one shared diff-wide index and cumulative safety budget.
			for _, r := range refs {
				if r.PythonModule || r.PythonPackageOnly || r.PythonSearchDir || r.PythonArchiveRoot || isPyProjectScriptRef(r) {
					if pyHookResolver == nil {
						pyHookResolver = newPythonHookResolver(touchedFiles, deletedFiles, symlinkSet, baseSymlinkSet)
					}
					refs = pyHookResolver.resolve(rx, rng.Head, effectiveBase, symlinkSet, symlinkByLower, trackedPrefixesByLower, baseSymlinkSet, baseSymlinkByLower, refs, &res.NewFindings, seenHookTargets)
					break
				}
			}
			// When a PR modifies a referenced Docker Compose file without modifying devcontainer.json
			// or any script, re-binding a volume mount can silently redirect an unchanged lifecycle
			// hook to a different repository file, Node main entry point, or package script body.
			if isCompose && effectiveBase != "" && extractOpts.HasComposeMounts {
				composeTouched := false
				for _, cf := range composeFiles {
					if touchedFiles[cf] {
						composeTouched = true
						break
					}
				}
				if composeTouched {
					diffComposeMountHookRedirects(
						rx, effectiveBase, baseSymlinkSet, manifestPath, composeFiles,
						headDelegated, refs, ensureBaseFileIndex, &res.NewFindings, seenHookTargets,
					)
				}
			}
			// Expand Gemini CLI home overrides (e.g. GEMINI_CLI_HOME=. in .gemini/.env) so
			// adding or editing user-scope extensions/settings under <home>/.gemini/ surfaces.
			refs = expandGeminiHomeExtensionRefs(refs, touchedFiles)
			for _, ref := range refs {
				if err := rx.ctx.Err(); err != nil {
					return res, err
				}
				type hookMatch struct {
					path       string
					viaSymlink bool
				}
				var matches []hookMatch
				addMatch := func(p string, viaSym bool) {
					if p == "" {
						return
					}
					for _, ex := range matches {
						if ex.path == p {
							return
						}
					}
					matches = append(matches, hookMatch{path: p, viaSymlink: viaSym})
				}
				reportCaseAmbiguity := func(target string) {
					if !ref.CaseInsensitive || target == "" {
						return
					}
					ensureTrackedIndex()
					cands := trackedByLower[strings.ToLower(target)]
					if len(cands) <= 1 {
						return
					}
					covKey := "hook-target-case-ambig:" + ref.Manifest + "|" + strings.ToLower(target)
					if seenHookTargets[covKey] {
						return
					}
					seenHookTargets[covKey] = true
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:      "VLT014",
						Severity:    finding.SeverityHigh,
						Category:    "coverage",
						Title:       fmt.Sprintf("Windows hook target %s matches multiple case-colliding repository paths", target),
						Detail:      fmt.Sprintf("referenced by %s (%s); matching tracked paths: %s", ref.Manifest, ref.HookName, strings.Join(cands, ", ")),
						File:        target,
						Fingerprint: covKey,
					})
				}

				if ref.CaseInsensitive {
					ensureTrackedIndex()
					reportCaseAmbiguity(ref.TargetPath)
				}

				if touchedFiles[ref.TargetPath] {
					addMatch(ref.TargetPath, false)
				}
				if ref.CaseInsensitive {
					for _, tp := range touchedByLower[strings.ToLower(ref.TargetPath)] {
						addMatch(tp, false)
					}
				}
				if len(matches) == 0 || ref.CaseInsensitive {
					var resolved string
					var traversedLinks []string
					var unsafeReason string
					if ref.DevcontainerContainerPath != "" && ref.DevcontainerWorkspaceTarget != "" {
						ensureTrackedIndex()
						cpToWalk := ref.DevcontainerContainerPath
						var baseLinks []string
						if ref.DevcontainerBaseDir != "" && ref.NodeSpec != "" {
							_, resolvedBaseCP, bl, bu := resolveContainerPathInRepo(
								rx, &headFileIdx, ref.DevcontainerBaseDir, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, ref.CaseInsensitive,
							)
							if bu != "" {
								unsafeReason = bu
							} else {
								baseLinks = bl
								if resolvedBaseCP != "" {
									cpToWalk = strings.TrimRight(resolvedBaseCP, "/") + "/" + strings.TrimPrefix(ref.NodeSpec, "./")
								}
							}
						}
						if unsafeReason == "" {
							var rLinks []string
							resolved, _, rLinks, unsafeReason = resolveContainerPathInRepo(
								rx, &headFileIdx, cpToWalk, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, ref.CaseInsensitive,
							)
							traversedLinks = append(baseLinks, rLinks...)
						}
					} else {
						resolved, traversedLinks, unsafeReason = resolveHookTargetInRepo(rx, rng.Head, symlinkSet, symlinkByLower, trackedPrefixesByLower, ref.TargetPath, ref.CaseInsensitive)
					}
					if unsafeReason != "" {
						covKey := "hook-target-symlink:" + ref.Manifest + "|" + ref.TargetPath
						if !seenHookTargets[covKey] {
							seenHookTargets[covKey] = true
							res.NewFindings = append(res.NewFindings, finding.Finding{
								RuleID:      "VLT014",
								Severity:    finding.SeverityHigh,
								Category:    "coverage",
								Title:       fmt.Sprintf("Hook target %s traverses a symlink that could not be verified safely", ref.TargetPath),
								Detail:      fmt.Sprintf("referenced by %s (%s): %s", ref.Manifest, ref.HookName, unsafeReason),
								File:        ref.TargetPath,
								Fingerprint: covKey,
							})
						}
						if len(matches) == 0 {
							continue
						}
					}
					if resolved != "" {
						if ref.CaseInsensitive {
							reportCaseAmbiguity(resolved)
						}
						if touchedFiles[resolved] {
							addMatch(resolved, resolved != ref.TargetPath)
						}
						if ref.CaseInsensitive {
							for _, tp := range touchedByLower[strings.ToLower(resolved)] {
								addMatch(tp, !strings.EqualFold(tp, ref.TargetPath))
							}
						}
					}
					if len(matches) == 0 {
						for _, link := range traversedLinks {
							if touchedFiles[link] {
								addMatch(link, true)
							}
							if ref.CaseInsensitive {
								for _, tp := range touchedByLower[strings.ToLower(link)] {
									addMatch(tp, true)
								}
							}
						}
					}
					// If deletions occurred and head resolution missed them (e.g. deleted symlink or
					// referent), also check base-ref symlink resolution.
					if len(matches) == 0 && baseSymlinkSet != nil {
						var baseResolved string
						var baseLinks []string
						if ref.DevcontainerContainerPath != "" && ref.DevcontainerWorkspaceTarget != "" {
							bIdx := ensureBaseFileIndex()
							if bIdx != nil && bIdx.loadErr == nil {
								cpToWalk := ref.DevcontainerContainerPath
								var bBaseLinks []string
								bUnsafe := ""
								if ref.DevcontainerBaseDir != "" && ref.NodeSpec != "" {
									_, resolvedBaseCP, bl, bu := resolveContainerPathInRepo(
										rx, bIdx, ref.DevcontainerBaseDir, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, ref.CaseInsensitive,
									)
									bUnsafe = bu
									bBaseLinks = bl
									if bu == "" && resolvedBaseCP != "" {
										cpToWalk = strings.TrimRight(resolvedBaseCP, "/") + "/" + strings.TrimPrefix(ref.NodeSpec, "./")
									}
								}
								if bUnsafe == "" {
									var rLinks []string
									baseResolved, _, rLinks, _ = resolveContainerPathInRepo(
										rx, bIdx, cpToWalk, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, ref.CaseInsensitive,
									)
									baseLinks = append(bBaseLinks, rLinks...)
								}
							}
						} else {
							baseResolved, baseLinks, _ = resolveHookTargetInRepo(rx, effectiveBase, baseSymlinkSet, baseSymlinkByLower, nil, ref.TargetPath, ref.CaseInsensitive)
						}
						if baseResolved != "" {
							if deletedFiles[baseResolved] {
								addMatch(baseResolved, baseResolved != ref.TargetPath)
							}
							if ref.CaseInsensitive {
								for _, dp := range deletedByLower[strings.ToLower(baseResolved)] {
									addMatch(dp, !strings.EqualFold(dp, ref.TargetPath))
								}
							}
						}
						if len(matches) == 0 {
							for _, link := range baseLinks {
								if deletedFiles[link] {
									addMatch(link, true)
								}
								if ref.CaseInsensitive {
									for _, dp := range deletedByLower[strings.ToLower(link)] {
										addMatch(dp, true)
									}
								}
							}
						}
					}
				}
				for _, m := range matches {
					matchedTarget := m.path
					viaSymlink := m.viaSymlink
					fp := "hook-target:" + ref.Manifest + "|" + ref.HookName + "|" + matchedTarget
					if seenHookTargets[fp] {
						continue
					}
					seenHookTargets[fp] = true
					isDeletedOnly := deletedFiles[matchedTarget] && !modifiedFiles[matchedTarget]
					title := fmt.Sprintf("Modified script %s runs via existing %s hook", matchedTarget, ref.Trigger)
					action := fmt.Sprintf("this diff modified %s", matchedTarget)
					if isDeletedOnly {
						title = fmt.Sprintf("Deleted/moved script %s referenced by existing %s hook", matchedTarget, ref.Trigger)
						action = fmt.Sprintf("this diff deleted or moved %s (may change which file executes)", matchedTarget)
					}
					detail := fmt.Sprintf("trigger: %s via %s (%s); %s", ref.Trigger, ref.Manifest, ref.HookName, action)
					if viaSymlink {
						detail = fmt.Sprintf("trigger: %s via %s (%s -> symlink %s); %s", ref.Trigger, ref.Manifest, ref.HookName, ref.TargetPath, action)
					}
					res.NewFindings = append(res.NewFindings, finding.Finding{
						RuleID:      ref.RuleID,
						Severity:    finding.SeverityHigh,
						Title:       title,
						Detail:      detail,
						File:        matchedTarget,
						Fingerprint: fp,
					})
				}
			}
		}

		cargoBuild := cargoBuildDiff{
			rx: rx, base: effectiveBase, head: rng.Head,
			touched: touchedFiles, modified: modifiedFiles,
			symlinks: symlinkSet, baseSymlinks: baseSymlinkSet, submodules: submoduleSet,
			loadIndex: func() *repoFileIndex { ensureTrackedIndex(); return &headFileIdx },
			reported:  res.NewFindings,
		}
		res.NewFindings = append(res.NewFindings, cargoBuild.run(cargoManifests)...)
	}

	if len(res.UnsupportedLockfiles) > 1 {
		sort.Strings(res.UnsupportedLockfiles)
		dedup := res.UnsupportedLockfiles[:0]
		for _, p := range res.UnsupportedLockfiles {
			if len(dedup) == 0 || dedup[len(dedup)-1] != p {
				dedup = append(dedup, p)
			}
		}
		res.UnsupportedLockfiles = dedup
	} else {
		sort.Strings(res.UnsupportedLockfiles)
	}
	res.NewPackages = lockfile.DeduplicateByFile(res.NewPackages)
	for i := range res.NewFindings {
		if res.NewFindings[i].RuleID == "VLT014" && res.NewFindings[i].CoverageCheck == "" {
			res.NewFindings[i].CoverageCheck = "static"
		}
	}
	// Some hook resolvers report lookup errors as coverage findings. An
	// interrupted analysis must still return the caller's cancellation.
	return res, rx.ctx.Err()
}

// listHookManifests returns all non-symlink hook manifest and Cargo.toml files present at headRef
// (or tracked + untracked non-ignored files in the working tree when headRef == ""),
// reporting symlinked manifests AND symlinked hook configuration directories
// (scanner.HookConfigDirNames()) as coverage findings.
func listHookManifests(rx repoExec, headRef string, symlinkSet map[string]bool, manifests []manifestQueueItem) ([]manifestQueueItem, []finding.Finding, error) {
	workTreeRoot := rx.repoDir
	var covFindings []finding.Finding
	seenCov := map[string]bool{}
	addCov := func(p, title string) {
		if seenCov[p] {
			return
		}
		seenCov[p] = true
		covFindings = append(covFindings, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    title,
			Detail:   "vetlo does not follow symlinks; inspect symlink target manually",
			File:     p,
		})
	}

	if headRef != "" {
		// Check symlinked hook directories and manifests FIRST (before filename filtering).
		symPaths := make([]string, 0, len(symlinkSet))
		for p := range symlinkSet {
			symPaths = append(symPaths, p)
		}
		sort.Strings(symPaths)
		for _, p := range symPaths {
			if scanner.IsHookConfigDir(p) {
				addCov(p, "Existing symlinked hook configuration directory could not be inspected for script edits")
			} else if scanner.IsHookManifest(p) {
				addCov(p, "Existing symlinked hook manifest could not be inspected for script edits")
			} else if scanner.IsOpenCodeAutoLoadPath(p) {
				addCov(p, "Existing symlinked OpenCode auto-loaded file could not be inspected")
			}
		}

		sort.Slice(manifests, func(i, j int) bool { return manifests[i].path < manifests[j].path })
		return manifests, covFindings, nil
	}

	// Check top-level hook configuration directories directly via retained handle in case
	// a symlinked config directory is untracked or gitignored (nested directories are
	// covered through Git tracked and non-ignored untracked enumeration below).
	for _, dirName := range scanner.HookConfigDirNames() {
		if parent := path.Dir(dirName); parent != "." && seenCov[parent] {
			continue
		}
		if workTreeRoot.IsSymlink(dirName) || symlinkSet[dirName] {
			addCov(dirName, "Existing symlinked hook configuration directory could not be inspected for script edits")
		}
	}

	tracked, err := rx.runGit("ls-files", "-z")
	if err != nil {
		return nil, nil, fmt.Errorf("list tracked files: %w", err)
	}
	untracked, err := rx.runGit("ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, nil, fmt.Errorf("list untracked files: %w", err)
	}
	seen := map[string]bool{}
	for _, buf := range [][]byte{tracked, untracked} {
		for _, raw := range bytes.Split(buf, []byte{0}) {
			if err := rx.ctx.Err(); err != nil {
				return nil, nil, err
			}
			if len(raw) == 0 {
				continue
			}
			p := filepath.ToSlash(string(raw))
			if seen[p] {
				continue
			}
			seen[p] = true
			if scanner.IsHookConfigDir(p) && (workTreeRoot.IsSymlink(p) || symlinkSet[p]) {
				addCov(p, "Existing symlinked hook configuration directory could not be inspected for script edits")
				continue
			}
			if scanner.IsOpenCodeAutoLoadPath(p) && (workTreeRoot.IsSymlink(p) || symlinkSet[p]) {
				addCov(p, "Existing symlinked OpenCode auto-loaded file could not be inspected")
				continue
			}
			isCargo := scanner.IsCargoManifest(p)
			if !isCargo && !scanner.IsHookManifest(p) {
				continue
			}
			if workTreeRoot.IsSymlink(p) || symlinkSet[p] {
				if !isCargo { // cargoBuildDiff follows these
					addCov(p, "Existing symlinked hook manifest could not be inspected for script edits")
				}
				continue
			}
			manifests = append(manifests, manifestQueueItem{path: p})
		}
	}
	sort.Slice(manifests, func(i, j int) bool { return manifests[i].path < manifests[j].path })
	return manifests, covFindings, nil
}

// resolveHookTargetInRepo resolves in-repository symlink metadata along targetPath
// in POSIX component order (never collapsing ".." before intervening symlinks and never
// trimming valid filename whitespace) without opening targets on disk. When caseInsensitive
// is true (Windows hook variants), every path component checks case-folded symlink and
// directory-prefix candidates BEFORE choosing a symlink so an exact-case spelling never
// bypasses case-collision ambiguity detection.
func resolveHookTargetInRepo(rx repoExec, headRef string, symlinkSet map[string]bool, symlinkByLower, trackedPrefixesByLower map[string][]string, targetPath string, caseInsensitive bool) (string, []string, string) {
	workTreeRoot := rx.repoDir
	const (
		maxSymlinkHops        = 8
		maxHookPathBytes      = 4096
		maxHookPathComponents = 64
	)
	raw := strings.TrimPrefix(targetPath, "./")
	if raw == "" || strings.HasPrefix(raw, "/") {
		return "", nil, ""
	}
	if strings.Contains(raw, `\`) && (caseInsensitive || (headRef == "" && os.PathSeparator == '\\')) {
		return "", nil, ""
	}
	if len(raw) > maxHookPathBytes {
		return "", nil, "hook target path exceeds maximum safe length"
	}
	remaining := strings.Split(raw, "/")
	if len(remaining) > maxHookPathComponents {
		return "", nil, "hook target path exceeds maximum component count"
	}
	var resolvedParts []string
	var traversed []string
	hops := 0
	steps := 0

	for len(remaining) > 0 {
		steps++
		if steps > maxHookPathComponents*2 || len(resolvedParts)+len(remaining) > maxHookPathComponents*2 {
			return "", traversed, "hook target path resolution exceeded component limit"
		}
		comp := remaining[0]
		remaining = remaining[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			if len(resolvedParts) == 0 {
				if len(traversed) > 0 {
					return "", traversed, "symlink escapes repository boundary"
				}
				return "", nil, ""
			}
			resolvedParts = resolvedParts[:len(resolvedParts)-1]
			continue
		}
		resolvedParts = append(resolvedParts, comp)
		prefix := strings.Join(resolvedParts, "/")
		if len(prefix) > maxHookPathBytes {
			return "", traversed, "expanded hook target path exceeds maximum safe length"
		}
		linkPath := ""
		if caseInsensitive && symlinkByLower != nil {
			lowerPrefix := strings.ToLower(prefix)
			cands := symlinkByLower[lowerPrefix]
			if len(cands) > 1 {
				return "", append(traversed, cands...), fmt.Sprintf("ambiguous case-colliding symlink paths for %s (%s)", prefix, joinSome(cands))
			}
			if len(cands) == 1 {
				if trackedPrefixesByLower != nil && len(trackedPrefixesByLower[lowerPrefix]) > 1 {
					colliding := trackedPrefixesByLower[lowerPrefix]
					traversed = append(traversed, colliding...)
					if !slices.Contains(colliding, cands[0]) {
						traversed = append(traversed, cands[0])
					}
					return "", traversed, fmt.Sprintf("ambiguous case-colliding symlink and directory paths for %s (%s)", prefix, joinSome(colliding))
				}
				linkPath = cands[0]
			}
		}
		if linkPath == "" {
			if headRef != "" {
				if symlinkSet[prefix] {
					linkPath = prefix
				}
			} else if workTreeRoot != nil {
				if rx.isSymlink(prefix) {
					linkPath = prefix
				}
			}
		}
		if linkPath == "" {
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", traversed, "symlink chain exceeded maximum resolution depth"
		}
		traversed = append(traversed, linkPath)
		linkTarget, err := readSymlinkTargetNoFollow(rx, headRef, linkPath)
		if err != nil {
			return "", traversed, fmt.Sprintf("unable to read symlink %s safely", linkPath)
		}
		if linkTarget == "" || strings.ContainsAny(linkTarget, "\\\x00\r\n") {
			return "", traversed, fmt.Sprintf("symlink %s has unsupported target syntax", linkPath)
		}
		if len(linkTarget) > maxHookPathBytes {
			return "", traversed, fmt.Sprintf("symlink %s target exceeds maximum safe length", linkPath)
		}
		if strings.HasPrefix(linkTarget, "/") || (len(linkTarget) >= 2 && linkTarget[1] == ':') {
			return "", traversed, fmt.Sprintf("symlink %s points to absolute or external target", linkPath)
		}
		// Replace the symlink component with its target segments in filesystem resolution order.
		resolvedParts = resolvedParts[:len(resolvedParts)-1]
		targetParts := strings.Split(linkTarget, "/")
		if len(resolvedParts)+len(targetParts)+len(remaining) > maxHookPathComponents*2 {
			return "", traversed, "expanded hook target path exceeds maximum component count"
		}
		remaining = append(targetParts, remaining...)
	}

	if len(resolvedParts) == 0 {
		return "", traversed, ""
	}
	return strings.Join(resolvedParts, "/"), traversed, ""
}

// joinSome lists the first paths only, because a repository can have any number of them.
func joinSome(paths []string) string {
	const limit = 8
	if len(paths) > limit {
		return fmt.Sprintf("%s and %d more", strings.Join(paths[:limit], ", "), len(paths)-limit)
	}
	return strings.Join(paths, ", ")
}

func buildLowerIndex(ctx context.Context, m map[string]bool) map[string][]string {
	if ctx.Err() != nil {
		return nil
	}
	idx := make(map[string][]string, len(m))
	for p := range m {
		if ctx.Err() != nil {
			return nil
		}
		lp := strings.ToLower(p)
		idx[lp] = append(idx[lp], p)
	}
	for lp := range idx {
		if ctx.Err() != nil {
			return nil
		}
		sort.Strings(idx[lp])
	}
	return idx
}

func buildLowerPrefixIndex(ctx context.Context, paths map[string]bool) map[string][]string {
	prefixes := make(map[string]bool)
	for p := range paths {
		// A previously visited prefix already contributed all its parents.
		for !prefixes[p] {
			if ctx.Err() != nil {
				return nil
			}
			prefixes[p] = true
			slash := strings.LastIndexByte(p, '/')
			if slash < 0 {
				break
			}
			p = p[:slash]
		}
	}
	return buildLowerIndex(ctx, prefixes)
}

type gitTreeEntryKind int

const (
	gitTreeEntryMissing gitTreeEntryKind = iota
	gitTreeEntryRegular
	gitTreeEntrySymlink
	gitTreeEntryTree
	gitTreeEntrySubmodule
	gitTreeEntryOther
)

type gitTreeEntry struct {
	exists  bool
	kind    gitTreeEntryKind
	mode    string
	objType string
	oid     string
	size    int64
	path    string
}

func inspectGitTreeEntry(ctx context.Context, repoDir *safefs.Dir, ref, relPath string) (gitTreeEntry, error) {
	if repoDir == nil {
		return gitTreeEntry{}, fmt.Errorf("verified repository handle unavailable")
	}
	if err := validateRef(ref); err != nil {
		return gitTreeEntry{}, err
	}
	if relPath == "" || relPath == "." {
		return gitTreeEntry{}, nil
	}
	queryPath := relPath
	trailingSlash := strings.HasSuffix(queryPath, "/")
	if trailingSlash {
		queryPath = strings.TrimRight(queryPath, "/")
		if queryPath == "" {
			return gitTreeEntry{}, nil
		}
	}
	out, err := runGitInDirCtx(ctx, repoDir, maxGitMetaStdoutBytes, "--literal-pathspecs", "ls-tree", "-l", "-z", ref, "--", queryPath)
	if err != nil {
		if looksLikeMissingGitObjectStderr(err.Error()) {
			return gitTreeEntry{}, fmt.Errorf("%w: %v", ErrMissingGitObject, err)
		}
		return gitTreeEntry{}, err
	}
	var records [][]byte
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) > 0 {
			records = append(records, rec)
		}
	}
	if len(records) == 0 {
		return gitTreeEntry{}, nil
	}
	if len(records) > 1 {
		return gitTreeEntry{exists: true, kind: gitTreeEntryTree, path: queryPath}, nil
	}
	rec := records[0]
	tab := bytes.IndexByte(rec, '\t')
	if tab <= 0 || tab+1 >= len(rec) {
		return gitTreeEntry{}, fmt.Errorf("unexpected git ls-tree output for %s:%s", ref, relPath)
	}
	fields := strings.Fields(string(rec[:tab]))
	if len(fields) < 4 {
		return gitTreeEntry{}, fmt.Errorf("unexpected git ls-tree metadata for %s:%s", ref, relPath)
	}
	mode, objType, oid, sizeStr := fields[0], fields[1], fields[2], fields[3]
	if oid == "" || strings.HasPrefix(oid, "-") {
		return gitTreeEntry{}, fmt.Errorf("invalid git object id %q for %s:%s", oid, ref, relPath)
	}
	entryPath := string(rec[tab+1:])
	ent := gitTreeEntry{
		exists:  true,
		mode:    mode,
		objType: objType,
		oid:     oid,
		path:    entryPath,
	}
	switch {
	case mode == "120000" && objType == "blob":
		ent.kind = gitTreeEntrySymlink
	case objType == "blob" && (mode == "100644" || mode == "100755"):
		ent.kind = gitTreeEntryRegular
	case mode == "040000" && objType == "tree":
		ent.kind = gitTreeEntryTree
	case mode == "160000" && objType == "commit":
		ent.kind = gitTreeEntrySubmodule
	default:
		ent.kind = gitTreeEntryOther
	}
	if trailingSlash && ent.kind != gitTreeEntryTree {
		return gitTreeEntry{}, nil
	}
	if objType == "blob" {
		if sizeStr == "BAD" {
			return gitTreeEntry{}, fmt.Errorf("%w: blob %s for %s:%s is unavailable locally (partial clone / promisor object)", ErrMissingGitObject, oid, ref, relPath)
		}
		sz, parseErr := strconv.ParseInt(sizeStr, 10, 64)
		if parseErr != nil || sz < 0 {
			return gitTreeEntry{}, fmt.Errorf("invalid blob size %q for %s:%s", sizeStr, ref, relPath)
		}
		ent.size = sz
	}
	return ent, nil
}

func normalizeWindowsSymlinkTarget(target string) (string, error) {
	if target == "" || strings.ContainsAny(target, "\x00\r\n") {
		return "", fmt.Errorf("unsupported Windows symlink target syntax")
	}
	if strings.HasPrefix(target, `\`) || strings.HasPrefix(target, "/") {
		return "", fmt.Errorf("Windows symlink points to absolute, UNC, or root-relative target")
	}
	if len(target) >= 2 && target[1] == ':' {
		return "", fmt.Errorf("Windows symlink points to drive-letter target")
	}
	if strings.Contains(target, ":") {
		return "", fmt.Errorf("Windows symlink contains unsupported colon syntax")
	}
	return strings.ReplaceAll(target, `\`, "/"), nil
}

func readSymlinkTargetNoFollow(rx repoExec, headRef, relLink string) (string, error) {
	const maxSymlinkTargetBytes = 4096
	if headRef != "" {
		ent, err := inspectGitTreeEntry(rx.ctx, rx.repoDir, headRef, relLink)
		if err != nil {
			return "", err
		}
		if !ent.exists {
			return "", ErrFileNotFound
		}
		if ent.kind != gitTreeEntrySymlink {
			return "", fmt.Errorf("not a git symlink (%s %s) at %s:%s", ent.mode, ent.objType, headRef, relLink)
		}
		if ent.size > maxSymlinkTargetBytes {
			return "", fmt.Errorf("symlink target size %d exceeds limit of %d bytes", ent.size, maxSymlinkTargetBytes)
		}
		b, err := rx.runGitBounded(maxSymlinkTargetBytes, "cat-file", "blob", ent.oid)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	if rx.repoDir == nil {
		return "", fmt.Errorf("verified repository handle unavailable")
	}
	target, err := rx.repoDir.Readlink(relLink)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		return normalizeWindowsSymlinkTarget(target)
	}
	return target, nil
}

func listTreeSpecialEntriesAtRef(rx repoExec, ref string, collectManifests bool) (symlinks map[string]bool, submodules map[string]bool, manifests []manifestQueueItem, err error) {
	out, err := rx.runGit("ls-tree", "-r", "-z", ref)
	if err != nil {
		return nil, nil, nil, err
	}
	symlinks = map[string]bool{}
	submodules = map[string]bool{}
	for _, entry := range bytes.Split(out, []byte{0}) {
		if err := rx.ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		if len(entry) == 0 {
			continue
		}
		tab := bytes.IndexByte(entry, '\t')
		if tab <= 0 || tab+1 >= len(entry) {
			continue
		}
		p := string(entry[tab+1:])
		if p == "" {
			continue
		}
		if rx.blobs != nil {
			rx.blobs.record(ref, p, entry[:tab])
		}
		switch {
		case bytes.HasPrefix(entry, []byte("120000 ")):
			symlinks[p] = true
			continue
		case bytes.HasPrefix(entry, []byte("160000 ")):
			submodules[p] = true
		}
		if collectManifests && (scanner.IsHookManifest(p) || scanner.IsCargoManifest(p)) {
			m := manifestQueueItem{path: filepath.ToSlash(p)}
			if m.path == p {
				m.oid = regularBlobOID(entry[:tab])
			}
			manifests = append(manifests, m)
		}
	}
	return symlinks, submodules, manifests, nil
}

func listWorkingTreeSpecialEntries(rx repoExec) (symlinks map[string]bool, submodules map[string]bool, err error) {
	out, err := rx.runGit("ls-files", "-s", "-z")
	if err != nil {
		return nil, nil, err
	}
	symlinks = map[string]bool{}
	submodules = map[string]bool{}
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tab := bytes.IndexByte(entry, '\t')
		if tab <= 0 || tab+1 >= len(entry) {
			continue
		}
		p := string(entry[tab+1:])
		if p == "" {
			continue
		}
		switch {
		case bytes.HasPrefix(entry, []byte("120000 ")):
			symlinks[p] = true
		case bytes.HasPrefix(entry, []byte("160000 ")):
			submodules[p] = true
		}
	}
	return symlinks, submodules, nil
}

func shouldScanDiffPath(relPath string) bool {
	return scanner.IsUnicodeTextPath(relPath)
}

type changedFile struct {
	status  string
	oldPath string
	newPath string
}

func listConfiguredGitFilters(rx repoExec) ([]string, error) {
	out, err := rx.runGit("config", "--null", "--get-regexp", `^filter\..*\.(clean|process|smudge)$`)
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, nil
		}
		return nil, fmt.Errorf("inspect configured git filters: %w", err)
	}
	seen := map[string]bool{}
	var names []string
	for _, rec := range bytes.Split(out, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		key := string(rec)
		if nl := strings.IndexByte(key, '\n'); nl >= 0 {
			key = key[:nl]
		}
		if !strings.HasPrefix(key, "filter.") {
			continue
		}
		rest := key[len("filter."):]
		lastDot := strings.LastIndexByte(rest, '.')
		if lastDot <= 0 {
			continue
		}
		name := rest[:lastDot]
		if strings.ContainsAny(name, "=\x00\r\n") {
			return nil, fmt.Errorf("refusing unsupported git filter name %q in config", name)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, nil
}

func listChangedFiles(rx repoExec, baseRef, headRef string) ([]changedFile, error) {
	var args []string
	if headRef == "" {
		filters, err := listConfiguredGitFilters(rx)
		if err != nil {
			return nil, err
		}
		for _, name := range filters {
			args = append(args,
				"-c", "filter."+name+".clean=",
				"-c", "filter."+name+".process=",
				"-c", "filter."+name+".smudge=",
				"-c", "filter."+name+".required=false",
			)
		}
	}
	args = append(args, "diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none", "--name-status", "-z", "--end-of-options")
	if headRef != "" {
		args = append(args, baseRef, headRef, "--")
	} else {
		args = append(args, baseRef, "--")
	}
	out, err := rx.runGit(args...)
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}

	parts := bytes.Split(out, []byte{0})
	var files []changedFile
	for i := 0; i < len(parts); {
		status := string(parts[i])
		if status == "" {
			i++
			continue
		}
		code := status[:1]
		if (code == "R" || code == "C") && i+2 < len(parts) {
			files = append(files, changedFile{
				status:  code,
				oldPath: string(parts[i+1]),
				newPath: string(parts[i+2]),
			})
			i += 3
			continue
		}
		if i+1 < len(parts) {
			p := string(parts[i+1])
			files = append(files, changedFile{
				status:  code,
				oldPath: p,
				newPath: p,
			})
			i += 2
			continue
		}
		i++
	}
	return files, nil
}

func listUntrackedFiles(rx repoExec) ([]string, error) {
	out, err := rx.runGit("ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, fmt.Errorf("list untracked files: %w", err)
	}
	var files []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		files = append(files, filepath.ToSlash(string(raw)))
	}
	return files, nil
}

func readFileAt(rx repoExec, ref, relPath string, maxBytes int64) ([]byte, error) {
	if b := rx.blobs; b != nil && ref != "" {
		if remaining := b.remaining(ref, relPath); len(remaining) > 0 {
			return b.batch.readLimit(rx, ref, remaining, maxBytes)
		}
	}
	return readSingleFileAt(rx, ref, relPath, maxBytes)
}

func readSingleFileAt(rx repoExec, ref, relPath string, maxBytes int64) ([]byte, error) {
	workTreeRoot := rx.repoDir
	if workTreeRoot == nil {
		return nil, fmt.Errorf("verified repository handle unavailable")
	}
	if ref == "" {
		relNative := filepath.FromSlash(relPath)
		f, err := workTreeRoot.OpenFileReadOnly(relNative)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular file")
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("file size %d exceeds limit of %d bytes", info.Size(), maxBytes)
		}
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("file exceeded max size limit of %d bytes", maxBytes)
		}
		return data, nil
	}

	ent, err := inspectGitTreeEntry(rx.ctx, workTreeRoot, ref, relPath)
	if err != nil {
		return nil, err
	}
	if !ent.exists {
		return nil, ErrFileNotFound
	}
	switch ent.kind {
	case gitTreeEntryRegular:
		// proceed to read blob by OID
	case gitTreeEntrySymlink:
		return nil, fmt.Errorf("refusing to follow git symlink at %s:%s", ref, relPath)
	case gitTreeEntryTree:
		return nil, fmt.Errorf("refusing to read git tree (directory) at %s:%s", ref, relPath)
	case gitTreeEntrySubmodule:
		return nil, fmt.Errorf("refusing to read git submodule at %s:%s", ref, relPath)
	default:
		return nil, fmt.Errorf("refusing to read non-regular git entry (%s %s) at %s:%s", ent.mode, ent.objType, ref, relPath)
	}
	if ent.size > maxBytes {
		return nil, fmt.Errorf("blob size %d exceeds limit of %d bytes", ent.size, maxBytes)
	}
	return readGitBlob(rx, ref, relPath, ent.oid, maxBytes)
}

func readGitBlob(rx repoExec, ref, relPath, oid string, maxBytes int64) ([]byte, error) {
	data, err := rx.runGitBounded(maxBytes, "cat-file", "blob", oid)
	if err != nil {
		if looksLikeMissingGitObjectStderr(err.Error()) {
			return nil, fmt.Errorf("%w: blob %s for %s:%s: %v", ErrMissingGitObject, oid, ref, relPath, err)
		}
		return nil, err
	}
	return data, nil
}

func runGitInDirCtx(ctx context.Context, repoDir *safefs.Dir, maxBytes int64, args ...string) ([]byte, error) {
	return runGitInputInDirCtx(ctx, repoDir, nil, maxBytes, args...)
}

func runGitInputInDirCtx(ctx context.Context, repoDir *safefs.Dir, stdin io.Reader, maxBytes int64, args ...string) ([]byte, error) {
	if repoDir == nil {
		return nil, fmt.Errorf("verified repository handle unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("git command canceled before start: %w", err)
	}
	cmdCtx, cancel := context.WithTimeout(ctx, defaultGitCmdTimeout)
	defer cancel()
	safeArgs := hardenedGitArgs(args...)
	cmd := exec.CommandContext(cmdCtx, "git", safeArgs...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = hardenedGitEnv(os.Environ())
	cmd.Stdin = stdin
	stdoutBuf := &limitedAbortWriter{max: maxBytes, cancel: cancel}
	stderr := &limitedBuffer{max: maxGitStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderr
	if err := repoDir.StartCommand(cmd); err != nil {
		return nil, err
	}
	waitErr := cmd.Wait()
	if stdoutBuf.Exceeded() {
		if maxBytes == maxGitMetaStdoutBytes {
			return nil, fmt.Errorf("git output exceeds limit of %d bytes", maxBytes)
		}
		return nil, fmt.Errorf("blob size exceeds limit of %d bytes", maxBytes)
	}
	if cmdCtx.Err() != nil {
		return nil, fmt.Errorf("git command timed out or canceled: %w", cmdCtx.Err())
	}
	if waitErr != nil {
		msg := stderr.String()
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", waitErr, msg)
		}
		return nil, waitErr
	}
	return stdoutBuf.Bytes(), nil
}

func runGitCtx(ctx context.Context, repoDir string, maxBytes int64, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("git command canceled before start: %w", err)
	}
	cmdCtx, cancel := context.WithTimeout(ctx, defaultGitCmdTimeout)
	defer cancel()
	safeArgs := hardenedGitArgs(args...)
	cmd := exec.CommandContext(cmdCtx, "git", safeArgs...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = repoDir
	cmd.Env = hardenedGitEnv(os.Environ())
	stdoutBuf := &limitedAbortWriter{max: maxBytes, cancel: cancel}
	stderr := &limitedBuffer{max: maxGitStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	waitErr := cmd.Wait()
	if stdoutBuf.Exceeded() {
		if maxBytes == maxGitMetaStdoutBytes {
			return nil, fmt.Errorf("git output exceeds limit of %d bytes", maxBytes)
		}
		return nil, fmt.Errorf("blob size exceeds limit of %d bytes", maxBytes)
	}
	if cmdCtx.Err() != nil {
		return nil, fmt.Errorf("git command timed out or canceled: %w", cmdCtx.Err())
	}
	if waitErr != nil {
		msg := stderr.String()
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", waitErr, msg)
		}
		return nil, waitErr
	}
	return stdoutBuf.Bytes(), nil
}

func diffFindings(base, head []finding.Finding) []finding.Finding {
	baseCounts := make(map[string]int, len(base))
	for _, f := range base {
		baseCounts[findingKey(f)]++
	}
	var added []finding.Finding
	for _, f := range head {
		k := findingKey(f)
		if baseCounts[k] > 0 {
			baseCounts[k]--
			continue
		}
		added = append(added, f)
	}
	return added
}

func siblingPath(relPath, baseName string) string {
	dir := path.Dir(relPath)
	if dir == "." || dir == "" {
		return baseName
	}
	return dir + "/" + baseName
}

func isCargoConfigTOMLPath(relPath string) bool {
	lower := strings.ToLower(relPath)
	return lower == ".cargo/config.toml" || strings.HasSuffix(lower, "/.cargo/config.toml")
}

func pathExistsAtHead(rx repoExec, headRef, relPath string, symlinkSet map[string]bool) (exists bool, isSym bool, err error) {
	workTreeRoot := rx.repoDir
	if headRef != "" {
		if symlinkSet[relPath] {
			return true, true, nil
		}
		if b := rx.blobs; b != nil {
			if err := rx.ctx.Err(); err != nil {
				return false, false, err
			}
			if b.absent(headRef, relPath) {
				return false, false, nil
			}
			if remaining := b.remaining(headRef, relPath); len(remaining) > 0 && !b.batch.individual[remaining[0].oid] {
				_, err := b.batch.size(rx, headRef, remaining)
				if !retryBatchIndividually(err) {
					return err == nil, false, err
				}
			}
		}
		ent, err := inspectGitTreeEntry(rx.ctx, workTreeRoot, headRef, relPath)
		if err != nil {
			return false, false, err
		}
		if !ent.exists {
			return false, false, nil
		}
		switch ent.kind {
		case gitTreeEntryRegular:
			return true, false, nil
		case gitTreeEntrySymlink:
			return true, true, nil
		case gitTreeEntryTree, gitTreeEntrySubmodule, gitTreeEntryOther:
			return false, false, nil
		default:
			return false, false, nil
		}
	}
	if workTreeRoot == nil {
		return false, false, fmt.Errorf("verified repository handle unavailable")
	}
	if workTreeRoot.IsSymlink(relPath) {
		return true, true, nil
	}
	f, err := workTreeRoot.OpenFileReadOnly(filepath.FromSlash(relPath))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, nil
		}
		return false, false, err
	}
	info, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil {
		return false, false, statErr
	}
	return info.Mode().IsRegular(), false, nil
}

func isNPMLockfileName(relPath string) bool {
	base := path.Base(relPath)
	return strings.EqualFold(base, "package-lock.json") || strings.EqualFold(base, "npm-shrinkwrap.json")
}

// recordTouchedNPMLockDirs records the parent directory of any path component named
// `package-lock.json` or `npm-shrinkwrap.json` (including ancestor directories such as
// `npm-shrinkwrap.json/keep`) so directory-named lockfiles trigger reconciliation.
func recordTouchedNPMLockDirs(relPath string, dirs map[string]bool) {
	parts := strings.Split(relPath, "/")
	for i, part := range parts {
		if strings.EqualFold(part, "package-lock.json") || strings.EqualFold(part, "npm-shrinkwrap.json") {
			if i == 0 {
				dirs["."] = true
			} else {
				dirs[strings.Join(parts[:i], "/")] = true
			}
		}
	}
}

func isCargoConfigFile(relPath string) bool {
	lower := strings.ToLower(relPath)
	return lower == ".cargo/config" || lower == ".cargo/config.toml" ||
		strings.HasSuffix(lower, "/.cargo/config") || strings.HasSuffix(lower, "/.cargo/config.toml")
}

func effectiveCargoConfigPathAt(rx repoExec, ref, cargoDir string, symlinkSet map[string]bool) (string, bool, error) {
	for _, name := range []string{"config", "config.toml"} {
		p := joinDirPath(cargoDir, name)
		exists, isSym, err := pathExistsAtHead(rx, ref, p, symlinkSet)
		if err != nil {
			return "", false, err
		}
		if isSym {
			return p, true, nil
		}
		if exists {
			return p, false, nil
		}
	}
	return "", false, nil
}

type cargoEffectiveReplacement struct {
	finding      finding.Finding
	targetName   string
	resolvedDest string
	destRawURL   string
}

// loadEffectiveCargoSourceReplacementsAt walks upward from cargoDir through ancestor `.cargo/`
// directories inside the repository (matching Cargo's configuration hierarchy) and returns
// the effective `[source.<name>].replace-with` map using exact case-sensitive source names,
// resolving config-relative directory paths, `[registries.<name>].index` URLs, and effective
// registry/directory/git attributes behind each replacement target.
func loadEffectiveCargoSourceReplacementsAt(
	rx repoExec,
	ref, cargoDir string,
	symlinkSet map[string]bool,
) (map[string]cargoEffectiveReplacement, string, bool, string) {
	rawReplace := map[string]finding.Finding{}
	sourceAttrs := map[string]map[string]string{}
	registryIndex := map[string]string{}
	primaryPath := ""
	projDir := path.Dir(cargoDir)
	for {
		ancCargo := joinDirPath(projDir, ".cargo")
		cfgPath, isSym, lookupErr := effectiveCargoConfigPathAt(rx, ref, ancCargo, symlinkSet)
		if lookupErr != nil {
			return nil, primaryPath, true, fmt.Sprintf("could not look up Cargo config under %s (%s)", ancCargo, lockfile.RedactErrorText(lookupErr.Error()))
		}
		if isSym {
			return nil, primaryPath, true, fmt.Sprintf("Cargo config %s is a symlink and cannot be inspected safely", cfgPath)
		}
		if cfgPath != "" {
			if ancCargo == cargoDir && primaryPath == "" {
				primaryPath = cfgPath
			}
			data, readErr := readFileAt(rx, ref, cfgPath, maxDiffFileBytes)
			if readErr != nil {
				return nil, primaryPath, true, fmt.Sprintf("could not read Cargo config %s (%s)", cfgPath, lockfile.RedactErrorText(readErr.Error()))
			}
			parsed, parseFindings := scanner.ExtractCargoConfigSources(cfgPath, data)
			if len(parseFindings) > 0 {
				return nil, primaryPath, true, fmt.Sprintf("Cargo config %s contains unsupported or unparseable syntax", cfgPath)
			}
			for srcName, f := range parsed.ReplaceWith {
				if _, exists := rawReplace[srcName]; !exists {
					rawReplace[srcName] = f
				}
			}
			for srcName, attrs := range parsed.SourceAttrs {
				if sourceAttrs[srcName] == nil {
					sourceAttrs[srcName] = map[string]string{}
				}
				for attr, val := range attrs {
					if _, exists := sourceAttrs[srcName][attr]; !exists {
						sourceAttrs[srcName][attr] = val
					}
				}
			}
			for regName, idxURL := range parsed.Registries {
				if _, exists := registryIndex[regName]; !exists {
					registryIndex[regName] = idxURL
				}
			}
		}
		if projDir == "." || projDir == "" || projDir == "/" {
			break
		}
		next := path.Dir(projDir)
		if next == projDir {
			break
		}
		projDir = next
	}

	// Memoize terminal/cycle resolution across aliases in O(N) time and bounded memory.
	// Per Cargo sources/config.rs, [registries.<cur>].index is consulted ONLY when an
	// explicit [source.<cur>] definition is absent.
	type resolvedTerminal struct {
		terminal     string
		cyclic       bool
		resolvedDest string
		destRawURL   string
	}
	termState := map[string]int{} // 0=unvisited, 1=visiting, 2=done
	termCache := map[string]resolvedTerminal{}
	var resolveTerm func(name string) resolvedTerminal
	resolveTerm = func(name string) resolvedTerminal {
		cur := strings.TrimSpace(name)
		if termState[cur] == 2 {
			return termCache[cur]
		}
		if termState[cur] == 1 {
			return resolvedTerminal{terminal: cur, cyclic: true, resolvedDest: "cycle"}
		}
		termState[cur] = 1
		var res resolvedTerminal
		if nextF, hasNext := rawReplace[cur]; hasNext && strings.TrimSpace(nextF.RawSource) != "" {
			res = resolveTerm(nextF.RawSource)
		} else {
			res.terminal = cur
			destParts := []string{"terminal=" + cur}
			if attrs := sourceAttrs[cur]; len(attrs) > 0 {
				keys := make([]string, 0, len(attrs))
				for k := range attrs {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					destParts = append(destParts, k+"="+attrs[k])
				}
				if u := attrs["registry"]; u != "" {
					res.destRawURL = u
				} else if u := attrs["git"]; u != "" {
					res.destRawURL = u
				}
			} else if idxURL := registryIndex[cur]; idxURL != "" {
				destParts = append(destParts, "registries.index="+idxURL)
				res.destRawURL = idxURL
			}
			res.resolvedDest = strings.Join(destParts, "|")
		}
		termState[cur] = 2
		termCache[cur] = res
		return res
	}

	eff := make(map[string]cargoEffectiveReplacement, len(rawReplace))
	for srcName, f := range rawReplace {
		target := strings.TrimSpace(f.RawSource)
		// Mark srcName as visiting to catch self-cycles like `[source.crates-io] replace-with = "crates-io"`.
		var rt resolvedTerminal
		if target == srcName {
			rt = resolvedTerminal{terminal: srcName, cyclic: true, resolvedDest: "cycle"}
		} else {
			rt = resolveTerm(target)
		}
		eff[srcName] = cargoEffectiveReplacement{
			finding:      f,
			targetName:   target,
			resolvedDest: rt.resolvedDest,
			destRawURL:   rt.destRawURL,
		}
	}
	return eff, primaryPath, false, ""
}

func diffEffectiveCargoSourceReplacements(reportFile string, baseEff, headEff map[string]cargoEffectiveReplacement) []finding.Finding {
	if len(baseEff) == 0 {
		return nil
	}
	names := make([]string, 0, len(baseEff))
	for k := range baseEff {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []finding.Finding
	for _, srcName := range names {
		br := baseEff[srcName]
		bf := br.finding
		hr, stillReplaced := headEff[srcName]
		if !stillReplaced {
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config removed [source.%s].replace-with source replacement", srcName),
				Detail:      fmt.Sprintf("[source.%s] replace-with: %q -> default source (removing source replacement redirects crate fetches back to original registry)", srcName, bf.Source),
				File:        reportFile,
				Ecosystem:   string(lockfile.EcosystemCargo),
				Fingerprint: "cargo-removed:source." + srcName + ".replace-with=" + bf.Source,
			})
			continue
		}
		hf := hr.finding
		if br.targetName != hr.targetName && bf.File != hf.File {
			pubSrc := ""
			rawSrc := ""
			if hr.destRawURL != "" {
				pubSrc = lockfile.SourceOriginLabel(hr.destRawURL)
				rawSrc = hr.destRawURL
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config changed [source.%s].replace-with source replacement", srcName),
				Detail:      fmt.Sprintf("[source.%s] replace-with: %q -> %q (effective replacement changed via inherited config %s)", srcName, bf.Source, hf.Source, hf.File),
				File:        reportFile,
				Ecosystem:   string(lockfile.EcosystemCargo),
				Source:      pubSrc,
				RawSource:   rawSrc,
				Fingerprint: "cargo-changed:source." + srcName + ".replace-with=" + bf.Source + "->" + hf.Source,
			})
			continue
		}
		if br.targetName == hr.targetName && br.resolvedDest != hr.resolvedDest {
			pubSrc := ""
			rawSrc := hr.destRawURL
			if rawSrc != "" {
				pubSrc = lockfile.SourceOriginLabel(rawSrc)
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config changed destination behind [source.%s].replace-with = %q", srcName, hr.targetName),
				Detail:      fmt.Sprintf("[source.%s] effective target %q destination changed across Cargo config hierarchy", srcName, hr.targetName),
				File:        reportFile,
				Ecosystem:   string(lockfile.EcosystemCargo),
				Source:      pubSrc,
				RawSource:   rawSrc,
				Fingerprint: "cargo-dest-changed:source." + srcName + "=" + br.resolvedDest + "->" + hr.resolvedDest,
			})
		}
	}
	return out
}

func diffNPMRCIgnoreScripts(filePath string, baseData, headData []byte) []finding.Finding {
	baseDisabled, baseUncertain := scanner.ExtractNPMRCIgnoreScripts(baseData)
	headDisabled, headUncertain := scanner.ExtractNPMRCIgnoreScripts(headData)
	if baseDisabled && headUncertain {
		return []finding.Finding{{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "Effective .npmrc ignore-scripts setting could not be determined (fail-closed)",
			Detail:      "baseline .npmrc had ignore-scripts=true, but head .npmrc ignore-scripts state could not be parsed safely",
			File:        filePath,
			Fingerprint: "npmrc-ignore-scripts-head-uncertain:" + filePath,
		}}
	}
	if baseUncertain && !headDisabled && !headUncertain {
		return []finding.Finding{{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "Baseline .npmrc ignore-scripts setting could not be parsed safely (fail-closed)",
			Detail:      "baseline .npmrc had ambiguous or unparseable ignore-scripts syntax; verify install scripts were not re-enabled",
			File:        filePath,
			Fingerprint: "npmrc-ignore-scripts-base-uncertain:" + filePath,
		}}
	}
	if baseDisabled && !headDisabled && !headUncertain {
		return []finding.Finding{{
			RuleID:      "VLT008",
			Severity:    finding.SeverityHigh,
			Title:       ".npmrc removed or disabled ignore-scripts=true protection",
			Detail:      "ignore-scripts changed from true to false/unset (enables package.json install lifecycle scripts across existing dependencies)",
			File:        filePath,
			Hook:        "ignore-scripts",
			Fingerprint: "npmrc-ignore-scripts-disabled:" + filePath,
		}}
	}
	return nil
}

func loadComposeServiceMountsAtHead(
	rx repoExec,
	headRef string,
	symlinkSet map[string]bool,
	composeFiles []string,
	serviceName string,
) ([]scanner.DevcontainerComposeMount, error) {
	if len(composeFiles) == 0 {
		return nil, nil
	}
	// Per Docker Compose merge rules, relative bind paths in all override files are
	// resolved relative to the directory of the FIRST Compose file.
	baseComposeDir := path.Dir(composeFiles[0])
	byTarget := map[string]int{}
	var merged []scanner.DevcontainerComposeMount
	for _, cf := range composeFiles {
		ex, isSym, err := pathExistsAtHead(rx, headRef, cf, symlinkSet)
		if err != nil {
			return nil, fmt.Errorf("could not inspect Compose file %s: %w", cf, err)
		}
		if isSym {
			return nil, fmt.Errorf("Compose file %s is a symlink (fail-closed)", cf)
		}
		if !ex {
			return nil, fmt.Errorf("Compose file %s referenced by devcontainer.json does not exist", cf)
		}
		data, readErr := readFileAt(rx, headRef, cf, maxDiffFileBytes)
		if readErr != nil {
			return nil, fmt.Errorf("could not read Compose file %s: %w", cf, readErr)
		}
		mounts, parseErr := scanner.ParseComposeServiceMounts(cf, data, serviceName, baseComposeDir)
		if parseErr != nil {
			return nil, fmt.Errorf("parse Compose file %s: %w", cf, parseErr)
		}
		for _, m := range mounts {
			if idx, exists := byTarget[m.Target]; exists {
				merged[idx] = m
			} else {
				byTarget[m.Target] = len(merged)
				merged = append(merged, m)
			}
		}
	}
	return merged, nil
}

type delegatedScriptIdentity struct {
	pkgPath    string
	scriptName string
	bodyFP     string
	safeBody   string
	hookName   string
}

// diffComposeMountHookRedirects compares the resolved executables (including Node
// entry-point resolution) and delegated package script identities (package path, script
// name, and body fingerprint) for an existing Compose devcontainer under each snapshot's
// own Compose mount table when a referenced Compose file changed in the diff, reusing
// the bounded, cached expansion results from expandDelegatedPackageScriptRefs.
func diffComposeMountHookRedirects(
	rx repoExec,
	effectiveBase string,
	baseSymlinkSet map[string]bool,
	manifestPath string,
	headComposeFiles []string,
	headDelegated map[string]delegatedScriptIdentity,
	resolvedHeadRefs []scanner.HookRef,
	ensureBaseFileIndex func() *repoFileIndex,
	findings *[]finding.Finding,
	seenHookTargets map[string]bool,
) {
	baseDCData, err := readFileAt(rx, effectiveBase, manifestPath, maxDiffFileBytes)
	if err != nil {
		if !errors.Is(err, ErrFileNotFound) && !errors.Is(err, os.ErrNotExist) {
			covKey := "compose-base-dc-err:" + manifestPath
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Baseline devcontainer manifest could not be read for Compose hook redirect comparison",
					Detail:      lockfile.RedactErrorText(err.Error()),
					File:        manifestPath,
					Fingerprint: covKey,
				})
			}
		}
		return
	}
	if len(baseDCData) == 0 {
		// Newly added devcontainer.json is already reported directly by ScanFile.
		return
	}
	baseCF, baseSvc, baseIsCompose, baseCfgErr := scanner.ExtractDevcontainerComposeConfig(manifestPath, baseDCData)
	if !baseIsCompose || baseCfgErr != nil {
		return
	}
	baseMounts, baseMErr := loadComposeServiceMountsAtHead(rx, effectiveBase, baseSymlinkSet, baseCF, baseSvc)
	if baseMErr != nil {
		covKey := "compose-base-mount-err:" + manifestPath
		if !seenHookTargets[covKey] {
			seenHookTargets[covKey] = true
			*findings = append(*findings, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Baseline Docker Compose mounts could not be compared for hook redirects",
				Detail:      lockfile.RedactErrorText(baseMErr.Error()),
				File:        manifestPath,
				Fingerprint: covKey,
			})
		}
		return
	}
	baseRawRefs, _ := scanner.ExtractHookRefsWithOptions(manifestPath, baseDCData, scanner.HookExtractOptions{
		ComposeMounts:          baseMounts,
		HasComposeMounts:       true,
		DeferDelegatedBunCheck: true,
	})

	// Reuse the single bounded, cached expansion pass for base refs to collect BOTH
	// delegated script identities and child refs under the base Compose mount table.
	var dummyFindings []finding.Finding
	baseDelegated := map[string]delegatedScriptIdentity{}
	baseExpanded := expandDelegatedPackageScriptRefs(
		rx, "", effectiveBase, baseSymlinkSet, nil,
		func() {}, ensureBaseFileIndex(), func() *repoFileIndex { return nil },
		baseRawRefs, nil, nil, &dummyFindings, map[string]bool{}, baseDelegated,
	)

	// 1. Compare delegated package scripts (package path + script name + body fingerprint)
	//    so inline scripts and file-specific package.json bind mounts are both caught.
	headDelKeys := make([]string, 0, len(headDelegated))
	for k := range headDelegated {
		headDelKeys = append(headDelKeys, k)
	}
	sort.Strings(headDelKeys)
	for _, k := range headDelKeys {
		hd := headDelegated[k]
		if hd.hookName == "initializeCommand" || strings.HasPrefix(hd.hookName, "initializeCommand.") {
			continue
		}
		bd, existed := baseDelegated[k]
		if existed && bd.pkgPath == hd.pkgPath && bd.bodyFP == hd.bodyFP {
			continue
		}
		fp := "compose-mount-delegated:" + manifestPath + "|" + hd.hookName + "|" + hd.pkgPath + "|" + hd.scriptName
		if seenHookTargets[fp] {
			continue
		}
		seenHookTargets[fp] = true
		*findings = append(*findings, finding.Finding{
			RuleID:      "VLT006",
			Severity:    finding.SeverityHigh,
			Title:       fmt.Sprintf("Docker Compose mount change redirects delegated package script %s in %s", hd.scriptName, hd.pkgPath),
			Detail:      fmt.Sprintf("trigger: devcontainer lifecycle via %s (%s); Compose volume change in %s now runs %s#scripts.%s = %q", manifestPath, hd.hookName, strings.Join(headComposeFiles, ", "), hd.pkgPath, hd.scriptName, hd.safeBody),
			File:        hd.pkgPath,
			Hook:        "scripts." + hd.scriptName,
			Fingerprint: fp,
		})
	}

	// 2. Resolve base refs with base snapshot & base Compose mounts (including Node
	//    entry-point resolution) and compare against resolved head refs.
	if bIdx := ensureBaseFileIndex(); bIdx != nil && bIdx.loadErr == nil {
		baseExpanded = resolveNodeModuleRefs(
			rx,
			func() {},
			bIdx,
			func() *repoFileIndex { return nil },
			baseExpanded,
			map[dirPkgCacheKey]nodeDirPkgMeta{},
			map[pkgScopeCacheKey]nodePkgScopeMeta{},
			&dummyFindings,
			map[string]bool{},
		)
	}

	baseByHookTarget := map[string]bool{}
	for _, br := range baseExpanded {
		if br.NodeFallback {
			continue
		}
		baseByHookTarget[br.HookName+"\x00"+br.TargetPath] = true
	}
	for _, hr := range resolvedHeadRefs {
		if hr.NodeFallback || hr.TargetPath == "" || hr.TargetPath == "." {
			continue
		}
		// Only inspect container-mapped refs (initializeCommand runs on the host, unaffected by Compose mounts).
		if hr.HookName == "initializeCommand" || strings.HasPrefix(hr.HookName, "initializeCommand.") {
			continue
		}
		if baseByHookTarget[hr.HookName+"\x00"+hr.TargetPath] {
			continue
		}
		fp := "compose-mount-redirect:" + manifestPath + "|" + hr.HookName + "|" + hr.TargetPath
		if seenHookTargets[fp] {
			continue
		}
		seenHookTargets[fp] = true
		*findings = append(*findings, finding.Finding{
			RuleID:      "VLT006",
			Severity:    finding.SeverityHigh,
			Title:       fmt.Sprintf("Docker Compose mount change redirects existing devcontainer hook to %s", hr.TargetPath),
			Detail:      fmt.Sprintf("trigger: devcontainer lifecycle via %s (%s); Compose volume change in %s now maps hook target to %s", manifestPath, hr.HookName, strings.Join(headComposeFiles, ", "), hr.TargetPath),
			File:        hr.TargetPath,
			Fingerprint: fp,
		})
	}
}

func expandDelegatedPackageScriptRefs(
	rx repoExec,
	effectiveBase, headRef string,
	symlinkSet, baseSymlinkSet map[string]bool,
	ensureHeadIndex func(),
	headIdx *repoFileIndex,
	ensureBaseIndex func() *repoFileIndex,
	refs []scanner.HookRef,
	touchedFiles map[string]bool,
	touchedByLower map[string][]string,
	findings *[]finding.Finding,
	seenHookTargets map[string]bool,
	resolvedDelegatedOut ...map[string]delegatedScriptIdentity,
) []scanner.HookRef {
	var delOut map[string]delegatedScriptIdentity
	if len(resolvedDelegatedOut) > 0 {
		delOut = resolvedDelegatedOut[0]
	}
	hasDelegated := false
	for _, r := range refs {
		if r.DelegatedPkgScript != "" {
			hasDelegated = true
			break
		}
	}
	if !hasDelegated {
		return refs
	}

	const (
		maxCumulativeManifestRefs = 4096
		maxExpandCacheEntries     = 256
	)

	type pkgSnap struct {
		resolvedPath string
		traversed    []string
		exists       bool
		isSym        bool
		unsafeReason string
		statErr      error
		data         []byte
		readErr      error
	}
	type pkgCacheKey struct {
		path            string
		caseInsensitive bool
	}
	headPkgCache := map[pkgCacheKey]pkgSnap{}
	basePkgCache := map[pkgCacheKey]pkgSnap{}
	getHeadIdx := func() *repoFileIndex {
		if ensureHeadIndex != nil {
			ensureHeadIndex()
		}
		return headIdx
	}
	inspectPkgAt := func(ref string, syms map[string]bool, getIdx func() *repoFileIndex, pkgPath string, caseInsensitive bool) pkgSnap {
		// Resolve parent-directory symlinks first (in both commit-range and working-tree
		// modes), then inspect the leaf manifest path without following it so a leaf symlink
		// always fails closed with VLT014 even when accessed through a symlinked parent dir.
		var idx *repoFileIndex
		var symByLower, prefByLower map[string][]string
		if caseInsensitive && getIdx != nil {
			idx = getIdx()
			if idx != nil {
				if idx.loadErr != nil {
					return pkgSnap{resolvedPath: pkgPath, statErr: idx.loadErr}
				}
				symByLower = idx.symlinkByLower
				prefByLower = idx.prefixesByLower
				if ref == "" && len(idx.symlinkSet) > 0 {
					syms = idx.symlinkSet
				}
			}
		}
		var traversed []string
		effectivePath := pkgPath
		parentDir := path.Dir(pkgPath)
		leafName := path.Base(pkgPath)
		if parentDir != "." && parentDir != "" && parentDir != "/" {
			resolvedParent, parentTraversed, unsafeReason := resolveHookTargetInRepo(rx, ref, syms, symByLower, prefByLower, parentDir, caseInsensitive)
			if unsafeReason != "" {
				return pkgSnap{resolvedPath: pkgPath, traversed: parentTraversed, unsafeReason: unsafeReason}
			}
			traversed = parentTraversed
			if len(traversed) > 0 {
				if resolvedParent != "" {
					effectivePath = path.Join(resolvedParent, leafName)
				} else {
					effectivePath = leafName
				}
			}
		}
		if caseInsensitive && idx != nil {
			lowerEff := strings.ToLower(effectivePath)
			allCands := idx.allByLower[lowerEff]
			if len(allCands) > 1 {
				return pkgSnap{
					resolvedPath: effectivePath,
					traversed:    traversed,
					unsafeReason: fmt.Sprintf("ambiguous case-colliding paths for %s (%s)", effectivePath, strings.Join(allCands, ", ")),
				}
			}
			if len(allCands) == 1 {
				effectivePath = allCands[0]
			}
		}
		ex, sym, err := pathExistsAtHead(rx, ref, effectivePath, syms)
		if err != nil {
			return pkgSnap{resolvedPath: effectivePath, traversed: traversed, statErr: err}
		}
		if sym {
			return pkgSnap{resolvedPath: effectivePath, traversed: traversed, exists: true, isSym: true}
		}
		s := pkgSnap{resolvedPath: effectivePath, traversed: traversed, exists: ex}
		if ex {
			s.data, s.readErr = readFileAt(rx, ref, effectivePath, maxDiffFileBytes)
		}
		return s
	}
	getHeadPkg := func(pkgPath string, caseInsensitive bool) pkgSnap {
		ck := pkgCacheKey{path: pkgPath, caseInsensitive: caseInsensitive}
		if s, ok := headPkgCache[ck]; ok {
			return s
		}
		s := inspectPkgAt(headRef, symlinkSet, getHeadIdx, pkgPath, caseInsensitive)
		headPkgCache[ck] = s
		return s
	}
	getBasePkg := func(pkgPath string, caseInsensitive bool) pkgSnap {
		ck := pkgCacheKey{path: pkgPath, caseInsensitive: caseInsensitive}
		if s, ok := basePkgCache[ck]; ok {
			return s
		}
		var s pkgSnap
		if effectiveBase != "" {
			s = inspectPkgAt(effectiveBase, baseSymlinkSet, ensureBaseIndex, pkgPath, caseInsensitive)
		}
		basePkgCache[ck] = s
		return s
	}

	type expandCacheEntry struct {
		originHook string
		scripts    []scanner.ResolvedDelegatedScript
		childRefs  []scanner.HookRef
		budgetHit  bool
		err        error
	}
	headExpandCache := map[string]expandCacheEntry{}
	baseExpandCache := map[string]map[string]string{}

	expandKeyFor := func(r scanner.HookRef, pkgPath string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%v\x00%v\x00%s", pkgPath, r.DelegatedPkgManager, r.DelegatedPkgScript, r.CaseInsensitive, r.DelegatedIsContainer, r.DevcontainerBaseDir)
		for _, a := range r.DelegatedPkgExtraArgs {
			fmt.Fprintf(&b, "|%d:%s", len(a), a)
		}
		return b.String()
	}

	out := make([]scanner.HookRef, 0, len(refs))
	budgetExceeded := false
	for _, r := range refs {
		if r.DelegatedPkgScript == "" {
			if len(out) < maxCumulativeManifestRefs {
				out = append(out, r)
			} else {
				budgetExceeded = true
			}
			continue
		}
		remaining := maxCumulativeManifestRefs - len(out)
		if budgetExceeded || remaining <= 0 {
			budgetExceeded = true
			break
		}
		origPkgPath := r.DelegatedPkgFile
		if origPkgPath == "" {
			origPkgPath = joinDirPath(r.DelegatedPkgDir, "package.json")
		}
		pkgPath := origPkgPath
		headSnap := getHeadPkg(origPkgPath, r.CaseInsensitive)
		if rx.ctx.Err() != nil {
			return nil
		}
		if headSnap.statErr != nil {
			covKey := "delegated-pkg-stat-err:" + r.Manifest + "|" + r.HookName + "|" + pkgPath
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       fmt.Sprintf("Delegated package.json %s could not be inspected", pkgPath),
					Detail:      fmt.Sprintf("referenced by %s (%s): %s", r.Manifest, r.HookName, lockfile.RedactErrorText(headSnap.statErr.Error())),
					File:        pkgPath,
					Fingerprint: covKey,
				})
			}
			continue
		}
		if headSnap.unsafeReason != "" {
			covKey := "delegated-pkg-unsafe-symlink:" + r.Manifest + "|" + r.HookName + "|" + pkgPath
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       fmt.Sprintf("Delegated package.json %s resolves through unsafe symlink (fail-closed)", pkgPath),
					Detail:      fmt.Sprintf("referenced by %s (%s): %s", r.Manifest, r.HookName, headSnap.unsafeReason),
					File:        pkgPath,
					Fingerprint: covKey,
				})
			}
			continue
		}
		if headSnap.isSym {
			covKey := "delegated-pkg-symlink:" + r.Manifest + "|" + r.HookName + "|" + pkgPath
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       fmt.Sprintf("Delegated package.json %s is a symlink (fail-closed)", pkgPath),
					Detail:      fmt.Sprintf("referenced by %s (%s); vetlo does not follow symlinks", r.Manifest, r.HookName),
					File:        pkgPath,
					Fingerprint: covKey,
				})
			}
			continue
		}
		if headSnap.resolvedPath != "" {
			pkgPath = headSnap.resolvedPath
		}
		if !headSnap.exists {
			if r.DelegatedPkgManager == "bun" && !strings.HasPrefix(r.DelegatedPkgScript, "./") && !strings.HasPrefix(r.DelegatedPkgScript, "../") && !strings.HasPrefix(r.DelegatedPkgScript, `.\`) && !strings.HasPrefix(r.DelegatedPkgScript, `..\`) && !strings.HasPrefix(r.DelegatedPkgScript, "/") {
				covKey := "delegated-bun-unresolved:" + r.Manifest + "|" + r.HookName + "|" + r.DelegatedPkgScript
				if !seenHookTargets[covKey] {
					seenHookTargets[covKey] = true
					*findings = append(*findings, finding.Finding{
						RuleID:      "VLT014",
						Severity:    finding.SeverityHigh,
						Category:    "coverage",
						Title:       "Existing hook manifest could not be fully analyzed for script edits",
						Detail:      fmt.Sprintf("%s (%s) runs `bun run %s` without a matching package.json script (fail-closed)", r.Manifest, r.HookName, r.DelegatedPkgScript),
						File:        r.Manifest,
						Fingerprint: covKey,
					})
				}
			}
			continue
		}
		if headSnap.readErr != nil {
			covKey := "delegated-pkg-read-err:" + r.Manifest + "|" + r.HookName + "|" + pkgPath
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       fmt.Sprintf("Delegated package.json %s could not be read", pkgPath),
					Detail:      fmt.Sprintf("referenced by %s (%s): %s", r.Manifest, r.HookName, lockfile.RedactErrorText(headSnap.readErr.Error())),
					File:        pkgPath,
					Fingerprint: covKey,
				})
			}
			continue
		}

		ek := expandKeyFor(r, pkgPath)
		entry, cached := headExpandCache[ek]
		if !cached {
			if len(headExpandCache) >= maxExpandCacheEntries {
				budgetExceeded = true
				break
			}
			hs, cr, hit, err := scanner.ResolveDelegatedPackageScript(r, pkgPath, headSnap.data, remaining)
			entry = expandCacheEntry{originHook: r.HookName, scripts: hs, childRefs: cr, budgetHit: hit, err: err}
			headExpandCache[ek] = entry
		}
		if entry.budgetHit {
			budgetExceeded = true
		}
		if delOut != nil {
			for _, hs := range entry.scripts {
				delOut[r.HookName+"\x00"+hs.Name] = delegatedScriptIdentity{
					pkgPath:    pkgPath,
					scriptName: hs.Name,
					bodyFP:     hs.Fingerprint,
					safeBody:   hs.SafeBody,
					hookName:   r.HookName,
				}
			}
		}
		if entry.err != nil {
			covKey := "delegated-pkg-resolve-err:" + r.Manifest + "|" + r.HookName + "|" + pkgPath + "|" + r.DelegatedPkgScript
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       fmt.Sprintf("Delegated package script %q in %s could not be fully analyzed", r.DelegatedPkgScript, pkgPath),
					Detail:      lockfile.RedactErrorText(entry.err.Error()),
					File:        pkgPath,
					Fingerprint: covKey,
				})
			}
		} else if len(entry.scripts) == 0 && r.DelegatedPkgManager == "bun" && !strings.HasPrefix(r.DelegatedPkgScript, "./") && !strings.HasPrefix(r.DelegatedPkgScript, "../") && !strings.HasPrefix(r.DelegatedPkgScript, `.\`) && !strings.HasPrefix(r.DelegatedPkgScript, `..\`) && !strings.HasPrefix(r.DelegatedPkgScript, "/") {
			// When `bun run <bare>` does not resolve to a script in package.json, Bun checks
			// ancestor package.json scripts and node_modules/.bin before local files; fail closed.
			covKey := "delegated-bun-unresolved:" + r.Manifest + "|" + r.HookName + "|" + r.DelegatedPkgScript
			if !seenHookTargets[covKey] {
				seenHookTargets[covKey] = true
				*findings = append(*findings, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Existing hook manifest could not be fully analyzed for script edits",
					Detail:      fmt.Sprintf("%s (%s) runs `bun run %s` without a matching script in %s (fail-closed)", r.Manifest, r.HookName, r.DelegatedPkgScript, pkgPath),
					File:        r.Manifest,
					Fingerprint: covKey,
				})
			}
		}
		for _, cr := range entry.childRefs {
			if len(out) >= maxCumulativeManifestRefs {
				budgetExceeded = true
				break
			}
			if cached && entry.originHook != r.HookName {
				cr.HookName = strings.Replace(cr.HookName, entry.originHook, r.HookName, 1)
			}
			out = append(out, cr)
		}

		isTouched := func(p string) bool {
			if p == "" {
				return false
			}
			if touchedFiles[p] {
				return true
			}
			if r.CaseInsensitive && len(touchedByLower[strings.ToLower(p)]) > 0 {
				return true
			}
			return false
		}
		pkgOrLinkTouched := isTouched(pkgPath) || isTouched(origPkgPath)
		if !pkgOrLinkTouched {
			for _, link := range headSnap.traversed {
				if isTouched(link) {
					pkgOrLinkTouched = true
					break
				}
			}
		}
		if pkgOrLinkTouched && len(entry.scripts) > 0 {
			baseBodies, baseCached := baseExpandCache[ek]
			baseSnap := getBasePkg(origPkgPath, r.CaseInsensitive)
			if !baseCached {
				baseBodies = map[string]string{}
				if baseSnap.exists {
					basePkgForRes := baseSnap.resolvedPath
					if basePkgForRes == "" {
						basePkgForRes = origPkgPath
					}
					if baseScripts, _, _, bResErr := scanner.ResolveDelegatedPackageScript(r, basePkgForRes, baseSnap.data, 0); bResErr == nil {
						for _, bs := range baseScripts {
							baseBodies[bs.Name] = bs.Fingerprint
						}
					}
				}
				baseExpandCache[ek] = baseBodies
			}
			for _, hs := range entry.scripts {
				prevFP, existed := baseBodies[hs.Name]
				if !existed || prevFP != hs.Fingerprint || (baseSnap.resolvedPath != "" && baseSnap.resolvedPath != pkgPath) {
					fp := "delegated-pkg-script:" + r.Manifest + "|" + r.HookName + "|" + pkgPath + "|" + hs.Name
					if seenHookTargets[fp] {
						continue
					}
					seenHookTargets[fp] = true
					*findings = append(*findings, finding.Finding{
						RuleID:      r.RuleID,
						Severity:    finding.SeverityHigh,
						Title:       fmt.Sprintf("Modified package script %s runs via existing %s hook", hs.Name, r.Trigger),
						Detail:      fmt.Sprintf("trigger: %s via %s (%s); scripts.%s = %q", r.Trigger, r.Manifest, r.HookName, hs.Name, hs.SafeBody),
						File:        pkgPath,
						Hook:        "scripts." + hs.Name,
						Fingerprint: fp,
					})
				}
			}
		}
	}
	if budgetExceeded && len(refs) > 0 {
		covKey := "delegated-pkg-budget:" + refs[0].Manifest
		if !seenHookTargets[covKey] {
			seenHookTargets[covKey] = true
			*findings = append(*findings, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       fmt.Sprintf("Delegated hook reference count in %s exceeded safety limit", refs[0].Manifest),
				Detail:      fmt.Sprintf("cumulative expanded hook references exceeded safety limit (%d); inspect delegated scripts manually", maxCumulativeManifestRefs),
				File:        refs[0].Manifest,
				Fingerprint: covKey,
			})
		}
	}
	return out
}

func selectedPNPMHookAt(rx repoExec, ref, dir string, major int, hasPNPM bool, symlinkSet map[string]bool, allowUnpinned bool) (string, bool, string) {
	if !hasPNPM && !allowUnpinned {
		return "", false, ""
	}
	if hasPNPM && major <= 0 {
		return "", false, ""
	}
	// pnpm 11 stopped reading `pnpmfile` from .npmrc; only consult .npmrc for pnpm < 11
	// (or unpinned projects when .npmrc explicitly changed pnpmfile=).
	if (hasPNPM && major < 11) || (!hasPNPM && allowUnpinned) {
		npmrcPath := joinDirPath(dir, ".npmrc")
		exists, isSym, err := pathExistsAtHead(rx, ref, npmrcPath, symlinkSet)
		if err != nil {
			return "", true, fmt.Sprintf("could not inspect %s (%s)", npmrcPath, lockfile.RedactErrorText(err.Error()))
		}
		if isSym {
			return "", true, fmt.Sprintf("%s is a symlink; configured pnpmfile cannot be resolved safely", npmrcPath)
		}
		if exists {
			data, readErr := readFileAt(rx, ref, npmrcPath, maxDiffFileBytes)
			if readErr != nil {
				return "", true, fmt.Sprintf("could not read %s (%s)", npmrcPath, lockfile.RedactErrorText(readErr.Error()))
			}
			pfVal, pfUncertain := scanner.ExtractNPMRCPNPMFile(data)
			if pfUncertain {
				return "", true, fmt.Sprintf("%s contains unsupported syntax; configured pnpmfile is uncertain", npmrcPath)
			}
			if strings.TrimSpace(pfVal) != "" {
				rawTarget := strings.ReplaceAll(strings.TrimSpace(pfVal), `\`, "/")
				if strings.HasPrefix(rawTarget, "/") || strings.Contains(rawTarget, "..") || strings.ContainsAny(rawTarget, "$*?[]") {
					return "", true, fmt.Sprintf("%s configures external or dynamic pnpmfile target", npmrcPath)
				}
				cleaned := path.Clean(strings.TrimPrefix(rawTarget, "./"))
				if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "../") {
					return "", true, fmt.Sprintf("%s configures unresolvable pnpmfile target", npmrcPath)
				}
				cfgPath := joinDirPath(dir, cleaned)
				cExists, cSym, cErr := pathExistsAtHead(rx, ref, cfgPath, symlinkSet)
				if cErr != nil {
					return "", true, fmt.Sprintf("could not inspect configured pnpmfile %s (%s)", cfgPath, lockfile.RedactErrorText(cErr.Error()))
				}
				if cExists || cSym {
					return cfgPath, false, ""
				}
				return "", false, ""
			}
		}
	}

	var order []string
	if !hasPNPM || major >= 11 {
		order = []string{".pnpmfile.mjs", ".pnpmfile.cjs"}
	} else {
		order = []string{".pnpmfile.cjs"}
	}
	for _, name := range order {
		p := joinDirPath(dir, name)
		ex, sym, pErr := pathExistsAtHead(rx, ref, p, symlinkSet)
		if pErr != nil {
			return "", true, fmt.Sprintf("could not inspect %s (%s)", p, lockfile.RedactErrorText(pErr.Error()))
		}
		if ex || sym {
			return p, false, ""
		}
	}
	return "", false, ""
}

func exactCaseNPMLockSelection(snap npmLockDirSnapshot) string {
	if snap.swState == npmFileEffective && path.Base(snap.swPath) == "npm-shrinkwrap.json" {
		return snap.swPath
	}
	if (snap.pkgState == npmFileEffective || snap.pkgState == npmFileEmpty) && path.Base(snap.pkgPath) == "package-lock.json" {
		return snap.pkgPath
	}
	if snap.swState == npmFileEmpty && path.Base(snap.swPath) == "npm-shrinkwrap.json" {
		return snap.swPath
	}
	return ""
}

func extractPNPMMajorVersion(pkgJSON []byte) (int, bool) {
	var doc struct {
		PackageManager string `json:"packageManager"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(pkgJSON, []byte{0xEF, 0xBB, 0xBF}), &doc); err != nil {
		return 0, false
	}
	pm := strings.TrimSpace(doc.PackageManager)
	if !strings.HasPrefix(strings.ToLower(pm), "pnpm@") {
		return 0, false
	}
	ver := strings.TrimPrefix(pm[len("pnpm@"):], "^")
	ver = strings.TrimPrefix(ver, "~")
	i := 0
	for i < len(ver) && ver[i] >= '0' && ver[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, false
	}
	maj, err := strconv.Atoi(ver[:i])
	if err != nil {
		return 0, false
	}
	return maj, true
}

func joinDirPath(dir, baseName string) string {
	if dir == "." || dir == "" {
		return baseName
	}
	return dir + "/" + baseName
}

type npmFileState int

const (
	npmFileAbsent npmFileState = iota
	npmFileEmpty
	npmFileEffective
	npmFileSymlink
	npmFileNonRegular
	npmFileAmbiguous
	npmFileErr
)

type npmLockDirSnapshot struct {
	swPath   string
	swState  npmFileState
	swErr    error
	swAmbig  []string
	pkgPath  string
	pkgState npmFileState
	pkgErr   error
	pkgAmbig []string
}

// inspectNPMLockDirAt inspects the immediate children of dir at ref (commit or working tree)
// to locate case-variant `npm-shrinkwrap.json` and `package-lock.json` entries, preserving
// their exact Git/filesystem paths, classifying directories/symlinks/0-byte files accurately,
// and reporting ambiguity if multiple case-colliding spellings exist.
func inspectNPMLockDirAt(rx repoExec, ref, dir string) npmLockDirSnapshot {
	workTreeRoot := rx.repoDir
	type cand struct {
		path  string
		state npmFileState
		err   error
	}
	var swCands, pkgCands []cand

	if ref != "" {
		var out []byte
		var err error
		if dir == "." || dir == "" {
			out, err = rx.runGit("ls-tree", "-l", "-z", ref)
		} else {
			out, err = rx.runGit("--literal-pathspecs", "ls-tree", "-l", "-z", ref, "--", dir+"/")
		}
		if err != nil {
			return npmLockDirSnapshot{swState: npmFileErr, swErr: err, pkgState: npmFileErr, pkgErr: err}
		}
		for _, entry := range bytes.Split(out, []byte{0}) {
			if len(entry) == 0 {
				continue
			}
			tab := bytes.IndexByte(entry, '\t')
			if tab <= 0 || tab+1 >= len(entry) {
				continue
			}
			entryPath := string(entry[tab+1:])
			baseLower := strings.ToLower(path.Base(entryPath))
			if baseLower != "npm-shrinkwrap.json" && baseLower != "package-lock.json" {
				continue
			}
			fields := strings.Fields(string(entry[:tab]))
			if len(fields) < 4 {
				err := fmt.Errorf("unexpected git ls-tree output for %s", entryPath)
				if baseLower == "npm-shrinkwrap.json" {
					return npmLockDirSnapshot{swPath: entryPath, swState: npmFileErr, swErr: err}
				}
				return npmLockDirSnapshot{pkgPath: entryPath, pkgState: npmFileErr, pkgErr: err}
			}
			mode, objType, sizeStr := fields[0], fields[1], fields[3]
			var st npmFileState
			switch {
			case mode == "120000":
				st = npmFileSymlink
			case objType != "blob" || (mode != "100644" && mode != "100755"):
				st = npmFileNonRegular
			default:
				if sizeStr == "BAD" {
					missErr := fmt.Errorf("%w: blob for %s is unavailable locally (partial clone / promisor object)", ErrMissingGitObject, entryPath)
					if baseLower == "npm-shrinkwrap.json" {
						return npmLockDirSnapshot{swPath: entryPath, swState: npmFileErr, swErr: missErr}
					}
					return npmLockDirSnapshot{pkgPath: entryPath, pkgState: npmFileErr, pkgErr: missErr}
				}
				sz, parseErr := strconv.ParseInt(sizeStr, 10, 64)
				if parseErr != nil {
					if baseLower == "npm-shrinkwrap.json" {
						return npmLockDirSnapshot{swPath: entryPath, swState: npmFileErr, swErr: parseErr}
					}
					return npmLockDirSnapshot{pkgPath: entryPath, pkgState: npmFileErr, pkgErr: parseErr}
				}
				if sz == 0 {
					st = npmFileEmpty
				} else {
					st = npmFileEffective
				}
			}
			if baseLower == "npm-shrinkwrap.json" {
				swCands = append(swCands, cand{path: entryPath, state: st})
			} else {
				pkgCands = append(pkgCands, cand{path: entryPath, state: st})
			}
		}
	} else {
		if workTreeRoot == nil {
			err := fmt.Errorf("verified repository handle unavailable")
			return npmLockDirSnapshot{swState: npmFileErr, swErr: err, pkgState: npmFileErr, pkgErr: err}
		}
		targetDir := workTreeRoot
		var opened []*safefs.Dir
		defer func() {
			for i := len(opened) - 1; i >= 0; i-- {
				_ = opened[i].Close()
			}
		}()
		if dir != "." && dir != "" {
			for _, part := range strings.Split(dir, "/") {
				if part == "" || part == "." {
					continue
				}
				sub, isSym, err := targetDir.OpenSubdirNoFollow(part)
				if err != nil {
					if !isSym && errors.Is(err, os.ErrNotExist) {
						return npmLockDirSnapshot{}
					}
					return npmLockDirSnapshot{swState: npmFileErr, swErr: err, pkgState: npmFileErr, pkgErr: err}
				}
				opened = append(opened, sub)
				targetDir = sub
			}
		}
		entries, err := targetDir.ReadEntries()
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return npmLockDirSnapshot{}
			}
			return npmLockDirSnapshot{swState: npmFileErr, swErr: err, pkgState: npmFileErr, pkgErr: err}
		}
		for _, e := range entries {
			baseLower := strings.ToLower(e.Name)
			if baseLower != "npm-shrinkwrap.json" && baseLower != "package-lock.json" {
				continue
			}
			entryPath := joinDirPath(dir, e.Name)
			var st npmFileState
			switch {
			case e.Err != nil:
				st = npmFileErr
			case e.Kind == safefs.EntrySymlink:
				st = npmFileSymlink
			case e.Kind != safefs.EntryRegular:
				st = npmFileNonRegular
			case e.Size == 0:
				st = npmFileEmpty
			default:
				st = npmFileEffective
			}
			if baseLower == "npm-shrinkwrap.json" {
				swCands = append(swCands, cand{path: entryPath, state: st, err: e.Err})
			} else {
				pkgCands = append(pkgCands, cand{path: entryPath, state: st, err: e.Err})
			}
		}
	}

	var snap npmLockDirSnapshot
	if len(swCands) > 1 {
		snap.swPath = swCands[0].path
		snap.swState = npmFileAmbiguous
		for _, c := range swCands {
			snap.swAmbig = append(snap.swAmbig, c.path)
		}
	} else if len(swCands) == 1 {
		snap.swPath = swCands[0].path
		snap.swState = swCands[0].state
		snap.swErr = swCands[0].err
	}
	if len(pkgCands) > 1 {
		snap.pkgPath = pkgCands[0].path
		snap.pkgState = npmFileAmbiguous
		for _, c := range pkgCands {
			snap.pkgAmbig = append(snap.pkgAmbig, c.path)
		}
	} else if len(pkgCands) == 1 {
		snap.pkgPath = pkgCands[0].path
		snap.pkgState = pkgCands[0].state
		snap.pkgErr = pkgCands[0].err
	}
	return snap
}

// loadBaselineLockfile reads and parses an existing baseline lockfile at baseRef.
// When the baseline lockfile cannot be read (e.g. exceeds size limit or git error) or
// cannot be parsed, it appends a VLT014 coverage finding and returns nil packages so callers
// can still perform independent head checks instead of silently losing same-version source comparison.
func loadBaselineLockfile(rx repoExec, baseRef, baseLockPath, reportFile string, limit int64, findings []finding.Finding) ([]lockfile.Package, []byte, []finding.Finding) {
	if baseRef == "" || baseLockPath == "" {
		return nil, nil, findings
	}
	baseData, readErr := readFileAt(rx, baseRef, baseLockPath, limit)
	if readErr != nil {
		findings = append(findings, finding.Finding{
			RuleID:        "VLT014",
			Severity:      finding.SeverityHigh,
			Category:      "coverage",
			Title:         "Baseline lockfile could not be read for diff comparison",
			Detail:        fmt.Sprintf("could not read baseline %s at %s (%s); same-version source swaps cannot be diffed against base", baseLockPath, baseRef, lockfile.RedactErrorText(readErr.Error())),
			File:          reportFile,
			CoverageCheck: "lockfiles",
		})
		return nil, nil, findings
	}
	if len(baseData) == 0 {
		return nil, baseData, findings
	}
	basePkgs, parseErr := lockfile.Parse(baseLockPath, baseData)
	if parseErr != nil {
		findings = append(findings, finding.Finding{
			RuleID:        "VLT014",
			Severity:      finding.SeverityHigh,
			Category:      "coverage",
			Title:         "Baseline lockfile could not be parsed for diff comparison",
			Detail:        fmt.Sprintf("could not parse baseline %s at %s (%s); same-version source swaps cannot be diffed against base", baseLockPath, baseRef, lockfile.RedactErrorText(parseErr.Error())),
			File:          reportFile,
			CoverageCheck: "lockfiles",
		})
		return nil, baseData, findings
	}
	return basePkgs, baseData, findings
}

// diffRemovedPrivateNPMRCScopes reports VLT004 when a diff removes a scoped `:registry`
// mapping OR an unscoped private `registry=` mapping (including deleting `.npmrc` or
// reverting to a public default registry) and the effective head fallback registry differs
// from the removed mapping.
func diffRemovedPrivateNPMRCScopes(filePath string, headData []byte, baseFindings, headFindings []finding.Finding) []finding.Finding {
	extractRegistryKey := func(f finding.Finding) (key string, isScoped bool, ok bool) {
		if f.RuleID != "VLT004" || !strings.HasPrefix(f.Fingerprint, "npmrc:") {
			return "", false, false
		}
		rest := strings.TrimPrefix(f.Fingerprint, "npmrc:")
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return "", false, false
		}
		key = rest[:eq]
		lowerKey := strings.ToLower(key)
		if strings.HasSuffix(lowerKey, ":registry") {
			return key, true, true
		}
		if lowerKey == "registry" {
			return key, false, true
		}
		return "", false, false
	}

	// Read the effective unscoped fallback registry directly from headData (even when it is
	// a default registry such as registry.yarnpkg.com suppressed from headFindings).
	fallbackRaw, headUncertain := scanner.ExtractNPMRCDefaultRegistry(headData)
	fallbackOrigin := lockfile.SourceOriginLabel(fallbackRaw)
	headScopes := map[string]bool{}
	headUnscopedKeys := map[string]bool{}
	for _, hf := range headFindings {
		if hf.RuleID == "VLT014" {
			headUncertain = true
		}
		if k, isScoped, ok := extractRegistryKey(hf); ok {
			if isScoped {
				headScopes[k] = true
			} else {
				headUnscopedKeys[k] = true
			}
		}
	}

	var out []finding.Finding
	seen := map[string]bool{}
	emittedBaseUnparseable := false
	for _, bf := range baseFindings {
		if bf.RuleID == "VLT014" {
			if !emittedBaseUnparseable {
				emittedBaseUnparseable = true
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Baseline .npmrc had unparseable settings (incomplete scope comparison)",
					Detail:      "baseline .npmrc contained unsupported syntax; verify no registry mapping was silently removed",
					File:        filePath,
					Fingerprint: "npmrc-base-unparseable:" + filePath,
				})
			}
			continue
		}
		k, isScoped, ok := extractRegistryKey(bf)
		if !ok || seen[k] {
			continue
		}
		if isScoped && headScopes[k] {
			continue
		}
		// Match exact lowercase `registry` (matching npm's case-preserving scalar keys)
		// so an unchanged uppercase `REGISTRY` never masks removal of lowercase `registry`.
		if !isScoped && headUnscopedKeys[k] {
			continue
		}
		seen[k] = true
		if headUncertain {
			title := fmt.Sprintf(".npmrc removed scoped registry mapping %s with uncertain fallback", k)
			if !isScoped {
				title = ".npmrc removed private default registry mapping with uncertain fallback"
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       title,
				Detail:      fmt.Sprintf("%s was removed from %s while head .npmrc contains unsupported syntax; verify effective fallback registry manually", k, filePath),
				File:        filePath,
				Fingerprint: "npmrc-removed-uncertain:" + k,
			})
			continue
		}
		// Skip if the removed mapping pointed to the exact same effective registry as the fallback.
		if sameRegistryURL(bf.RawSource, fallbackRaw) {
			continue
		}
		title := fmt.Sprintf(".npmrc removed scoped registry mapping %s", k)
		detail := fmt.Sprintf("%s: %s -> %s (removing scoped registry redirects installs to fallback registry)", k, bf.Source, fallbackOrigin)
		if !isScoped {
			title = ".npmrc removed private default registry mapping"
			detail = fmt.Sprintf("%s: %s -> %s (removing private default registry redirects installs to fallback registry)", k, bf.Source, fallbackOrigin)
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT004",
			Severity:    finding.SeverityHigh,
			Title:       title,
			Detail:      detail,
			File:        filePath,
			Ecosystem:   string(lockfile.EcosystemNPM),
			Source:      fallbackOrigin,
			RawSource:   fallbackRaw,
			Fingerprint: "npmrc-removed:" + k + "=" + bf.Source + "->" + fallbackOrigin,
		})
	}
	return out
}

func diffSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// diffRemovedYarnRegistries reports VLT004 when a diff removes a private registry mapping
// from .yarnrc.yml or .yarnrc (or reverts it to a standard public registry) and the effective
// head fallback registry differs from the removed mapping.
// diffRemovedPoetrySources reports HIGH VLT004 (NoRegistryAllow: true) when a diff removes
// a private/custom [[tool.poetry.source]] from pyproject.toml or redirects it to default PyPI,
// which can redirect poetry.lock index references to public PyPI (dependency confusion).
func diffRemovedPoetrySources(filePath string, baseData, headData []byte) []finding.Finding {
	baseSources, baseOK := scanner.ExtractPyProjectPoetrySources(filePath, baseData)
	if !baseOK || len(baseSources) == 0 {
		return nil
	}
	var headSources []scanner.PyProjectPoetrySource
	if len(headData) > 0 {
		var headOK bool
		headSources, headOK = scanner.ExtractPyProjectPoetrySources(filePath, headData)
		if !headOK {
			// Head already emits VLT014 from ScanFile.
			return nil
		}
	}
	headCustomByName := map[string]bool{}
	headDefaultByName := map[string]bool{}
	headCustomByURL := map[string]bool{}
	for _, s := range headSources {
		normName := strings.ToLower(s.Name)
		normURL := strings.TrimRight(s.URL, "/")
		if !s.IsDefault {
			if normName != "" {
				headCustomByName[normName] = true
			}
			if normURL != "" {
				headCustomByURL[normURL] = true
			}
		} else if normName != "" {
			headDefaultByName[normName] = true
		}
	}
	var out []finding.Finding
	seen := map[string]bool{}
	for _, s := range baseSources {
		if s.IsDefault {
			continue
		}
		normName := strings.ToLower(s.Name)
		normURL := strings.TrimRight(s.URL, "/")
		baseOrigin := lockfile.SourceOriginLabel(s.URL)
		if strings.HasPrefix(strings.ToLower(s.URL), "file:") {
			baseOrigin = "file:(local path)"
		}
		if normName != "" {
			if headCustomByName[normName] || seen["name:"+normName] {
				continue
			}
			seen["name:"+normName] = true
			safeName := scanner.FormatPoetrySourceName(s.Name)
			title := fmt.Sprintf("pyproject.toml removed private Poetry package source %q", safeName)
			if headDefaultByName[normName] {
				title = fmt.Sprintf("pyproject.toml redirected private Poetry package source %q to PyPI", safeName)
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           title,
				Detail:          fmt.Sprintf("[tool.poetry.source] %q (%s -> https://pypi.org/simple; verify packages were not redirected from private index to public PyPI)", safeName, baseOrigin),
				File:            filePath,
				Ecosystem:       string(lockfile.EcosystemPyPI),
				Source:          "https://pypi.org",
				NoRegistryAllow: true,
				Fingerprint:     "pyproject:poetry-source-removed=" + diffSHA256Hex(normName+"\x00"+normURL),
			})
			continue
		}
		if normURL != "" && !headCustomByURL[normURL] && !seen["url:"+normURL] {
			seen["url:"+normURL] = true
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           "pyproject.toml removed private Poetry package source",
				Detail:          fmt.Sprintf("[tool.poetry.source] (%s -> https://pypi.org/simple; verify packages were not redirected from private index to public PyPI)", baseOrigin),
				File:            filePath,
				Ecosystem:       string(lockfile.EcosystemPyPI),
				Source:          "https://pypi.org",
				NoRegistryAllow: true,
				Fingerprint:     "pyproject:poetry-source-removed=" + diffSHA256Hex("\x00"+normURL),
			})
		}
	}
	return out
}

func diffRemovedYarnRegistries(filePath string, baseData, headData []byte, isYML bool) []finding.Finding {
	var baseRegs, headRegs map[string]string
	var headScopes map[string]bool
	var headDefault string
	var baseUncertain, headUncertain bool
	if isYML {
		baseRegs, _, _, baseUncertain = scanner.ExtractYarnRCYMLRegistries(baseData)
		headRegs, headScopes, headDefault, headUncertain = scanner.ExtractYarnRCYMLRegistries(headData)
	} else {
		baseRegs, _, baseUncertain = scanner.ExtractYarnRCV1Registries(baseData)
		headRegs, headDefault, headUncertain = scanner.ExtractYarnRCV1Registries(headData)
	}

	cfgName := ".yarnrc"
	if isYML {
		cfgName = ".yarnrc.yml"
	}

	var out []finding.Finding
	if baseUncertain {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       fmt.Sprintf("Baseline %s had unparseable registry settings (incomplete diff comparison)", cfgName),
			Detail:      fmt.Sprintf("baseline %s contained unsupported syntax; verify no registry mapping was silently removed", cfgName),
			File:        filePath,
			Fingerprint: "yarnrc-base-unparseable:" + filePath,
		})
	}

	// Nested Yarn configs inherit removed registry keys (e.g. npmPublishRegistry,
	// npmAuditRegistry, npmScopes.*, or npmRegistryServer) from ancestor .yarnrc.yml /
	// .yarnrc files BEFORE falling back to another key in the same file. Whenever a key
	// is removed from a nested config, its effective inherited destination is uncertain
	// and must never be skipped via sameRegistryURL or suppressed by allow_registries.
	normFile := filepath.ToSlash(strings.TrimPrefix(filePath, "./"))
	isNestedCfg := path.Dir(normFile) != "." && path.Dir(normFile) != ""

	keys := make([]string, 0, len(baseRegs))
	for k := range baseRegs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		baseURL := baseRegs[k]
		// Only flag removal of non-standard (private/custom) registry mappings.
		if scanner.IsStandardYarnRegistryURL(baseURL) {
			continue
		}
		// Classic command-scoped registry flags (e.g. --install.registry) also suppress
		// standard public URLs in head scan via normalized key "registry".
		isTopLevel := k == "npmRegistryServer" || k == "npmPublishRegistry" || k == "npmAuditRegistry" || k == "registry" ||
			scanner.NormalizeYarnRCV1Key(k) == "registry"
		headURL, keyStillPresent := headRegs[k]
		if keyStillPresent {
			// If head still has a non-standard URL for this key, diffFindings reports any URL change.
			// If a top-level or Classic command-scoped registry reverted to a standard registry URL
			// (which head scan suppresses), fall through to report the redirect back to public default.
			if !(isTopLevel && scanner.IsStandardYarnRegistryURL(headURL)) {
				continue
			}
		}

		// Determine effective head fallback registry for this key.
		// In Yarn Berry, an npmScopes.<scope> entry present without npmRegistryServer defaults
		// to https://registry.yarnpkg.com (NOT top-level npmRegistryServer). When a key is
		// completely removed from a nested config, an ancestor RC file can still supply it.
		fallbackRaw := headDefault
		inheritedFallbackUncertain := false
		if keyStillPresent {
			fallbackRaw = headURL
		} else if isYML && strings.HasPrefix(k, "npmScopes.") && strings.HasSuffix(k, ".npmRegistryServer") {
			scope := strings.TrimSuffix(strings.TrimPrefix(k, "npmScopes."), ".npmRegistryServer")
			if headScopes[scope] {
				fallbackRaw = "https://registry.yarnpkg.com"
			} else if isNestedCfg {
				inheritedFallbackUncertain = true
			}
		} else if isNestedCfg {
			inheritedFallbackUncertain = true
		} else if isYML {
			if strings.HasSuffix(k, ".npmPublishRegistry") {
				if pub, ok := headRegs["npmPublishRegistry"]; ok {
					fallbackRaw = pub
				}
			} else if strings.HasSuffix(k, ".npmAuditRegistry") {
				if aud, ok := headRegs["npmAuditRegistry"]; ok {
					fallbackRaw = aud
				}
			}
		}

		safeKey := scanner.FormatYarnSafeLabel(k, 80)
		if headUncertain {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       fmt.Sprintf("%s removed registry mapping %s with uncertain fallback", cfgName, safeKey),
				Detail:      fmt.Sprintf("%s was removed from %s while head contains unsupported syntax; verify effective fallback registry manually", safeKey, filePath),
				File:        filePath,
				Fingerprint: "yarnrc-removed-uncertain:" + diffSHA256Hex(k),
			})
			continue
		}
		if !inheritedFallbackUncertain && sameRegistryURL(baseURL, fallbackRaw) {
			continue
		}

		baseOrigin := scanner.FormatYarnRemoteEndpoint(baseURL)
		fallbackOrigin := scanner.FormatYarnRemoteEndpoint(fallbackRaw)
		rawSrc := ""
		noAllow := true
		if inheritedFallbackUncertain {
			fallbackOrigin = "(inherited ancestor or https://registry.yarnpkg.com)"
		} else if !scanner.IsStandardYarnRegistryURL(fallbackRaw) && scanner.IsCleanAllowableYarnRegistryURL(fallbackRaw) {
			rawSrc = strings.TrimSpace(fallbackRaw)
			noAllow = false
		}
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        finding.SeverityHigh,
			Title:           fmt.Sprintf("%s removed private registry mapping %s", cfgName, safeKey),
			Detail:          fmt.Sprintf("%s: %s -> %s (removing private registry redirects installs/audits to fallback registry)", safeKey, baseOrigin, fallbackOrigin),
			File:            filePath,
			Ecosystem:       string(lockfile.EcosystemNPM),
			Source:          fallbackOrigin,
			RawSource:       rawSrc,
			NoRegistryAllow: noAllow,
			Fingerprint:     "yarnrc-removed:" + diffSHA256Hex(k+"\x00"+baseURL+"\x00"+fallbackOrigin+"\x00"+fallbackRaw),
		})
	}
	return out
}

// diffYarnRCYMLActivationRemovals reports when a diff removes hardening toggles in .yarnrc.yml
// (ignorePath: true or explicit empty injectEnvironmentFiles: []) that can reactivate an
// inherited yarnPath or pre-existing .env.yarn without modifying the target file itself.
func diffYarnRCYMLActivationRemovals(filePath string, baseData, headData []byte) []finding.Finding {
	baseSt := scanner.ExtractYarnRCYMLActivationState(baseData)
	headSt := scanner.ExtractYarnRCYMLActivationState(headData)
	var out []finding.Finding
	if baseSt.IgnorePathTrue && !headSt.IgnorePathTrue && !headSt.Uncertain {
		// If both base and head define yarnPath in this same file, yarnPath's own fingerprint
		// already surfaces the ignorePath activation in diffFindings.
		if !(baseSt.HasYarnPath && headSt.HasYarnPath) {
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml removed or disabled ignorePath safeguard",
				Detail:      "removing ignorePath: true can activate a yarnPath executable configured in this or an ancestor/child .yarnrc.yml",
				File:        filePath,
				Fingerprint: "yarnrc-removed-ignorePath:" + filePath,
			})
		}
	}
	if baseSt.InjectEnvExplicitZero && !headSt.InjectEnvExplicitZero && !headSt.Uncertain {
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    finding.SeverityHigh,
			Title:       ".yarnrc.yml re-enabled environment file injection",
			Detail:      "removing injectEnvironmentFiles: [] restores default .env.yarn loading",
			File:        filePath,
			Fingerprint: "yarnrc-reenabled-injectEnv:" + filePath,
		})
	}
	return out
}

type canonicalRegistryKey struct {
	scheme      string
	hostname    string
	port        string
	escapedPath string
	rawQuery    string
	rawFallback string
}

func sameRegistryURL(a, b string) bool {
	ka := parseCanonicalRegistryKey(a)
	kb := parseCanonicalRegistryKey(b)
	return ka != (canonicalRegistryKey{}) && ka == kb
}

func parseCanonicalRegistryKey(raw string) canonicalRegistryKey {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return canonicalRegistryKey{}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return canonicalRegistryKey{rawFallback: strings.TrimSuffix(trimmed, "/")}
	}
	scheme := strings.ToLower(u.Scheme)
	hostname := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return canonicalRegistryKey{
		scheme:      scheme,
		hostname:    hostname,
		port:        port,
		escapedPath: strings.TrimSuffix(u.EscapedPath(), "/"),
		rawQuery:    u.RawQuery,
	}
}

type repoFileIndex struct {
	ref             string
	loaded          bool
	loadErr         error
	fileSet         map[string]bool
	symlinkSet      map[string]bool
	submoduleSet    map[string]bool
	symlinkByLower  map[string][]string
	filesByLower    map[string][]string
	allByLower      map[string][]string
	prefixesByLower map[string][]string
}

func loadRepoFileIndex(rx repoExec, ref string, wtDeletedOnly map[string]bool) repoFileIndex {
	idx := repoFileIndex{
		ref:          ref,
		loaded:       true,
		fileSet:      map[string]bool{},
		symlinkSet:   map[string]bool{},
		submoduleSet: map[string]bool{},
	}
	allPaths := make(map[string]bool)
	if ref != "" {
		out, err := rx.runGit("ls-tree", "-r", "-z", ref)
		if err != nil {
			idx.loadErr = err
			return idx
		}
		for _, entry := range bytes.Split(out, []byte{0}) {
			if err := rx.ctx.Err(); err != nil {
				idx.loadErr = err
				return idx
			}
			if len(entry) == 0 {
				continue
			}
			tab := bytes.IndexByte(entry, '\t')
			if tab <= 0 || tab+1 >= len(entry) {
				continue
			}
			p := string(entry[tab+1:])
			if p == "" {
				continue
			}
			allPaths[p] = true
			switch {
			case bytes.HasPrefix(entry, []byte("120000 ")):
				idx.symlinkSet[p] = true
			case bytes.HasPrefix(entry, []byte("160000 ")):
				idx.submoduleSet[p] = true
			case bytes.HasPrefix(entry, []byte("100644 ")), bytes.HasPrefix(entry, []byte("100755 ")):
				idx.fileSet[p] = true
			}
		}
	} else {
		staged, err := rx.runGit("ls-files", "-s", "-z")
		if err != nil {
			idx.loadErr = err
			return idx
		}
		untracked, err := rx.runGit("ls-files", "--others", "--exclude-standard", "-z")
		if err != nil {
			idx.loadErr = fmt.Errorf("list untracked files: %w", err)
			return idx
		}
		idx.loadErr = idx.indexWorkingTree(rx, staged, untracked, wtDeletedOnly, allPaths)
		if idx.loadErr != nil {
			return idx
		}
	}
	idx.symlinkByLower = buildLowerIndex(rx.ctx, idx.symlinkSet)
	idx.filesByLower = buildLowerIndex(rx.ctx, idx.fileSet)
	idx.allByLower = buildLowerIndex(rx.ctx, allPaths)
	idx.prefixesByLower = buildLowerPrefixIndex(rx.ctx, allPaths)
	idx.loadErr = rx.ctx.Err()
	return idx
}

type dirPkgCacheKey struct {
	ref        string
	pkgPath    string
	requestDir string
	windowsSep bool
}

type pkgScopeCacheKey struct {
	ref     string
	pkgPath string
}

type nodeDirPkgMeta struct {
	mainRaw      string // raw normalized `main` relative path (for container path resolution)
	mainResolved string // lexically resolved relative to requestDir; "" means repo root
	hasMain      bool
	entryFields  map[string]json.RawMessage // other fields that select an OpenCode plugin entry
	repeatedKey  string                     // entry field that is set twice
	manifestSig  string                     // execution-relevant directory entry selector (`main`)
	errTitle     string
	errDetail    string
}

type nodePkgScopeMeta struct {
	scopeSig  string // execution-relevant controlling scope (`type` + order-preserving `imports`)
	errTitle  string
	errDetail string
}

type nodePackageScope struct {
	pkgPath  string
	links    []string
	scopeSig string
}

type nodeCovIssue struct {
	key    string
	title  string
	detail string
	file   string
}

type nodeModuleSelection struct {
	selectedFiles []string
	selectedLinks []string
	manifestPath  string
	manifestLinks []string
	manifestSig   string
	scopes        []nodePackageScope
	covIssues     []nodeCovIssue
}

var (
	nodeStockFileExts    = []string{"", ".js", ".json", ".node"}
	nodeStockIndexExts   = []string{"index.js", "index.json", "index.node"}
	bunEntryFileExts     = []string{"", ".tsx", ".jsx", ".mts", ".ts", ".mjs", ".js", ".cts", ".cjs", ".json"}
	bunEntryIndexExts    = []string{"index.tsx", "index.jsx", "index.mts", "index.ts", "index.mjs", "index.js", "index.cts", "index.cjs", "index.json"}
	bunPreloadFileOrders = [][]string{
		{".tsx", ".jsx", ".mts", ".ts", ".mjs", ".js", ".cts", ".cjs", ".json"},
		{".tsx", ".ts", ".jsx", ".cts", ".cjs", ".js", ".mjs", ".mts", ".json", ".node"},
	}
	bunPreloadIndexOrders = [][]string{
		{"index.tsx", "index.jsx", "index.mts", "index.ts", "index.mjs", "index.js", "index.cts", "index.cjs", "index.json"},
		{"index.tsx", "index.ts", "index.jsx", "index.cts", "index.cjs", "index.js", "index.mjs", "index.mts", "index.json", "index.node"},
	}
	tsxFileExts       = []string{"", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json", ".node"}
	tsxIndexExts      = []string{"index.ts", "index.tsx", "index.mts", "index.cts", "index.js", "index.jsx", "index.mjs", "index.cjs", "index.json", "index.node"}
	tsNodeJSExts      = []string{".js", ".json", ".node", ".cjs", ".mjs"}
	tsNodeTSExts      = []string{".ts", ".tsx", ".mts", ".cts"}
	tsNodeJSIndexExts = []string{"index.js", "index.json", "index.node", "index.cjs", "index.mjs"}
	tsNodeTSIndexExts = []string{"index.ts", "index.tsx", "index.mts", "index.cts"}
)

// bunReplacementTargets implements Bun's TypeScript extension replacement
// (src/resolver/resolver.zig): case-sensitive `.js`/`.jsx` -> `.ts`, `.tsx`, `.mts`, and `.mjs` -> `.mts`.
func bunReplacementTargets(base string) []string {
	switch {
	case strings.HasSuffix(base, ".js"):
		stem := base[:len(base)-3]
		return []string{stem + ".ts", stem + ".tsx", stem + ".mts"}
	case strings.HasSuffix(base, ".jsx"):
		stem := base[:len(base)-4]
		return []string{stem + ".ts", stem + ".tsx", stem + ".mts"}
	case strings.HasSuffix(base, ".mjs"):
		stem := base[:len(base)-4]
		return []string{stem + ".mts"}
	default:
		return nil
	}
}

// hasNestedMappedMountAhead reports whether stepping strictly downward from curCP through
// remaining (before any ".." segment) lands on a more specific mapped repository mount
// nested beneath an enclosing unmappable volume/bind mount (e.g. volume at /workspaces
// enclosing workspace bind at /workspaces/app).
func hasNestedMappedMountAhead(curCP string, remaining []string, wsTarget string, extraMounts []scanner.DevcontainerExtraMount) bool {
	if len(remaining) == 0 {
		return false
	}
	curClean := strings.TrimRight(path.Clean(curCP), "/")
	prefix := curClean + "/"
	var targets []string
	if wt := strings.TrimRight(path.Clean(wsTarget), "/"); wt != "" && strings.HasPrefix(wt, prefix) {
		targets = append(targets, wt)
	}
	for _, m := range extraMounts {
		if m.RepoSource == "" {
			continue
		}
		if mt := strings.TrimRight(path.Clean(m.Target), "/"); mt != "" && strings.HasPrefix(mt, prefix) {
			targets = append(targets, mt)
		}
	}
	if len(targets) == 0 {
		return false
	}
	probe := curClean
	for _, seg := range remaining {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return false
		}
		probe = probe + "/" + seg
		for _, t := range targets {
			if probe == t {
				return true
			}
		}
	}
	return false
}

type containerMountMatch struct {
	mountSource string // repo-relative bind source ("" for repo root)
	relSub      string // path relative to mount root inside container ("" when atMountRoot)
	matched     bool
	unmappable  bool
	atMountRoot bool
}

// resolveContainerPathInRepo walks containerPath component by component in container space,
// applying longest-prefix devcontainer mount transitions at every step BEFORE checking whether
// the backing repo path is a symlink, and resolving host-side symlinks inside any bind-mount
// source path (retaining traversed links or failing closed if unsafe).
// Returns (resolvedHostPath, resolvedContainerPath, traversedLinks, unsafeReason).
func resolveContainerPathInRepo(
	rx repoExec,
	idx *repoFileIndex,
	containerPath, wsTarget, wsSource string,
	extraMounts []scanner.DevcontainerExtraMount,
	caseInsensitive bool,
) (string, string, []string, string) {
	workTreeRoot := rx.repoDir
	const (
		maxSymlinkHops        = 8
		maxHookPathBytes      = 4096
		maxHookPathComponents = 64
	)
	if containerPath == "" || !strings.HasPrefix(containerPath, "/") {
		return "", "", nil, ""
	}
	if len(containerPath) > maxHookPathBytes {
		return "", "", nil, "container path exceeds maximum safe length"
	}
	remaining := strings.Split(strings.TrimPrefix(containerPath, "/"), "/")
	if len(remaining) > maxHookPathComponents {
		return "", "", nil, "container path exceeds maximum component count"
	}
	var resolvedCP []string
	var traversed []string
	seenTraversed := map[string]bool{}
	addTraversed := func(link string) {
		if link != "" && !seenTraversed[link] {
			seenTraversed[link] = true
			traversed = append(traversed, link)
		}
	}
	resolvedMountSources := map[string]string{}
	resolveHostForMount := func(m containerMountMatch, curCP string) (string, string) {
		if m.unmappable {
			return "", fmt.Sprintf("container path %s enters an unmappable mount", curCP)
		}
		if !m.matched {
			return "", ""
		}
		effSource := m.mountSource
		if effSource != "" {
			if cached, ok := resolvedMountSources[effSource]; ok {
				effSource = cached
			} else {
				physSrc, srcLinks, srcUnsafe := resolveHookTargetInRepo(
					rx, idx.ref, idx.symlinkSet, idx.symlinkByLower, idx.prefixesByLower, effSource, caseInsensitive,
				)
				for _, l := range srcLinks {
					addTraversed(l)
				}
				if srcUnsafe != "" {
					return "", fmt.Sprintf("devcontainer mount source %s for %s could not be resolved safely: %s", effSource, curCP, srcUnsafe)
				}
				resolvedMountSources[effSource] = physSrc
				effSource = physSrc
			}
		}
		if m.relSub == "" {
			return effSource, ""
		}
		if effSource == "" {
			return m.relSub, ""
		}
		return path.Clean(effSource + "/" + m.relSub), ""
	}

	hops := 0
	steps := 0

	for len(remaining) > 0 {
		steps++
		if steps > maxHookPathComponents*2 || len(resolvedCP)+len(remaining) > maxHookPathComponents*2 {
			return "", "", traversed, "container path resolution exceeded component limit"
		}
		comp := remaining[0]
		remaining = remaining[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			if len(resolvedCP) > 0 {
				resolvedCP = resolvedCP[:len(resolvedCP)-1]
			}
			continue
		}
		resolvedCP = append(resolvedCP, comp)
		curCP := "/" + strings.Join(resolvedCP, "/")
		if len(curCP) > maxHookPathBytes {
			return "", "", traversed, "expanded container path exceeds maximum safe length"
		}
		mm := mapContainerPathToHost(curCP, wsTarget, wsSource, extraMounts)
		if mm.unmappable && hasNestedMappedMountAhead(curCP, remaining, wsTarget, extraMounts) {
			continue
		}
		hostPrefix, hostErr := resolveHostForMount(mm, curCP)
		if hostErr != "" {
			return "", "", traversed, hostErr
		}
		// At the exact mount root boundary, host-side symlinks in the mount source were
		// already resolved by Docker at mount time via resolveHostForMount above.
		if !mm.matched || mm.atMountRoot || hostPrefix == "" {
			continue
		}
		linkPath := ""
		if caseInsensitive && idx.symlinkByLower != nil {
			lowerPrefix := strings.ToLower(hostPrefix)
			cands := idx.symlinkByLower[lowerPrefix]
			if len(cands) > 1 {
				return "", "", traversed, fmt.Sprintf("ambiguous case-colliding symlink paths for %s (%s)", hostPrefix, strings.Join(cands, ", "))
			}
			if len(cands) == 1 {
				if idx.prefixesByLower != nil && len(idx.prefixesByLower[lowerPrefix]) > 1 {
					return "", "", traversed, fmt.Sprintf("ambiguous case-colliding symlink and directory paths for %s (%s)", hostPrefix, strings.Join(idx.prefixesByLower[lowerPrefix], ", "))
				}
				linkPath = cands[0]
			}
		}
		if linkPath == "" && idx.symlinkSet[hostPrefix] {
			linkPath = hostPrefix
		}
		if linkPath == "" && idx.ref == "" && workTreeRoot != nil && workTreeRoot.IsSymlink(hostPrefix) {
			linkPath = hostPrefix
		}
		if linkPath == "" {
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", "", traversed, "symlink chain exceeded maximum resolution depth"
		}
		addTraversed(linkPath)
		linkTarget, err := readSymlinkTargetNoFollow(rx, idx.ref, linkPath)
		if err != nil {
			return "", "", traversed, fmt.Sprintf("unable to read symlink %s safely", linkPath)
		}
		if linkTarget == "" || strings.ContainsAny(linkTarget, "\\\x00\r\n") {
			return "", "", traversed, fmt.Sprintf("symlink %s has unsupported target syntax", linkPath)
		}
		if len(linkTarget) > maxHookPathBytes {
			return "", "", traversed, fmt.Sprintf("symlink %s target exceeds maximum safe length", linkPath)
		}
		if len(linkTarget) >= 2 && linkTarget[1] == ':' {
			return "", "", traversed, fmt.Sprintf("symlink %s points to absolute or external target", linkPath)
		}
		if strings.HasPrefix(linkTarget, "/") {
			resolvedCP = nil
			targetParts := strings.Split(strings.TrimPrefix(linkTarget, "/"), "/")
			if len(targetParts)+len(remaining) > maxHookPathComponents*2 {
				return "", "", traversed, "expanded container path exceeds maximum component count"
			}
			remaining = append(targetParts, remaining...)
			continue
		}
		resolvedCP = resolvedCP[:len(resolvedCP)-1]
		targetParts := strings.Split(linkTarget, "/")
		if len(resolvedCP)+len(targetParts)+len(remaining) > maxHookPathComponents*2 {
			return "", "", traversed, "expanded container path exceeds maximum component count"
		}
		remaining = append(targetParts, remaining...)
	}

	finalCP := "/" + strings.Join(resolvedCP, "/")
	finalMatch := mapContainerPathToHost(finalCP, wsTarget, wsSource, extraMounts)
	finalHost, finalErr := resolveHostForMount(finalMatch, finalCP)
	if finalErr != "" {
		return "", "", traversed, finalErr
	}
	if !finalMatch.matched {
		if len(traversed) > 0 {
			return "", "", traversed, fmt.Sprintf("symlink target %s escapes mapped repository mounts", finalCP)
		}
		return "", "", traversed, ""
	}
	return finalHost, finalCP, traversed, ""
}

// mapContainerPathToHost selects the longest matching mount target across BOTH the
// primary workspace mount (wsTarget -> wsSource) and extraMounts (matching devcontainerMountTable.bestMountIndex).
func mapContainerPathToHost(cp, wsTarget, wsSource string, extraMounts []scanner.DevcontainerExtraMount) containerMountMatch {
	if cp == "" || wsTarget == "" {
		return containerMountMatch{}
	}
	if wsSource == "." {
		wsSource = ""
	}
	cleanCP := path.Clean(cp)
	bestLen := -1
	var best containerMountMatch

	wt := strings.TrimRight(path.Clean(wsTarget), "/")
	if wt != "" {
		if cleanCP == wt {
			bestLen = len(wt)
			best = containerMountMatch{
				mountSource: wsSource,
				matched:     true,
				atMountRoot: true,
			}
		} else if strings.HasPrefix(cleanCP, wt+"/") {
			bestLen = len(wt)
			best = containerMountMatch{
				mountSource: wsSource,
				relSub:      strings.TrimPrefix(cleanCP, wt+"/"),
				matched:     true,
			}
		}
	}

	for _, m := range extraMounts {
		mt := strings.TrimRight(path.Clean(m.Target), "/")
		if mt == "" {
			continue
		}
		isExact := cleanCP == mt
		if !isExact && !strings.HasPrefix(cleanCP, mt+"/") {
			continue
		}
		if len(mt) < bestLen {
			continue
		}
		bestLen = len(mt)
		if m.RepoSource == "" {
			best = containerMountMatch{
				matched:     true,
				unmappable:  true,
				atMountRoot: isExact,
			}
			continue
		}
		src := m.RepoSource
		if src == "." {
			src = ""
		}
		sub := ""
		if !isExact {
			sub = strings.TrimPrefix(cleanCP, mt+"/")
		}
		best = containerMountMatch{
			mountSource: src,
			relSub:      sub,
			matched:     true,
			atMountRoot: isExact,
		}
	}
	return best
}

// lexicalCleanRepoSpec performs lexical `..` resolution on a repo-relative Node module
// specifier BEFORE filesystem symlink traversal (matching Node's path.resolve before lookup).
// Returns ("", false) if `..` escapes above the repository root.
func lexicalCleanRepoSpec(spec string) (string, bool) {
	if spec == "" || spec == "." {
		return ".", true
	}
	var segs []string
	for _, seg := range strings.Split(spec, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segs) == 0 {
				return "", false
			}
			segs = segs[:len(segs)-1]
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return ".", true
	}
	return strings.Join(segs, "/"), true
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func samePackageScopes(a, b []nodePackageScope) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].pkgPath != b[i].pkgPath || a[i].scopeSig != b[i].scopeSig {
			return false
		}
	}
	return true
}

func compactRawJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

func resolveNodeModuleAtSnapshot(
	rx repoExec,
	idx *repoFileIndex,
	manifest, hookName, spec, nodeBaseDir, nodeSpec string,
	dirOnly bool,
	runtime string,
	caseInsensitive bool,
	dcContainerPath, dcBaseDir, dcWorkspaceTarget, dcWorkspaceSource string,
	dcExtraMounts []scanner.DevcontainerExtraMount,
	cache map[dirPkgCacheKey]nodeDirPkgMeta,
	scopeCache map[pkgScopeCacheKey]nodePkgScopeMeta,
) nodeModuleSelection {
	var sel nodeModuleSelection
	if idx == nil || idx.loadErr != nil {
		return sel
	}
	const (
		maxMainFieldBytes = 4096
		maxMainComponents = 64
	)

	inContainer := dcContainerPath != "" && (dcWorkspaceTarget != "" || len(dcExtraMounts) > 0)
	var baseDirLinks []string
	var targetCP string

	if inContainer {
		if dcBaseDir != "" && nodeSpec != "" {
			_, resolvedBaseCP, links, unsafeReason := resolveContainerPathInRepo(
				rx, idx, dcBaseDir, dcWorkspaceTarget, dcWorkspaceSource, dcExtraMounts, caseInsensitive,
			)
			if unsafeReason != "" {
				sel.covIssues = append(sel.covIssues, nodeCovIssue{
					key:    "node-mod-cwd-sym:" + manifest + "|" + dcBaseDir,
					title:  fmt.Sprintf("Working directory %s for Node hook could not be resolved safely", dcBaseDir),
					detail: fmt.Sprintf("referenced by %s (%s): %s", manifest, hookName, unsafeReason),
					file:   manifest,
				})
				return sel
			}
			baseDirLinks = links
			if resolvedBaseCP != "" {
				targetCP = path.Clean(strings.TrimRight(resolvedBaseCP, "/") + "/" + nodeSpec)
			} else {
				targetCP = path.Clean(dcContainerPath)
			}
		} else {
			targetCP = path.Clean(dcContainerPath)
		}
	} else {
		// Resolve physical working directory (`cd -P` / symlinked cwd) FIRST, then apply
		// Node's lexical normalization to the module operand BEFORE the bounded symlink walk.
		toClean := spec
		if nodeBaseDir != "" && nodeSpec != "" {
			physBase, links, unsafeReason := resolveHookTargetInRepo(
				rx, idx.ref, idx.symlinkSet, idx.symlinkByLower, idx.prefixesByLower, nodeBaseDir, caseInsensitive,
			)
			if unsafeReason != "" {
				sel.covIssues = append(sel.covIssues, nodeCovIssue{
					key:    "node-mod-cwd-sym:" + manifest + "|" + nodeBaseDir,
					title:  fmt.Sprintf("Working directory %s for Node hook traverses an unverified symlink", nodeBaseDir),
					detail: fmt.Sprintf("referenced by %s (%s): %s", manifest, hookName, unsafeReason),
					file:   manifest,
				})
				return sel
			}
			baseDirLinks = links
			if physBase != "" {
				toClean = physBase + "/" + nodeSpec
			} else {
				toClean = nodeSpec
			}
		} else if nodeSpec != "" {
			toClean = nodeSpec
		}
		cleanSpec, okSpec := lexicalCleanRepoSpec(toClean)
		if !okSpec {
			sel.covIssues = append(sel.covIssues, nodeCovIssue{
				key:    "node-mod-escape:" + manifest + "|" + spec,
				title:  "Node module specifier escapes repository boundary",
				detail: fmt.Sprintf("referenced by %s (%s): inspect module target manually", manifest, hookName),
				file:   manifest,
			})
			return sel
		}
		spec = cleanSpec
	}

	fileExts := nodeStockFileExts
	indexExts := nodeStockIndexExts
	switch runtime {
	case "bun":
		fileExts = bunEntryFileExts
		indexExts = bunEntryIndexExts
	case "tsx":
		fileExts = tsxFileExts
		indexExts = tsxIndexExts
	}

	// resolveCandidateFile resolves a candidate (container path when inContainer, host repo
	// path otherwise), applying container mount transitions at every component BEFORE symlink
	// traversal, and returns (matchedHostFiles, resolvedContainerPaths, traversedLinks, found).
	resolveCandidateFile := func(cand string) ([]string, []string, []string, bool) {
		var resolved string
		var resolvedCP string
		var traversed []string
		var unsafeReason string
		if inContainer {
			resolved, resolvedCP, traversed, unsafeReason = resolveContainerPathInRepo(
				rx, idx, cand, dcWorkspaceTarget, dcWorkspaceSource, dcExtraMounts, caseInsensitive,
			)
		} else {
			resolved, traversed, unsafeReason = resolveHookTargetInRepo(
				rx, idx.ref, idx.symlinkSet, idx.symlinkByLower, idx.prefixesByLower, cand, caseInsensitive,
			)
		}
		if unsafeReason != "" {
			sel.covIssues = append(sel.covIssues, nodeCovIssue{
				key:    "node-mod-sym:" + manifest + "|" + cand,
				title:  fmt.Sprintf("Node module target %s could not be resolved safely", cand),
				detail: fmt.Sprintf("referenced by %s (%s): %s", manifest, hookName, unsafeReason),
				file:   manifest,
			})
			return nil, nil, traversed, false
		}
		if resolved == "" {
			return nil, nil, nil, false
		}
		if !caseInsensitive {
			if idx.fileSet[resolved] {
				var cps []string
				if resolvedCP != "" {
					cps = []string{resolvedCP}
				}
				return []string{resolved}, cps, traversed, true
			}
			return nil, nil, nil, false
		}
		cands := idx.filesByLower[strings.ToLower(resolved)]
		if len(cands) > 1 {
			sel.covIssues = append(sel.covIssues, nodeCovIssue{
				key:    "node-mod-case:" + manifest + "|" + strings.ToLower(resolved),
				title:  fmt.Sprintf("Windows Node module target %s matches multiple case-colliding paths", resolved),
				detail: fmt.Sprintf("referenced by %s (%s); matching paths: %s", manifest, hookName, strings.Join(cands, ", ")),
				file:   resolved,
			})
			var cps []string
			if resolvedCP != "" {
				cps = []string{resolvedCP}
			}
			return cands, cps, traversed, true
		}
		if len(cands) == 1 {
			var cps []string
			if resolvedCP != "" {
				cps = []string{resolvedCP}
			}
			return cands, cps, traversed, true
		}
		return nil, nil, nil, false
	}

	tryLoadAsFile := func(base string) ([]string, []string, []string, bool) {
		if runtime == "ts-node" {
			if files, cps, links, ok := resolveCandidateFile(base); ok {
				return files, cps, links, true
			}
			var jsFiles, jsCPs, jsLinks []string
			hasJS := false
			for _, ext := range tsNodeJSExts {
				if files, cps, links, ok := resolveCandidateFile(base + ext); ok {
					jsFiles, jsCPs, jsLinks, hasJS = files, cps, links, true
					break
				}
			}
			var tsFiles, tsCPs, tsLinks []string
			hasTS := false
			for _, ext := range tsNodeTSExts {
				if files, cps, links, ok := resolveCandidateFile(base + ext); ok {
					tsFiles, tsCPs, tsLinks, hasTS = files, cps, links, true
					break
				}
			}
			if hasJS && hasTS {
				sel.covIssues = append(sel.covIssues, nodeCovIssue{
					key:    "ts-node-ambig:" + manifest + "|" + base,
					title:  fmt.Sprintf("Ambiguous ts-node module resolution for %s", base),
					detail: fmt.Sprintf("referenced by %s (%s): both JavaScript (%s) and TypeScript (%s) candidates exist; preferTsExts configuration determines precedence", manifest, hookName, strings.Join(jsFiles, ", "), strings.Join(tsFiles, ", ")),
					file:   base,
				})
				combinedFiles := append(append([]string(nil), jsFiles...), tsFiles...)
				combinedCPs := append(append([]string(nil), jsCPs...), tsCPs...)
				combinedLinks := append(append([]string(nil), jsLinks...), tsLinks...)
				return combinedFiles, combinedCPs, combinedLinks, true
			}
			if hasJS {
				return jsFiles, jsCPs, jsLinks, true
			}
			if hasTS {
				return tsFiles, tsCPs, tsLinks, true
			}
			return nil, nil, nil, false
		}
		if runtime == "bun-preload" {
			if files, cps, links, ok := resolveCandidateFile(base); ok {
				return files, cps, links, true
			}
			seenFile := map[string]bool{}
			seenCP := map[string]bool{}
			seenLink := map[string]bool{}
			var outFiles, outCPs, outLinks []string
			for _, order := range bunPreloadFileOrders {
				for _, ext := range order {
					if files, cps, links, ok := resolveCandidateFile(base + ext); ok {
						for _, f := range files {
							if !seenFile[f] {
								seenFile[f] = true
								outFiles = append(outFiles, f)
							}
						}
						for _, cp := range cps {
							if !seenCP[cp] {
								seenCP[cp] = true
								outCPs = append(outCPs, cp)
							}
						}
						for _, l := range links {
							if !seenLink[l] {
								seenLink[l] = true
								outLinks = append(outLinks, l)
							}
						}
						break
					}
				}
			}
			if len(outFiles) > 0 {
				sort.Strings(outFiles)
				return outFiles, outCPs, outLinks, true
			}
			for _, repl := range bunReplacementTargets(base) {
				if files, cps, links, ok := resolveCandidateFile(repl); ok {
					return files, cps, links, true
				}
			}
			return nil, nil, nil, false
		}
		for _, ext := range fileExts {
			if files, cps, links, ok := resolveCandidateFile(base + ext); ok {
				return files, cps, links, true
			}
		}
		if runtime == "bun" {
			for _, repl := range bunReplacementTargets(base) {
				if files, cps, links, ok := resolveCandidateFile(repl); ok {
					return files, cps, links, true
				}
			}
		}
		return nil, nil, nil, false
	}

	tryLoadIndex := func(dir string) ([]string, []string, []string, bool) {
		prefix := ""
		if inContainer {
			prefix = strings.TrimRight(dir, "/") + "/"
		} else if dir != "" && dir != "." {
			prefix = dir + "/"
		}
		if runtime == "ts-node" {
			var jsFiles, jsCPs, jsLinks []string
			hasJS := false
			for _, idxName := range tsNodeJSIndexExts {
				if files, cps, links, ok := resolveCandidateFile(prefix + idxName); ok {
					jsFiles, jsCPs, jsLinks, hasJS = files, cps, links, true
					break
				}
			}
			var tsFiles, tsCPs, tsLinks []string
			hasTS := false
			for _, idxName := range tsNodeTSIndexExts {
				if files, cps, links, ok := resolveCandidateFile(prefix + idxName); ok {
					tsFiles, tsCPs, tsLinks, hasTS = files, cps, links, true
					break
				}
			}
			if hasJS && hasTS {
				sel.covIssues = append(sel.covIssues, nodeCovIssue{
					key:    "ts-node-ambig-idx:" + manifest + "|" + dir,
					title:  fmt.Sprintf("Ambiguous ts-node directory index resolution for %s", dir),
					detail: fmt.Sprintf("referenced by %s (%s): both JavaScript (%s) and TypeScript (%s) index files exist; preferTsExts configuration determines precedence", manifest, hookName, strings.Join(jsFiles, ", "), strings.Join(tsFiles, ", ")),
					file:   dir,
				})
				combinedFiles := append(append([]string(nil), jsFiles...), tsFiles...)
				combinedCPs := append(append([]string(nil), jsCPs...), tsCPs...)
				combinedLinks := append(append([]string(nil), jsLinks...), tsLinks...)
				return combinedFiles, combinedCPs, combinedLinks, true
			}
			if hasJS {
				return jsFiles, jsCPs, jsLinks, true
			}
			if hasTS {
				return tsFiles, tsCPs, tsLinks, true
			}
			return nil, nil, nil, false
		}
		if runtime == "bun-preload" {
			seenFile := map[string]bool{}
			seenCP := map[string]bool{}
			seenLink := map[string]bool{}
			var outFiles, outCPs, outLinks []string
			for _, order := range bunPreloadIndexOrders {
				for _, idxName := range order {
					if files, cps, links, ok := resolveCandidateFile(prefix + idxName); ok {
						for _, f := range files {
							if !seenFile[f] {
								seenFile[f] = true
								outFiles = append(outFiles, f)
							}
						}
						for _, cp := range cps {
							if !seenCP[cp] {
								seenCP[cp] = true
								outCPs = append(outCPs, cp)
							}
						}
						for _, l := range links {
							if !seenLink[l] {
								seenLink[l] = true
								outLinks = append(outLinks, l)
							}
						}
						break
					}
				}
			}
			if len(outFiles) > 0 {
				sort.Strings(outFiles)
				return outFiles, outCPs, outLinks, true
			}
			return nil, nil, nil, false
		}
		for _, idxName := range indexExts {
			if files, cps, links, ok := resolveCandidateFile(prefix + idxName); ok {
				return files, cps, links, true
			}
		}
		return nil, nil, nil, false
	}

	// attachControllingScopes records the nearest ancestor `package.json` controlling
	// `type` and `imports` for every selected entry file. Inside a devcontainer, starts from
	// each resolved container entry path (after symlink resolution!) and maps each container
	// ancestor `package.json` through the mount table.
	attachControllingScopes := func(resolvedEntryCPs []string) {
		if len(sel.selectedFiles) == 0 {
			return
		}
		seenScope := map[string]bool{}
		recordScopePkg := func(pkgFiles, pkgLinks []string) {
			for _, pkgPath := range pkgFiles {
				if seenScope[pkgPath] {
					continue
				}
				seenScope[pkgPath] = true
				sck := pkgScopeCacheKey{ref: idx.ref, pkgPath: pkgPath}
				smeta, cached := scopeCache[sck]
				if !cached {
					smeta = loadNodePkgScopeMeta(rx, idx.ref, pkgPath)
					scopeCache[sck] = smeta
				}
				if smeta.errTitle != "" {
					sel.covIssues = append(sel.covIssues, nodeCovIssue{
						key:    "node-pkg-scope-err:" + manifest + "|" + pkgPath,
						title:  smeta.errTitle,
						detail: fmt.Sprintf("controlling package scope for %s (%s): %s", manifest, hookName, smeta.errDetail),
						file:   pkgPath,
					})
				}
				sel.scopes = append(sel.scopes, nodePackageScope{
					pkgPath:  pkgPath,
					links:    pkgLinks,
					scopeSig: smeta.scopeSig,
				})
			}
		}

		if inContainer && len(resolvedEntryCPs) > 0 {
			for _, entryCP := range resolvedEntryCPs {
				cDir := path.Dir(path.Clean(entryCP))
				for {
					if path.Base(cDir) == "node_modules" {
						break
					}
					candCP := path.Clean(strings.TrimRight(cDir, "/") + "/package.json")
					mm := mapContainerPathToHost(candCP, dcWorkspaceTarget, dcWorkspaceSource, dcExtraMounts)
					if mm.unmappable {
						sel.covIssues = append(sel.covIssues, nodeCovIssue{
							key:    "node-dc-scope-mount:" + manifest + "|" + candCP,
							title:  fmt.Sprintf("Controlling package scope %s is overridden by an unmappable container mount", candCP),
							detail: fmt.Sprintf("referenced by %s (%s): inspect container mount for %s manually", manifest, hookName, candCP),
							file:   manifest,
						})
						break
					}
					if mm.matched {
						if pkgFiles, _, pkgLinks, ok := resolveCandidateFile(candCP); ok {
							recordScopePkg(pkgFiles, pkgLinks)
							break
						}
					}
					if cDir == "/" || cDir == "." || cDir == "" {
						break
					}
					next := path.Dir(cDir)
					if next == cDir {
						break
					}
					cDir = next
				}
			}
			sort.Slice(sel.scopes, func(i, j int) bool { return sel.scopes[i].pkgPath < sel.scopes[j].pkgPath })
			return
		}

		for _, entryFile := range sel.selectedFiles {
			dir := path.Dir(entryFile)
			if dir == "." {
				dir = ""
			}
			for {
				if dir != "" && path.Base(dir) == "node_modules" {
					break
				}
				cand := "package.json"
				if dir != "" {
					cand = dir + "/package.json"
				}
				if pkgFiles, _, pkgLinks, ok := resolveCandidateFile(cand); ok {
					recordScopePkg(pkgFiles, pkgLinks)
					break
				}
				if dir == "" {
					break
				}
				next := path.Dir(dir)
				if next == "." {
					next = ""
				}
				if next == dir {
					break
				}
				dir = next
			}
		}
		sort.Slice(sel.scopes, func(i, j int) bool { return sel.scopes[i].pkgPath < sel.scopes[j].pkgPath })
	}

	loadDirPkgMeta := func(pkgPath, requestDir string) nodeDirPkgMeta {
		ck := dirPkgCacheKey{
			ref:        idx.ref,
			pkgPath:    pkgPath,
			requestDir: requestDir,
			windowsSep: caseInsensitive,
		}
		meta, cached := cache[ck]
		if !cached {
			meta = loadNodeDirPkgMeta(rx, idx.ref, pkgPath, requestDir, caseInsensitive, maxMainFieldBytes, maxMainComponents)
			cache[ck] = meta
		}
		if meta.errTitle != "" {
			sel.covIssues = append(sel.covIssues, nodeCovIssue{
				key:    "node-dir-pkg-err:" + manifest + "|" + pkgPath,
				title:  meta.errTitle,
				detail: fmt.Sprintf("referenced by %s (%s): %s", manifest, hookName, meta.errDetail),
				file:   pkgPath,
			})
		}
		return meta
	}

	targetBase := spec
	if inContainer {
		targetBase = targetCP
	}

	if runtime == "opencode" {
		resolver := openCodePluginResolver{
			windowsSep: caseInsensitive,
			loadMeta:   loadDirPkgMeta,
			file: func(p string) ([]string, []string) {
				files, _, links, ok := resolveCandidateFile(p)
				if !ok {
					return nil, nil
				}
				return files, links
			},
			isDir: func(p string) bool {
				resolved, _, unsafeReason := resolveHookTargetInRepo(
					rx, idx.ref, idx.symlinkSet, idx.symlinkByLower, idx.prefixesByLower, p, caseInsensitive,
				)
				if unsafeReason != "" || resolved == "" {
					return unsafeReason == ""
				}
				return slices.ContainsFunc(idx.prefixesByLower[strings.ToLower(resolved)], func(name string) bool {
					return !idx.fileSet[name] && (caseInsensitive || name == resolved)
				})
			},
		}
		resolver.selectPlugin(spec)
		sel.selectedFiles, sel.selectedLinks = resolver.files, resolver.links
		for _, pkgPath := range slices.Sorted(maps.Keys(resolver.unresolved)) {
			sel.covIssues = append(sel.covIssues, nodeCovIssue{
				key:    "opencode-plugin-entry:" + manifest + "|" + pkgPath,
				title:  fmt.Sprintf("OpenCode plugin entry in %s could not be resolved", pkgPath),
				detail: fmt.Sprintf("referenced by %s (%s): %s", manifest, hookName, resolver.unresolved[pkgPath]),
				file:   pkgPath,
			})
		}
		attachControllingScopes(nil)
		sel.scopes = append(sel.scopes, resolver.packages...)
		return sel
	}

	// Step 1: LOAD_AS_FILE(targetBase) (skipped for repo/container root and directory-only requests).
	if !dirOnly && targetBase != "." && targetBase != "/" {
		if files, cps, links, ok := tryLoadAsFile(targetBase); ok {
			sel.selectedFiles = files
			sel.selectedLinks = append(append([]string(nil), baseDirLinks...), links...)
			attachControllingScopes(cps)
			return sel
		}
	}

	// Step 2: LOAD_AS_DIRECTORY(targetBase) -> read package.json (through mount+symlink walker),
	// resolve `main` lexically relative to the REQUESTED directory (matching Node's
	// loader.js `path.resolve(requestPath, main)`), then walk mounts+symlinks via LOAD_AS_FILE/LOAD_INDEX.
	pkgCand := "package.json"
	requestDir := ""
	if inContainer {
		pkgCand = path.Clean(strings.TrimRight(targetCP, "/") + "/package.json")
		requestDir = strings.TrimPrefix(targetCP, "/")
	} else if spec != "." {
		pkgCand = spec + "/package.json"
		requestDir = spec
	}
	if pkgFiles, _, pkgLinks, ok := resolveCandidateFile(pkgCand); ok {
		actualPkgPath := pkgFiles[0]
		sel.manifestPath = actualPkgPath
		sel.manifestLinks = append(append([]string(nil), baseDirLinks...), pkgLinks...)

		meta := loadDirPkgMeta(actualPkgPath, requestDir)
		sel.manifestSig = meta.manifestSig
		if meta.hasMain {
			mainLookup := meta.mainResolved
			if inContainer {
				mainLookup = path.Clean(strings.TrimRight(targetCP, "/") + "/" + meta.mainRaw)
			}
			if mainLookup != "" && mainLookup != "/" {
				if files, cps, links, ok := tryLoadAsFile(mainLookup); ok {
					sel.selectedFiles = files
					sel.selectedLinks = append(append(append([]string(nil), baseDirLinks...), pkgLinks...), links...)
					attachControllingScopes(cps)
					return sel
				}
			}
			if files, cps, links, ok := tryLoadIndex(mainLookup); ok {
				sel.selectedFiles = files
				sel.selectedLinks = append(append(append([]string(nil), baseDirLinks...), pkgLinks...), links...)
				attachControllingScopes(cps)
				return sel
			}
		}
	}

	// Step 3: LOAD_INDEX(targetBase) (evaluated in exact loader priority order; stops at first match).
	if files, cps, links, ok := tryLoadIndex(targetBase); ok {
		sel.selectedFiles = files
		sel.selectedLinks = append(append(append([]string(nil), baseDirLinks...), sel.manifestLinks...), links...)
		attachControllingScopes(cps)
		return sel
	}
	return sel
}

// resolveNodeModuleRefs resolves Node module references against both base and head repository
// snapshots so only the actually selected entry point(s), traversed symlinks, and execution-
// relevant manifest/scope selector changes are watched (eliminating false positives on shadowed
// fallback candidates and description-only package.json edits).
func resolveNodeModuleRefs(
	rx repoExec,
	ensureHeadIndex func(),
	headIdx *repoFileIndex,
	ensureBaseIndex func() *repoFileIndex,
	refs []scanner.HookRef,
	cache map[dirPkgCacheKey]nodeDirPkgMeta,
	scopeCache map[pkgScopeCacheKey]nodePkgScopeMeta,
	findings *[]finding.Finding,
	seen map[string]bool,
) []scanner.HookRef {
	const maxTotalResolvedRefs = 2048

	hasNode := false
	for _, r := range refs {
		if r.NodeModule || r.NodeFallback {
			hasNode = true
			break
		}
	}
	if !hasNode {
		return refs
	}

	ensureHeadIndex()
	if rx.ctx.Err() != nil {
		return nil
	}
	baseIdx := ensureBaseIndex()
	if rx.ctx.Err() != nil {
		return nil
	}

	emitCov := func(covKey, title, detail, file string) {
		if seen[covKey] {
			return
		}
		seen[covKey] = true
		*findings = append(*findings, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       title,
			Detail:      detail,
			File:        file,
			Fingerprint: covKey,
		})
	}
	if headIdx.loadErr != nil {
		emitCov("node-mod-head-index",
			"Repository file index could not be loaded for Node module resolution",
			lockfile.RedactErrorText(headIdx.loadErr.Error()),
			"",
		)
	}
	if baseIdx != nil && baseIdx.loadErr != nil {
		emitCov("node-mod-base-index",
			"Baseline repository file index could not be loaded for Node module resolution",
			lockfile.RedactErrorText(baseIdx.loadErr.Error()),
			"",
		)
	}

	out := make([]scanner.HookRef, 0, len(refs))
	resolvedCount := 0
	budgetExceeded := false
	manifestForBudget := ""

	addResolved := func(baseRef scanner.HookRef, hookSuffix, target string) {
		if target == "" || budgetExceeded {
			return
		}
		if resolvedCount >= maxTotalResolvedRefs {
			budgetExceeded = true
			manifestForBudget = baseRef.Manifest
			return
		}
		resolvedCount++
		name := baseRef.HookName
		if hookSuffix != "" {
			name += hookSuffix
		}
		out = append(out, scanner.HookRef{
			RuleID:          baseRef.RuleID,
			Trigger:         baseRef.Trigger,
			Manifest:        baseRef.Manifest,
			HookName:        name,
			TargetPath:      target,
			CaseInsensitive: baseRef.CaseInsensitive,
		})
	}

	for _, ref := range refs {
		if ref.NodeFallback {
			continue
		}
		if !ref.NodeModule {
			out = append(out, ref)
			continue
		}
		if budgetExceeded {
			continue
		}
		manifestForBudget = ref.Manifest
		headSel := resolveNodeModuleAtSnapshot(rx, headIdx, ref.Manifest, ref.HookName, ref.TargetPath, ref.NodeBaseDir, ref.NodeSpec, ref.NodeDirOnly, ref.NodeRuntime, ref.CaseInsensitive, ref.DevcontainerContainerPath, ref.DevcontainerBaseDir, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, cache, scopeCache)
		var baseSel nodeModuleSelection
		if baseIdx != nil && baseIdx.loadErr == nil {
			baseSel = resolveNodeModuleAtSnapshot(rx, baseIdx, ref.Manifest, ref.HookName, ref.TargetPath, ref.NodeBaseDir, ref.NodeSpec, ref.NodeDirOnly, ref.NodeRuntime, ref.CaseInsensitive, ref.DevcontainerContainerPath, ref.DevcontainerBaseDir, ref.DevcontainerWorkspaceTarget, ref.DevcontainerWorkspaceSource, ref.DevcontainerExtraMounts, cache, scopeCache)
		}
		if rx.ctx.Err() != nil {
			return nil
		}

		for _, ci := range headSel.covIssues {
			emitCov(ci.key, ci.title, ci.detail, ci.file)
		}
		for _, ci := range baseSel.covIssues {
			emitCov(ci.key, ci.title, ci.detail, ci.file)
		}

		for _, f := range headSel.selectedFiles {
			addResolved(ref, "", f)
		}
		for _, f := range baseSel.selectedFiles {
			addResolved(ref, "", f)
		}
		for _, link := range headSel.selectedLinks {
			addResolved(ref, " (symlink)", link)
		}
		for _, link := range baseSel.selectedLinks {
			addResolved(ref, " (symlink)", link)
		}

		// Watch the consulted directory `package.json` when directory entry selection (`main`)
		// or the selected entry point changed between base and head.
		selectionChanged := !sameStringSlice(headSel.selectedFiles, baseSel.selectedFiles) ||
			headSel.manifestPath != baseSel.manifestPath ||
			headSel.manifestSig != baseSel.manifestSig
		if selectionChanged {
			if headSel.manifestPath != "" {
				addResolved(ref, " (package.json)", headSel.manifestPath)
				for _, link := range headSel.manifestLinks {
					addResolved(ref, " (symlink)", link)
				}
			}
			if baseSel.manifestPath != "" && baseSel.manifestPath != headSel.manifestPath {
				addResolved(ref, " (package.json)", baseSel.manifestPath)
				for _, link := range baseSel.manifestLinks {
					addResolved(ref, " (symlink)", link)
				}
			}
		}

		// Watch the nearest controlling `package.json` scope (for BOTH direct file entries and
		// directory entries) whenever `type` or condition-order-sensitive `imports` changed,
		// or when a nearer/different `package.json` became the controlling scope.
		if !samePackageScopes(headSel.scopes, baseSel.scopes) {
			for _, sc := range headSel.scopes {
				addResolved(ref, " (package scope)", sc.pkgPath)
				for _, link := range sc.links {
					addResolved(ref, " (symlink)", link)
				}
			}
			for _, sc := range baseSel.scopes {
				addResolved(ref, " (package scope)", sc.pkgPath)
				for _, link := range sc.links {
					addResolved(ref, " (symlink)", link)
				}
			}
		}
	}

	if budgetExceeded && manifestForBudget != "" {
		emitCov("node-dir-pkg-budget:"+manifestForBudget,
			"Node module resolution exceeded safety budget",
			fmt.Sprintf("resolution from %s exceeded %d targets; inspect Node hooks manually", manifestForBudget, maxTotalResolvedRefs),
			manifestForBudget,
		)
	}
	return out
}

func loadNodePkgScopeMeta(rx repoExec, ref, pkgPath string) nodePkgScopeMeta {
	data, err := readFileAt(rx, ref, pkgPath, maxDiffFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrFileNotFound) || errors.Is(err, syscall.ENOTDIR) {
			return nodePkgScopeMeta{}
		}
		if ref == "" && os.PathSeparator == '\\' {
			var errno syscall.Errno
			if errors.As(err, &errno) && errno == 267 {
				return nodePkgScopeMeta{}
			}
		}
		return nodePkgScopeMeta{
			errTitle:  fmt.Sprintf("Controlling package scope %s could not be read", pkgPath),
			errDetail: lockfile.RedactErrorText(err.Error()),
		}
	}
	var rawDoc map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), &rawDoc); err != nil {
		return nodePkgScopeMeta{
			errTitle:  fmt.Sprintf("Controlling package scope %s could not be parsed", pkgPath),
			errDetail: lockfile.RedactErrorText(err.Error()),
		}
	}
	// Preserve exact nested key/condition order in `imports` via json.Compact on RawMessage.
	typeSig := compactRawJSON(rawDoc["type"])
	importsSig := compactRawJSON(rawDoc["imports"])
	return nodePkgScopeMeta{scopeSig: typeSig + "\x00" + importsSig}
}

func loadNodeDirPkgMeta(rx repoExec, ref, pkgPath, requestDir string, windowsSep bool, maxBytes, maxComps int) nodeDirPkgMeta {
	data, err := readFileAt(rx, ref, pkgPath, maxDiffFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrFileNotFound) || errors.Is(err, syscall.ENOTDIR) {
			return nodeDirPkgMeta{}
		}
		if ref == "" && os.PathSeparator == '\\' {
			var errno syscall.Errno
			if errors.As(err, &errno) && errno == 267 { // Windows ERROR_DIRECTORY
				return nodeDirPkgMeta{}
			}
		}
		return nodeDirPkgMeta{
			errTitle:  fmt.Sprintf("Node directory preload manifest %s could not be read", pkgPath),
			errDetail: lockfile.RedactErrorText(err.Error()),
		}
	}
	var rawDoc map[string]json.RawMessage
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), &rawDoc); err != nil {
		return nodeDirPkgMeta{
			errTitle:  fmt.Sprintf("Node directory preload manifest %s could not be parsed", pkgPath),
			errDetail: lockfile.RedactErrorText(err.Error()),
		}
	}
	mainRawMsg, hasMainKey := rawDoc["main"]
	res := nodeDirPkgMeta{
		manifestSig: compactRawJSON(mainRawMsg),
		entryFields: map[string]json.RawMessage{},
		repeatedKey: repeatedEntryKey(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})),
	}
	for _, field := range append([]string{"exports"}, openCodeModuleFields...) {
		if raw, ok := rawDoc[field]; ok {
			res.entryFields[field] = raw
		}
	}
	if !hasMainKey || len(mainRawMsg) == 0 || bytes.Equal(bytes.TrimSpace(mainRawMsg), []byte("null")) {
		return res
	}
	var mainVal string
	if err := json.Unmarshal(mainRawMsg, &mainVal); err != nil {
		res.errTitle = fmt.Sprintf("Node directory preload manifest %s has non-string main field", pkgPath)
		res.errDetail = lockfile.RedactErrorText(err.Error())
		return res
	}
	if mainVal == "" {
		return res
	}
	if len(mainVal) > maxBytes {
		res.errTitle = fmt.Sprintf("Node directory preload manifest %s main path exceeds safety limit", pkgPath)
		res.errDetail = fmt.Sprintf("main path length exceeds %d bytes", maxBytes)
		return res
	}
	if strings.ContainsAny(mainVal, "\x00\r\n") {
		res.errTitle = fmt.Sprintf("Node directory preload manifest %s main path contains unsupported control characters", pkgPath)
		res.errDetail = "main field contains NUL or newline characters"
		return res
	}
	// Preserve literal characters including '$', whitespace, and on POSIX literal '\'
	// (Node resolves `main` with path.posix.resolve on POSIX and path.win32.resolve on Windows).
	mainNorm := mainVal
	if windowsSep {
		mainNorm = strings.ReplaceAll(mainNorm, `\`, "/")
	}
	if strings.HasPrefix(mainNorm, "/") || (windowsSep && len(mainNorm) >= 2 && mainNorm[1] == ':') {
		res.errTitle = fmt.Sprintf("Node directory preload manifest %s main path is absolute", pkgPath)
		res.errDetail = "absolute main paths cannot be resolved inside the repository"
		return res
	}
	baseDir := requestDir
	if baseDir == "." {
		baseDir = ""
	}
	if len(baseDir)+len(mainNorm)+1 > maxBytes {
		res.errTitle = fmt.Sprintf("Node directory preload manifest %s resolved main path exceeds safety limit", pkgPath)
		res.errDetail = fmt.Sprintf("resolved main path exceeds %d bytes", maxBytes)
		return res
	}
	joined := mainNorm
	if baseDir != "" {
		joined = baseDir + "/" + mainNorm
	}
	// Perform lexical resolution relative to the REQUESTED directory BEFORE symlink traversal,
	// matching Node's `path.resolve(requestPath, main)` in lib/internal/modules/cjs/loader.js.
	var segs []string
	totalComps := 0
	for _, seg := range strings.Split(joined, "/") {
		if seg == "" || seg == "." {
			continue
		}
		totalComps++
		if totalComps > maxComps {
			res.errTitle = fmt.Sprintf("Node directory preload manifest %s main path exceeds component limit", pkgPath)
			res.errDetail = fmt.Sprintf("main path exceeds %d components", maxComps)
			return res
		}
		if seg == ".." {
			if len(segs) == 0 {
				res.errTitle = fmt.Sprintf("Node directory preload manifest %s main path escapes repository", pkgPath)
				res.errDetail = "main path resolves outside the repository root"
				return res
			}
			segs = segs[:len(segs)-1]
			continue
		}
		segs = append(segs, seg)
	}
	res.hasMain = true
	res.mainRaw = mainNorm
	res.mainResolved = strings.Join(segs, "/")
	return res
}

func expandGeminiHomeExtensionRefs(refs []scanner.HookRef, touchedFiles map[string]bool) []scanner.HookRef {
	if len(refs) == 0 || len(touchedFiles) == 0 {
		return refs
	}
	var extra []scanner.HookRef
	seen := map[string]bool{}
	var sortedTouched []string
	for _, ref := range refs {
		if ref.Trigger != "Gemini CLI home override" {
			continue
		}
		if sortedTouched == nil {
			sortedTouched = make([]string, 0, len(touchedFiles))
			for tp := range touchedFiles {
				sortedTouched = append(sortedTouched, tp)
			}
			sort.Strings(sortedTouched)
		}
		// Gemini CLI resolves relative GEMINI_CLI_HOME against the working directory where
		// gemini is invoked, so match <home>/.gemini/ both directly and at any subdirectory depth
		// under the .gemini/.env workspace root.
		envRoot := path.Dir(path.Dir(ref.Manifest))
		if envRoot == "." || envRoot == "/" {
			envRoot = ""
		}
		envRootPrefix := ""
		if envRoot != "" {
			envRootPrefix = strings.ToLower(envRoot) + "/"
		}
		home := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(ref.TargetPath), "/"), "./")
		homeLow := strings.ToLower(home)
		directPrefix := ".gemini/"
		nestedNeedle := "/.gemini/"
		if homeLow != "" && homeLow != "." {
			directPrefix = homeLow + "/.gemini/"
			nestedNeedle = "/" + homeLow + "/.gemini/"
		}
		for _, tp := range sortedTouched {
			if tp == ref.Manifest {
				continue
			}
			tpLow := strings.ToLower(tp)
			directMatch := strings.HasPrefix(tpLow, directPrefix)
			nestedMatch := (envRootPrefix == "" || strings.HasPrefix(tpLow, envRootPrefix)) && strings.Contains(tpLow, nestedNeedle)
			if !directMatch && !nestedMatch {
				continue
			}
			key := ref.Manifest + "|" + ref.HookName + "|" + tp
			if seen[key] {
				continue
			}
			seen[key] = true
			extra = append(extra, scanner.HookRef{
				Manifest:        ref.Manifest,
				RuleID:          "VLT007",
				Trigger:         ref.Trigger,
				HookName:        ref.HookName,
				TargetPath:      tp,
				CaseInsensitive: true,
			})
		}
	}
	if len(extra) == 0 {
		return refs
	}
	return append(refs, extra...)
}

func findingKey(f finding.Finding) string {
	if f.Fingerprint != "" {
		return f.RuleID + "|" + string(f.Severity) + "|" + f.File + "|" + f.Fingerprint
	}
	return f.RuleID + "|" + string(f.Severity) + "|" + f.File + "|" + f.Title + "|" + f.Detail
}
