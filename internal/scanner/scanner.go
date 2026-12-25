package scanner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/safefs"
)

const (
	maxScanFileBytes = 2 * 1024 * 1024
	maxLockfileBytes = 25 * 1024 * 1024
)

// Dependency/cache directory names. They are scanned like any other directory unless the
// person running vetlo passes ScanOptions.SkipInstalledDeps: a repository can commit a
// directory with any of these names and list it as an npm, cargo or go workspace member, so
// a name alone never proves that the tree was installed locally.
var reportedSkipDirs = map[string]bool{
	"node_modules": true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
}

var securitySensitiveDirNames = map[string]bool{
	".vscode":       true,
	".claude":       true,
	".cursor":       true,
	".gemini":       true,
	".github":       true,
	".githooks":     true,
	".husky":        true,
	".devcontainer": true,
	".cargo":        true,
	".yarn":         true,
	".codex":        true,
	".opencode":     true,
	".zed":          true,
	".clinerules":   true,
	".windsurf":     true,
	".roo":          true,
	"workflows":     true,
	"rules":         true,
	"hooks":         true,
	"commands":      true,
	"skills":        true,
	"instructions":  true,
	"prompts":       true,
	"agents":        true,
}

var unicodeTextExts = map[string]bool{
	".md":             true,
	".mdx":            true,
	".txt":            true,
	".go":             true,
	".rs":             true,
	".ts":             true,
	".tsx":            true,
	".mts":            true,
	".cts":            true,
	".js":             true,
	".jsx":            true,
	".mjs":            true,
	".cjs":            true,
	".vue":            true,
	".svelte":         true,
	".html":           true,
	".htm":            true,
	".xml":            true,
	".svg":            true,
	".css":            true,
	".scss":           true,
	".less":           true,
	".sql":            true,
	".py":             true,
	".c":              true,
	".h":              true,
	".cc":             true,
	".cpp":            true,
	".cxx":            true,
	".hpp":            true,
	".java":           true,
	".rb":             true,
	".php":            true,
	".cs":             true,
	".swift":          true,
	".kt":             true,
	".kts":            true,
	".sh":             true,
	".bash":           true,
	".zsh":            true,
	".ps1":            true,
	".bat":            true,
	".cmd":            true,
	".yml":            true,
	".yaml":           true,
	".json":           true,
	".jsonc":          true,
	".code-workspace": true,
	".toml":           true,
	".mdc":            true,
	".mk":             true,
	".dockerfile":     true,
	".tf":             true,
	".hcl":            true,
	".nix":            true,
	".lua":            true,
	".zig":            true,
	".ex":             true,
	".exs":            true,
}

var unicodeExactNames = map[string]bool{
	"makefile":      true,
	"gnumakefile":   true,
	"dockerfile":    true,
	"containerfile": true,
	"justfile":      true,
	"vagrantfile":   true,
	"rakefile":      true,
	"gemfile":       true,
	"brewfile":      true,
	"procfile":      true,
	"jenkinsfile":   true,
	".yarnrc":       true,
	".env.yarn":     true,
}

// IsUnicodeTextPath reports whether a path is scanned by VLT005.
func IsUnicodeTextPath(relPath string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimPrefix(relPath, "./")))
	base := strings.ToLower(filepath.Base(norm))
	return shouldScanUnicode(norm, base)
}

var agentInstructionNames = map[string]bool{
	"agents.md":               true,
	"claude.md":               true,
	"gemini.md":               true,
	"skill.md":                true,
	".cursorrules":            true,
	".windsurfrules":          true,
	".clinerules":             true,
	"copilot-instructions.md": true,
}

type RepoScanResult struct {
	Findings             []finding.Finding
	Packages             []lockfile.Package
	Files                int
	Lockfiles            []string
	UnsupportedLockfiles []string
	SkippedDirs          []string
}

type scanJob struct {
	relPath    string
	isLockfile bool
	maxBytes   int64
}

// ScanOptions holds choices that only the person running vetlo can make. Nothing in the
// scanned repository can set them.
type ScanOptions struct {
	// SkipInstalledDeps skips node_modules, .venv, venv and __pycache__ (reported in the
	// output). Use it only on a tree where you ran the install yourself.
	SkipInstalledDeps bool
}

// ScanRepo scans every directory under root except .git.
func ScanRepo(root string) (RepoScanResult, error) {
	return ScanRepoWithOptions(root, ScanOptions{})
}

func ScanRepoWithOptions(root string, opts ScanOptions) (RepoScanResult, error) {
	safeDir, err := safefs.OpenDir(root)
	if err != nil {
		return RepoScanResult{}, fmt.Errorf("open repository root %s: %w", root, err)
	}
	defer safeDir.Close()
	return ScanDirWithOptions(safeDir, opts)
}

// ScanDirWithOptions scans a repository strictly through a retained *safefs.Dir handle
// so directory enumeration, hook checks, and file reads never re-resolve pathnames.
func ScanDirWithOptions(safeDir *safefs.Dir, opts ScanOptions) (RepoScanResult, error) {
	var res RepoScanResult
	if safeDir == nil {
		return res, fmt.Errorf("nil repository directory handle")
	}

	gitHookFindings := scanGitHooksDir(safeDir)
	for i := range gitHookFindings {
		if gitHookFindings[i].RuleID == "VLT014" && gitHookFindings[i].CoverageCheck == "" {
			gitHookFindings[i].CoverageCheck = "static"
		}
	}
	res.Findings = append(res.Findings, gitHookFindings...)

	var jobs []scanJob
	filesByLower := map[string][]string{}
	symlinksByLower := map[string][]string{}
	dirsByLower := map[string][]string{}
	var walk func(cur *safefs.Dir, prefix string) error
	walk = func(cur *safefs.Dir, prefix string) error {
		entries, err := cur.ReadEntries()
		if err != nil {
			where := prefix
			if where == "" {
				where = cur.Path()
			}
			return fmt.Errorf("traverse %s: %w", where, err)
		}
		for _, ent := range entries {
			name := ent.Name
			norm := name
			if prefix != "" {
				norm = prefix + "/" + name
			}

			// Never follow symlinks or Windows junctions: avoids reading outside the repo,
			// FIFOs, /dev/zero, and redirected config directories.
			if ent.Kind == safefs.EntrySymlink {
				low := strings.ToLower(norm)
				symlinksByLower[low] = append(symlinksByLower[low], norm)
				if lockfile.IsUnsupportedLockfile(norm) {
					res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, norm)
				}
				isLock := lockfile.IsSupportedLockfile(norm)
				if IsSecurityRelevantSymlink(norm) || isLock {
					covCheck := "static"
					if isLock {
						covCheck = "lockfiles"
					}
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Symlinked or junctioned security-relevant path skipped",
						Detail:        "vetlo does not follow symlinks or directory junctions; inspect target manually before trusting this repo",
						File:          norm,
						CoverageCheck: covCheck,
					})
				}
				continue
			}

			if ent.Kind == safefs.EntryDir {
				if name == ".git" {
					low := strings.ToLower(norm)
					dirsByLower[low] = append(dirsByLower[low], norm)
					continue
				}
				if opts.SkipInstalledDeps && reportedSkipDirs[name] {
					low := strings.ToLower(norm)
					dirsByLower[low] = append(dirsByLower[low], norm)
					res.SkippedDirs = append(res.SkippedDirs, norm)
					continue
				}
				sub, isSym, subErr := cur.OpenSubdirNoFollow(name)
				if isSym {
					low := strings.ToLower(norm)
					symlinksByLower[low] = append(symlinksByLower[low], norm)
					if lockfile.IsUnsupportedLockfile(norm) {
						res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, norm)
					}
					isLock := lockfile.IsSupportedLockfile(norm)
					if IsSecurityRelevantSymlink(norm) || isLock {
						covCheck := "static"
						if isLock {
							covCheck = "lockfiles"
						}
						res.Findings = append(res.Findings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Title:         "Symlinked or junctioned security-relevant path skipped",
							Detail:        "vetlo does not follow symlinks or directory junctions; inspect target manually before trusting this repo",
							File:          norm,
							CoverageCheck: covCheck,
						})
					}
					continue
				}
				if subErr != nil {
					return fmt.Errorf("traverse %s: %w", norm, subErr)
				}
				low := strings.ToLower(norm)
				dirsByLower[low] = append(dirsByLower[low], norm)
				walkErr := walk(sub, norm)
				_ = sub.Close()
				if walkErr != nil {
					return walkErr
				}
				continue
			}

			// Record every non-directory, non-symlink entry in the lowercase index BEFORE
			// shouldReadFile filtering so custom Yarn injected env files (e.g. `.env.local`)
			// resolve case-insensitively on ext4/APFS/NTFS and case collisions fail closed.
			lowNorm := strings.ToLower(norm)
			filesByLower[lowNorm] = append(filesByLower[lowNorm], norm)

			if lockfile.IsUnsupportedLockfile(norm) {
				res.UnsupportedLockfiles = append(res.UnsupportedLockfiles, norm)
				continue
			}

			if ent.Err != nil {
				covCheck := "static"
				if lockfile.IsSupportedLockfile(norm) {
					covCheck = "lockfiles"
				}
				res.Findings = append(res.Findings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Uninspectable path skipped (fail-closed)",
					Detail:        fmt.Sprintf("inspect failed: %v", ent.Err),
					File:          norm,
					CoverageCheck: covCheck,
				})
				continue
			}

			isLock := lockfile.IsSupportedLockfile(norm)
			isSec := IsSecurityRelevant(norm)
			if !isLock && !shouldReadFile(norm) {
				continue
			}

			if ent.Kind != safefs.EntryRegular {
				if isLock || isSec {
					covCheck := "static"
					if isLock {
						covCheck = "lockfiles"
					}
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Non-regular security-relevant file skipped",
						Detail:        fmt.Sprintf("file mode %s is not a regular file", ent.Mode),
						File:          norm,
						CoverageCheck: covCheck,
					})
				}
				continue
			}

			limit := int64(maxScanFileBytes)
			if isLock {
				limit = int64(maxLockfileBytes)
			}
			if ent.Size > limit {
				if isLock || isSec {
					covCheck := "static"
					if isLock {
						covCheck = "lockfiles"
					}
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Security-relevant file exceeds safety scan size limit",
						Detail:        fmt.Sprintf("file size %d bytes exceeds limit of %d bytes", ent.Size, limit),
						File:          norm,
						CoverageCheck: covCheck,
					})
				}
				continue
			}
			if ent.Size == 0 && !isLock && !isSec {
				continue
			}

			jobs = append(jobs, scanJob{relPath: norm, isLockfile: isLock, maxBytes: limit})
		}
		return nil
	}
	if err := walk(safeDir, ""); err != nil {
		return res, err
	}

	sort.Strings(res.UnsupportedLockfiles)
	sort.Strings(res.SkippedDirs)
	res.Files = len(jobs)
	if len(jobs) == 0 {
		return res, nil
	}

	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	jobCh := make(chan scanJob, workers*2)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var yarnEnvQueue []yarnEnvTargetSpec
	var cargoTargets []cargoBuildTarget

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var localFindings []finding.Finding
			var localPackages []lockfile.Package
			var localLocks []string
			var localYarnEnvTargets []yarnEnvTargetSpec
			var localCargoTargets []cargoBuildTarget

			for job := range jobCh {
				data, err := readRegularFileFromRoot(safeDir, filepath.FromSlash(job.relPath), job.maxBytes)
				if err != nil {
					if job.isLockfile || IsSecurityRelevant(job.relPath) {
						covCheck := "static"
						if job.isLockfile {
							covCheck = "lockfiles"
						}
						localFindings = append(localFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Title:         "Security-relevant file could not be read safely",
							Detail:        err.Error(),
							File:          job.relPath,
							CoverageCheck: covCheck,
						})
					}
					continue
				}
				if job.isLockfile {
					localLocks = append(localLocks, job.relPath)
					if ufs := scanHiddenUnicode(job.relPath, data); len(ufs) > 0 {
						localFindings = append(localFindings, ufs...)
					}
					pkgs, err := lockfile.Parse(job.relPath, data)
					if err != nil {
						localFindings = append(localFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Title:         "Lockfile could not be parsed",
							Detail:        err.Error(),
							File:          job.relPath,
							CoverageCheck: "lockfiles",
						})
						continue
					}
					// Medium, because a workspace of the repository can provide the dependency.
					if detail, found := lockfile.YarnUnlockedDependencies(nil, pkgs); found {
						localFindings = append(localFindings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityMedium,
							Category:      "coverage",
							Title:         "yarn.lock has dependencies without a locked version",
							Detail:        detail,
							File:          job.relPath,
							CoverageCheck: "lockfiles",
						})
					}
					localPackages = append(localPackages, pkgs...)
					continue
				}
				if fs := ScanFile(job.relPath, data); len(fs) > 0 {
					localFindings = append(localFindings, fs...)
				}
				base := strings.ToLower(path.Base(job.relPath))
				if isYarnRCYMLPath(base) {
					localYarnEnvTargets = append(localYarnEnvTargets, extractCustomYarnEnvTargetsFromYML(job.relPath, data)...)
				} else if isYarnEnvFilePath(base) {
					localYarnEnvTargets = append(localYarnEnvTargets, extractCustomYarnEnvTargetsFromDotEnv(job.relPath, data)...)
				} else if isCargoManifestPath(base) {
					localCargoTargets = append(localCargoTargets, cargoBuildTargets(job.relPath, data)...)
				}
			}

			mu.Lock()
			res.Findings = append(res.Findings, localFindings...)
			res.Packages = append(res.Packages, localPackages...)
			res.Lockfiles = append(res.Lockfiles, localLocks...)
			yarnEnvQueue = append(yarnEnvQueue, localYarnEnvTargets...)
			cargoTargets = append(cargoTargets, localCargoTargets...)
			mu.Unlock()
		}()
	}

	for _, job := range jobs {
		jobCh <- job
	}
	close(jobCh)
	wg.Wait()

	// Scan committed custom Yarn injected environment files (e.g. `.env.local` referenced by
	// `injectEnvironmentFiles` or `YARN_INJECT_ENVIRONMENT_FILES`) through safeDir, resolving
	// case-insensitively (for NTFS/APFS portability) and failing closed on case collisions.
	if len(yarnEnvQueue) > 0 {
		sort.Slice(yarnEnvQueue, func(i, j int) bool {
			if yarnEnvQueue[i].sourceFile != yarnEnvQueue[j].sourceFile {
				return yarnEnvQueue[i].sourceFile < yarnEnvQueue[j].sourceFile
			}
			return yarnEnvQueue[i].targetPath < yarnEnvQueue[j].targetPath
		})
		const maxDynamicYarnEnvScan = 64
		visited := map[string]bool{}
		reportedCollision := map[string]bool{}
		reportedSymTarget := map[string]bool{}
		scannedCount := 0
		overflow := false
		for qi := 0; qi < len(yarnEnvQueue); qi++ {
			spec := yarnEnvQueue[qi]
			if HasAmbiguousYarnEnvPath(spec.targetPath) {
				aliasKey := "win-alias:" + strings.ToLower(spec.targetPath)
				if !reportedSymTarget[aliasKey] {
					reportedSymTarget[aliasKey] = true
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Yarn injected environment file uses ambiguous path alias",
						Detail:        fmt.Sprintf("referenced by %s: %q uses a Windows path alias or non-ASCII filename", spec.sourceFile, formatYarnSafeLabel(spec.targetPath, 100)),
						File:          spec.sourceFile,
						CoverageCheck: "static",
					})
				}
				continue
			}
			lowTarget := strings.ToLower(spec.targetPath)
			symMatched := false
			if syms := symlinksByLower[lowTarget]; len(syms) > 0 {
				symMatched = true
				if !reportedSymTarget[lowTarget] {
					reportedSymTarget[lowTarget] = true
					sortedSyms := append([]string(nil), syms...)
					sort.Strings(sortedSyms)
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Symlinked Yarn injected environment file skipped",
						Detail:        fmt.Sprintf("referenced by %s; vetlo does not follow symlinks", spec.sourceFile),
						File:          sortedSyms[0],
						CoverageCheck: "static",
					})
				}
			} else {
				for slash := strings.IndexByte(lowTarget, '/'); slash >= 0; {
					anc := lowTarget[:slash]
					if syms := symlinksByLower[anc]; len(syms) > 0 {
						symMatched = true
						if !reportedSymTarget[lowTarget] {
							reportedSymTarget[lowTarget] = true
							res.Findings = append(res.Findings, finding.Finding{
								RuleID:        "VLT014",
								Severity:      finding.SeverityHigh,
								Title:         "Symlinked Yarn injected environment file skipped",
								Detail:        fmt.Sprintf("referenced by %s via symlinked directory; vetlo does not follow symlinks", spec.sourceFile),
								File:          spec.targetPath,
								CoverageCheck: "static",
							})
						}
						break
					}
					next := strings.IndexByte(lowTarget[slash+1:], '/')
					if next < 0 {
						break
					}
					slash += 1 + next
				}
			}

			matches := append([]string(nil), filesByLower[lowTarget]...)
			sort.Strings(matches)
			if len(matches) > 1 && !reportedCollision[lowTarget] {
				reportedCollision[lowTarget] = true
				res.Findings = append(res.Findings, finding.Finding{
					RuleID:        "VLT014",
					Severity:      finding.SeverityHigh,
					Title:         "Case-colliding Yarn injected environment files detected",
					Detail:        fmt.Sprintf("referenced by %s: multiple paths match %q case-insensitively (%s)", spec.sourceFile, spec.targetPath, strings.Join(matches, ", ")),
					File:          spec.sourceFile,
					CoverageCheck: "static",
				})
			}
			if len(matches) == 0 {
				if symMatched {
					continue
				}
				matches = []string{spec.targetPath}
			}

			for _, actualPath := range matches {
				if visited[actualPath] || isYarnEnvFilePath(strings.ToLower(path.Base(actualPath))) {
					continue
				}
				visited[actualPath] = true
				relFS := filepath.FromSlash(actualPath)
				if safeDir.IsSymlink(relFS) {
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Symlinked Yarn injected environment file skipped",
						Detail:        fmt.Sprintf("referenced by %s; vetlo does not follow symlinks", spec.sourceFile),
						File:          actualPath,
						CoverageCheck: "static",
					})
					continue
				}
				data, err := readRegularFileFromRoot(safeDir, relFS, maxScanFileBytes)
				if err != nil {
					if errors.Is(err, os.ErrNotExist) {
						continue
					}
					res.Findings = append(res.Findings, finding.Finding{
						RuleID:        "VLT014",
						Severity:      finding.SeverityHigh,
						Title:         "Yarn injected environment file could not be read safely",
						Detail:        fmt.Sprintf("referenced by %s: %v", spec.sourceFile, err),
						File:          actualPath,
						CoverageCheck: "static",
					})
					continue
				}
				if scannedCount >= maxDynamicYarnEnvScan {
					if !overflow {
						overflow = true
						res.Findings = append(res.Findings, finding.Finding{
							RuleID:        "VLT014",
							Severity:      finding.SeverityHigh,
							Title:         "Yarn injected environment file scan exceeded safety limit",
							Detail:        fmt.Sprintf("more than %d custom Yarn injected env files referenced; inspect remaining env files manually", maxDynamicYarnEnvScan),
							File:          spec.sourceFile,
							CoverageCheck: "static",
						})
					}
					continue
				}
				scannedCount++
				envFindings := scanYarnEnvFile(actualPath, data)
				if !shouldReadFile(actualPath) {
					envFindings = append(envFindings, scanHiddenUnicode(actualPath, data)...)
				}
				for i := range envFindings {
					if envFindings[i].RuleID == "VLT014" && envFindings[i].CoverageCheck == "" {
						envFindings[i].CoverageCheck = "static"
					}
				}
				res.Findings = append(res.Findings, envFindings...)
				yarnEnvQueue = append(yarnEnvQueue, extractCustomYarnEnvTargetsFromDotEnv(actualPath, data)...)
			}
		}
	}

	if len(cargoTargets) > 0 {
		res.Findings = append(res.Findings, scanCargoBuildTargets(safeDir, cargoTargets, jobs, res.Findings, filesByLower, symlinksByLower, dirsByLower)...)
	}

	sort.Strings(res.Lockfiles)
	res.Packages = lockfile.DeduplicateByFile(res.Packages)
	return res, nil
}

func readRegularFileFromRoot(safeDir *safefs.Dir, relPath string, maxBytes int64) ([]byte, error) {
	f, err := safeDir.OpenFileReadOnly(relPath)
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
		return nil, fmt.Errorf("file size %d bytes exceeds limit of %d bytes", info.Size(), maxBytes)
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

// ScanFile runs all applicable static supply-chain rules against one file.
// It is shared between `vetlo check` and `vetlo diff`.
func ScanFile(relPath string, data []byte) []finding.Finding {
	norm := filepath.ToSlash(strings.TrimPrefix(relPath, "./"))
	lower := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))

	var out []finding.Finding

	if base == "package.json" {
		out = append(out, scanPackageJSON(norm, data)...)
	}
	if base == "package.yaml" || base == "package.json5" {
		out = append(out, scanAltPNPMManifest(norm, data)...)
	}
	if base == "binding.gyp" {
		out = append(out, scanBindingGyp(norm, data)...)
	}
	if isPNPMFilePath(base) {
		out = append(out, scanPNPMFile(norm, data)...)
	}
	if isPNPMWorkspacePath(base) {
		out = append(out, scanPNPMWorkspace(norm, data)...)
	}
	if isNPMRCPath(base) {
		out = append(out, scanNPMRC(norm, data)...)
	}
	if isYarnRCYMLPath(base) {
		out = append(out, scanYarnRCYML(norm, data)...)
	}
	if isYarnRCV1Path(base) {
		out = append(out, scanYarnRCV1(norm, data)...)
	}
	if isYarnEnvFilePath(base) {
		out = append(out, scanYarnEnvFile(norm, data)...)
	}
	if isYarnPnPFilePath(base) {
		out = append(out, scanYarnPnPFile(norm, data)...)
	}
	if isPythonBuildScriptPath(base) {
		out = append(out, scanPythonBuildScript(norm, data)...)
	}
	if isPyProjectTOMLPath(base) {
		out = append(out, scanPyProjectTOML(norm, data)...)
	}
	if base == ".gitmodules" {
		out = append(out, scanGitmodules(norm, data)...)
	}
	if isCargoConfigPath(lower) {
		out = append(out, scanCargoConfig(norm, data)...)
	}
	if isDevcontainerPath(lower, base) {
		out = append(out, scanDevcontainer(norm, data)...)
	}
	if lower == ".vscode/tasks.json" || strings.HasSuffix(lower, "/.vscode/tasks.json") {
		out = append(out, scanVSCodeTasks(norm, data)...)
	}
	if lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json") {
		out = append(out, scanVSCodeSettings(norm, data)...)
	}
	if isVSCodeWorkspacePath(base) {
		out = append(out, scanVSCodeWorkspace(norm, data)...)
	}
	if isMCPConfigPath(lower, base) {
		out = append(out, scanMCPConfig(norm, data)...)
	}
	if isClaudeSettingsPath(lower) {
		out = append(out, scanClaudeSettings(norm, data)...)
	}
	if isGeminiSettingsPath(lower) {
		out = append(out, scanGeminiSettings(norm, data)...)
	}
	if isGeminiEnvPath(lower) {
		out = append(out, scanGeminiEnvFile(norm, data)...)
	}
	if isAgentConfigPath(lower, base) {
		out = append(out, scanAgentConfig(norm, data)...)
	}
	if isOpenCodeAutoLoadPath(lower) {
		out = append(out, scanOpenCodeAutoLoadFile(norm, data)...)
	}
	if base == "build.rs" {
		out = append(out, scanBuildRS(norm, data)...)
	}
	if isCargoManifestPath(base) {
		out = append(out, scanCargoManifest(norm, data)...)
	}
	if isGitHubWorkflowPath(lower) {
		out = append(out, scanGitHubWorkflow(norm, data)...)
	}
	if isGitHooksPath(lower) || isHuskyHookPath(lower, base) {
		dirLabel := ".githooks"
		if isHuskyHookPath(lower, base) {
			dirLabel = ".husky"
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT011",
			Severity:    finding.SeverityMedium,
			Title:       fmt.Sprintf("Custom git hook file committed in %s", dirLabel),
			Detail:      "review before enabling core.hooksPath or running repo setup scripts",
			File:        norm,
			Fingerprint: "githook:" + norm + "=" + sha256Hex(string(data)),
		})
	}
	if shouldScanUnicode(lower, base) {
		out = append(out, scanHiddenUnicode(norm, data)...)
	}

	for i := range out {
		if out[i].RuleID == "VLT014" && out[i].CoverageCheck == "" {
			out[i].CoverageCheck = "static"
		}
	}

	return out
}

// IsSecurityRelevantSymlink reports whether a symlink at norm could hide
// security-relevant files or directories (such as .vscode, .claude, .cursor, .github,
// .githooks, .husky, workflows, rules, hooks, or any security-relevant file).
func IsSecurityRelevantSymlink(norm string) bool {
	clean := filepath.ToSlash(strings.TrimPrefix(norm, "./"))
	lower := strings.ToLower(strings.TrimSuffix(clean, "/"))
	base := path.Base(lower)
	if securitySensitiveDirNames[base] || isOpenCodeAutoLoadDir(lower) {
		return true
	}
	return IsSecurityRelevant(clean)
}

// IsSecurityRelevant reports whether parse/size/symlink errors on this file
// must fail closed with VLT014 instead of being silently skipped.
func IsSecurityRelevant(norm string) bool {
	lower := strings.ToLower(filepath.ToSlash(strings.TrimPrefix(norm, "./")))
	base := strings.ToLower(filepath.Base(lower))
	if base == "package.json" || base == "package.yaml" || base == "package.json5" || base == "binding.gyp" ||
		base == "build.rs" || isCargoManifestPath(base) || base == ".vetlo.json" || base == ".gitmodules" ||
		isPNPMFilePath(base) || isPNPMWorkspacePath(base) || isNPMRCPath(base) ||
		isYarnRCYMLPath(base) || isYarnRCV1Path(base) || isYarnEnvFilePath(base) || isYarnPnPFilePath(base) ||
		isPythonBuildScriptPath(base) || isPyProjectTOMLPath(base) ||
		isCargoConfigPath(lower) || isDevcontainerPath(lower, base) ||
		isMCPConfigPath(lower, base) || isClaudeSettingsPath(lower) || isGeminiSettingsPath(lower) || isGeminiEnvPath(lower) ||
		isAgentConfigPath(lower, base) || isOpenCodeAutoLoadPath(lower) ||
		isGitHubWorkflowPath(lower) ||
		lower == ".vscode/tasks.json" || strings.HasSuffix(lower, "/.vscode/tasks.json") ||
		lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json") ||
		isVSCodeWorkspacePath(base) ||
		isGitHooksPath(lower) || isHuskyHookPath(lower, base) ||
		agentInstructionNames[base] || isAgentRulesPath(lower) {
		return true
	}
	return false
}

func isPNPMWorkspacePath(base string) bool {
	return base == "pnpm-workspace.yaml" || base == "pnpm-workspace.yml"
}

func isGitHooksPath(lower string) bool {
	return strings.HasPrefix(lower, ".githooks/") || strings.Contains(lower, "/.githooks/")
}

func isHuskyHookPath(lower, base string) bool {
	if !strings.HasPrefix(lower, ".husky/") && !strings.Contains(lower, "/.husky/") {
		return false
	}
	if base == ".gitignore" || strings.HasPrefix(base, "readme") {
		return false
	}
	return true
}

var agentRulesDirs = []string{
	".cursor/rules/",
	".clinerules/",
	".windsurf/rules/",
	".roo/rules/",
	".github/instructions/",
	".github/prompts/",
	".claude/commands/",
	".claude/skills/",
	".claude/agents/",
	".gemini/commands/",
	".gemini/skills/",
	".gemini/agents/",
	".gemini/policies/",
}

func isAgentRulesPath(lower string) bool {
	for _, dir := range agentRulesDirs {
		if strings.HasPrefix(lower, dir) || strings.Contains(lower, "/"+dir) {
			return true
		}
	}
	return false
}

func shouldReadFile(norm string) bool {
	if IsSecurityRelevant(norm) {
		return true
	}
	lower := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))
	return shouldScanUnicode(lower, base)
}

func isMCPConfigPath(lower, base string) bool {
	return base == ".mcp.json" ||
		lower == ".cursor/mcp.json" || strings.HasSuffix(lower, "/.cursor/mcp.json") ||
		lower == ".vscode/mcp.json" || strings.HasSuffix(lower, "/.vscode/mcp.json")
}

func isClaudeSettingsPath(lower string) bool {
	return lower == ".claude/settings.json" || lower == ".claude/settings.local.json" ||
		strings.HasSuffix(lower, "/.claude/settings.json") || strings.HasSuffix(lower, "/.claude/settings.local.json")
}

func isGitHubWorkflowPath(lower string) bool {
	return strings.HasPrefix(lower, ".github/workflows/") &&
		(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))
}

func shouldScanUnicode(lower, base string) bool {
	if agentInstructionNames[base] || isAgentRulesPath(lower) || unicodeExactNames[base] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return unicodeTextExts[ext]
}
