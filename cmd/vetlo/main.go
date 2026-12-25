package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/alboumKW/vetlo/internal/config"
	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/gitdiff"
	"github.com/alboumKW/vetlo/internal/registry"
	"github.com/alboumKW/vetlo/internal/report"
	"github.com/alboumKW/vetlo/internal/safefs"
	"github.com/alboumKW/vetlo/internal/scanner"
)

var version = "dev"

func effectiveVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		bi = nil
	}
	return resolveVersion(version, bi)
}

func resolveVersion(buildVar string, bi *debug.BuildInfo) string {
	v := strings.TrimSpace(buildVar)
	if v != "" && v != "dev" {
		return strings.TrimPrefix(v, "v")
	}
	if bi != nil {
		if mv := strings.TrimSpace(bi.Main.Version); mv != "" && mv != "(devel)" {
			return strings.TrimPrefix(mv, "v")
		}
		var rev string
		var dirty bool
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = strings.TrimSpace(s.Value)
			case "vcs.modified":
				dirty = strings.TrimSpace(s.Value) == "true"
			}
		}
		if rev != "" {
			if len(rev) > 12 {
				rev = rev[:12]
			}
			if dirty {
				rev += "-dirty"
			}
			return "dev+" + rev
		}
	}
	return "dev"
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "rules":
		printRules(stdout)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "vetlo %s\n", effectiveVersion())
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "vetlo: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

type commonFlags struct {
	configPath  string
	minAge      string
	failOn      string
	minSeverity string
	format      string
	markdownOut string
	sarifOut    string
	offline     bool
	skipOSV     bool
	noCache     bool
	noColor     bool
}

func bindCommonFlags(fs *flag.FlagSet) *commonFlags {
	f := &commonFlags{}
	fs.StringVar(&f.configPath, "config", "", "explicit path to policy config JSON (never auto-loaded from untrusted targets in check)")
	fs.StringVar(&f.minAge, "min-age", "", "minimum package release age / cooldown (default 7d)")
	fs.StringVar(&f.failOn, "fail-on", "", "fail with exit code 1 at or above severity: critical, high, medium, low, info, none (default high)")
	fs.StringVar(&f.minSeverity, "min-severity", "low", "minimum severity to display: critical, high, medium, low, info")
	fs.StringVar(&f.format, "format", "text", "output format: text, json, markdown, sarif")
	fs.StringVar(&f.markdownOut, "markdown-out", "", "optional file path to also write Markdown output")
	fs.StringVar(&f.sarifOut, "sarif-out", "", "optional file path to also write SARIF 2.1.0 output")
	fs.BoolVar(&f.offline, "offline", false, "skip all network calls (registry age and OSV checks)")
	fs.BoolVar(&f.skipOSV, "skip-osv", false, "skip OSV vulnerability and malware checks")
	fs.BoolVar(&f.noCache, "no-cache", false, "disable local publish-time disk cache")
	fs.BoolVar(&f.noColor, "no-color", false, "disable ANSI colors in text output")
	return f
}

func validateCommonFlags(flags *commonFlags) (finding.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(flags.format)) {
	case "text", "", "json", "markdown", "md", "sarif":
	default:
		return "", fmt.Errorf("unknown --format %q (expected text, json, markdown, or sarif)", flags.format)
	}
	minSev, err := finding.ParseSeverity(flags.minSeverity)
	if err != nil || minSev == "" {
		return "", fmt.Errorf("invalid --min-severity %q (expected critical, high, medium, low, or info)", flags.minSeverity)
	}
	return minSev, nil
}

// reorderFlags moves flags appearing after positional arguments before them
// so `vetlo check ./repo --offline` works identically to `vetlo check --offline ./repo`.
// Everything after `--` is preserved verbatim as positional arguments.
// If a known value flag appears at the end with no value (e.g. `vetlo check ./repo --config`),
// an explicit error is returned so it never steals a preceding positional argument.
// Unknown flags are passed straight through so fs.Parse reports them accurately.
func reorderFlags(args []string, fs *flag.FlagSet) ([]string, error) {
	var flagArgs []string
	var posArgs []string
	seenDelim := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			seenDelim = true
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if !strings.Contains(a, "=") && fs != nil {
				name := strings.TrimPrefix(a, "-")
				name = strings.TrimPrefix(name, "-")
				if f := fs.Lookup(name); f != nil {
					isBool := false
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
						isBool = true
					}
					if !isBool {
						if i+1 >= len(args) {
							return nil, fmt.Errorf("flag %s requires a value", a)
						}
						flagArgs = append(flagArgs, a, args[i+1])
						i++
						continue
					}
				}
			}
			flagArgs = append(flagArgs, a)
			continue
		}
		posArgs = append(posArgs, a)
	}
	out := make([]string, 0, len(flagArgs)+len(posArgs)+1)
	out = append(out, flagArgs...)
	if seenDelim && len(posArgs) > 0 {
		out = append(out, "--")
	}
	out = append(out, posArgs...)
	return out, nil
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	flags := bindCommonFlags(fs)
	skipInstalledDeps := fs.Bool("skip-installed-deps", false, "skip node_modules, .venv, venv, __pycache__, and target (only for a tree where you ran the install yourself)")
	reordered, err := reorderFlags(args, fs)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "vetlo: unexpected extra arguments: %v\n", fs.Args()[1:])
		return 2
	}

	minSev, err := validateCommonFlags(flags)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}

	// Never auto-load .vetlo.json from an untrusted repo in `check`; require explicit --config.
	overrides, err := parseFlagConfigOverrides(flags)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	cfg := overrides.apply(config.Default())

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: resolve path %q: %v\n", target, err)
		return 2
	}
	origTarget := absTarget
	resolved, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: resolve target %q: %v\n", target, err)
		return 2
	}
	absTarget = resolved
	scannedAnchor, err := safefs.OpenDirNoFollow(absTarget, origTarget)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: target %q is not a regular directory (symlinks/junctions that do not resolve to a directory are rejected): %v\n", target, err)
		return 2
	}
	defer scannedAnchor.Close()

	// Plan and bind report output anchors upfront before scanning so a concurrent move of
	// the repository cannot detach an in-repo report path onto an external anchor.
	planned, err := planReportOutputs(flags, scannedAnchor, absTarget)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	defer planned.Close()

	start := time.Now()
	scanRes, err := scanner.ScanDirWithOptions(scannedAnchor, scanner.ScanOptions{SkipInstalledDeps: *skipInstalledDeps})
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: scan failed: %v\n", err)
		return 2
	}

	client := newRegistryClient(flags.noCache)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	pkgFindings, stats := client.CheckPackagesWithStats(ctx, scanRes.Packages, registry.CheckOptions{
		MinAge:    cfg.MinAge,
		Offline:   flags.offline,
		SkipOSV:   flags.skipOSV,
		IsPrivate: cfg.IsPrivatePackage,
	})

	combined := append(scanRes.Findings, pkgFindings...)
	if cfg.FailOnUnsupportedLockfile {
		for _, lf := range scanRes.UnsupportedLockfiles {
			combined = append(combined, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Unsupported lockfile not inspected (fail_on_unsupported_lockfile enabled)",
				Detail:   "vetlo does not parse this lockfile format; review dependency changes manually",
				File:     lf,
			})
		}
	}

	sumBase := report.Summary{
		Tool:                   "vetlo",
		Version:                effectiveVersion(),
		Mode:                   "check",
		Target:                 target,
		Files:                  scanRes.Files,
		Lockfiles:              len(scanRes.Lockfiles),
		UnsupportedLockfiles:   scanRes.UnsupportedLockfiles,
		SkippedDirs:            scanRes.SkippedDirs,
		Packages:               len(scanRes.Packages),
		PrivatePackagesSkipped: stats.PrivateSkipped,
		NoEligiblePackages:     stats.Eligible == 0,
		MinAge:                 formatMinAge(cfg.MinAge),
		Offline:                flags.offline,
		SkipOSV:                flags.skipOSV,
		Duration:               time.Since(start),
	}
	// Compute check coverage from UNFILTERED findings before cfg.Filter so policy
	// suppressions (e.g. allow_rules VLT014/VLT015) never hide degraded coverage.
	sumBase.Checks = report.BuildCheckCoverage(sumBase, combined)

	all, suppressed := cfg.Filter(combined)
	passed := !cfg.ShouldFail(all)
	displayed := filterMinSeverity(all, minSev)

	sumBase.SuppressedFindings = suppressed
	sumBase.Passed = passed
	sum := report.NewSummary(sumBase, all, displayed)

	if err := emitOutputs(stdout, sum, flags, planned); err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	if !passed {
		return 1
	}
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	flags := bindCommonFlags(fs)
	repoDir := fs.String("repo", ".", "git repository directory")
	reordered, err := reorderFlags(args, fs)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "vetlo: unexpected extra arguments: %v\n", fs.Args()[1:])
		return 2
	}

	minSev, err := validateCommonFlags(flags)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}

	// Validate --min-age, --fail-on, and explicit --config BEFORE opening the repo
	// or running git diff so bad CLI flags/policies fail immediately.
	overrides, err := parseFlagConfigOverrides(flags)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}

	rangeArg := "HEAD"
	if fs.NArg() == 1 {
		rangeArg = fs.Arg(0)
	}
	rng, err := gitdiff.ParseRange(rangeArg)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}

	absRepo, err := filepath.Abs(*repoDir)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: resolve repo %q: %v\n", *repoDir, err)
		return 2
	}

	scanCtx, scanCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer scanCancel()

	repoHandle, err := gitdiff.OpenRepoContext(scanCtx, absRepo)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: diff failed: %v\n", err)
		return 2
	}
	defer repoHandle.Close()

	planned, err := planReportOutputs(flags, repoHandle, repoHandle.Path())
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	defer planned.Close()

	start := time.Now()
	diffRes, err := gitdiff.AnalyzeDirContext(scanCtx, repoHandle, rng)
	if err != nil {
		fmt.Fprintf(stderr, "vetlo: diff failed: %v\n", err)
		return 2
	}

	// In diff mode, if no explicit --config is given, load .vetlo.json ONLY from
	// the named trusted base ref (never from the untrusted PR head, working tree,
	// or an older merge-base if the base branch tightened its policy).
	// Fall back to defaults ONLY when .vetlo.json is absent at the base ref.
	baseCfg := config.Default()
	policyRef := diffRes.PolicyBaseRef
	if policyRef == "" {
		policyRef = diffRes.ResolvedBaseRef
	}
	if !overrides.hasExplicitConfig && policyRef != "" {
		baseData, err := gitdiff.ReadFileAtRefInDirContext(scanCtx, repoHandle, policyRef, ".vetlo.json")
		if err != nil {
			if !errors.Is(err, gitdiff.ErrFileNotFound) {
				fmt.Fprintf(stderr, "vetlo: base .vetlo.json error: %v\n", err)
				return 2
			}
		} else {
			parsed, err := config.Parse(baseData)
			if err != nil {
				fmt.Fprintf(stderr, "vetlo: base .vetlo.json error: %v\n", err)
				return 2
			}
			baseCfg = parsed
		}
	}
	cfg := overrides.apply(baseCfg)

	client := newRegistryClient(flags.noCache)
	ctx, cancel := context.WithTimeout(scanCtx, 45*time.Second)
	defer cancel()

	pkgFindings, stats := client.CheckPackagesWithStats(ctx, diffRes.NewPackages, registry.CheckOptions{
		MinAge:    cfg.MinAge,
		Offline:   flags.offline,
		SkipOSV:   flags.skipOSV,
		IsPrivate: cfg.IsPrivatePackage,
	})

	combined := append(diffRes.NewFindings, pkgFindings...)
	if cfg.FailOnUnsupportedLockfile {
		for _, lf := range diffRes.UnsupportedLockfiles {
			combined = append(combined, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Unsupported lockfile not inspected (fail_on_unsupported_lockfile enabled)",
				Detail:   "vetlo does not parse this lockfile format; review dependency changes manually",
				File:     lf,
			})
		}
	}

	sumBase := report.Summary{
		Tool:                   "vetlo",
		Version:                effectiveVersion(),
		Mode:                   "diff",
		Target:                 rangeArg,
		Files:                  len(diffRes.ChangedFiles),
		Lockfiles:              len(diffRes.Lockfiles),
		UnsupportedLockfiles:   diffRes.UnsupportedLockfiles,
		Packages:               len(diffRes.NewPackages),
		PrivatePackagesSkipped: stats.PrivateSkipped,
		NoEligiblePackages:     stats.Eligible == 0,
		MinAge:                 formatMinAge(cfg.MinAge),
		Offline:                flags.offline,
		SkipOSV:                flags.skipOSV,
		Duration:               time.Since(start),
	}
	// Compute check coverage from UNFILTERED findings before cfg.Filter so policy
	// suppressions (e.g. allow_rules VLT014/VLT015) never hide degraded coverage.
	sumBase.Checks = report.BuildCheckCoverage(sumBase, combined)

	all, suppressed := cfg.Filter(combined)
	passed := !cfg.ShouldFail(all)
	displayed := filterMinSeverity(all, minSev)

	sumBase.SuppressedFindings = suppressed
	sumBase.Passed = passed
	sum := report.NewSummary(sumBase, all, displayed)

	if err := emitOutputs(stdout, sum, flags, planned); err != nil {
		fmt.Fprintf(stderr, "vetlo: %v\n", err)
		return 2
	}
	if !passed {
		return 1
	}
	return 0
}

func newRegistryClient(noCache bool) *registry.Client {
	if noCache {
		return registry.NewClient(registry.NewMemoryCache())
	}
	return registry.NewClient(registry.OpenDefaultCache())
}

type flagConfigOverrides struct {
	hasExplicitConfig bool
	explicitConfig    config.Config
	hasMinAge         bool
	minAge            time.Duration
	hasFailOn         bool
	failOn            finding.Severity
}

func parseFlagConfigOverrides(flags *commonFlags) (flagConfigOverrides, error) {
	var ov flagConfigOverrides
	if flags.configPath != "" {
		loaded, err := config.LoadFile(flags.configPath)
		if err != nil {
			return ov, err
		}
		ov.hasExplicitConfig = true
		ov.explicitConfig = loaded
	}
	if flags.minAge != "" {
		d, err := config.ParseDuration(flags.minAge)
		if err != nil {
			return ov, err
		}
		ov.hasMinAge = true
		ov.minAge = d
	}
	if flags.failOn != "" {
		sev, err := finding.ParseSeverity(flags.failOn)
		if err != nil {
			return ov, err
		}
		ov.hasFailOn = true
		ov.failOn = sev
	}
	return ov, nil
}

func (ov flagConfigOverrides) apply(base config.Config) config.Config {
	cfg := base
	if ov.hasExplicitConfig {
		cfg = ov.explicitConfig
	}
	if ov.hasMinAge {
		cfg.MinAge = ov.minAge
	}
	if ov.hasFailOn {
		cfg.FailOn = ov.failOn
	}
	return cfg
}

type plannedReportTarget struct {
	rawPath string
	format  string
	anchor  *safefs.Dir
	owned   bool
	rel     string
	file    *os.File
}

type plannedReportOutputs struct {
	targets []plannedReportTarget
}

func (p *plannedReportOutputs) Close() {
	if p == nil {
		return
	}
	for i := range p.targets {
		if p.targets[i].file != nil {
			_ = p.targets[i].file.Close()
			p.targets[i].file = nil
		}
		if p.targets[i].owned && p.targets[i].anchor != nil {
			_ = p.targets[i].anchor.Close()
			p.targets[i].anchor = nil
		}
	}
}

var errReportCollision = errors.New("--markdown-out and --sarif-out must name different files")

func planReportOutputs(flags *commonFlags, scannedAnchor *safefs.Dir, scannedRoot string) (*plannedReportOutputs, error) {
	planned := &plannedReportOutputs{}
	var firstPath string
	add := func(rawPath, format string) error {
		if rawPath == "" {
			return nil
		}
		absPath, err := filepath.Abs(filepath.Clean(rawPath))
		if err != nil {
			return fmt.Errorf("resolve output path %s: %w", rawPath, err)
		}
		if absPath == firstPath {
			return errReportCollision
		}
		firstPath = absPath
		anchor, owned, rel, err := selectAndOpenReportAnchor(absPath, scannedAnchor, scannedRoot)
		if err != nil {
			return err
		}
		planned.targets = append(planned.targets, plannedReportTarget{
			rawPath: rawPath,
			format:  format,
			anchor:  anchor,
			owned:   owned,
			rel:     rel,
		})
		return nil
	}
	if err := add(flags.markdownOut, "markdown"); err != nil {
		planned.Close()
		return nil, err
	}
	if err := add(flags.sarifOut, "sarif"); err != nil {
		planned.Close()
		return nil, err
	}
	if len(planned.targets) == 2 {
		a, b := planned.targets[0], planned.targets[1]
		same, err := safefs.SameReportDestination(a.anchor, a.rel, b.anchor, b.rel)
		if err != nil || same {
			planned.Close()
			if err != nil {
				return nil, fmt.Errorf("compare output paths: %w", err)
			}
			return nil, errReportCollision
		}
	}
	return planned, nil
}

func emitOutputs(stdout io.Writer, sum report.Summary, flags *commonFlags, planned *plannedReportOutputs) error {
	if planned == nil {
		return renderFormat(stdout, sum, flags.format, flags.noColor)
	}
	// Different names can still refer to one file, e.g. through hard links.
	// Check the actual handles before truncating either destination.
	var first os.FileInfo
	for i := range planned.targets {
		tgt := &planned.targets[i]
		f, err := tgt.anchor.OpenReportFile(tgt.rel)
		if err != nil {
			return fmt.Errorf("create %s: %w", tgt.rawPath, err)
		}
		tgt.file = f
		if len(planned.targets) > 1 {
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if first != nil && os.SameFile(first, info) {
				return errReportCollision
			}
			first = info
		}
	}
	if err := renderFormat(stdout, sum, flags.format, flags.noColor); err != nil {
		return err
	}
	for i := range planned.targets {
		tgt := &planned.targets[i]
		if err := tgt.file.Truncate(0); err != nil {
			return fmt.Errorf("truncate %s: %w", tgt.rawPath, err)
		}
		err := renderFormat(tgt.file, sum, tgt.format, true)
		closeErr := tgt.file.Close()
		tgt.file = nil
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// isWithinDir reports whether target is lexically beneath base using exact
// case-sensitive component matching (after drive/volume comparison) so distinct
// siblings on case-sensitive NTFS directories are never conflated without os.SameFile.
func isWithinDir(base, target string) (string, bool) {
	if base == "" || target == "" {
		return "", false
	}
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	if !strings.EqualFold(filepath.VolumeName(cleanBase), filepath.VolumeName(cleanTarget)) {
		return "", false
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	baseRest := strings.TrimRight(filepath.ToSlash(strings.TrimPrefix(cleanBase, filepath.VolumeName(cleanBase))), "/")
	targetRest := filepath.ToSlash(strings.TrimPrefix(cleanTarget, filepath.VolumeName(cleanTarget)))
	if baseRest == "" {
		return rel, true
	}
	if !strings.HasPrefix(targetRest, baseRest+"/") {
		return "", false
	}
	return rel, true
}

// isWithinDirFold reports whether target lexically lies beneath base when compared
// case-insensitively by path component (returns the prefix of target matching base
// and the relative tail). Used to detect indeterminate case-variant paths when a
// repository may have moved on a case-insensitive filesystem.
func isWithinDirFold(base, target string) (string, string, bool) {
	if base == "" || target == "" {
		return "", "", false
	}
	if !strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(target)) {
		return "", "", false
	}
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	baseParts := strings.Split(filepath.ToSlash(strings.TrimPrefix(cleanBase, filepath.VolumeName(cleanBase))), "/")
	targetParts := strings.Split(filepath.ToSlash(strings.TrimPrefix(cleanTarget, filepath.VolumeName(cleanTarget))), "/")
	// Normalize empty elements (e.g. leading slash).
	filter := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, p := range in {
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	bp := filter(baseParts)
	tp := filter(targetParts)
	if len(bp) == 0 || len(tp) <= len(bp) {
		return "", "", false
	}
	for i := range bp {
		if !strings.EqualFold(bp[i], tp[i]) {
			return "", "", false
		}
	}
	matchedPrefix := filepath.VolumeName(cleanTarget) + string(filepath.Separator) + filepath.Join(tp[:len(bp)]...)
	rel := filepath.Join(tp[len(bp):]...)
	return matchedPrefix, rel, true
}

// relativeWithinDirIdentity reports whether absPath lies beneath baseHandle/basePath by
// checking lexical containment first and then walking existing ancestor directories with
// os.SameFile so differently capitalized spellings on case-insensitive macOS/Windows
// volumes resolve to the same repository or directory identity.
func relativeWithinDirIdentity(baseHandle *safefs.Dir, basePath, absPath string) (string, bool) {
	if baseHandle != nil {
		if rel, ok := isWithinDir(baseHandle.Path(), absPath); ok {
			return rel, true
		}
		if orig := baseHandle.OrigPath(); orig != "" && orig != baseHandle.Path() {
			if rel, ok := isWithinDir(orig, absPath); ok {
				return rel, true
			}
		}
	}
	if basePath != "" {
		if rel, ok := isWithinDir(basePath, absPath); ok {
			return rel, true
		}
		if evalBase, err := filepath.EvalSymlinks(basePath); err == nil && evalBase != basePath {
			if rel, ok := isWithinDir(evalBase, absPath); ok {
				return rel, true
			}
		}
	}

	var baseInfo os.FileInfo
	var err error
	if baseHandle != nil {
		baseInfo, err = baseHandle.Stat()
	} else if basePath != "" {
		baseInfo, err = os.Stat(basePath)
	}
	if err != nil || baseInfo == nil || !baseInfo.IsDir() {
		return "", false
	}

	cur := filepath.Dir(absPath)
	tail := []string{filepath.Base(absPath)}
	for cur != "" {
		if curInfo, statErr := os.Lstat(cur); statErr == nil && curInfo.IsDir() && os.SameFile(baseInfo, curInfo) {
			for i, j := 0, len(tail)-1; i < j; i, j = i+1, j-1 {
				tail[i], tail[j] = tail[j], tail[i]
			}
			return filepath.Join(tail...), true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return "", false
}

// selectAndOpenReportAnchor reuses the already-open scannedAnchor when absPath lies
// within the analyzed repository (failing closed if that handle is unavailable or if
// a case-variant path's relationship to the repository is indeterminate), or opens
// the narrowest external anchor handle (cwd, os.TempDir(), volume root) once so all child
// operations run strictly handle-relative.
func selectAndOpenReportAnchor(absPath string, scannedAnchor *safefs.Dir, scannedRoot string) (*safefs.Dir, bool, string, error) {
	if scannedAnchor != nil {
		if rel, ok := relativeWithinDirIdentity(scannedAnchor, scannedRoot, absPath); ok {
			return scannedAnchor, false, rel, nil
		}
	}
	if scannedRoot != "" {
		absScan := scannedRoot
		if a, err := filepath.Abs(scannedRoot); err == nil {
			absScan = a
		}
		if _, ok := relativeWithinDirIdentity(nil, absScan, absPath); ok {
			return nil, false, "", fmt.Errorf("verified repository handle unavailable for in-repo output %s", absPath)
		}
	}
	// Guard against a case-variant path whose relationship to the scanned repository has
	// become indeterminate (e.g., repository moved on a case-insensitive volume before
	// anchor selection): unless the case-variant prefix already exists as a distinct
	// directory on disk, fail closed rather than letting an external anchor recreate it.
	checkIndeterminateCaseVariant := func(base string) error {
		matchedPrefix, _, ok := isWithinDirFold(base, absPath)
		if !ok {
			return nil
		}
		prefixInfo, statErr := os.Lstat(matchedPrefix)
		if statErr != nil {
			return fmt.Errorf("indeterminate repository relationship for output path %s (case-variant prefix %s does not exist)", absPath, matchedPrefix)
		}
		if scannedAnchor == nil {
			return fmt.Errorf("verified repository handle unavailable for output path %s", absPath)
		}
		anchorInfo, anchorErr := scannedAnchor.Stat()
		if anchorErr != nil || !prefixInfo.IsDir() || os.SameFile(anchorInfo, prefixInfo) {
			return fmt.Errorf("indeterminate repository relationship for output path %s", absPath)
		}
		return nil
	}
	if scannedAnchor != nil {
		if err := checkIndeterminateCaseVariant(scannedAnchor.Path()); err != nil {
			return nil, false, "", err
		}
		if orig := scannedAnchor.OrigPath(); orig != "" && orig != scannedAnchor.Path() {
			if err := checkIndeterminateCaseVariant(orig); err != nil {
				return nil, false, "", err
			}
		}
	} else if scannedRoot != "" {
		absScan := scannedRoot
		if a, err := filepath.Abs(scannedRoot); err == nil {
			absScan = a
		}
		if err := checkIndeterminateCaseVariant(absScan); err != nil {
			return nil, false, "", err
		}
	}

	tryCandidate := func(raw string) (*safefs.Dir, string, bool, error) {
		if raw == "" {
			return nil, "", false, nil
		}
		clean := filepath.Clean(raw)
		canon := clean
		if eval, err := filepath.EvalSymlinks(clean); err == nil {
			canon = eval
		}
		rel, ok := relativeWithinDirIdentity(nil, canon, absPath)
		if !ok && canon != clean {
			rel, ok = relativeWithinDirIdentity(nil, clean, absPath)
		}
		if !ok {
			return nil, "", false, nil
		}
		a, err := safefs.OpenDirNoFollow(canon, clean)
		if err != nil {
			return nil, "", true, err
		}
		return a, rel, true, nil
	}
	if cwd, err := os.Getwd(); err == nil {
		if a, rel, matched, err := tryCandidate(cwd); matched {
			return a, true, rel, err
		}
	}
	if a, rel, matched, err := tryCandidate(os.TempDir()); matched {
		return a, true, rel, err
	}
	if runtime.GOOS != "windows" {
		for _, tmpCandidate := range []string{"/tmp", "/var/tmp"} {
			if a, rel, matched, err := tryCandidate(tmpCandidate); matched {
				return a, true, rel, err
			}
		}
	}
	volRoot := filepath.VolumeName(absPath) + string(filepath.Separator)
	rel, ok := isWithinDir(volRoot, absPath)
	if !ok {
		return nil, false, "", fmt.Errorf("cannot anchor output path %s to root %s", absPath, volRoot)
	}
	a, err := safefs.OpenDirNoFollow(volRoot, volRoot)
	if err != nil {
		return nil, false, "", err
	}
	return a, true, rel, nil
}

func renderFormat(w io.Writer, sum report.Summary, format string, noColor bool) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "":
		return report.RenderText(w, sum, shouldUseColor(w, noColor))
	case "json":
		return report.RenderJSON(w, sum)
	case "markdown", "md":
		return report.RenderMarkdown(w, sum)
	case "sarif":
		return report.RenderSARIF(w, sum)
	default:
		return fmt.Errorf("unknown format %q (expected text, json, markdown, or sarif)", format)
	}
}

func shouldUseColor(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

func filterMinSeverity(in []finding.Finding, min finding.Severity) []finding.Finding {
	if min == "" {
		return in
	}
	minRank := min.Rank()
	out := make([]finding.Finding, 0, len(in))
	for _, f := range in {
		if f.Severity.Rank() >= minRank {
			out = append(out, f)
		}
	}
	return out
}

func formatMinAge(d time.Duration) string {
	if d == 0 {
		return "disabled"
	}
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return d.String()
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `vetlo %s - pre-execution supply-chain guard for cloned repos and PR lockfile diffs

Usage:
  vetlo check [flags] [path]          Scan a repository before installing or running code
  vetlo diff  [flags] [base...head]   Audit newly added lockfile packages and traps in a git diff
  vetlo rules                         List all built-in security rules and severities
  vetlo version                       Print version

Common flags:
  --config <path>        Explicit policy config file (not auto-loaded from untrusted targets in check)
  --min-age <duration>   Minimum release age cooldown (e.g. 7d, 48h, 0 to disable; default 7d)
  --fail-on <severity>   Exit 1 on findings >= severity: critical, high, medium, low, info, none (default high)
  --min-severity <sev>   Minimum severity to display: critical, high, medium, low, info (default low)
  --format  <format>     Output format: text, json, markdown, sarif (default text)
  --markdown-out <path>  Also write Markdown report to file
  --sarif-out <path>     Also write SARIF 2.1.0 report to file
  --offline              Skip all network calls (deps.dev, registries, OSV)
  --skip-osv             Skip OSV malware/vulnerability queries
  --no-cache             Disable local publish-time cache
  --no-color             Disable ANSI colors

check only:
  --skip-installed-deps  Skip node_modules, .venv, venv, __pycache__, and target. Off by
                         default: a repository can commit a directory with one of these
                         names. Use it only on a tree where you ran the install yourself.

diff only:
  --repo <dir>           Git repository directory (default .)

Examples:
  vetlo check .
  vetlo check ./cloned-repo --offline --fail-on medium
  vetlo diff origin/main...HEAD --min-age 7d --format markdown
`, effectiveVersion())
}

func printRules(w io.Writer) {
	fmt.Fprintln(w, `Rule    Severity       Description
VLT001  critical       Known malicious package in OpenSSF Malicious Packages (OSV MAL-*)
VLT002  low/med/high   Package published within --min-age cooldown (low/med notice if clean; HIGH if risky metadata)
VLT003  low/med/high   Known vulnerability in OSV advisories (upstream LOW -> low, CRITICAL -> high)
VLT004  med/high/crit  Non-standard package source, URL swap/mismatch, or .npmrc / pnpm-workspace.yaml / .yarnrc.yml / .yarnrc / .env.yarn / pyproject.toml / .gitmodules / Cargo registry redirect
VLT005  critical       Hidden bidirectional or invisible Unicode characters (Trojan Source / prompt injection)
VLT006  high/med       VS Code folderOpen task, workspace executable override (.vscode, *.code-workspace), or devcontainer lifecycle command
VLT007  med/high       Repository MCP server command/URL (.mcp.json, .vscode, *.code-workspace, .gemini/settings.json), automatic agent hook (.claude/settings.json, .gemini/settings.json, .codex/hooks.json), command, code, or risky env override in opencode.json, tui.json, .opencode/{plugin,plugins,tool,tools}, .codex/config.toml, or .zed/settings.json, or .gemini/.env override
VLT008  med/high       npm/pnpm/yarn install lifecycle script, binding.gyp, .pnpmfile.cjs/.pnpmfile.mjs, .npmrc hook, .yarnrc.yml/.yarnrc yarnPath/plugins, .env.yarn, .pnp.cjs loader, or Python setup.py/pyproject.toml build hook
VLT009  high           Suspicious pattern in a Rust build script (build.rs or a Cargo.toml build path), or .cargo/config.toml wrapper/runner/linker override
VLT010  low/med        Unpinned GitHub Action (mutable version tag or floating @main/@master)
VLT011  med/high       Active git hook in .git/hooks or custom hooks in .githooks/ or .husky/
VLT012  high           GitHub Actions pull_request_target combined with PR head checkout
VLT013  high           Supply-chain policy file (.vetlo.json) added, modified, or deleted in diff
VLT014  med/high       Security-relevant file could not be safely parsed, is a symlink, or exceeded limits, or a yarn.lock dependency has no entry
VLT015  high           Package release age or OSV advisory status could not be verified online`)
}
