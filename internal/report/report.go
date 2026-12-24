package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

type CheckStatus struct {
	Status string `json:"status"` // "ran", "skipped", "partial", "failed"
	Reason string `json:"reason,omitempty"`
}

const noEligiblePackages = "no packages eligible for public lookup"

type Summary struct {
	Tool                   string                 `json:"tool"`
	Version                string                 `json:"version"`
	Mode                   string                 `json:"mode"`
	Target                 string                 `json:"target"`
	Files                  int                    `json:"files_scanned"`
	Lockfiles              int                    `json:"lockfiles_scanned"`
	UnsupportedLockfiles   []string               `json:"unsupported_lockfiles,omitempty"`
	SkippedDirs            []string               `json:"skipped_dirs,omitempty"`
	Packages               int                    `json:"packages_checked"`
	PrivatePackagesSkipped int                    `json:"private_packages_skipped,omitempty"`
	NoEligiblePackages     bool                   `json:"-"`
	MinAge                 string                 `json:"min_age"`
	Offline                bool                   `json:"offline"`
	SkipOSV                bool                   `json:"skip_osv"`
	Checks                 map[string]CheckStatus `json:"checks,omitempty"`
	Duration               time.Duration          `json:"-"`
	DurationS              string                 `json:"duration"`
	TotalFindings          int                    `json:"total_findings"`
	HiddenFindings         int                    `json:"hidden_findings"`
	SuppressedFindings     int                    `json:"suppressed_findings"`
	Counts                 map[string]int         `json:"counts"`
	Findings               []finding.Finding      `json:"findings"`
	Passed                 bool                   `json:"passed"`
}

func NewSummary(base Summary, allFindings, displayed []finding.Finding) Summary {
	allCopy := make([]finding.Finding, len(allFindings))
	copy(allCopy, allFindings)
	displayedCopy := make([]finding.Finding, len(displayed))
	copy(displayedCopy, displayed)
	finding.Sort(allCopy)
	finding.Sort(displayedCopy)
	counts := finding.CountBySeverity(allCopy)
	base.TotalFindings = len(allCopy)
	base.HiddenFindings = len(allCopy) - len(displayedCopy)
	if base.HiddenFindings < 0 {
		base.HiddenFindings = 0
	}
	base.Counts = map[string]int{
		"critical": counts[finding.SeverityCritical],
		"high":     counts[finding.SeverityHigh],
		"medium":   counts[finding.SeverityMedium],
		"low":      counts[finding.SeverityLow],
		"info":     counts[finding.SeverityInfo],
	}
	base.Findings = displayedCopy
	if base.DurationS == "" {
		base.DurationS = formatDuration(base.Duration)
	}
	if len(base.Checks) == 0 {
		base.Checks = BuildCheckCoverage(base, allCopy)
	}
	return base
}

func isCooldownDisabled(minAge string) bool {
	switch strings.ToLower(strings.TrimSpace(minAge)) {
	case "disabled", "0", "0s", "0m", "0h", "0d", "0w":
		return true
	default:
		return false
	}
}

func normalizeCoveragePath(p string) string {
	return normalizeCoveragePathWithSep(p, os.PathSeparator)
}

func normalizeCoveragePathWithSep(p string, sep byte) string {
	norm := p
	if sep == '\\' {
		norm = strings.ReplaceAll(norm, "\\", "/")
	}
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	return norm
}

func isSupportedLockfilePath(p string) bool {
	norm := normalizeCoveragePath(p)
	if norm == "" {
		return false
	}
	return lockfile.IsSupportedLockfile(path.Base(norm))
}

func isUnsupportedLockfilePath(p string) bool {
	norm := normalizeCoveragePath(p)
	if norm == "" {
		return false
	}
	return lockfile.IsUnsupportedLockfile(path.Base(norm))
}

func isHeadLockfileParseFailure(lowerTitle string) bool {
	if strings.Contains(lowerTitle, "baseline") || strings.Contains(lowerTitle, "base lockfile") {
		return false
	}
	return strings.Contains(lowerTitle, "could not be parsed") || strings.Contains(lowerTitle, "parsed 0 packages")
}

// BuildCheckCoverage computes per-check coverage status from summary metadata and
// UNFILTERED raw findings so policy allowlists cannot hide degraded coverage.
func BuildCheckCoverage(sum Summary, rawFindings []finding.Finding) map[string]CheckStatus {
	var (
		hasAgeUnverified        bool
		hasIncompleteInspection bool
		hasOSVFailed            bool
		failedLockAll           = map[string]bool{}
		failedLockParse         = map[string]bool{}
		failedStatic            = map[string]bool{}
	)
	for i, f := range rawFindings {
		covCheck := strings.ToLower(strings.TrimSpace(f.CoverageCheck))
		switch strings.ToUpper(strings.TrimSpace(f.RuleID)) {
		case "VLT002":
			if covCheck == "cooldown" {
				hasIncompleteInspection = true
			}
		case "VLT015":
			switch covCheck {
			case "osv":
				hasOSVFailed = true
			case "cooldown":
				hasAgeUnverified = true
			default:
				fp := strings.ToLower(strings.TrimSpace(f.Fingerprint))
				switch {
				case fp == "vlt015:osv" || strings.HasPrefix(fp, "vlt015:osv:"):
					hasOSVFailed = true
				case fp == "vlt015:age" || strings.HasPrefix(fp, "vlt015:age:"):
					hasAgeUnverified = true
				default:
					lt := strings.ToLower(strings.TrimSpace(f.Title))
					if strings.HasPrefix(lt, "osv ") {
						hasOSVFailed = true
					} else {
						hasAgeUnverified = true
					}
				}
			}
		case "VLT014":
			lt := strings.ToLower(strings.TrimSpace(f.Title))
			if strings.Contains(lt, "unsupported lockfile") {
				continue
			}
			key := normalizeCoveragePath(f.File)
			if key == "" {
				key = fmt.Sprintf("#%d", i)
			}
			switch covCheck {
			case "lockfiles":
				failedLockAll[key] = true
				if isHeadLockfileParseFailure(lt) {
					failedLockParse[key] = true
				}
			case "static":
				failedStatic[key] = true
			case "cooldown":
				hasAgeUnverified = true
			case "osv":
				hasOSVFailed = true
			default:
				if isSupportedLockfilePath(f.File) || isUnsupportedLockfilePath(f.File) {
					failedLockAll[key] = true
					if isHeadLockfileParseFailure(lt) {
						failedLockParse[key] = true
					}
				} else {
					failedStatic[key] = true
				}
			}
		}
	}

	staticStatus := CheckStatus{Status: "ran"}
	var staticReasons []string
	if len(sum.SkippedDirs) > 0 {
		staticReasons = append(staticReasons, fmt.Sprintf("skipped %d dependency/cache dir(s) via --skip-installed-deps", len(sum.SkippedDirs)))
	}
	if len(failedStatic) > 0 {
		staticReasons = append(staticReasons, fmt.Sprintf("%d file(s) or path(s) could not be parsed or inspected safely", len(failedStatic)))
	}
	if len(staticReasons) > 0 {
		staticStatus = CheckStatus{
			Status: "partial",
			Reason: strings.Join(staticReasons, "; "),
		}
	}

	lockStatus := CheckStatus{Status: "ran"}
	cleanLockfiles := sum.Lockfiles - len(failedLockParse)
	if len(failedLockAll) > 0 {
		reason := fmt.Sprintf("%d lockfile(s) failed to parse or could not be inspected safely", len(failedLockAll))
		if len(sum.UnsupportedLockfiles) > 0 {
			reason += fmt.Sprintf("; unsupported lockfile(s) not checked: %s", strings.Join(sum.UnsupportedLockfiles, ", "))
		}
		if cleanLockfiles > 0 || sum.Packages > 0 {
			lockStatus = CheckStatus{Status: "partial", Reason: reason}
		} else {
			lockStatus = CheckStatus{Status: "failed", Reason: reason}
		}
	} else if len(sum.UnsupportedLockfiles) > 0 {
		if sum.Lockfiles == 0 {
			lockStatus = CheckStatus{
				Status: "skipped",
				Reason: fmt.Sprintf("only unsupported lockfile(s) present: %s", strings.Join(sum.UnsupportedLockfiles, ", ")),
			}
		} else {
			lockStatus = CheckStatus{
				Status: "partial",
				Reason: fmt.Sprintf("unsupported lockfile(s) not checked: %s", strings.Join(sum.UnsupportedLockfiles, ", ")),
			}
		}
	}

	// Raw counts can include duplicate installations and non-registry sources.
	noLookups := sum.NoEligiblePackages || sum.Packages == sum.PrivatePackagesSkipped
	cooldownStatus := CheckStatus{Status: "ran"}
	switch {
	case sum.Offline:
		cooldownStatus = CheckStatus{Status: "skipped", Reason: "offline mode (--offline)"}
	case isCooldownDisabled(sum.MinAge):
		cooldownStatus = CheckStatus{Status: "skipped", Reason: "disabled (--min-age 0)"}
	case hasAgeUnverified:
		cooldownStatus = CheckStatus{Status: "partial", Reason: "some package release ages could not be verified online"}
	case hasIncompleteInspection:
		cooldownStatus = CheckStatus{Status: "partial", Reason: "registry metadata for some recent releases could not be inspected"}
	case noLookups:
		cooldownStatus = CheckStatus{Status: "skipped", Reason: noEligiblePackages}
	}

	osvStatus := CheckStatus{Status: "ran"}
	switch {
	case sum.Offline:
		osvStatus = CheckStatus{Status: "skipped", Reason: "offline mode (--offline)"}
	case sum.SkipOSV:
		osvStatus = CheckStatus{Status: "skipped", Reason: "disabled (--skip-osv)"}
	case hasOSVFailed:
		osvStatus = CheckStatus{Status: "failed", Reason: "OSV verification failed"}
	case noLookups:
		osvStatus = CheckStatus{Status: "skipped", Reason: noEligiblePackages}
	}

	return map[string]CheckStatus{
		"static":    staticStatus,
		"lockfiles": lockStatus,
		"cooldown":  cooldownStatus,
		"osv":       osvStatus,
	}
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

func orderedCheckNames(checks map[string]CheckStatus) []string {
	preferred := []string{"static", "lockfiles", "cooldown", "osv"}
	seen := make(map[string]bool, len(checks))
	out := make([]string, 0, len(checks))
	for _, name := range preferred {
		if _, ok := checks[name]; ok {
			out = append(out, name)
			seen[name] = true
		}
	}
	var extra []string
	for name := range checks {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

func isCheckSkipAlreadyNoted(sum Summary, name string) bool {
	switch name {
	case "cooldown":
		return sum.Offline || isCooldownDisabled(sum.MinAge)
	case "osv":
		return sum.Offline || sum.SkipOSV
	case "lockfiles":
		return len(sum.UnsupportedLockfiles) > 0
	default:
		return false
	}
}

func undisclosedIncompleteChecks(sum Summary) []string {
	var out []string
	for _, name := range orderedCheckNames(sum.Checks) {
		st := sum.Checks[name]
		switch st.Status {
		case "failed", "partial":
			out = append(out, fmt.Sprintf("%s=%s", name, st.Status))
		case "skipped":
			if st.Reason == noEligiblePackages {
				continue
			}
			if name == "cooldown" && (sum.Offline || isCooldownDisabled(sum.MinAge)) {
				continue
			}
			if name == "osv" && (sum.Offline || sum.SkipOSV) {
				continue
			}
			out = append(out, fmt.Sprintf("%s=%s", name, st.Status))
		}
	}
	return out
}

func RenderText(w io.Writer, sum Summary, useColor bool) error {
	ew := &errWriter{w: w}
	w = ew
	c := palette(useColor)
	finding.Sort(sum.Findings)
	if len(sum.Checks) == 0 {
		sum.Checks = BuildCheckCoverage(sum, sum.Findings)
	}

	modeLine := fmt.Sprintf("vetlo %s (%s)", sanitizeTerminal(sum.Mode), sanitizeTerminal(sum.Target))
	if sum.Offline {
		modeLine += " [offline]"
	} else if sum.SkipOSV {
		modeLine += " [skip-osv]"
	}
	dur := sum.DurationS
	if dur == "" {
		dur = formatDuration(sum.Duration)
	}
	fmt.Fprintf(w, "%s%s%s\n", c.bold, modeLine, c.reset)
	fmt.Fprintf(w, "%sScanned %d file(s), %d lockfile(s), %d package(s) in %s (min-age: %s)%s\n",
		c.dim, sum.Files, sum.Lockfiles, sum.Packages, sanitizeTerminal(dur), sanitizeTerminal(sum.MinAge), c.reset)
	if !sum.Offline && isCooldownDisabled(sum.MinAge) {
		fmt.Fprintf(w, "%sNote: package release cooldown check disabled (--min-age 0)%s\n", c.yellow, c.reset)
	}
	if !sum.Offline && sum.SkipOSV {
		fmt.Fprintf(w, "%sNote: OSV malware and vulnerability checks skipped (--skip-osv)%s\n", c.yellow, c.reset)
	}
	if len(sum.UnsupportedLockfiles) > 0 {
		fmt.Fprintf(w, "%sNote: unsupported lockfile(s) not checked: %s%s\n",
			c.yellow, sanitizeTerminal(strings.Join(sum.UnsupportedLockfiles, ", ")), c.reset)
	}
	if len(sum.SkippedDirs) > 0 {
		fmt.Fprintf(w, "%sNote: skipped dependency/cache dir(s): %s%s\n",
			c.dim, sanitizeTerminal(formatDirList(sum.SkippedDirs, 5)), c.reset)
	}
	if sum.PrivatePackagesSkipped > 0 {
		fmt.Fprintf(w, "%sNote: skipped %d private package(s) before public registry/OSV lookups%s\n",
			c.dim, sum.PrivatePackagesSkipped, c.reset)
	}
	for _, name := range orderedCheckNames(sum.Checks) {
		st := sum.Checks[name]
		if st.Status == "" || st.Status == "ran" {
			continue
		}
		if st.Status == "skipped" && isCheckSkipAlreadyNoted(sum, name) {
			continue
		}
		noteColor := c.yellow
		if st.Status == "failed" {
			noteColor = c.red
		}
		if st.Reason != "" {
			fmt.Fprintf(w, "%sNote: coverage %s=%s (%s)%s\n",
				noteColor, sanitizeTerminal(name), sanitizeTerminal(st.Status), sanitizeTerminal(st.Reason), c.reset)
		} else {
			fmt.Fprintf(w, "%sNote: coverage %s=%s%s\n",
				noteColor, sanitizeTerminal(name), sanitizeTerminal(st.Status), c.reset)
		}
	}
	fmt.Fprintln(w)

	for _, f := range sum.Findings {
		badge := severityBadge(f.Severity, c)
		loc := sanitizeTerminal(f.File)
		if loc != "" && f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		fmt.Fprintf(w, "  %s  %-6s  %s%s%s\n", badge, sanitizeTerminal(f.RuleID), c.bold, sanitizeTerminal(f.Title), c.reset)
		if loc != "" {
			fmt.Fprintf(w, "            %s%s%s\n", c.cyan, loc, c.reset)
		}
		if f.Detail != "" {
			fmt.Fprintf(w, "            %s\n", sanitizeTerminal(f.Detail))
		}
		if f.HelpURL != "" {
			fmt.Fprintf(w, "            %s%s%s\n", c.dim, sanitizeTerminal(f.HelpURL), c.reset)
		}
		fmt.Fprintln(w)
	}

	statusColor := c.green
	statusText := "PASS"
	if !sum.Passed {
		statusColor = c.red
		statusText = "FAIL"
	}

	extra := buildExtraNotes(sum)
	if sum.TotalFindings == 0 && sum.Passed {
		msg := "0 findings detected"
		var caveats []string
		if sum.Offline {
			caveats = append(caveats, "offline: registry cooldown and OSV checks skipped")
		} else {
			if isCooldownDisabled(sum.MinAge) {
				caveats = append(caveats, "registry cooldown disabled (--min-age 0)")
			}
			if sum.SkipOSV {
				caveats = append(caveats, "OSV checks skipped")
			}
		}
		if incomplete := undisclosedIncompleteChecks(sum); len(incomplete) > 0 {
			caveats = append(caveats, "incomplete coverage: "+sanitizeTerminal(strings.Join(incomplete, ", ")))
		}
		if len(caveats) > 0 {
			msg += " (" + strings.Join(caveats, "; ") + ")"
		}
		if extra != "" {
			msg += " (" + extra + ")"
		}
		fmt.Fprintf(w, "%s%s%s %s\n", statusColor, statusText, c.reset, msg)
		return ew.err
	}

	line := fmt.Sprintf("%d finding(s): %d critical, %d high, %d medium, %d low",
		sum.TotalFindings,
		sum.Counts["critical"],
		sum.Counts["high"],
		sum.Counts["medium"],
		sum.Counts["low"],
	)
	if sum.Counts["info"] > 0 {
		line += fmt.Sprintf(", %d info", sum.Counts["info"])
	}
	if extra != "" {
		line += " (" + extra + ")"
	}
	fmt.Fprintf(w, "%s%s%s %s\n", statusColor, statusText, c.reset, line)
	return ew.err
}

func formatDirList(dirs []string, max int) string {
	if len(dirs) <= max {
		return strings.Join(dirs, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(dirs[:max], ", "), len(dirs)-max)
}

func buildExtraNotes(sum Summary) string {
	var parts []string
	if sum.HiddenFindings > 0 {
		parts = append(parts, fmt.Sprintf("%d hidden by --min-severity", sum.HiddenFindings))
	}
	if sum.SuppressedFindings > 0 {
		parts = append(parts, fmt.Sprintf("%d suppressed by config", sum.SuppressedFindings))
	}
	if sum.PrivatePackagesSkipped > 0 {
		parts = append(parts, fmt.Sprintf("%d private skipped before lookup", sum.PrivatePackagesSkipped))
	}
	return strings.Join(parts, ", ")
}

func RenderJSON(w io.Writer, sum Summary) error {
	finding.Sort(sum.Findings)
	if sum.Counts == nil {
		sum = NewSummary(sum, sum.Findings, sum.Findings)
	}
	if sum.DurationS == "" {
		sum.DurationS = formatDuration(sum.Duration)
	}
	if len(sum.Checks) == 0 {
		sum.Checks = BuildCheckCoverage(sum, sum.Findings)
	}
	if sum.Findings == nil {
		sum.Findings = []finding.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sum)
}

func RenderMarkdown(w io.Writer, sum Summary) error {
	ew := &errWriter{w: w}
	w = ew
	finding.Sort(sum.Findings)
	status := "PASS"
	if !sum.Passed {
		status = "FAIL"
	}
	if len(sum.Checks) == 0 {
		sum.Checks = BuildCheckCoverage(sum, sum.Findings)
	}
	dur := sum.DurationS
	if dur == "" {
		dur = formatDuration(sum.Duration)
	}
	fmt.Fprintf(w, "## vetlo supply-chain check: %s\n\n", status)
	fmt.Fprintf(w, "Scanned **%d** file(s), **%d** lockfile(s), and **%d** package(s) in %s (cooldown: %s).\n\n",
		sum.Files, sum.Lockfiles, sum.Packages, markdownCodeSpan(dur, false), markdownCodeSpan(sum.MinAge, false))
	fmt.Fprintf(w, "Coverage: %s, %s, %s, %s.\n\n",
		markdownCodeSpan("static="+sum.Checks["static"].Status, false),
		markdownCodeSpan("lockfiles="+sum.Checks["lockfiles"].Status, false),
		markdownCodeSpan("cooldown="+sum.Checks["cooldown"].Status, false),
		markdownCodeSpan("osv="+sum.Checks["osv"].Status, false))

	if !sum.Offline && isCooldownDisabled(sum.MinAge) {
		fmt.Fprint(w, "> Note: package release cooldown check disabled (`--min-age 0`).\n\n")
	}
	if !sum.Offline && sum.SkipOSV {
		fmt.Fprint(w, "> Note: OSV malware and vulnerability checks skipped (`--skip-osv`).\n\n")
	}
	if len(sum.UnsupportedLockfiles) > 0 {
		fmt.Fprintf(w, "> Note: unsupported lockfile(s) not checked: %s\n\n", markdownCodeSpan(strings.Join(sum.UnsupportedLockfiles, ", "), false))
	}
	if len(sum.SkippedDirs) > 0 {
		fmt.Fprintf(w, "> Note: skipped dependency/cache dir(s): %s\n\n", markdownCodeSpan(formatDirList(sum.SkippedDirs, 5), false))
	}
	if sum.PrivatePackagesSkipped > 0 {
		fmt.Fprintf(w, "> Note: skipped **%d** private package(s) before public registry/OSV lookups.\n\n", sum.PrivatePackagesSkipped)
	}
	for _, name := range orderedCheckNames(sum.Checks) {
		st := sum.Checks[name]
		if st.Status != "failed" && st.Status != "partial" && st.Reason != noEligiblePackages {
			continue
		}
		if st.Reason != "" {
			fmt.Fprintf(w, "> Note: coverage %s (%s).\n\n", markdownCodeSpan(name+"="+st.Status, false), escapeMarkdown(st.Reason))
		} else {
			fmt.Fprintf(w, "> Note: coverage %s.\n\n", markdownCodeSpan(name+"="+st.Status, false))
		}
	}
	if extra := buildExtraNotes(sum); extra != "" {
		fmt.Fprintf(w, "> %s\n\n", escapeMarkdown(extra))
	}

	if sum.TotalFindings == 0 && sum.Passed {
		var caveats []string
		if sum.Offline {
			caveats = append(caveats, "offline mode: registry cooldown and OSV checks skipped")
		} else {
			if isCooldownDisabled(sum.MinAge) {
				caveats = append(caveats, "registry cooldown disabled (`--min-age 0`)")
			}
			if sum.SkipOSV {
				caveats = append(caveats, "OSV checks skipped")
			}
		}
		if incomplete := undisclosedIncompleteChecks(sum); len(incomplete) > 0 {
			caveats = append(caveats, "incomplete coverage: "+escapeMarkdown(strings.Join(incomplete, ", ")))
		}
		if len(caveats) > 0 {
			fmt.Fprintf(w, "0 findings detected (%s).\n", strings.Join(caveats, "; "))
		} else {
			fmt.Fprintln(w, "0 findings detected.")
		}
		return ew.err
	}

	infoPart := ""
	if sum.Counts["info"] > 0 {
		infoPart = fmt.Sprintf(", %d info", sum.Counts["info"])
	}
	fmt.Fprintf(w, "**Summary:** %d total finding(s) (%d critical, %d high, %d medium, %d low%s).\n\n",
		sum.TotalFindings, sum.Counts["critical"], sum.Counts["high"], sum.Counts["medium"], sum.Counts["low"], infoPart)

	if len(sum.Findings) == 0 {
		fmt.Fprintln(w, "All findings are hidden by `--min-severity`.")
		return ew.err
	}

	fmt.Fprintln(w, "| Severity | Rule | Location | Finding |")
	fmt.Fprintln(w, "| --- | --- | --- | --- |")
	for _, f := range sum.Findings {
		loc := f.File
		if loc != "" && f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		if loc == "" {
			loc = "-"
		}
		desc := escapeMarkdown(f.Title)
		if f.Detail != "" {
			desc += "<br>" + escapeMarkdown(f.Detail)
		}
		if helpURL := safeHelpURL(f.HelpURL); helpURL != "" {
			desc += fmt.Sprintf("<br>[%s](%s)", escapeMarkdown(helpURL), helpURL)
		}
		fmt.Fprintf(w, "| **%s** | %s | %s | %s |\n",
			escapeMarkdown(strings.ToUpper(string(f.Severity))),
			markdownCodeSpan(f.RuleID, true),
			markdownCodeSpan(loc, true),
			desc)
	}
	return ew.err
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func sarifRelativeTargetPrefixWithSep(sum Summary, sep byte) string {
	if sum.Mode != "check" || sum.Target == "" {
		return ""
	}
	raw := sum.Target
	if sep == '\\' {
		if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") || hasWindowsDrivePrefix(raw) {
			return ""
		}
		raw = strings.ReplaceAll(raw, "\\", "/")
	} else if strings.HasPrefix(raw, "/") {
		return ""
	}
	clean := path.Clean(raw)
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || (sep == '\\' && hasWindowsDrivePrefix(clean)) {
		return ""
	}
	return clean
}

func sarifArtifactURIWithSep(sum Summary, file string, sep byte) string {
	if file == "" {
		return "."
	}
	slash := file
	if sep == '\\' {
		slash = strings.ReplaceAll(slash, "\\", "/")
	}
	for strings.HasPrefix(slash, "./") {
		slash = strings.TrimPrefix(slash, "./")
	}
	if slash == "" || slash == "." {
		return "."
	}
	if prefix := sarifRelativeTargetPrefixWithSep(sum, sep); prefix != "" {
		if !strings.HasPrefix(slash, "/") && !(sep == '\\' && hasWindowsDrivePrefix(slash)) {
			slash = prefix + "/" + slash
		}
	}
	return (&url.URL{Path: slash}).String()
}

func sarifArtifactURIForSummary(sum Summary, file string) string {
	return sarifArtifactURIWithSep(sum, file, os.PathSeparator)
}

func sarifArtifactURI(file string) string {
	return sarifArtifactURIForSummary(Summary{}, file)
}

func sarifSeverityScore(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "9.5"
	case finding.SeverityHigh:
		return "8.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityLow:
		return "3.0"
	case finding.SeverityInfo:
		return "1.0"
	default:
		return "5.0"
	}
}

type sarifRuleSpec struct {
	sarifID string
	baseID  string
	desc    string
	score   string
}

func resolveSARIFRuleSpec(f finding.Finding) sarifRuleSpec {
	baseID := f.RuleID
	meta, ok := finding.RuleCatalog[baseID]
	if !ok {
		return sarifRuleSpec{
			sarifID: baseID,
			baseID:  baseID,
			desc:    baseID,
			score:   sarifSeverityScore(f.Severity),
		}
	}
	if f.Severity != "" && f.Severity != meta.DefaultSeverity {
		return sarifRuleSpec{
			sarifID: baseID + "/" + string(f.Severity),
			baseID:  baseID,
			desc:    fmt.Sprintf("%s (%s severity)", meta.Summary, f.Severity),
			score:   sarifSeverityScore(f.Severity),
		}
	}
	return sarifRuleSpec{
		sarifID: baseID,
		baseID:  baseID,
		desc:    meta.Summary,
		score:   meta.SecurityScore,
	}
}

func safeHelpURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			r == '\u2028' || r == '\u2029' ||
			r == '<' || r == '>' || r == '"' || r == '\'' || r == '`' || r == '\\' || r == '(' || r == ')' || r == '|' {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Opaque != "" || u.User != nil {
		return ""
	}
	return u.String()
}

func coverageNotificationDescription(name string) string {
	switch name {
	case "static":
		return "Static repository scan coverage status"
	case "lockfiles":
		return "Lockfile parsing and inspection coverage status"
	case "cooldown":
		return "Package release-age cooldown check coverage status"
	case "osv":
		return "OSV malware and vulnerability verification coverage status"
	case "private_packages":
		return "Private packages excluded from public registry and OSV lookups"
	default:
		return "Check coverage status"
	}
}

func RenderSARIF(w io.Writer, sum Summary) error {
	finding.Sort(sum.Findings)
	if sum.TotalFindings == 0 && len(sum.Findings) > 0 {
		sum.TotalFindings = len(sum.Findings)
	}

	ruleSpecs := map[string]sarifRuleSpec{}
	results := make([]map[string]any, 0, len(sum.Findings))

	for _, f := range sum.Findings {
		spec := resolveSARIFRuleSpec(f)
		ruleSpecs[spec.sarifID] = spec
		msg := f.Title
		if f.Detail != "" {
			msg += ": " + f.Detail
		}
		res := map[string]any{
			"ruleId": spec.sarifID,
			"level":  sarifLevel(f.Severity),
			"message": map[string]string{
				"text": msg,
			},
		}
		loc := map[string]any{
			"artifactLocation": map[string]string{
				"uri": sarifArtifactURIForSummary(sum, f.File),
			},
		}
		if f.Line > 0 {
			loc["region"] = map[string]int{
				"startLine": f.Line,
			}
		}
		res["locations"] = []map[string]any{
			{"physicalLocation": loc},
		}
		resProps := map[string]any{
			"vetlo_rule_id": spec.baseID,
		}
		if helpURL := safeHelpURL(f.HelpURL); helpURL != "" {
			resProps["help_url"] = helpURL
		}
		res["properties"] = resProps
		results = append(results, res)
	}

	sortedIDs := make([]string, 0, len(ruleSpecs))
	for id := range ruleSpecs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	rules := make([]map[string]any, 0, len(sortedIDs))
	for _, id := range sortedIDs {
		spec := ruleSpecs[id]
		rules = append(rules, map[string]any{
			"id": spec.sarifID,
			"shortDescription": map[string]string{
				"text": spec.desc,
			},
			"helpUri": "https://github.com/alboumKW/vetlo#built-in-rules",
			"properties": map[string]string{
				"security-severity": spec.score,
				"vetlo_rule_id":     spec.baseID,
			},
		})
	}

	if len(sum.Checks) == 0 {
		sum.Checks = BuildCheckCoverage(sum, sum.Findings)
	}
	var notifications []map[string]any
	var notifDescriptors []map[string]any
	for _, name := range []string{"static", "lockfiles", "cooldown", "osv"} {
		st, ok := sum.Checks[name]
		if !ok || st.Status == "ran" {
			continue
		}
		notifID := "vetlo.coverage." + name
		msg := fmt.Sprintf("Check %q status: %s", name, st.Status)
		if st.Reason != "" {
			msg += " (" + st.Reason + ")"
		}
		// No applicable packages is informational. Keep all coverage notifications
		// below "error" because the invocation completed successfully.
		level := "warning"
		if st.Reason == noEligiblePackages {
			level = "note"
		}
		notifications = append(notifications, map[string]any{
			"descriptor": map[string]string{
				"id": notifID,
			},
			"level": level,
			"message": map[string]string{
				"text": msg,
			},
			"properties": map[string]any{
				"check":  name,
				"status": st.Status,
			},
		})
		notifDescriptors = append(notifDescriptors, map[string]any{
			"id": notifID,
			"shortDescription": map[string]string{
				"text": coverageNotificationDescription(name),
			},
			"defaultConfiguration": map[string]string{
				"level": level,
			},
		})
	}
	if sum.PrivatePackagesSkipped > 0 {
		notifID := "vetlo.coverage.private_packages"
		notifications = append(notifications, map[string]any{
			"descriptor": map[string]string{
				"id": notifID,
			},
			"level": "note",
			"message": map[string]string{
				"text": fmt.Sprintf("Skipped %d private package(s) before public registry/OSV lookups", sum.PrivatePackagesSkipped),
			},
			"properties": map[string]any{
				"check":  "private_packages",
				"status": "skipped",
			},
		})
		notifDescriptors = append(notifDescriptors, map[string]any{
			"id": notifID,
			"shortDescription": map[string]string{
				"text": coverageNotificationDescription("private_packages"),
			},
			"defaultConfiguration": map[string]string{
				"level": "note",
			},
		})
	}
	invocation := map[string]any{
		"executionSuccessful": true,
	}
	if len(notifications) > 0 {
		invocation["toolExecutionNotifications"] = notifications
	}

	runProps := map[string]any{
		"mode":                     sum.Mode,
		"target":                   sum.Target,
		"offline":                  sum.Offline,
		"skip_osv":                 sum.SkipOSV,
		"min_age":                  sum.MinAge,
		"passed":                   sum.Passed,
		"files_scanned":            sum.Files,
		"lockfiles_scanned":        sum.Lockfiles,
		"packages_checked":         sum.Packages,
		"total_findings":           sum.TotalFindings,
		"hidden_findings":          sum.HiddenFindings,
		"suppressed_findings":      sum.SuppressedFindings,
		"checks":                   sum.Checks,
		"private_packages_skipped": sum.PrivatePackagesSkipped,
	}
	if len(sum.UnsupportedLockfiles) > 0 {
		runProps["unsupported_lockfiles"] = sum.UnsupportedLockfiles
	}
	if len(sum.SkippedDirs) > 0 {
		runProps["skipped_dirs"] = sum.SkippedDirs
	}

	driver := map[string]any{
		"name":           "vetlo",
		"version":        sum.Version,
		"informationUri": "https://github.com/alboumKW/vetlo",
		"rules":          rules,
	}
	if len(notifDescriptors) > 0 {
		driver["notifications"] = notifDescriptors
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": driver,
				},
				"invocations": []map[string]any{invocation},
				"properties":  runProps,
				"results":     results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sanitizeTerminal removes ANSI escape sequences, C0/C1 control characters,
// Unicode format characters (Cf), and line/paragraph separators so untrusted
// repo strings cannot spoof or hijack terminal output.
func sanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			b.WriteString(fmt.Sprintf("\\x%02x", r))
			continue
		}
		if unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			if r <= 0xFFFF {
				b.WriteString(fmt.Sprintf("\\u%04x", r))
			} else {
				b.WriteString(fmt.Sprintf("\\U%08x", r))
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// escapeMarkdown neutralizes backslashes, HTML tags, Markdown links/images, backticks, and table pipes.
func escapeMarkdown(s string) string {
	s = sanitizeTerminal(s)
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"|", `\|`,
		"`", `\`+"`",
		"[", `\[`,
		"]", `\]`,
	)
	return replacer.Replace(s)
}

// markdownCodeSpan wraps s in a CommonMark code span using a backtick fence longer
// than any backtick run in s, padding with spaces when required by CommonMark, and
// escaping pipes only inside GFM table cells without mangling brackets or HTML entities.
func markdownCodeSpan(s string, inTable bool) string {
	s = sanitizeTerminal(s)
	if inTable {
		s = strings.ReplaceAll(s, "|", `\|`)
	}
	maxRun := 0
	curRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			curRun++
			if curRun > maxRun {
				maxRun = curRun
			}
		} else {
			curRun = 0
		}
	}
	fence := strings.Repeat("`", maxRun+1)
	needsSpace := strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") ||
		(len(s) > 0 && strings.HasPrefix(s, " ") && strings.HasSuffix(s, " ") && strings.Trim(s, " ") != "")
	if needsSpace {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

func formatDuration(d time.Duration) string {
	if d < time.Millisecond {
		return "<1ms"
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

type ansiPalette struct {
	reset  string
	bold   string
	dim    string
	red    string
	yellow string
	blue   string
	cyan   string
	green  string
}

func palette(enabled bool) ansiPalette {
	if !enabled {
		return ansiPalette{}
	}
	return ansiPalette{
		reset:  "\033[0m",
		bold:   "\033[1m",
		dim:    "\033[2m",
		red:    "\033[31;1m",
		yellow: "\033[33;1m",
		blue:   "\033[34;1m",
		cyan:   "\033[36m",
		green:  "\033[32;1m",
	}
}

func severityBadge(s finding.Severity, c ansiPalette) string {
	switch s {
	case finding.SeverityCritical:
		return fmt.Sprintf("%s[CRIT]%s", c.red, c.reset)
	case finding.SeverityHigh:
		return fmt.Sprintf("%s[HIGH]%s", c.red, c.reset)
	case finding.SeverityMedium:
		return fmt.Sprintf("%s[MED ]%s", c.yellow, c.reset)
	case finding.SeverityLow:
		return fmt.Sprintf("%s[LOW ]%s", c.blue, c.reset)
	default:
		return fmt.Sprintf("%s[INFO]%s", c.dim, c.reset)
	}
}
