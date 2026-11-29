package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/alboumKW/vetlo/internal/finding"
)

type CheckStatus struct {
	Status string `json:"status"` // "ran", "skipped", "partial", "failed"
	Reason string `json:"reason,omitempty"`
}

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
	finding.Sort(allFindings)
	finding.Sort(displayed)
	counts := finding.CountBySeverity(allFindings)
	base.TotalFindings = len(allFindings)
	base.HiddenFindings = len(allFindings) - len(displayed)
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
	if displayed == nil {
		displayed = []finding.Finding{}
	}
	base.Findings = displayed
	base.DurationS = formatDuration(base.Duration)
	if len(base.Checks) == 0 {
		base.Checks = buildCheckCoverage(base, allFindings)
	}
	return base
}

func buildCheckCoverage(sum Summary, allFindings []finding.Finding) map[string]CheckStatus {
	var hasAgeUnverified, hasOSVFailed bool
	for _, f := range allFindings {
		if f.RuleID != "VLT015" {
			continue
		}
		lt := strings.ToLower(f.Title)
		if strings.Contains(lt, "osv") {
			hasOSVFailed = true
		} else {
			hasAgeUnverified = true
		}
	}

	staticStatus := CheckStatus{Status: "ran"}
	if len(sum.SkippedDirs) > 0 {
		staticStatus = CheckStatus{
			Status: "partial",
			Reason: fmt.Sprintf("skipped %d dependency/cache dir(s) via --skip-installed-deps", len(sum.SkippedDirs)),
		}
	}

	lockStatus := CheckStatus{Status: "ran"}
	if len(sum.UnsupportedLockfiles) > 0 {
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

	cooldownStatus := CheckStatus{Status: "ran"}
	switch {
	case sum.Offline:
		cooldownStatus = CheckStatus{Status: "skipped", Reason: "offline mode (--offline)"}
	case sum.MinAge == "0" || sum.MinAge == "0s":
		cooldownStatus = CheckStatus{Status: "skipped", Reason: "disabled (--min-age 0)"}
	case hasAgeUnverified:
		cooldownStatus = CheckStatus{Status: "partial", Reason: "some package release ages could not be verified online"}
	}

	osvStatus := CheckStatus{Status: "ran"}
	switch {
	case sum.Offline:
		osvStatus = CheckStatus{Status: "skipped", Reason: "offline mode (--offline)"}
	case sum.SkipOSV:
		osvStatus = CheckStatus{Status: "skipped", Reason: "disabled (--skip-osv)"}
	case hasOSVFailed:
		osvStatus = CheckStatus{Status: "failed", Reason: "OSV verification failed"}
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

func RenderText(w io.Writer, sum Summary, useColor bool) error {
	ew := &errWriter{w: w}
	w = ew
	c := palette(useColor)
	finding.Sort(sum.Findings)

	modeLine := fmt.Sprintf("vetlo %s (%s)", sanitizeTerminal(sum.Mode), sanitizeTerminal(sum.Target))
	if sum.Offline {
		modeLine += " [offline]"
	} else if sum.SkipOSV {
		modeLine += " [skip-osv]"
	}
	fmt.Fprintf(w, "%s%s%s\n", c.bold, modeLine, c.reset)
	fmt.Fprintf(w, "%sScanned %d file(s), %d lockfile(s), %d package(s) in %s (min-age: %s)%s\n",
		c.dim, sum.Files, sum.Lockfiles, sum.Packages, formatDuration(sum.Duration), sanitizeTerminal(sum.MinAge), c.reset)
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
		if sum.Offline {
			msg += " (offline: registry cooldown and OSV checks skipped)"
		} else if sum.SkipOSV {
			msg += " (OSV checks skipped)"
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
	sum.DurationS = formatDuration(sum.Duration)
	if sum.Counts == nil {
		sum = NewSummary(sum, sum.Findings, sum.Findings)
	}
	if len(sum.Checks) == 0 {
		sum.Checks = buildCheckCoverage(sum, sum.Findings)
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
		sum.Checks = buildCheckCoverage(sum, sum.Findings)
	}
	fmt.Fprintf(w, "## vetlo supply-chain check: %s\n\n", status)
	fmt.Fprintf(w, "Scanned **%d** file(s), **%d** lockfile(s), and **%d** package(s) in `%s` (cooldown: `%s`).\n\n",
		sum.Files, sum.Lockfiles, sum.Packages, formatDuration(sum.Duration), escapeMarkdown(sum.MinAge))
	fmt.Fprintf(w, "Coverage: `static=%s`, `lockfiles=%s`, `cooldown=%s`, `osv=%s`.\n\n",
		escapeMarkdown(sum.Checks["static"].Status),
		escapeMarkdown(sum.Checks["lockfiles"].Status),
		escapeMarkdown(sum.Checks["cooldown"].Status),
		escapeMarkdown(sum.Checks["osv"].Status))

	if !sum.Offline && sum.SkipOSV {
		fmt.Fprint(w, "> Note: OSV malware and vulnerability checks skipped (`--skip-osv`).\n\n")
	}
	if len(sum.UnsupportedLockfiles) > 0 {
		fmt.Fprintf(w, "> Note: unsupported lockfile(s) not checked: `%s`\n\n", escapeMarkdown(strings.Join(sum.UnsupportedLockfiles, ", ")))
	}
	if len(sum.SkippedDirs) > 0 {
		fmt.Fprintf(w, "> Note: skipped dependency/cache dir(s): `%s`\n\n", escapeMarkdown(formatDirList(sum.SkippedDirs, 5)))
	}
	if sum.PrivatePackagesSkipped > 0 {
		fmt.Fprintf(w, "> Note: skipped **%d** private package(s) before public registry/OSV lookups.\n\n", sum.PrivatePackagesSkipped)
	}
	if extra := buildExtraNotes(sum); extra != "" {
		fmt.Fprintf(w, "> %s\n\n", escapeMarkdown(extra))
	}

	if sum.TotalFindings == 0 && sum.Passed {
		if sum.Offline {
			fmt.Fprintln(w, "0 findings detected (offline mode: registry cooldown and OSV checks skipped).")
		} else if sum.SkipOSV {
			fmt.Fprintln(w, "0 findings detected (OSV checks skipped).")
		} else {
			fmt.Fprintln(w, "0 findings detected.")
		}
		return ew.err
	}

	fmt.Fprintf(w, "**Summary:** %d total finding(s) (%d critical, %d high, %d medium, %d low).\n\n",
		sum.TotalFindings, sum.Counts["critical"], sum.Counts["high"], sum.Counts["medium"], sum.Counts["low"])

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
		fmt.Fprintf(w, "| **%s** | `%s` | `%s` | %s |\n",
			strings.ToUpper(string(f.Severity)), escapeMarkdown(f.RuleID), escapeMarkdown(loc), desc)
	}
	return ew.err
}

func RenderSARIF(w io.Writer, sum Summary) error {
	finding.Sort(sum.Findings)

	ruleIDs := map[string]bool{}
	results := make([]map[string]any, 0, len(sum.Findings))

	for _, f := range sum.Findings {
		ruleIDs[f.RuleID] = true
		msg := f.Title
		if f.Detail != "" {
			msg += ": " + f.Detail
		}
		res := map[string]any{
			"ruleId": f.RuleID,
			"level":  sarifLevel(f.Severity),
			"message": map[string]string{
				"text": msg,
			},
		}
		uri := f.File
		if uri == "" {
			uri = "."
		}
		loc := map[string]any{
			"artifactLocation": map[string]string{
				"uri": uri,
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
		results = append(results, res)
	}

	sortedIDs := make([]string, 0, len(ruleIDs))
	for id := range ruleIDs {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	rules := make([]map[string]any, 0, len(sortedIDs))
	for _, id := range sortedIDs {
		meta, ok := finding.RuleCatalog[id]
		desc := id
		score := "5.0"
		if ok {
			desc = meta.Summary
			score = meta.SecurityScore
		}
		rules = append(rules, map[string]any{
			"id": id,
			"shortDescription": map[string]string{
				"text": desc,
			},
			"helpUri": "https://github.com/alboumKW/vetlo#built-in-rules",
			"properties": map[string]string{
				"security-severity": score,
			},
		})
	}

	if len(sum.Checks) == 0 {
		sum.Checks = buildCheckCoverage(sum, sum.Findings)
	}
	var notifications []map[string]any
	for _, name := range []string{"static", "lockfiles", "cooldown", "osv"} {
		st, ok := sum.Checks[name]
		if !ok || st.Status == "ran" {
			continue
		}
		level := "warning"
		if st.Status == "failed" {
			level = "error"
		}
		msg := fmt.Sprintf("Check %q status: %s", name, st.Status)
		if st.Reason != "" {
			msg += " (" + st.Reason + ")"
		}
		notifications = append(notifications, map[string]any{
			"descriptor": map[string]string{
				"id": "vetlo.coverage." + name,
			},
			"level": level,
			"message": map[string]string{
				"text": msg,
			},
		})
	}
	if sum.PrivatePackagesSkipped > 0 {
		notifications = append(notifications, map[string]any{
			"descriptor": map[string]string{
				"id": "vetlo.coverage.private_packages",
			},
			"level": "note",
			"message": map[string]string{
				"text": fmt.Sprintf("Skipped %d private package(s) before public registry/OSV lookups", sum.PrivatePackagesSkipped),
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
		"checks":                   sum.Checks,
		"private_packages_skipped": sum.PrivatePackagesSkipped,
	}
	if len(sum.UnsupportedLockfiles) > 0 {
		runProps["unsupported_lockfiles"] = sum.UnsupportedLockfiles
	}
	if len(sum.SkippedDirs) > 0 {
		runProps["skipped_dirs"] = sum.SkippedDirs
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "vetlo",
						"version":        sum.Version,
						"informationUri": "https://github.com/alboumKW/vetlo",
						"rules":          rules,
					},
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

// sanitizeTerminal removes ANSI escape sequences and C0/C1 control characters
// so untrusted repo strings cannot spoof or hijack terminal output.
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
		b.WriteRune(r)
	}
	return b.String()
}

// escapeMarkdown neutralizes HTML tags, Markdown links/images, backticks, and table pipes.
func escapeMarkdown(s string) string {
	s = sanitizeTerminal(s)
	replacer := strings.NewReplacer(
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
