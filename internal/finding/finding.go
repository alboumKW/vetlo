package finding

import (
	"fmt"
	"sort"
	"strings"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical, nil
	case "high":
		return SeverityHigh, nil
	case "medium":
		return SeverityMedium, nil
	case "low":
		return SeverityLow, nil
	case "info":
		return SeverityInfo, nil
	case "none":
		return "", nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected critical, high, medium, low, info, or none)", raw)
	}
}

type RuleMeta struct {
	ID              string
	DefaultSeverity Severity
	Summary         string
	SecurityScore   string
}

var RuleCatalog = map[string]RuleMeta{
	"VLT001": {ID: "VLT001", DefaultSeverity: SeverityCritical, Summary: "Known malicious package in OpenSSF Malicious Packages (OSV MAL-*)", SecurityScore: "9.8"},
	"VLT002": {ID: "VLT002", DefaultSeverity: SeverityMedium, Summary: "Package published more recently than the minimum release age cooldown (notice for clean updates; HIGH if registry metadata shows risk)", SecurityScore: "6.5"},
	"VLT003": {ID: "VLT003", DefaultSeverity: SeverityMedium, Summary: "Known vulnerability in OSV advisories (upstream CRITICAL escalates to HIGH)", SecurityScore: "6.5"},
	"VLT004": {ID: "VLT004", DefaultSeverity: SeverityHigh, Summary: "Non-standard package source, URL swap/mismatch, or registry/source redirect (.npmrc, pnpm-workspace.yaml, .yarnrc.yml, .yarnrc, .env.yarn, pyproject.toml, .gitmodules, Cargo config)", SecurityScore: "7.8"},
	"VLT005": {ID: "VLT005", DefaultSeverity: SeverityCritical, Summary: "Hidden bidirectional or invisible Unicode characters (Trojan Source / prompt injection)", SecurityScore: "9.1"},
	"VLT006": {ID: "VLT006", DefaultSeverity: SeverityHigh, Summary: "VS Code auto-run task (folderOpen), workspace executable override (.vscode, *.code-workspace), or devcontainer lifecycle command", SecurityScore: "8.2"},
	"VLT007": {ID: "VLT007", DefaultSeverity: SeverityHigh, Summary: "Repository MCP server command/URL (.mcp.json, .cursor/mcp.json, .vscode, *.code-workspace, .gemini/settings.json), automatic agent hook, command, code, or risky env override in opencode.json, tui.json, .opencode/{plugin,plugins,tool,tools}, .codex/config.toml, .codex/hooks.json, or .zed/settings.json, or .gemini/.env execution override", SecurityScore: "7.5"},
	"VLT008": {ID: "VLT008", DefaultSeverity: SeverityHigh, Summary: "npm/pnpm/yarn install lifecycle script, binding.gyp, pnpmfile, .npmrc hook, .yarnrc.yml/.yarnrc yarnPath/plugins, .env.yarn, .pnp.cjs loader, or Python setup.py/pyproject.toml build hook", SecurityScore: "7.2"},
	"VLT009": {ID: "VLT009", DefaultSeverity: SeverityHigh, Summary: "Suspicious Rust build.rs pattern or Cargo executable wrapper/runner/linker override", SecurityScore: "7.8"},
	"VLT010": {ID: "VLT010", DefaultSeverity: SeverityLow, Summary: "Unpinned GitHub Action (mutable version tag or floating branch)", SecurityScore: "3.5"},
	"VLT011": {ID: "VLT011", DefaultSeverity: SeverityHigh, Summary: "Active git hook in .git/hooks or custom hooks in .githooks/ or .husky/", SecurityScore: "7.5"},
	"VLT012": {ID: "VLT012", DefaultSeverity: SeverityHigh, Summary: "GitHub Actions pull_request_target combined with PR head checkout", SecurityScore: "8.5"},
	"VLT013": {ID: "VLT013", DefaultSeverity: SeverityHigh, Summary: "Supply-chain policy file (.vetlo.json) added, modified, or deleted in diff", SecurityScore: "7.5"},
	"VLT014": {ID: "VLT014", DefaultSeverity: SeverityHigh, Summary: "Security-relevant file could not be safely parsed or exceeded safety limits", SecurityScore: "7.5"},
	"VLT015": {ID: "VLT015", DefaultSeverity: SeverityHigh, Summary: "Package release age or advisory status could not be verified online", SecurityScore: "7.0"},
}

type Finding struct {
	RuleID          string   `json:"rule_id"`
	Severity        Severity `json:"severity"`
	Category        string   `json:"category,omitempty"`
	Title           string   `json:"title"`
	Detail          string   `json:"detail"`
	File            string   `json:"file,omitempty"`
	Line            int      `json:"line,omitempty"`
	Ecosystem       string   `json:"ecosystem,omitempty"`
	Package         string   `json:"package,omitempty"`
	Version         string   `json:"version,omitempty"`
	Source          string   `json:"source,omitempty"`
	RawSource       string   `json:"-"`
	NoRegistryAllow bool     `json:"-"`
	HelpURL         string   `json:"help_url,omitempty"`
	Hook            string   `json:"-"`
	Command         string   `json:"-"`
	Fingerprint     string   `json:"-"`
	CoverageCheck   string   `json:"-"`
}

func Sort(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := findings[i].Severity.Rank(), findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Package != findings[j].Package {
			return findings[i].Package < findings[j].Package
		}
		return findings[i].Title < findings[j].Title
	})
}

func ExceedsThreshold(findings []Finding, threshold Severity) bool {
	if threshold == "" {
		return false
	}
	minRank := threshold.Rank()
	for _, f := range findings {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func CountBySeverity(findings []Finding) map[Severity]int {
	counts := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
		SeverityInfo:     0,
	}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}
