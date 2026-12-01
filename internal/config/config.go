package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	DefaultMinAge = 7 * 24 * time.Hour
	maxAgeDays    = 36500 // 100 years; prevents time.Duration int64 overflow
)

// HookApproval approves one specific automatic execution hook at a specific manifest file
// ONLY while its exact command string remains unchanged. Any edit to the command or to a
// script file referenced behind the hook immediately re-triggers review.
type HookApproval struct {
	File    string `json:"file"`
	Hook    string `json:"hook"`
	Command string `json:"command"`
}

type Config struct {
	MinAge                    time.Duration
	FailOn                    finding.Severity
	FailOnUnverified          bool
	FailOnUnsupportedLockfile bool
	AllowRules                map[string]bool
	AllowPackages             map[string]bool
	PrivatePackages           map[string]bool
	AllowRegistries           []string
	AllowHooks                []HookApproval
	IgnorePaths               []string
}

type fileConfig struct {
	MinAge                    string         `json:"min_age"`
	FailOn                    string         `json:"fail_on"`
	FailOnUnverified          *bool          `json:"fail_on_unverified"`
	FailOnUnsupportedLockfile bool           `json:"fail_on_unsupported_lockfile"`
	AllowRules                []string       `json:"allow_rules"`
	AllowPackages             []string       `json:"allow_packages"`
	PrivatePackages           []string       `json:"private_packages"`
	AllowRegistries           []string       `json:"allow_registries"`
	AllowHooks                []HookApproval `json:"allow_hooks"`
	IgnorePaths               []string       `json:"ignore_paths"`
}

func Default() Config {
	return Config{
		MinAge:                    DefaultMinAge,
		FailOn:                    finding.SeverityHigh,
		FailOnUnverified:          true,
		FailOnUnsupportedLockfile: false,
		AllowRules:                map[string]bool{},
		AllowPackages:             map[string]bool{},
		PrivatePackages:           map[string]bool{},
		AllowRegistries:           nil,
		AllowHooks:                nil,
		IgnorePaths:               nil,
	}
}

func LoadFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Default(), fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(data)
}

func Parse(data []byte) (Config, error) {
	cfg := Default()
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return cfg, fmt.Errorf("parse config JSON: config root must be a JSON object")
	}
	var raw fileConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return cfg, fmt.Errorf("parse config JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return cfg, fmt.Errorf("parse config JSON: unexpected trailing data")
	}
	if strings.TrimSpace(raw.MinAge) != "" {
		d, err := ParseDuration(raw.MinAge)
		if err != nil {
			return cfg, fmt.Errorf("invalid min_age in config: %w", err)
		}
		cfg.MinAge = d
	}
	if strings.TrimSpace(raw.FailOn) != "" {
		sev, err := finding.ParseSeverity(raw.FailOn)
		if err != nil {
			return cfg, fmt.Errorf("invalid fail_on in config: %w", err)
		}
		cfg.FailOn = sev
	}
	if raw.FailOnUnverified != nil {
		cfg.FailOnUnverified = *raw.FailOnUnverified
	}
	cfg.FailOnUnsupportedLockfile = raw.FailOnUnsupportedLockfile
	for i, r := range raw.AllowRules {
		r = strings.ToUpper(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if _, ok := finding.RuleCatalog[r]; !ok {
			return cfg, fmt.Errorf("invalid allow_rules[%d]: unknown rule %q", i, r)
		}
		cfg.AllowRules[r] = true
	}
	for i, p := range raw.AllowPackages {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := validatePackagePattern("allow_packages", i, p); err != nil {
			return cfg, err
		}
		cfg.AllowPackages[p] = true
	}
	for i, p := range raw.PrivatePackages {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := validatePackagePattern("private_packages", i, p); err != nil {
			return cfg, err
		}
		cfg.PrivatePackages[p] = true
	}
	for i, reg := range raw.AllowRegistries {
		reg = strings.TrimSpace(reg)
		if reg == "" {
			continue
		}
		if strings.ContainsAny(reg, "?#") {
			return cfg, fmt.Errorf("invalid allow_registries[%d]: query strings and fragments are not supported", i)
		}
		cfg.AllowRegistries = append(cfg.AllowRegistries, reg)
	}
	for _, h := range raw.AllowHooks {
		file := normalizePolicyPattern(h.File)
		hook := strings.TrimSpace(h.Hook)
		cmd := h.Command
		if file == "" || hook == "" || strings.TrimSpace(cmd) == "" {
			return cfg, fmt.Errorf("invalid allow_hooks entry: file, hook, and command are all required")
		}
		cfg.AllowHooks = append(cfg.AllowHooks, HookApproval{
			File:    file,
			Hook:    hook,
			Command: cmd,
		})
	}
	for i, p := range raw.IgnorePaths {
		p = normalizePolicyPattern(p)
		if p == "" {
			continue
		}
		if _, err := path.Match(p, ""); err != nil {
			return cfg, fmt.Errorf("invalid ignore_paths[%d] %q: %w", i, p, err)
		}
		cfg.IgnorePaths = append(cfg.IgnorePaths, p)
	}
	return cfg, nil
}

// normalizePolicyPattern normalizes configured .vetlo.json path patterns and hook
// file paths, trimming outer whitespace and accepting backslashes for cross-OS ergonomics.
func normalizePolicyPattern(s string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(s), "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimRight(norm, "/")
	return norm
}

// normalizeTargetPath normalizes scanned or diffed repository target paths without
// stripping significant whitespace or rewriting literal backslashes on Unix.
func normalizeTargetPath(s string) string {
	return normalizeTargetPathWithSep(s, filepath.Separator)
}

func normalizeTargetPathWithSep(s string, sep rune) string {
	var norm string
	if sep == filepath.Separator {
		norm = filepath.ToSlash(s)
	} else if sep == '/' {
		norm = s
	} else {
		norm = strings.ReplaceAll(s, string(sep), "/")
	}
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimRight(norm, "/")
	return norm
}

func validatePackagePattern(field string, idx int, pat string) error {
	target := pat
	if colon := strings.IndexByte(pat, ':'); colon >= 0 {
		patEco := strings.ToLower(pat[:colon])
		switch patEco {
		case "npm", "cargo", "pypi", "go":
			target = pat[colon+1:]
		default:
			return fmt.Errorf("invalid %s[%d]: ecosystem prefix must be one of npm, cargo, pypi, or go", field, idx)
		}
		if strings.TrimSpace(target) == "" {
			return fmt.Errorf("invalid %s[%d]: package pattern after ecosystem prefix must not be empty", field, idx)
		}
	}
	if star := strings.IndexByte(target, '*'); star >= 0 && star != len(target)-1 {
		return fmt.Errorf("invalid %s[%d]: wildcard '*' is only allowed as a single trailing '*'", field, idx)
	}
	return nil
}

// ParseDuration accepts standard Go durations (e.g. "168h", "30m") as well as
// day/week shorthands such as "7d", "14d", "2w", or "0".
func ParseDuration(raw string) (time.Duration, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if s == "0" || s == "0d" || s == "0h" || s == "0w" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > maxAgeDays {
			return 0, fmt.Errorf("invalid day duration %q (must be between 0d and %dd)", raw, maxAgeDays)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	if strings.HasSuffix(s, "w") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "w"), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n*7 > maxAgeDays {
			return 0, fmt.Errorf("invalid week duration %q (must be between 0w and %dw)", raw, maxAgeDays/7)
		}
		return time.Duration(n * float64(7*24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > time.Duration(maxAgeDays)*24*time.Hour {
		return 0, fmt.Errorf("invalid duration %q (examples: 7d, 48h, 2w, 0)", raw)
	}
	return d, nil
}

func (c Config) ShouldIgnorePath(relPath string) bool {
	return c.shouldIgnoreNormalizedPath(normalizeTargetPath(relPath))
}

func (c Config) shouldIgnoreNormalizedPath(norm string) bool {
	if norm == "" {
		return false
	}
	for _, rawPattern := range c.IgnorePaths {
		pattern := normalizePolicyPattern(rawPattern)
		if pattern == "" {
			continue
		}
		if norm == pattern || strings.HasPrefix(norm, pattern+"/") {
			return true
		}
		if ok, _ := path.Match(pattern, norm); ok {
			return true
		}
	}
	return false
}

func (c Config) IsPackageAllowed(ecosystem, name string) bool {
	return matchPackageSet(c.AllowPackages, ecosystem, name)
}

// IsPrivatePackage reports whether (ecosystem, name) matches private_packages so
// public registry and OSV lookups are skipped BEFORE sending any network request.
func (c Config) IsPrivatePackage(ecosystem, name string) bool {
	return matchPackageSet(c.PrivatePackages, ecosystem, name)
}

func matchPackageSet(set map[string]bool, ecosystem, name string) bool {
	if len(set) == 0 {
		return false
	}
	leco := strings.ToLower(ecosystem)
	caseSensitive := leco == "go"
	isPyPI := leco == "pypi"
	matchName := name
	if isPyPI {
		matchName = lockfile.NormalizePyPIName(name)
	} else if !caseSensitive {
		matchName = strings.ToLower(name)
	}
	for pat := range set {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		target := pat
		if colon := strings.IndexByte(pat, ':'); colon >= 0 {
			patEco := strings.ToLower(pat[:colon])
			switch patEco {
			case "npm", "cargo", "pypi", "go":
				if patEco != leco {
					continue
				}
				target = pat[colon+1:]
			default:
				continue
			}
			if strings.TrimSpace(target) == "" {
				continue
			}
		}
		if star := strings.IndexByte(target, '*'); star >= 0 && star != len(target)-1 {
			continue
		}
		wild := strings.HasSuffix(target, "*")
		if wild {
			target = strings.TrimSuffix(target, "*")
		}
		if isPyPI {
			target = lockfile.NormalizePyPIName(target)
		} else if !caseSensitive {
			target = strings.ToLower(target)
		}
		if wild {
			if strings.HasPrefix(matchName, target) {
				return true
			}
			continue
		}
		if matchName == target {
			return true
		}
	}
	return false
}

// hasAmbiguousURLPath rejects dot segments, backslashes, double slashes, and
// percent-encoded path separators/dots so a URL cannot match an approved prefix while
// resolving to a sibling path on the server.
func hasAmbiguousURLPath(u *url.URL) bool {
	rawPath := u.EscapedPath()
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(rawPath, `\`) || strings.Contains(rawPath, "//") ||
		strings.Contains(lowerRaw, "%2e") || strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") {
		return true
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." || strings.Contains(seg, `\`) {
			return true
		}
	}
	return false
}

func effectiveHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	scheme := strings.ToLower(u.Scheme)
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func stripRegistrySchemePrefix(s string) string {
	lower := strings.ToLower(s)
	for _, p := range []string{"sparse+", "git+", "registry+"} {
		if strings.HasPrefix(lower, p) {
			return s[len(p):]
		}
	}
	return s
}

// IsRegistryAllowed reports whether a package/config source URL matches an approved
// host or URL prefix in allow_registries (used strictly for non-mismatch VLT004).
// Scheme, authority (host + effective port), and non-escaping path segments are enforced strictly.
func (c Config) IsRegistryAllowed(rawSource string) bool {
	if len(c.AllowRegistries) == 0 || strings.TrimSpace(rawSource) == "" {
		return false
	}
	src := strings.TrimSpace(rawSource)
	if strings.ContainsAny(src, "\\\x00\r\n\t ") {
		return false
	}
	src = stripRegistrySchemePrefix(src)
	u, err := url.Parse(src)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil {
		return false
	}
	srcScheme := strings.ToLower(u.Scheme)
	if srcScheme != "https" && srcScheme != "http" {
		return false
	}
	if hasAmbiguousURLPath(u) {
		return false
	}
	srcHost := strings.ToLower(u.Hostname())
	srcPort := u.Port()
	srcAuth := effectiveHostPort(u)
	srcPath := u.EscapedPath()

	for _, pat := range c.AllowRegistries {
		p := strings.TrimSpace(pat)
		if p == "" || strings.ContainsAny(p, "\\?#\x00\r\n\t ") {
			continue
		}
		p = stripRegistrySchemePrefix(p)
		if strings.Contains(p, "://") {
			wild := strings.HasSuffix(p, "*")
			clean := strings.TrimSuffix(p, "*")
			pu, perr := url.Parse(clean)
			if perr != nil || pu.Host == "" || pu.Opaque != "" || pu.User != nil || pu.RawQuery != "" || pu.Fragment != "" || hasAmbiguousURLPath(pu) {
				continue
			}
			// A wildcard URL pattern must have a path boundary ('/'), never extending the hostname.
			if wild && !strings.HasPrefix(pu.EscapedPath(), "/") {
				continue
			}
			if !strings.EqualFold(u.Scheme, pu.Scheme) || srcAuth != effectiveHostPort(pu) {
				continue
			}
			patPath := pu.EscapedPath()
			if patPath == "" || patPath == "/" {
				return true
			}
			if wild {
				if strings.HasPrefix(srcPath, patPath) {
					return true
				}
			} else if srcPath == patPath || strings.HasPrefix(srcPath, strings.TrimRight(patPath, "/")+"/") {
				return true
			}
			continue
		}
		// Host-only or *.domain patterns require HTTPS and default port unless :port is explicit.
		if srcScheme != "https" {
			continue
		}
		lp := strings.ToLower(p)
		if strings.HasPrefix(lp, "*.") {
			patHost := lp
			patPort := "443"
			if h, port, err := net.SplitHostPort(lp); err == nil {
				if port == "" {
					continue
				}
				patHost = h
				patPort = port
			} else if strings.Contains(lp, ":") {
				continue
			}
			effSrcPort := srcPort
			if effSrcPort == "" {
				effSrcPort = "443"
			}
			if effSrcPort != patPort {
				continue
			}
			suffix := patHost[1:] // ".corp.internal"
			if len(suffix) <= 1 {
				continue
			}
			if strings.HasSuffix(srcHost, suffix) && len(srcHost) > len(suffix) {
				return true
			}
			continue
		}
		var patHost, patPort string
		if h, port, err := net.SplitHostPort(lp); err == nil {
			if h == "" || port == "" {
				continue
			}
			patHost = h
			patPort = port
		} else {
			if strings.HasPrefix(lp, "[") && strings.HasSuffix(lp, "]") {
				patHost = lp[1 : len(lp)-1]
				if patHost == "" || strings.ContainsAny(patHost, "[]") {
					continue
				}
			} else if strings.Contains(lp, ":") {
				continue
			} else {
				patHost = lp
			}
			patPort = "443"
		}
		if srcAuth == net.JoinHostPort(patHost, patPort) {
			return true
		}
	}
	return false
}

// IsHookAllowed reports whether f matches an exact scoped allow_hooks approval.
// Never suppresses edits to referenced script files (hook-target:* fingerprints).
func (c Config) IsHookAllowed(f finding.Finding) bool {
	if len(c.AllowHooks) == 0 || f.Command == "" || f.Hook == "" || strings.HasPrefix(f.Fingerprint, "hook-target:") {
		return false
	}
	switch strings.ToUpper(f.RuleID) {
	case "VLT006", "VLT007", "VLT008", "VLT009":
	default:
		return false
	}
	normFile := normalizeTargetPath(f.File)
	for _, a := range c.AllowHooks {
		if normFile != normalizePolicyPattern(a.File) {
			continue
		}
		if a.Hook == "" || f.Hook != a.Hook {
			continue
		}
		if f.Command == a.Command {
			return true
		}
	}
	return false
}

// ShouldFail reports whether the remaining findings exceed cfg.FailOn, honoring
// fail_on_unverified (VLT015 verification warnings do not block when false).
func (c Config) ShouldFail(findings []finding.Finding) bool {
	if c.FailOn == "" {
		return false
	}
	minRank := c.FailOn.Rank()
	for _, f := range findings {
		if !c.FailOnUnverified && strings.EqualFold(f.RuleID, "VLT015") {
			continue
		}
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

// Filter applies configured allowlists, scoped approvals, and ignore paths, returning
// the remaining findings and the number of suppressed findings.
func (c Config) Filter(findings []finding.Finding) ([]finding.Finding, int) {
	out := make([]finding.Finding, 0, len(findings))
	suppressed := 0
	for _, f := range findings {
		if c.AllowRules[strings.ToUpper(f.RuleID)] {
			suppressed++
			continue
		}
		if f.File != "" && c.ShouldIgnorePath(f.File) {
			suppressed++
			continue
		}
		if f.Package != "" && c.IsPackageAllowed(f.Ecosystem, f.Package) {
			suppressed++
			continue
		}
		// AllowRegistries evaluates against RawSource (original unredacted URL, never a
		// fallback-redacted string) for non-mismatch VLT004 findings, preserving CRITICAL
		// lockfile URL mismatches and same-version URL swaps.
		policySrc := f.RawSource
		if policySrc == "" {
			policySrc = f.Source
		}
		if strings.EqualFold(f.RuleID, "VLT004") && f.Severity != finding.SeverityCritical && !f.NoRegistryAllow && policySrc != "" && c.IsRegistryAllowed(policySrc) {
			suppressed++
			continue
		}
		if c.IsHookAllowed(f) {
			suppressed++
			continue
		}
		out = append(out, f)
	}
	return out, suppressed
}
