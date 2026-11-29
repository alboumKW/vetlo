package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultOSVURL         = "https://api.osv.dev/v1/querybatch"
	defaultOSVSingleURL   = "https://api.osv.dev/v1/vulns"
	osvBatchLimit         = 500
	maxOSVBatchBodyBytes  = 16 * 1024 * 1024
	maxOSVSingleBodyBytes = 8 * 1024 * 1024
	maxOSVSeverityLookups = 100
)

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

func osvEcosystem(eco lockfile.Ecosystem) string {
	switch eco {
	case lockfile.EcosystemNPM:
		return "npm"
	case lockfile.EcosystemCargo:
		return "crates.io"
	case lockfile.EcosystemPyPI:
		return "PyPI"
	case lockfile.EcosystemGo:
		return "Go"
	default:
		return ""
	}
}

func (c *Client) queryOSV(ctx context.Context, pkgs []lockfile.Package) (map[string][]string, error) {
	out := make(map[string][]string)
	var publicPkgs []lockfile.Package
	seenKeys := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		// Do not send private/non-standard or URL-valued package identities to public OSV API.
		if isUnsafePublicLookup(p) {
			continue
		}
		if osvEcosystem(p.Ecosystem) == "" {
			continue
		}
		key := p.Key()
		if seenKeys[key] {
			continue
		}
		seenKeys[key] = true
		publicPkgs = append(publicPkgs, p)
	}
	if len(publicPkgs) == 0 {
		return out, nil
	}

	var firstErr error
	for start := 0; start < len(publicPkgs); start += osvBatchLimit {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		end := start + osvBatchLimit
		if end > len(publicPkgs) {
			end = len(publicPkgs)
		}
		batch := publicPkgs[start:end]

		queries := make([]osvQuery, 0, len(batch))
		keys := make([]string, 0, len(batch))
		for _, p := range batch {
			queries = append(queries, osvQuery{
				Package: osvPackage{Name: p.Name, Ecosystem: osvEcosystem(p.Ecosystem)},
				Version: p.Version,
			})
			keys = append(keys, p.Key())
		}

		body, err := json.Marshal(osvBatchRequest{Queries: queries})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.OSVURL, bytes.NewReader(body))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOSVBatchBodyBytes+1))
		resp.Body.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if int64(len(raw)) > maxOSVBatchBodyBytes {
			if firstErr == nil {
				firstErr = fmt.Errorf("OSV API batch response exceeded %d bytes", maxOSVBatchBodyBytes)
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			if firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
			}
			continue
		}

		var parsed osvBatchResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("decode OSV response: %w", err)
			}
			continue
		}
		// OSV answers one result per query, in order. A short answer, or a result that carries
		// next_page_token, means advisories are missing: vetlo does not page, so fail closed.
		if len(parsed.Results) != len(keys) {
			if firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned %d results for %d queries", len(parsed.Results), len(keys))
			}
		}
		for i, r := range parsed.Results {
			if i < len(keys) && r.NextPageToken != "" && firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned a partial advisory list for %s (paged results are not supported)", keys[i])
			}
			if i >= len(keys) || len(r.Vulns) == 0 {
				continue
			}
			ids := make([]string, 0, len(r.Vulns))
			for _, v := range r.Vulns {
				if v.ID != "" {
					ids = append(ids, v.ID)
				}
			}
			if len(ids) > 0 {
				out[keys[i]] = ids
			}
		}
	}
	return out, firstErr
}

func (c *Client) osvSingleSkippedByMock() bool {
	return c.OSVURL != defaultOSVURL && c.OSVSingleURL == defaultOSVSingleURL
}

// fetchOSVSeverities fetches upstream severity metadata from OSV's /v1/vulns/{id}
// endpoint for the given unique non-MAL advisory IDs, returning a map of parsed
// per-advisory severity records (so per-package affected[] severities never leak
// across unrelated packages) and the count of failed, truncated, or skipped lookups.
func (c *Client) fetchOSVSeverities(ctx context.Context, ids []string) (map[string]osvSeverityRecord, int) {
	out := make(map[string]osvSeverityRecord, len(ids))
	if len(ids) == 0 {
		return out, 0
	}

	seen := make(map[string]bool, len(ids))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return out, 0
	}

	// Avoid accidental live calls to api.osv.dev when tests mock only OSVURL.
	if c.osvSingleSkippedByMock() {
		return out, 0
	}

	baseURL := strings.TrimRight(c.OSVSingleURL, "/")
	if baseURL == "" || ctx.Err() != nil {
		return out, len(unique)
	}

	skipped := 0
	if len(unique) > maxOSVSeverityLookups {
		skipped = len(unique) - maxOSVSeverityLookups
		unique = unique[:maxOSVSeverityLookups]
	}

	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed atomic.Int64
	started := 0

loop:
	for _, id := range unique {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		started++
		wg.Add(1)
		go func(vulnID string) {
			defer wg.Done()
			defer func() { <-sem }()
			u := fmt.Sprintf("%s/%s", baseURL, url.PathEscape(vulnID))
			var rec osvVulnRecord
			if !c.getJSON(ctx, u, maxOSVSingleBodyBytes, &rec) {
				failed.Add(1)
				return
			}
			summary := buildOSVSeverityRecord(rec)
			mu.Lock()
			out[vulnID] = summary
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	unstarted := len(unique) - started
	return out, skipped + unstarted + int(failed.Load())
}

type osvSeverityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffectedEntry struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges            []osvRange         `json:"ranges"`
	Versions          []string           `json:"versions"`
	Severity          []osvSeverityEntry `json:"severity"`
	EcosystemSpecific struct {
		Severity string `json:"severity"`
	} `json:"ecosystem_specific"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

type osvVulnRecord struct {
	Severity         []osvSeverityEntry `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []osvAffectedEntry `json:"affected"`
}

type osvAffectedSeverity struct {
	Ecosystem string
	Name      string
	Ranges    []osvRange
	Versions  map[string]struct{}
	Severity  string
}

type osvSeverityRecord struct {
	TopSeverity string
	Affected    []osvAffectedSeverity
}

func osvSeverityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MODERATE", "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "NONE":
		return 1
	default:
		return 0
	}
}

func normalizeOSVSeverityLabel(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MODERATE"
	case "LOW":
		return "LOW"
	case "NONE":
		return "NONE"
	default:
		return ""
	}
}

func cvssScoreToSeverity(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MODERATE"
	case score > 0:
		return "LOW"
	case score == 0:
		return "NONE"
	default:
		return ""
	}
}

func resolveOSVSeverity(entries []osvSeverityEntry, labels ...string) string {
	best := ""
	consider := func(raw string) {
		norm := normalizeOSVSeverityLabel(raw)
		if osvSeverityRank(norm) > osvSeverityRank(best) {
			best = norm
		}
	}
	for _, lbl := range labels {
		consider(lbl)
	}
	for _, s := range entries {
		scoreStr := strings.TrimSpace(s.Score)
		if scoreStr == "" {
			continue
		}
		if f, err := strconv.ParseFloat(scoreStr, 64); err == nil {
			if !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && f <= 10.0 {
				consider(cvssScoreToSeverity(f))
			}
			continue
		}
		switch {
		case strings.HasPrefix(scoreStr, "CVSS:4."):
			if f, ok := computeCVSS4BaseScore(scoreStr); ok {
				consider(cvssScoreToSeverity(f))
			}
		case strings.HasPrefix(scoreStr, "CVSS:3."):
			if f, ok := computeCVSS3BaseScore(scoreStr); ok {
				consider(cvssScoreToSeverity(f))
			}
		default:
			if f, ok := computeCVSS2BaseScore(scoreStr); ok {
				consider(cvssScoreToSeverity(f))
			}
		}
	}
	return best
}

func buildOSVSeverityRecord(rec osvVulnRecord) osvSeverityRecord {
	summary := osvSeverityRecord{
		TopSeverity: resolveOSVSeverity(rec.Severity, rec.DatabaseSpecific.Severity),
	}
	if len(rec.Affected) > 0 {
		summary.Affected = make([]osvAffectedSeverity, 0, len(rec.Affected))
		for _, a := range rec.Affected {
			sev := resolveOSVSeverity(a.Severity, a.EcosystemSpecific.Severity, a.DatabaseSpecific.Severity)
			var vers map[string]struct{}
			if len(a.Versions) > 0 {
				vers = make(map[string]struct{}, len(a.Versions))
				for _, v := range a.Versions {
					if v != "" {
						vers[v] = struct{}{}
					}
				}
			}
			summary.Affected = append(summary.Affected, osvAffectedSeverity{
				Ecosystem: strings.TrimSpace(a.Package.Ecosystem),
				Name:      strings.TrimSpace(a.Package.Name),
				Ranges:    a.Ranges,
				Versions:  vers,
				Severity:  sev,
			})
		}
	}
	return summary
}

func normalizeOSVPackageName(eco lockfile.Ecosystem, name string) string {
	name = strings.TrimSpace(name)
	switch eco {
	case lockfile.EcosystemPyPI:
		return lockfile.NormalizePyPIName(name)
	case lockfile.EcosystemCargo:
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	case lockfile.EcosystemGo:
		return name
	default:
		return strings.ToLower(name)
	}
}

// severityFor selects the upstream severity label for a specific package and version.
// Matching affected[] entries take precedence when they carry an explicit severity and
// never pull severity from unrelated packages in the same advisory; top-level advisory
// severity is used only when matching affected[] entries carry no severity of their own.
func (r osvSeverityRecord) severityFor(p lockfile.Package) string {
	wantEco := osvEcosystem(p.Ecosystem)
	wantName := normalizeOSVPackageName(p.Ecosystem, p.Name)

	bestPkg := ""
	bestWildcard := ""
	for _, a := range r.Affected {
		if a.Ecosystem == "" && a.Name == "" {
			if !osvAffectedMatches(p.Ecosystem, p.Version, a.Versions, a.Ranges) {
				continue
			}
			if osvSeverityRank(a.Severity) > osvSeverityRank(bestWildcard) {
				bestWildcard = a.Severity
			}
			continue
		}
		if strings.TrimSpace(a.Name) == "*" {
			if a.Ecosystem == "" || !strings.EqualFold(a.Ecosystem, wantEco) {
				continue
			}
			if !osvAffectedMatches(p.Ecosystem, p.Version, a.Versions, a.Ranges) {
				continue
			}
			if osvSeverityRank(a.Severity) > osvSeverityRank(bestWildcard) {
				bestWildcard = a.Severity
			}
			continue
		}
		if a.Ecosystem != "" && !strings.EqualFold(a.Ecosystem, wantEco) {
			continue
		}
		if a.Name == "" || normalizeOSVPackageName(p.Ecosystem, a.Name) != wantName {
			continue
		}
		if !osvAffectedMatches(p.Ecosystem, p.Version, a.Versions, a.Ranges) {
			continue
		}
		if osvSeverityRank(a.Severity) > osvSeverityRank(bestPkg) {
			bestPkg = a.Severity
		}
	}
	if bestPkg != "" {
		return bestPkg
	}
	if bestWildcard != "" {
		return bestWildcard
	}
	return r.TopSeverity
}
