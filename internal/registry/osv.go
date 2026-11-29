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

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultOSVURL       = "https://api.osv.dev/v1/querybatch"
	defaultOSVSingleURL = "https://api.osv.dev/v1/vulns"
	osvBatchLimit       = 500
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
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = err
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

// fetchOSVSeverities fetches upstream severity labels ("CRITICAL", "HIGH", "MODERATE", "LOW")
// from OSV's /v1/vulns/{id} endpoint for the given unique non-MAL advisory IDs.
func (c *Client) fetchOSVSeverities(ctx context.Context, ids []string) map[string]string {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 || ctx.Err() != nil {
		return out
	}
	baseURL := strings.TrimRight(c.OSVSingleURL, "/")
	if baseURL == "" {
		return out
	}
	// Avoid accidental live calls to api.osv.dev when tests mock only OSVURL.
	if c.OSVURL != defaultOSVURL && c.OSVSingleURL == defaultOSVSingleURL {
		return out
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
		return out
	}

	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup
loop:
	for _, id := range unique {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(vulnID string) {
			defer wg.Done()
			defer func() { <-sem }()
			u := fmt.Sprintf("%s/%s", baseURL, url.PathEscape(vulnID))
			var rec osvVulnRecord
			if !c.getJSON(ctx, u, 512*1024, &rec) {
				return
			}
			if sev := extractOSVRecordSeverity(rec); sev != "" {
				mu.Lock()
				out[vulnID] = sev
				mu.Unlock()
			}
		}(id)
	}
	wg.Wait()
	return out
}

type osvVulnRecord struct {
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		EcosystemSpecific struct {
			Severity string `json:"severity"`
		} `json:"ecosystem_specific"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
}

func osvSeverityRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MODERATE", "MEDIUM":
		return 2
	case "LOW":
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
	default:
		return ""
	}
}

func extractOSVRecordSeverity(rec osvVulnRecord) string {
	best := ""
	consider := func(raw string) {
		norm := normalizeOSVSeverityLabel(raw)
		if osvSeverityRank(norm) > osvSeverityRank(best) {
			best = norm
		}
	}
	consider(rec.DatabaseSpecific.Severity)
	for _, a := range rec.Affected {
		consider(a.EcosystemSpecific.Severity)
		consider(a.DatabaseSpecific.Severity)
	}
	for _, s := range rec.Severity {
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
		if strings.HasPrefix(scoreStr, "CVSS:3.") {
			if f, ok := computeCVSS3BaseScore(scoreStr); ok {
				consider(cvssScoreToSeverity(f))
			}
		}
	}
	return best
}

// computeCVSS3BaseScore calculates the standard CVSS v3.0/v3.1 base score from a vector string.
func computeCVSS3BaseScore(vec string) (float64, bool) {
	parts := strings.Split(vec, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, false
	}
	m := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if ok {
			m[k] = v
		}
	}
	avMap := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	acMap := map[string]float64{"L": 0.77, "H": 0.44}
	uiMap := map[string]float64{"N": 0.85, "R": 0.62}
	ciaMap := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

	av, ok1 := avMap[m["AV"]]
	ac, ok2 := acMap[m["AC"]]
	ui, ok3 := uiMap[m["UI"]]
	c, ok4 := ciaMap[m["C"]]
	i, ok5 := ciaMap[m["I"]]
	a, ok6 := ciaMap[m["A"]]
	sVal := m["S"]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || (sVal != "U" && sVal != "C") {
		return 0, false
	}

	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if sVal == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if sVal == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	default:
		return 0, false
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	if iss <= 0 {
		return 0, true
	}
	var impact float64
	if sVal == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if sVal == "U" {
		base = math.Min(impact+exploitability, 10.0)
	} else {
		base = math.Min(1.08*(impact+exploitability), 10.0)
	}
	// Official FIRST CVSS v3.1 Roundup function to avoid IEEE-754 boundary drift.
	intInput := math.Round(base * 100000)
	if math.Mod(intInput, 10000) == 0 {
		return intInput / 100000.0, true
	}
	return (math.Floor(intInput/10000.0) + 1.0) / 10.0, true
}
