package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultDepsDevURL  = "https://api.deps.dev/v3alpha/versionbatch"
	defaultNPMURL      = "https://registry.npmjs.org"
	defaultCratesURL   = "https://crates.io/api/v1/crates"
	defaultPyPIURL     = "https://pypi.org/pypi"
	defaultGoProxyURL  = "https://proxy.golang.org"
	userAgent          = "vetlo/0.1 (+https://github.com/alboumKW/vetlo)"
	depsDevBatchLimit  = 400
	maxFallbackWorkers = 8
)

type depsDevBatchRequest struct {
	Requests  []depsDevVersionReq `json:"requests"`
	PageToken string              `json:"pageToken,omitempty"`
}

type depsDevVersionReq struct {
	VersionKey depsDevVersionKey `json:"versionKey"`
}

type depsDevVersionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type depsDevBatchResponse struct {
	Responses     []depsDevVersionResp `json:"responses"`
	NextPageToken string               `json:"nextPageToken"`
}

type depsDevVersionResp struct {
	Request depsDevVersionReq `json:"request"`
	Version *struct {
		PublishedAt string `json:"publishedAt"`
	} `json:"version"`
}

func depsDevSystem(eco lockfile.Ecosystem) string {
	switch eco {
	case lockfile.EcosystemNPM:
		return "NPM"
	case lockfile.EcosystemCargo:
		return "CARGO"
	case lockfile.EcosystemPyPI:
		return "PYPI"
	case lockfile.EcosystemGo:
		return "GO"
	default:
		return ""
	}
}

func isUnsafePublicLookup(p lockfile.Package) bool {
	if p.NonStandardSource && !p.VerifyPublicIdentity {
		return true
	}
	if lockfile.IsURIReference(p.Name) || strings.ContainsAny(p.Name, "?#") {
		return true
	}
	if lockfile.IsURIReference(p.Version) || strings.ContainsAny(p.Version, "@?#") {
		return true
	}
	return false
}

func (c *Client) fetchPublishTimes(ctx context.Context, pkgs []lockfile.Package) map[string]time.Time {
	result := make(map[string]time.Time, len(pkgs))
	var uncached []lockfile.Package
	seenKeys := make(map[string]bool, len(pkgs))

	for _, p := range pkgs {
		if isUnsafePublicLookup(p) {
			continue
		}
		key := p.Key()
		if seenKeys[key] {
			continue
		}
		seenKeys[key] = true
		if t, ok := c.Cache.Get(key); ok {
			result[key] = t
			continue
		}
		uncached = append(uncached, p)
	}
	if len(uncached) == 0 {
		return result
	}

	// Step 1: fast batch lookup via deps.dev.
	for start := 0; start < len(uncached); start += depsDevBatchLimit {
		if ctx.Err() != nil {
			break
		}
		end := start + depsDevBatchLimit
		if end > len(uncached) {
			end = len(uncached)
		}
		c.queryDepsDevBatch(ctx, uncached[start:end], result)
	}

	// Step 2: direct registry fallback for all remaining unindexed packages
	// (no silent cap; bounded by worker pool and request context deadline).
	var missing []lockfile.Package
	for _, p := range uncached {
		if _, ok := result[p.Key()]; !ok {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 && ctx.Err() == nil {
		c.fallbackPublishTimes(ctx, missing, result)
	}

	return result
}

func depsDevLookupKey(sys, name, version string) string {
	if sys != "GO" {
		name = strings.ToLower(name)
	}
	return sys + ":" + name + "@" + version
}

func (c *Client) queryDepsDevBatch(ctx context.Context, batch []lockfile.Package, out map[string]time.Time) {
	reqs := make([]depsDevVersionReq, 0, len(batch))
	keyByReq := make(map[string]string, len(batch))
	for _, p := range batch {
		sys := depsDevSystem(p.Ecosystem)
		if sys == "" {
			continue
		}
		reqs = append(reqs, depsDevVersionReq{
			VersionKey: depsDevVersionKey{
				System:  sys,
				Name:    p.Name,
				Version: p.Version,
			},
		})
		keyByReq[depsDevLookupKey(sys, p.Name, p.Version)] = p.Key()
	}
	if len(reqs) == 0 {
		return
	}

	pageToken := ""
	for {
		payload := depsDevBatchRequest{
			Requests:  reqs,
			PageToken: pageToken,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.DepsDevURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return
		}

		var parsed depsDevBatchResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return
		}
		for _, item := range parsed.Responses {
			if item.Version == nil || item.Version.PublishedAt == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, item.Version.PublishedAt)
			if err != nil || t.IsZero() {
				continue
			}
			lookup := depsDevLookupKey(item.Request.VersionKey.System, item.Request.VersionKey.Name, item.Request.VersionKey.Version)
			if pkgKey, ok := keyByReq[lookup]; ok {
				t = t.UTC()
				out[pkgKey] = t
				c.Cache.Set(pkgKey, t)
			}
		}

		if parsed.NextPageToken == "" {
			break
		}
		pageToken = parsed.NextPageToken
	}
}

func (c *Client) fallbackPublishTimes(ctx context.Context, missing []lockfile.Package, out map[string]time.Time) {
	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, pkg := range missing {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p lockfile.Package) {
			defer wg.Done()
			defer func() { <-sem }()
			t, ok := c.fetchSingleRegistryTime(ctx, p)
			if !ok {
				return
			}
			mu.Lock()
			out[p.Key()] = t
			mu.Unlock()
			c.Cache.Set(p.Key(), t)
		}(pkg)
	}
	wg.Wait()
}

func (c *Client) fetchSingleRegistryTime(ctx context.Context, p lockfile.Package) (time.Time, bool) {
	switch p.Ecosystem {
	case lockfile.EcosystemCargo:
		u := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var resp struct {
			Version struct {
				CreatedAt string `json:"created_at"`
			} `json:"version"`
		}
		if c.getJSON(ctx, u, 2*1024*1024, &resp) {
			if t, err := time.Parse(time.RFC3339, resp.Version.CreatedAt); err == nil {
				return t.UTC(), true
			}
		}
	case lockfile.EcosystemPyPI:
		u := fmt.Sprintf("%s/%s/%s/json", strings.TrimRight(c.PyPIURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var resp struct {
			URLs []struct {
				UploadTime string `json:"upload_time_iso_8601"`
			} `json:"urls"`
		}
		if c.getJSON(ctx, u, 4*1024*1024, &resp) {
			var earliest time.Time
			for _, item := range resp.URLs {
				if t, err := time.Parse(time.RFC3339, item.UploadTime); err == nil {
					if earliest.IsZero() || t.Before(earliest) {
						earliest = t.UTC()
					}
				}
			}
			if !earliest.IsZero() {
				return earliest, true
			}
		}
	case lockfile.EcosystemGo:
		u := fmt.Sprintf("%s/%s/@v/%s.info", strings.TrimRight(c.GoProxyURL, "/"), escapeGoModulePath(p.Name), url.PathEscape(p.Version))
		var resp struct {
			Time string `json:"Time"`
		}
		if c.getJSON(ctx, u, 256*1024, &resp) {
			if t, err := time.Parse(time.RFC3339, resp.Time); err == nil {
				return t.UTC(), true
			}
		}
	case lockfile.EcosystemNPM:
		escaped := strings.ReplaceAll(url.PathEscape(p.Name), "%2F", "/")
		u := fmt.Sprintf("%s/%s", strings.TrimRight(c.NPMURL, "/"), escaped)
		var resp struct {
			Time map[string]string `json:"time"`
		}
		if c.getJSON(ctx, u, 16*1024*1024, &resp) {
			if raw, ok := resp.Time[p.Version]; ok {
				if t, err := time.Parse(time.RFC3339, raw); err == nil {
					return t.UTC(), true
				}
			}
		}
	}
	return time.Time{}, false
}

func (c *Client) getJSON(ctx context.Context, u string, maxBytes int64, dst any) bool {
	return c.getJSONWithAccept(ctx, u, "", maxBytes, dst)
}

func (c *Client) getJSONWithAccept(ctx context.Context, u, accept string, maxBytes int64, dst any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

func (c *Client) getText(ctx context.Context, u string, maxBytes int64) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// recentPackageRisk holds lightweight registry metadata signals inspected for packages
// published within the cooldown window so clean routine updates stay LOW/MEDIUM notices
// while risky fresh releases (install scripts, brand-new packages, sdist-only, yanked)
// escalate to HIGH.
type recentPackageRisk struct {
	Inspected   bool
	HighRisk    bool
	LowRisk     bool
	Reasons     []string
	SummaryNote string
}

var npmInstallScriptKeys = []string{
	"preinstall",
	"install",
	"postinstall",
	"prepare",
	"prepublish",
	"prepack",
	"postpack",
}

func (c *Client) inspectRecentPackages(ctx context.Context, pkgs []lockfile.Package, minAge time.Duration, now time.Time) map[string]recentPackageRisk {
	out := make(map[string]recentPackageRisk, len(pkgs))
	if len(pkgs) == 0 || ctx.Err() != nil {
		return out
	}
	var unique []lockfile.Package
	seen := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		if isUnsafePublicLookup(p) {
			continue
		}
		k := p.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		unique = append(unique, p)
	}
	if len(unique) == 0 {
		return out
	}

	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, pkg := range unique {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p lockfile.Package) {
			defer wg.Done()
			defer func() { <-sem }()
			risk := c.inspectSingleRecentPackage(ctx, p, minAge, now)
			mu.Lock()
			out[p.Key()] = risk
			mu.Unlock()
		}(pkg)
	}
	wg.Wait()
	return out
}

func (c *Client) inspectSingleRecentPackage(ctx context.Context, p lockfile.Package, minAge time.Duration, now time.Time) recentPackageRisk {
	switch p.Ecosystem {
	case lockfile.EcosystemNPM:
		escaped := strings.ReplaceAll(url.PathEscape(p.Name), "%2F", "/")
		u := fmt.Sprintf("%s/%s", strings.TrimRight(c.NPMURL, "/"), escaped)
		var resp struct {
			Versions map[string]struct {
				HasInstallScript bool              `json:"hasInstallScript"`
				Gypfile          bool              `json:"gypfile"`
				Scripts          map[string]string `json:"scripts"`
			} `json:"versions"`
		}
		if !c.getJSONWithAccept(ctx, u, "application/vnd.npm.install-v1+json", 16*1024*1024, &resp) || len(resp.Versions) == 0 {
			return recentPackageRisk{}
		}
		v, ok := resp.Versions[p.Version]
		if !ok {
			return recentPackageRisk{}
		}
		risk := recentPackageRisk{Inspected: true}
		if v.HasInstallScript {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "defines npm install script")
		} else {
			for _, hook := range npmInstallScriptKeys {
				if strings.TrimSpace(v.Scripts[hook]) != "" {
					risk.HighRisk = true
					risk.Reasons = append(risk.Reasons, fmt.Sprintf("defines npm %s script", hook))
					break
				}
			}
		}
		if v.Gypfile {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "builds native addon (gypfile)")
		}
		if len(resp.Versions) <= 1 {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "brand-new npm package (first published version)")
		}
		if !risk.HighRisk {
			risk.SummaryNote = fmt.Sprintf("inspected npm metadata (no install scripts, %d versions)", len(resp.Versions))
		}
		return risk

	case lockfile.EcosystemCargo:
		uVer := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var verResp struct {
			Version struct {
				Yanked bool `json:"yanked"`
			} `json:"version"`
		}
		verOK := c.getJSON(ctx, uVer, 2*1024*1024, &verResp)

		uCrate := fmt.Sprintf("%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name))
		var crateResp struct {
			Crate struct {
				CreatedAt string `json:"created_at"`
			} `json:"crate"`
		}
		crateOK := c.getJSON(ctx, uCrate, 2*1024*1024, &crateResp)
		if !verOK && !crateOK {
			return recentPackageRisk{}
		}
		risk := recentPackageRisk{Inspected: true}
		if verOK && verResp.Version.Yanked {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "yanked on crates.io")
		}
		if crateOK && crateResp.Crate.CreatedAt != "" {
			if ct, err := time.Parse(time.RFC3339, crateResp.Crate.CreatedAt); err == nil {
				crateAge := now.Sub(ct.UTC())
				if crateAge < 0 {
					crateAge = 0
				}
				if crateAge < minAge {
					risk.HighRisk = true
					risk.Reasons = append(risk.Reasons, fmt.Sprintf("brand-new crate created %s ago", formatAge(crateAge)))
				}
			}
		}
		if !risk.HighRisk {
			risk.SummaryNote = "inspected crates.io metadata (established crate, not yanked)"
		}
		return risk

	case lockfile.EcosystemPyPI:
		u := fmt.Sprintf("%s/%s/%s/json", strings.TrimRight(c.PyPIURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var resp struct {
			Info struct {
				Yanked bool `json:"yanked"`
			} `json:"info"`
			URLs []struct {
				PackageType string `json:"packagetype"`
				Yanked      bool   `json:"yanked"`
			} `json:"urls"`
		}
		if !c.getJSON(ctx, u, 4*1024*1024, &resp) {
			return recentPackageRisk{}
		}
		risk := recentPackageRisk{Inspected: true}
		hasWheel := false
		allYanked := len(resp.URLs) > 0
		for _, item := range resp.URLs {
			if item.PackageType == "bdist_wheel" {
				hasWheel = true
			}
			if !item.Yanked {
				allYanked = false
			}
		}
		if resp.Info.Yanked || allYanked {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "yanked on PyPI")
		}
		if len(resp.URLs) > 0 && !hasWheel {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "source-only (sdist) release executes build code on install")
		}
		if !risk.HighRisk {
			risk.SummaryNote = "inspected PyPI metadata (prebuilt wheel, not yanked)"
		}
		return risk

	case lockfile.EcosystemGo:
		u := fmt.Sprintf("%s/%s/@v/list", strings.TrimRight(c.GoProxyURL, "/"), escapeGoModulePath(p.Name))
		raw, ok := c.getText(ctx, u, 256*1024)
		if !ok {
			return recentPackageRisk{}
		}
		vers := 0
		for _, line := range strings.Split(raw, "\n") {
			if strings.TrimSpace(line) != "" {
				vers++
			}
		}
		risk := recentPackageRisk{Inspected: true}
		if vers > 1 {
			risk.LowRisk = true
			risk.SummaryNote = fmt.Sprintf("established Go module (%d versions; Go modules run no install hooks)", vers)
		} else {
			risk.SummaryNote = "first published version on Go proxy (Go modules run no install hooks)"
		}
		return risk
	}
	return recentPackageRisk{}
}

func escapeGoModulePath(mod string) string {
	var b strings.Builder
	b.Grow(len(mod))
	for _, r := range mod {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
