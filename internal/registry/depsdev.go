package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultDepsDevURL          = "https://api.deps.dev/v3alpha/versionbatch"
	defaultNPMURL              = "https://registry.npmjs.org"
	defaultCratesURL           = "https://crates.io/api/v1/crates"
	defaultPyPIURL             = "https://pypi.org/pypi"
	defaultGoProxyURL          = "https://proxy.golang.org"
	userAgent                  = "vetlo (+https://github.com/alboumKW/vetlo)"
	depsDevBatchLimit          = 400
	maxDepsDevPages            = 20
	maxFallbackWorkers         = 8
	maxNPMPackumentStreamBytes = 128 * 1024 * 1024
	cratesMinInterval          = 1100 * time.Millisecond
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
	default:
		// Go cooldown age is verified via index.golang.org + sum.golang.org rather
		// than deps.dev (which reflects VCS commit timestamps from proxy .info.Time).
		return ""
	}
}

func hasUnsafeNameOrVersionChars(s string, allowLeadingAt bool) bool {
	if lockfile.IsURIReference(s) || strings.ContainsAny(s, ":?#") {
		return true
	}
	if allowLeadingAt {
		return len(s) > 1 && strings.IndexByte(s[1:], '@') >= 0
	}
	return strings.ContainsRune(s, '@')
}

func isUnsafePublicLookup(p lockfile.Package) bool {
	if p.NonStandardSource && !p.VerifyPublicIdentity {
		return true
	}
	if hasUnsafeNameOrVersionChars(p.Name, true) {
		return true
	}
	if hasUnsafeNameOrVersionChars(p.Version, false) {
		return true
	}
	return false
}

func (c *Client) registryURLUnmockedInTest(eco lockfile.Ecosystem) bool {
	if eco == lockfile.EcosystemGo {
		if c.DepsDevURL != defaultDepsDevURL || c.GoIndexURL != defaultGoIndexURL || c.GoSumDBURL != defaultGoSumDBURL {
			return c.GoProxyURL == defaultGoProxyURL
		}
		return false
	}
	if c.DepsDevURL == defaultDepsDevURL {
		return false
	}
	switch eco {
	case lockfile.EcosystemNPM:
		return c.NPMURL == defaultNPMURL
	case lockfile.EcosystemCargo:
		return c.CratesURL == defaultCratesURL
	case lockfile.EcosystemPyPI:
		return c.PyPIURL == defaultPyPIURL
	default:
		return false
	}
}

func isLiveCratesHost(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "crates.io" || strings.HasSuffix(host, ".crates.io")
}

func (c *Client) paceCratesRequest(ctx context.Context) {
	if !isLiveCratesHost(c.CratesURL) {
		return
	}
	c.cratesMu.Lock()
	now := time.Now()
	wait := time.Until(c.cratesNext)
	if wait <= 0 {
		wait = 0
		c.cratesNext = now.Add(cratesMinInterval)
	} else {
		c.cratesNext = c.cratesNext.Add(cratesMinInterval)
	}
	c.cratesMu.Unlock()

	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

type publishTimeInfo struct {
	PublishedAt     time.Time
	Found           bool
	WithinCooldown  bool
	VerifiedByGoSum bool
	GoSumRecord     int64
	GoSumCutoff     int64
	UnverifiedCause string
	YankedArtifacts []string
}

type pypiLockedArtifact struct {
	RawURL  string
	NormURL string
	Label   string
	SHA256  string
}

type pypiReleaseURLItem struct {
	Filename    string `json:"filename"`
	URL         string `json:"url"`
	PackageType string `json:"packagetype"`
	UploadTime  string `json:"upload_time_iso_8601"`
	Yanked      bool   `json:"yanked"`
	Digests     struct {
		SHA256 string `json:"sha256"`
	} `json:"digests"`
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func normalizePyPIArtifactURL(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\x00\\") {
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", false
	}
	port := u.Port()
	if port == "443" {
		port = ""
	}
	hostPort := host
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	escapedPath := u.EscapedPath()
	if escapedPath == "" || !strings.HasPrefix(escapedPath, "/") {
		return "", "", false
	}
	for _, seg := range strings.Split(escapedPath, "/") {
		if seg == "." || seg == ".." {
			return "", "", false
		}
	}
	label := urlBasename(escapedPath)
	if label == "" {
		return "", "", false
	}
	norm := scheme + "://" + hostPort + escapedPath
	if u.RawQuery != "" {
		norm += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		norm += "#" + u.Fragment
	}
	return norm, label, true
}

func parsePyPIArtifactSHA256Map(integrity string) (map[string]string, map[string]bool) {
	shaByURL := make(map[string]string)
	conflicted := make(map[string]bool)
	for _, tok := range strings.Split(integrity, ";") {
		part := strings.TrimSpace(tok)
		if part == "" {
			continue
		}
		lower := strings.ToLower(part)
		idx := strings.LastIndex(lower, "=sha256:")
		if idx <= 0 {
			continue
		}
		rawURL := strings.TrimSpace(part[:idx])
		digest := strings.TrimSpace(lower[idx+len("=sha256:"):])
		if !isValidSHA256Hex(digest) {
			continue
		}
		normURL, _, ok := normalizePyPIArtifactURL(rawURL)
		if !ok {
			continue
		}
		if prev, exists := shaByURL[normURL]; exists && prev != digest {
			conflicted[normURL] = true
			delete(shaByURL, normURL)
			continue
		}
		if !conflicted[normURL] {
			shaByURL[normURL] = digest
		}
	}
	return shaByURL, conflicted
}

func pypiLockedArtifacts(p lockfile.Package) ([]pypiLockedArtifact, int) {
	if p.Ecosystem != lockfile.EcosystemPyPI || len(p.ArtifactURLs) == 0 {
		return nil, 0
	}
	shaByURL, conflicted := parsePyPIArtifactSHA256Map(p.Integrity)
	seen := make(map[string]bool, len(p.ArtifactURLs))
	arts := make([]pypiLockedArtifact, 0, len(p.ArtifactURLs))
	invalidCount := 0
	for _, raw := range p.ArtifactURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		normURL, label, ok := normalizePyPIArtifactURL(trimmed)
		if !ok || conflicted[normURL] {
			invalidCount++
			continue
		}
		if !seen[normURL] {
			seen[normURL] = true
			arts = append(arts, pypiLockedArtifact{
				RawURL:  trimmed,
				NormURL: normURL,
				Label:   label,
				SHA256:  shaByURL[normURL],
			})
		}
	}
	sort.Slice(arts, func(i, j int) bool {
		return arts[i].NormURL < arts[j].NormURL
	})
	return arts, invalidCount
}

// pypiLockedArtifactMatchesItem strictly matches a locked PyPI artifact against a
// PyPI JSON url entry by exact normalized https:// URL equality (rejecting if both
// carry conflicting sha256 digests) or verified sha256 digest equality when p.Integrity
// binds url=sha256:... for that locked URL. It never matches by filename alone.
func pypiLockedArtifactMatchesItem(locked pypiLockedArtifact, item pypiReleaseURLItem) bool {
	itemNormURL, _, itemURLOK := normalizePyPIArtifactURL(item.URL)
	itemSHA := strings.ToLower(strings.TrimSpace(item.Digests.SHA256))
	if !isValidSHA256Hex(itemSHA) {
		itemSHA = ""
	}
	if itemURLOK && itemNormURL == locked.NormURL {
		if locked.SHA256 != "" && itemSHA != "" && locked.SHA256 != itemSHA {
			return false
		}
		return true
	}
	if locked.SHA256 != "" && itemSHA != "" && locked.SHA256 == itemSHA {
		return true
	}
	return false
}

func (c *Client) needsPyPIArtifactVerification(p lockfile.Package) bool {
	if p.Ecosystem != lockfile.EcosystemPyPI || len(p.ArtifactURLs) == 0 {
		return false
	}
	if c.registryURLUnmockedInTest(lockfile.EcosystemPyPI) {
		return false
	}
	arts, invalidCount := pypiLockedArtifacts(p)
	return len(arts) > 0 || invalidCount > 0
}

func publishCacheKey(p lockfile.Package) string {
	key := p.Key()
	if p.Ecosystem == lockfile.EcosystemNPM && strings.HasPrefix(key, "npm:") {
		return npmCachePrefix + strings.TrimPrefix(key, "npm:")
	}
	return key
}

func (c *Client) publishLookupKey(p lockfile.Package) string {
	if c.needsPyPIArtifactVerification(p) {
		arts, invalidCount := pypiLockedArtifacts(p)
		if invalidCount > 0 {
			return p.Key() + "|artifacts=<invalid>"
		}
		parts := make([]string, 0, len(arts))
		for _, a := range arts {
			if a.SHA256 != "" {
				parts = append(parts, a.NormURL+"#sha256="+a.SHA256)
			} else {
				parts = append(parts, a.NormURL)
			}
		}
		return p.Key() + "|artifacts=" + strings.Join(parts, ",")
	}
	return p.Key()
}

func (c *Client) fetchPublishTimes(ctx context.Context, pkgs []lockfile.Package, minAge time.Duration, now time.Time) (map[string]publishTimeInfo, goSumCutoff) {
	result := make(map[string]publishTimeInfo, len(pkgs))
	var uncached []lockfile.Package
	var directOnly []lockfile.Package
	var goPkgs []lockfile.Package
	seenKeys := make(map[string]bool, len(pkgs))

	for _, p := range pkgs {
		if isUnsafePublicLookup(p) {
			continue
		}
		key := c.publishLookupKey(p)
		if seenKeys[key] {
			continue
		}
		seenKeys[key] = true
		if p.Ecosystem == lockfile.EcosystemGo {
			// Verify Go module age via index.golang.org + sum.golang.org; never trust
			// deps.dev PublishedAt (commit timestamps) or legacy "go:..." cache entries.
			goPkgs = append(goPkgs, p)
			continue
		}
		if c.needsPyPIArtifactVerification(p) {
			_, invalidCount := pypiLockedArtifacts(p)
			if invalidCount > 0 {
				result[key] = publishTimeInfo{
					UnverifiedCause: "locked PyPI artifact URL is invalid or has conflicting digest to verify on PyPI",
				}
				continue
			}
			// Always query PyPI JSON on each online scan (never short-circuiting on c.Cache)
			// so a locked wheel that was clean earlier and later yanked or removed is caught immediately.
			directOnly = append(directOnly, p)
			continue
		}
		if t, ok := c.Cache.Get(publishCacheKey(p)); ok {
			result[key] = publishTimeInfo{PublishedAt: t, Found: true}
			continue
		}
		uncached = append(uncached, p)
	}
	if len(uncached) == 0 && len(directOnly) == 0 && len(goPkgs) == 0 {
		return result, goSumCutoff{}
	}

	var (
		goOut    map[string]publishTimeInfo
		goCutoff goSumCutoff
		goWG     sync.WaitGroup
	)
	if len(goPkgs) > 0 {
		goOut = make(map[string]publishTimeInfo, len(goPkgs))
		goWG.Add(1)
		go func() {
			defer goWG.Done()
			goCutoff = c.verifyGoModulesWithSumDB(ctx, goPkgs, minAge, now, goOut)
		}()
	}

	// Step 1: fast batch lookup via deps.dev (skipped for Go modules and PyPI locked artifacts).
	depsOut := make(map[string]time.Time, len(uncached))
	for start := 0; start < len(uncached); start += depsDevBatchLimit {
		if ctx.Err() != nil {
			break
		}
		end := start + depsDevBatchLimit
		if end > len(uncached) {
			end = len(uncached)
		}
		c.queryDepsDevBatch(ctx, uncached[start:end], depsOut)
	}
	for k, t := range depsOut {
		result[k] = publishTimeInfo{PublishedAt: t, Found: true}
	}

	// Step 2: direct registry lookup for PyPI locked artifacts and remaining unindexed
	// packages (no silent cap; bounded by worker pool and request context deadline).
	missing := make([]lockfile.Package, 0, len(directOnly)+len(uncached))
	missing = append(missing, directOnly...)
	for _, p := range uncached {
		if info, ok := result[c.publishLookupKey(p)]; !ok || !info.Found {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 && ctx.Err() == nil {
		c.fallbackPublishTimes(ctx, missing, result)
	}

	goWG.Wait()
	for k, info := range goOut {
		result[k] = info
	}

	return result, goCutoff
}

func depsDevLookupKey(sys, name, version string) string {
	switch sys {
	case "PYPI":
		name = lockfile.NormalizePyPIName(name)
	case "GO":
		// Go module paths are case-sensitive.
	default:
		name = strings.ToLower(name)
	}
	return sys + ":" + name + "@" + version
}

type depsDevTarget struct {
	lookupKey string
	cacheKey  string
}

func (c *Client) queryDepsDevBatch(ctx context.Context, batch []lockfile.Package, out map[string]time.Time) {
	reqs := make([]depsDevVersionReq, 0, len(batch))
	keyByReq := make(map[string]depsDevTarget, len(batch))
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
		keyByReq[depsDevLookupKey(sys, p.Name, p.Version)] = depsDevTarget{
			lookupKey: p.Key(),
			cacheKey:  publishCacheKey(p),
		}
	}
	if len(reqs) == 0 {
		return
	}

	pageToken := ""
	seenTokens := make(map[string]bool)
	for page := 0; page < maxDepsDevPages; page++ {
		if ctx.Err() != nil {
			return
		}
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
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024+1))
		resp.Body.Close()
		if err != nil || int64(len(raw)) > 16*1024*1024 || resp.StatusCode != http.StatusOK {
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
			if target, ok := keyByReq[lookup]; ok {
				t = t.UTC()
				out[target.lookupKey] = t
				c.Cache.Set(target.cacheKey, t)
			}
		}

		if parsed.NextPageToken == "" || seenTokens[parsed.NextPageToken] {
			break
		}
		seenTokens[parsed.NextPageToken] = true
		pageToken = parsed.NextPageToken
	}
}

func (c *Client) fallbackPublishTimes(ctx context.Context, missing []lockfile.Package, out map[string]publishTimeInfo) {
	sem := make(chan struct{}, maxFallbackWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup

loop:
	for _, pkg := range missing {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(p lockfile.Package) {
			defer wg.Done()
			defer func() { <-sem }()
			info := c.fetchSingleRegistryTime(ctx, p)
			if !info.Found && info.UnverifiedCause == "" && len(info.YankedArtifacts) == 0 {
				return
			}
			key := c.publishLookupKey(p)
			mu.Lock()
			out[key] = info
			mu.Unlock()
			if info.Found && len(info.YankedArtifacts) == 0 && info.UnverifiedCause == "" && !c.needsPyPIArtifactVerification(p) {
				c.Cache.Set(publishCacheKey(p), info.PublishedAt)
			}
		}(pkg)
	}
	wg.Wait()
}

func urlBasename(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Path != "" {
		s = u.Path
	} else {
		if q := strings.IndexAny(s, "?#"); q >= 0 {
			s = s[:q]
		}
	}
	s = strings.TrimRight(s, "/")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimSpace(s)
}

func (c *Client) fetchSingleRegistryTime(ctx context.Context, p lockfile.Package) publishTimeInfo {
	if c.registryURLUnmockedInTest(p.Ecosystem) {
		return publishTimeInfo{}
	}
	switch p.Ecosystem {
	case lockfile.EcosystemCargo:
		c.paceCratesRequest(ctx)
		u := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var resp struct {
			Version struct {
				CreatedAt string `json:"created_at"`
			} `json:"version"`
		}
		if c.getJSON(ctx, u, 2*1024*1024, &resp) {
			if t, err := time.Parse(time.RFC3339, resp.Version.CreatedAt); err == nil && !t.IsZero() {
				return publishTimeInfo{PublishedAt: t.UTC(), Found: true}
			}
		}
	case lockfile.EcosystemPyPI:
		u := fmt.Sprintf("%s/%s/%s/json", strings.TrimRight(c.PyPIURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var resp struct {
			Info struct {
				Yanked bool `json:"yanked"`
			} `json:"info"`
			URLs []pypiReleaseURLItem `json:"urls"`
		}
		if c.getJSON(ctx, u, 4*1024*1024, &resp) {
			lockedArts, invalidCount := pypiLockedArtifacts(p)
			if invalidCount > 0 {
				return publishTimeInfo{
					UnverifiedCause: "locked PyPI artifact URL is invalid or has conflicting digest to verify on PyPI",
				}
			}
			if len(lockedArts) > 0 {
				var missingFiles, yankedFiles, missingTimeFiles []string
				var latestMatched time.Time
				for _, locked := range lockedArts {
					matched := false
					isYanked := false
					var artTime time.Time
					for _, item := range resp.URLs {
						if !pypiLockedArtifactMatchesItem(locked, item) {
							continue
						}
						matched = true
						if resp.Info.Yanked || item.Yanked {
							isYanked = true
						}
						if t, err := time.Parse(time.RFC3339Nano, item.UploadTime); err == nil && !t.IsZero() {
							t = t.UTC()
							if artTime.IsZero() || t.After(artTime) {
								artTime = t
							}
							if latestMatched.IsZero() || t.After(latestMatched) {
								latestMatched = t
							}
						}
					}
					if !matched {
						missingFiles = append(missingFiles, locked.Label)
						continue
					}
					if isYanked {
						yankedFiles = append(yankedFiles, locked.Label)
						continue
					}
					if artTime.IsZero() {
						missingTimeFiles = append(missingTimeFiles, locked.Label)
					}
				}
				if len(yankedFiles) > 0 {
					info := publishTimeInfo{YankedArtifacts: yankedFiles}
					if len(missingFiles) > 0 {
						info.UnverifiedCause = fmt.Sprintf("locked PyPI artifact(s) not found on PyPI: %s", strings.Join(missingFiles, ", "))
					} else if !latestMatched.IsZero() && len(missingTimeFiles) == 0 {
						info.PublishedAt = latestMatched
						info.Found = true
					}
					return info
				}
				if len(missingFiles) > 0 {
					return publishTimeInfo{
						UnverifiedCause: fmt.Sprintf("locked PyPI artifact(s) not found on PyPI: %s", strings.Join(missingFiles, ", ")),
					}
				}
				if len(missingTimeFiles) > 0 {
					return publishTimeInfo{
						UnverifiedCause: fmt.Sprintf("upload timestamp missing on PyPI for locked artifact(s): %s", strings.Join(missingTimeFiles, ", ")),
					}
				}
				if !latestMatched.IsZero() {
					return publishTimeInfo{PublishedAt: latestMatched, Found: true}
				}
				return publishTimeInfo{}
			}

			var latestAny time.Time
			for _, item := range resp.URLs {
				if resp.Info.Yanked || item.Yanked {
					continue
				}
				t, err := time.Parse(time.RFC3339Nano, item.UploadTime)
				if err != nil || t.IsZero() {
					continue
				}
				t = t.UTC()
				if latestAny.IsZero() || t.After(latestAny) {
					latestAny = t
				}
			}
			if !latestAny.IsZero() {
				return publishTimeInfo{PublishedAt: latestAny, Found: true}
			}
		}
	case lockfile.EcosystemGo:
		// Go module cooldown age is verified via index.golang.org + sum.golang.org.
		return publishTimeInfo{}
	case lockfile.EcosystemNPM:
		u := fmt.Sprintf("%s/%s", strings.TrimRight(c.NPMURL, "/"), url.PathEscape(p.Name))
		times, ok := c.fetchNPMPackumentTimeMap(ctx, u, p.Name, p.Version)
		if ok {
			if raw, exists := times[p.Version]; exists {
				if t, err := time.Parse(time.RFC3339Nano, raw); err == nil && !t.IsZero() {
					return publishTimeInfo{PublishedAt: t.UTC(), Found: true}
				}
			}
		}
	}
	return publishTimeInfo{}
}

// skipJSONValue consumes one complete JSON value from dec in O(1) memory.
func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' || d == '[' {
		return skipJSONContainer(dec)
	}
	return nil
}

// skipJSONContainer consumes tokens until the matching closing delimiter of an already-opened container.
func skipJSONContainer(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// decodeJSONStringMap decodes a JSON object into a string->string map while skipping any
// non-string entries (such as npm's time.unpublished object).
func decodeJSONStringMap(dec *json.Decoder) (map[string]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '{' {
		return nil, fmt.Errorf("expected JSON object")
	}
	out := make(map[string]string)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := kTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key")
		}
		vTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch v := vTok.(type) {
		case string:
			out[k] = v
		case json.Delim:
			if v == '{' || v == '[' {
				if err := skipJSONContainer(dec); err != nil {
					return nil, err
				}
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, fmt.Errorf("expected closing JSON object delimiter")
	}
	return out, nil
}

// fetchNPMPackumentTimeMap stream-parses an npm packument and extracts the top-level "name"
// and "time" object while skipping "versions", "readme", and all other fields with bounded memory.
// It verifies top-level "name" matches expectedName, drains to the closing '}' delimiter, and
// confirms EOF so wrong-package or truncated packuments fail closed.
func (c *Client) fetchNPMPackumentTimeMap(ctx context.Context, u, expectedName, expectedVersion string) (map[string]string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}

	lr := &io.LimitedReader{R: resp.Body, N: maxNPMPackumentStreamBytes + 1}
	dec := json.NewDecoder(lr)
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, false
	}
	var packName string
	var times map[string]string
	var hasTargetVer bool
	var targetVer npmVersionMeta
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := kTok.(string)
		if !ok {
			return nil, false
		}
		switch key {
		case "name":
			vTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			switch v := vTok.(type) {
			case string:
				packName = v
			case json.Delim:
				if v == '{' || v == '[' {
					if err := skipJSONContainer(dec); err != nil {
						return nil, false
					}
				}
			}
		case "time":
			tmap, err := decodeJSONStringMap(dec)
			if err != nil {
				return nil, false
			}
			times = tmap
		case "versions":
			vTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			if vTok == nil {
				continue
			}
			if d, ok := vTok.(json.Delim); !ok || d != '{' {
				return nil, false
			}
			for dec.More() {
				vkTok, err := dec.Token()
				if err != nil {
					return nil, false
				}
				vk, ok := vkTok.(string)
				if !ok {
					return nil, false
				}
				if expectedVersion != "" && vk == expectedVersion {
					var vm npmVersionMeta
					if err := dec.Decode(&vm); err != nil {
						return nil, false
					}
					hasTargetVer = true
					targetVer = vm
				} else {
					if err := skipJSONValue(dec); err != nil {
						return nil, false
					}
				}
			}
			verEndTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			if d, ok := verEndTok.(json.Delim); !ok || d != '}' {
				return nil, false
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return nil, false
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF || lr.N == 0 {
		return nil, false
	}
	if times == nil || strings.TrimSpace(packName) == "" || !strings.EqualFold(strings.TrimSpace(packName), strings.TrimSpace(expectedName)) {
		return nil, false
	}
	if expectedVersion != "" {
		if !hasTargetVer || strings.TrimSpace(targetVer.Version) != strings.TrimSpace(expectedVersion) {
			return nil, false
		}
		if !npmVersionMetaNameMatches(targetVer.Name, expectedName) {
			return nil, false
		}
	}
	return times, true
}

type npmOptionalString struct {
	Present bool
	Null    bool
	Value   string
}

func (s *npmOptionalString) UnmarshalJSON(data []byte) error {
	s.Present = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		s.Null = true
		s.Value = ""
		return nil
	}
	s.Null = false
	return json.Unmarshal(trimmed, &s.Value)
}

func npmVersionMetaNameMatches(name npmOptionalString, expectedName string) bool {
	if !name.Present {
		return true
	}
	if name.Null {
		return false
	}
	trimmed := strings.TrimSpace(name.Value)
	return trimmed != "" && strings.EqualFold(trimmed, strings.TrimSpace(expectedName))
}

type npmVersionMeta struct {
	Name             npmOptionalString `json:"name"`
	Version          string            `json:"version"`
	HasInstallScript bool              `json:"hasInstallScript"`
	Gypfile          bool              `json:"gypfile"`
	Scripts          map[string]string `json:"scripts"`
}

type npmPackumentInfo struct {
	name         string
	hasCreated   bool
	createdAt    time.Time
	versionCount int
	hasTargetVer bool
	targetVer    npmVersionMeta
}

// fetchNPMPackumentInfo stream-parses an npm packument for package age ("time.created"),
// published version count, and (optionally, when wantVersion != "") a single version entry,
// skipping all other version objects and "readme" in O(1) memory.
func (c *Client) fetchNPMPackumentInfo(ctx context.Context, u, wantVersion string) (npmPackumentInfo, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return npmPackumentInfo{}, false
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return npmPackumentInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return npmPackumentInfo{}, false
	}

	lr := &io.LimitedReader{R: resp.Body, N: maxNPMPackumentStreamBytes + 1}
	dec := json.NewDecoder(lr)
	tok, err := dec.Token()
	if err != nil {
		return npmPackumentInfo{}, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return npmPackumentInfo{}, false
	}

	var info npmPackumentInfo
	var timeVersionCount int
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return npmPackumentInfo{}, false
		}
		key, ok := kTok.(string)
		if !ok {
			return npmPackumentInfo{}, false
		}
		switch key {
		case "name":
			vTok, err := dec.Token()
			if err != nil {
				return npmPackumentInfo{}, false
			}
			switch v := vTok.(type) {
			case string:
				info.name = v
			case json.Delim:
				if v == '{' || v == '[' {
					if err := skipJSONContainer(dec); err != nil {
						return npmPackumentInfo{}, false
					}
				}
			}
		case "time":
			times, err := decodeJSONStringMap(dec)
			if err != nil {
				return npmPackumentInfo{}, false
			}
			for tk, tv := range times {
				if tk == "created" {
					if ct, err := time.Parse(time.RFC3339Nano, tv); err == nil && !ct.IsZero() {
						info.hasCreated = true
						info.createdAt = ct.UTC()
					}
					continue
				}
				if tk == "modified" || tk == "unpublished" {
					continue
				}
				timeVersionCount++
			}
		case "versions":
			vTok, err := dec.Token()
			if err != nil {
				return npmPackumentInfo{}, false
			}
			if vTok == nil {
				continue
			}
			if d, ok := vTok.(json.Delim); !ok || d != '{' {
				return npmPackumentInfo{}, false
			}
			for dec.More() {
				vkTok, err := dec.Token()
				if err != nil {
					return npmPackumentInfo{}, false
				}
				vk, ok := vkTok.(string)
				if !ok {
					return npmPackumentInfo{}, false
				}
				info.versionCount++
				if wantVersion != "" && vk == wantVersion {
					var vm npmVersionMeta
					if err := dec.Decode(&vm); err != nil {
						return npmPackumentInfo{}, false
					}
					info.hasTargetVer = true
					info.targetVer = vm
				} else {
					if err := skipJSONValue(dec); err != nil {
						return npmPackumentInfo{}, false
					}
				}
			}
			verEndTok, err := dec.Token()
			if err != nil {
				return npmPackumentInfo{}, false
			}
			if d, ok := verEndTok.(json.Delim); !ok || d != '}' {
				return npmPackumentInfo{}, false
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return npmPackumentInfo{}, false
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return npmPackumentInfo{}, false
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return npmPackumentInfo{}, false
	}
	if _, err := dec.Token(); err != io.EOF || lr.N == 0 {
		return npmPackumentInfo{}, false
	}
	if info.versionCount == 0 && timeVersionCount > 0 {
		info.versionCount = timeVersionCount
	}
	if !info.hasCreated && info.versionCount == 0 && !info.hasTargetVer {
		return npmPackumentInfo{}, false
	}
	return info, true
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return false
	}
	return json.Unmarshal(raw, dst) == nil
}

func (c *Client) getBytes(ctx context.Context, u string, maxBytes int64) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, false
	}
	return raw, true
}

func (c *Client) getText(ctx context.Context, u string, maxBytes int64) (string, bool) {
	raw, ok := c.getBytes(ctx, u, maxBytes)
	if !ok {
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

func (c *Client) inspectRecentPackages(ctx context.Context, pkgs []lockfile.Package, minAge time.Duration, now time.Time, goCutoff goSumCutoff) map[string]recentPackageRisk {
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
		k := c.publishLookupKey(p)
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
loop:
	for _, pkg := range unique {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(p lockfile.Package) {
			defer wg.Done()
			defer func() { <-sem }()
			risk := c.inspectSingleRecentPackage(ctx, p, minAge, now, goCutoff)
			mu.Lock()
			out[c.publishLookupKey(p)] = risk
			mu.Unlock()
		}(pkg)
	}
	wg.Wait()
	return out
}

func (c *Client) inspectSingleRecentPackage(ctx context.Context, p lockfile.Package, minAge time.Duration, now time.Time, goCutoff goSumCutoff) recentPackageRisk {
	if c.registryURLUnmockedInTest(p.Ecosystem) {
		return recentPackageRisk{}
	}
	switch p.Ecosystem {
	case lockfile.EcosystemNPM:
		escapedName := url.PathEscape(p.Name)
		uVer := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.NPMURL, "/"), escapedName, url.PathEscape(p.Version))
		// Fetch the small single-version endpoint WITHOUT the corgi Accept header so real
		// scripts, gypfile, and hasInstallScript fields are returned.
		var verDoc struct {
			Name             string                     `json:"name"`
			Version          string                     `json:"version"`
			HasInstallScript bool                       `json:"hasInstallScript"`
			Gypfile          bool                       `json:"gypfile"`
			Scripts          map[string]string          `json:"scripts"`
			Versions         map[string]json.RawMessage `json:"versions"`
		}
		verOK := false
		var vm npmVersionMeta
		if c.getJSON(ctx, uVer, 2*1024*1024, &verDoc) && len(verDoc.Versions) == 0 {
			if strings.EqualFold(strings.TrimSpace(verDoc.Name), p.Name) && strings.TrimSpace(verDoc.Version) == p.Version {
				verOK = true
				vm = npmVersionMeta{
					Name:             npmOptionalString{Present: true, Value: verDoc.Name},
					Version:          verDoc.Version,
					HasInstallScript: verDoc.HasInstallScript,
					Gypfile:          verDoc.Gypfile,
					Scripts:          verDoc.Scripts,
				}
			}
		}

		// Stream-parse the packument for package age (time.created) and version count
		// (falling back to versions[p.Version] if the single-version endpoint was unavailable).
		uPack := fmt.Sprintf("%s/%s", strings.TrimRight(c.NPMURL, "/"), escapedName)
		wantVer := ""
		if !verOK {
			wantVer = p.Version
		}
		pack, packOK := c.fetchNPMPackumentInfo(ctx, uPack, wantVer)
		if packOK && (strings.TrimSpace(pack.name) == "" || !strings.EqualFold(strings.TrimSpace(pack.name), p.Name)) {
			packOK = false
		}
		if !verOK && packOK && pack.hasTargetVer {
			nameOK := npmVersionMetaNameMatches(pack.targetVer.Name, p.Name)
			// Require a populated, matching version object inside versions[p.Version]; reject empty {}.
			verMatch := strings.TrimSpace(pack.targetVer.Version) == p.Version
			if nameOK && verMatch {
				verOK = true
				vm = pack.targetVer
			}
		}

		risk := recentPackageRisk{}
		if verOK {
			if vm.HasInstallScript {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "defines npm install script")
			} else {
				for _, hook := range npmInstallScriptKeys {
					if strings.TrimSpace(vm.Scripts[hook]) != "" {
						risk.HighRisk = true
						risk.Reasons = append(risk.Reasons, fmt.Sprintf("defines npm %s script", hook))
						break
					}
				}
			}
			if vm.Gypfile {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "builds native addon (gypfile)")
			}
		}

		if packOK {
			brandNew := false
			if pack.hasCreated {
				pkgAge := now.Sub(pack.createdAt)
				if pkgAge < 0 {
					pkgAge = 0
				}
				if pkgAge < minAge {
					brandNew = true
					risk.HighRisk = true
					risk.Reasons = append(risk.Reasons, fmt.Sprintf("brand-new npm package created %s ago", formatAge(pkgAge)))
				}
			}
			if !brandNew && pack.versionCount > 0 && pack.versionCount <= 1 {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "brand-new npm package (first published version)")
			}
		}

		if !verOK || !packOK {
			return risk
		}
		risk.Inspected = true
		if !risk.HighRisk {
			if pack.versionCount > 0 {
				risk.SummaryNote = fmt.Sprintf("inspected npm metadata (no install scripts, %d versions)", pack.versionCount)
			} else {
				risk.SummaryNote = "inspected npm metadata (no install scripts, established package)"
			}
		}
		return risk

	case lockfile.EcosystemCargo:
		uVer := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
		var verResp struct {
			Version *struct {
				Yanked *bool `json:"yanked"`
			} `json:"version"`
		}
		c.paceCratesRequest(ctx)
		verOK := c.getJSON(ctx, uVer, 2*1024*1024, &verResp) && verResp.Version != nil && verResp.Version.Yanked != nil

		uCrate := fmt.Sprintf("%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name))
		var crateResp struct {
			Crate struct {
				CreatedAt string `json:"created_at"`
			} `json:"crate"`
		}
		c.paceCratesRequest(ctx)
		crateOK := c.getJSON(ctx, uCrate, 2*1024*1024, &crateResp)

		var crateCreated time.Time
		crateCreatedOK := false
		if crateOK && crateResp.Crate.CreatedAt != "" {
			if ct, err := time.Parse(time.RFC3339, crateResp.Crate.CreatedAt); err == nil && !ct.IsZero() {
				crateCreated = ct.UTC()
				crateCreatedOK = true
			}
		}

		risk := recentPackageRisk{}
		if verOK && *verResp.Version.Yanked {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "yanked on crates.io")
		}
		if crateCreatedOK {
			crateAge := now.Sub(crateCreated)
			if crateAge < 0 {
				crateAge = 0
			}
			if crateAge < minAge {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, fmt.Sprintf("brand-new crate created %s ago", formatAge(crateAge)))
			}
		}
		if !verOK || !crateOK || !crateCreatedOK {
			return risk
		}
		risk.Inspected = true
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
			URLs []pypiReleaseURLItem `json:"urls"`
		}
		if !c.getJSON(ctx, u, 4*1024*1024, &resp) || len(resp.URLs) == 0 {
			return recentPackageRisk{}
		}
		risk := recentPackageRisk{Inspected: true}
		if len(p.ArtifactURLs) > 0 {
			lockedArts, invalidCount := pypiLockedArtifacts(p)
			if invalidCount > 0 || len(lockedArts) == 0 {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "locked PyPI artifact URL is invalid or has conflicting digest")
				return risk
			}
			hasWheel := false
			matchedCount := 0
			var missingLabels []string
			var yankedLabels []string
			for _, locked := range lockedArts {
				matched := false
				artYanked := false
				artWheel := false
				for _, item := range resp.URLs {
					if !pypiLockedArtifactMatchesItem(locked, item) {
						continue
					}
					matched = true
					if resp.Info.Yanked || item.Yanked {
						artYanked = true
					} else if item.PackageType == "bdist_wheel" {
						artWheel = true
					}
				}
				if !matched {
					missingLabels = append(missingLabels, locked.Label)
					continue
				}
				matchedCount++
				if artYanked {
					yankedLabels = append(yankedLabels, locked.Label)
					continue
				}
				if artWheel {
					hasWheel = true
				}
			}
			if resp.Info.Yanked {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "yanked on PyPI")
			} else if len(yankedLabels) > 0 {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "locked artifact yanked on PyPI")
			}
			if len(missingLabels) > 0 {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, fmt.Sprintf("locked PyPI artifact(s) not found on PyPI: %s", strings.Join(missingLabels, ", ")))
			}
			if !resp.Info.Yanked && matchedCount > len(yankedLabels) && !hasWheel {
				risk.HighRisk = true
				risk.Reasons = append(risk.Reasons, "locked source-only (sdist) artifact executes build code on install")
			}
			if !risk.HighRisk {
				risk.SummaryNote = "inspected PyPI metadata (locked prebuilt wheel, not yanked)"
			}
			return risk
		}

		hasWheel := false
		allYanked := true
		for _, item := range resp.URLs {
			if item.PackageType == "bdist_wheel" && !item.Yanked {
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
		if !allYanked && !hasWheel {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, "source-only (sdist) release executes build code on install")
		}
		if !risk.HighRisk {
			risk.SummaryNote = "inspected PyPI metadata (prebuilt wheel, not yanked)"
		}
		return risk

	case lockfile.EcosystemGo:
		escapedMod := escapeGoProxyModulePath(p.Name)
		u := fmt.Sprintf("%s/%s/@v/list", strings.TrimRight(c.GoProxyURL, "/"), escapedMod)
		raw, ok := c.getText(ctx, u, 256*1024)
		if !ok {
			return recentPackageRisk{}
		}
		var versions []string
		for _, line := range strings.Split(raw, "\n") {
			if v := strings.TrimSpace(line); v != "" {
				versions = append(versions, v)
			}
		}
		risk := recentPackageRisk{Inspected: true}
		switch len(versions) {
		case 0:
			risk.SummaryNote = "no tagged versions on Go proxy (pseudo-version or untagged module)"
		case 1:
			risk.SummaryNote = "first published version on Go proxy (Go modules run no install hooks)"
		default:
			earliestTag := pickEarliestGoVersion(versions)
			var earliestRec int64
			earliestKnown := false
			if goCutoff.Valid {
				earliestRec, earliestKnown = c.lookupGoSumRecord(ctx, p.Name, earliestTag)
			}
			if earliestKnown && earliestRec < goCutoff.CutoffRec {
				risk.LowRisk = true
				risk.SummaryNote = fmt.Sprintf("established Go module (%d versions; Go modules run no install hooks)", len(versions))
			} else if _, freshEarliest := goCutoff.ObservedFresh[p.Name+"@"+earliestTag]; freshEarliest {
				risk.SummaryNote = fmt.Sprintf("Go module has %d versions and earliest tag %s is within cooldown (Go modules run no install hooks)", len(versions), earliestTag)
			} else {
				risk.SummaryNote = fmt.Sprintf("Go proxy only exposes commit timestamps; earliest tag publication age unverified in sum.golang.org (%s)", earliestTag)
			}
		}
		return risk
	}
	return recentPackageRisk{}
}
