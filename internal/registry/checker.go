package registry

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

type Client struct {
	HTTPClient   *http.Client
	Cache        *PublishCache
	DepsDevURL   string
	OSVURL       string
	OSVSingleURL string
	NPMURL       string
	CratesURL    string
	PyPIURL      string
	GoProxyURL   string
	GoIndexURL   string
	GoSumDBURL   string
	GoSumDBKey   string
	Now          func() time.Time

	cratesMu    sync.Mutex
	cratesNext  time.Time
	goSumTileMu sync.Mutex
	goSumTiles  map[string][][32]byte
}

func (c *Client) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func NewClient(cache *PublishCache) *Client {
	if cache == nil {
		cache = NewMemoryCache()
	}
	return &Client{
		HTTPClient:   &http.Client{Timeout: 15 * time.Second},
		Cache:        cache,
		DepsDevURL:   defaultDepsDevURL,
		OSVURL:       defaultOSVURL,
		OSVSingleURL: defaultOSVSingleURL,
		NPMURL:       defaultNPMURL,
		CratesURL:    defaultCratesURL,
		PyPIURL:      defaultPyPIURL,
		GoProxyURL:   defaultGoProxyURL,
		GoIndexURL:   defaultGoIndexURL,
		GoSumDBURL:   defaultGoSumDBURL,
		GoSumDBKey:   defaultGoSumDBKey,
		Now:          func() time.Time { return time.Now().UTC() },
	}
}

type CheckOptions struct {
	MinAge        time.Duration
	Offline       bool
	SkipOSV       bool
	IsPrivate     func(ecosystem, name string) bool
	OnPrivateSkip func(lockfile.Package)
}

func (c *Client) CheckPackages(ctx context.Context, pkgs []lockfile.Package, opts CheckOptions) []finding.Finding {
	findings, _ := c.CheckPackagesWithStats(ctx, pkgs, opts)
	return findings
}

// CheckStats counts package identities per lockfile after deduplication.
// Cached release times still count toward online check coverage.
type CheckStats struct {
	PrivateSkipped int
	Eligible       int
}

func (c *Client) CheckPackagesWithStats(ctx context.Context, pkgs []lockfile.Package, opts CheckOptions) ([]finding.Finding, CheckStats) {
	var findings []finding.Finding
	var stats CheckStats

	// Rule VLT004: non-standard registry / tarball / git source / spoofed URL / source swap works even offline.
	for _, p := range pkgs {
		safeName := redactVersionOrURL(p.Name)
		safeVer := redactVersion(p.Version)
		effectiveNew := strings.TrimSpace(p.SourceURL)
		if effectiveNew == "" {
			effectiveNew = lockfile.ImplicitDefaultSource(p.Ecosystem)
		}
		sameVer := p.MatchedBaseSameVersion || (p.PrevVersion != "" && p.PrevVersion == p.Version)
		hasSwap := p.PrevSourceURL != "" && p.PrevSourceURL != effectiveNew
		oldOrigin := ""
		newOrigin := lockfile.SourceOriginLabel(effectiveNew)
		oldHost := ""
		newHost := lockfile.SourceHostLabel(effectiveNew)
		if hasSwap {
			oldOrigin = lockfile.SourceOriginLabel(p.PrevSourceURL)
			oldHost = lockfile.SourceHostLabel(p.PrevSourceURL)
		}

		if p.SourceMismatch {
			detail := fmt.Sprintf("declared %s@%s resolves to mismatched origin %s", safeName, safeVer, newOrigin)
			if hasSwap {
				detail = fmt.Sprintf("declared %s@%s changed source origin from %s to mismatched origin %s", safeName, safeVer, oldOrigin, newOrigin)
			}
			findings = append(findings, finding.Finding{
				RuleID:    "VLT004",
				Severity:  finding.SeverityCritical,
				Title:     fmt.Sprintf("Lockfile URL mismatch for %s@%s", safeName, safeVer),
				Detail:    detail,
				File:      p.File,
				Ecosystem: string(p.Ecosystem),
				Package:   safeName,
				Version:   safeVer,
				Source:    newOrigin,
				RawSource: p.SourceURL,
			})
			continue
		}

		if sameVer {
			changed, removed := p.IntegrityChanges()
			if removed {
				findings = append(findings, finding.Finding{
					RuleID:    "VLT004",
					Severity:  finding.SeverityCritical,
					Title:     fmt.Sprintf("Package integrity hash removed for %s@%s (version unchanged)", safeName, safeVer),
					Detail:    fmt.Sprintf("integrity digest was removed while version stayed %s", safeVer),
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
					Source:    newOrigin,
					RawSource: p.SourceURL,
				})
			}
			if changed {
				findings = append(findings, finding.Finding{
					RuleID:    "VLT004",
					Severity:  finding.SeverityCritical,
					Title:     fmt.Sprintf("Package integrity hash changed for %s@%s (version unchanged)", safeName, safeVer),
					Detail:    fmt.Sprintf("lockfile integrity/checksum changed while version stayed %s", safeVer),
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
					Source:    newOrigin,
					RawSource: p.SourceURL,
				})
			}
		}

		// Inspect declared source changes independently (e.g. uv.lock source.registry edited
		// while a non-standard wheel remained unchanged).
		if p.PrevDeclaredSource != "" {
			effDecl := strings.TrimSpace(p.DeclaredSource)
			if effDecl == "" {
				effDecl = lockfile.ImplicitDefaultSource(p.Ecosystem)
			}
			if p.PrevDeclaredSource != effDecl && sameVer {
				findings = append(findings, finding.Finding{
					RuleID:    "VLT004",
					Severity:  finding.SeverityCritical,
					Title:     fmt.Sprintf("Package declared registry changed for %s@%s (version unchanged): %s -> %s", safeName, safeVer, lockfile.SourceHostLabel(p.PrevDeclaredSource), lockfile.SourceHostLabel(effDecl)),
					Detail:    fmt.Sprintf("declared source origin changed from %s to %s while version stayed %s", lockfile.SourceOriginLabel(p.PrevDeclaredSource), lockfile.SourceOriginLabel(effDecl), safeVer),
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
					Source:    lockfile.SourceOriginLabel(effDecl),
					RawSource: p.DeclaredSource,
				})
			}
		}

		// Inspect individual artifact URLs (e.g. multiple uv.lock wheels/sdist) so an
		// approved host on one wheel can NEVER hide an unapproved, added, or removed wheel
		// (including the first explicit artifact added to an existing same-version package).
		if len(p.ArtifactURLs) > 0 || (sameVer && len(p.PrevArtifactURLs) > 0) {
			prevArts := make(map[string]bool, len(p.PrevArtifactURLs))
			for _, u := range p.PrevArtifactURLs {
				prevArts[u] = true
			}
			headArts := make(map[string]bool, len(p.ArtifactURLs))
			for _, u := range p.ArtifactURLs {
				headArts[u] = true
			}
			seenArt := map[string]bool{}
			emittedArt := false
			emittedSameVerSwap := false
			for _, artURL := range p.ArtifactURLs {
				if artURL == "" || seenArt[artURL] {
					continue
				}
				seenArt[artURL] = true
				artOrigin := lockfile.SourceOriginLabel(artURL)
				artChangedSameVer := sameVer && !prevArts[artURL]
				if artChangedSameVer {
					emittedArt = true
					emittedSameVerSwap = true
					findings = append(findings, finding.Finding{
						RuleID:    "VLT004",
						Severity:  finding.SeverityCritical,
						Title:     fmt.Sprintf("Package artifact changed for %s@%s (version unchanged): %s", safeName, safeVer, lockfile.SourceHostLabel(artURL)),
						Detail:    fmt.Sprintf("new artifact origin %s added/swapped while version stayed %s", artOrigin, safeVer),
						File:      p.File,
						Ecosystem: string(p.Ecosystem),
						Package:   safeName,
						Version:   safeVer,
						Source:    artOrigin,
						RawSource: artURL,
					})
					continue
				}
				if p.Ecosystem == lockfile.EcosystemPyPI && lockfile.IsNonStandardPyPISource(artURL) {
					emittedArt = true
					findings = append(findings, finding.Finding{
						RuleID:    "VLT004",
						Severity:  finding.SeverityHigh,
						Title:     fmt.Sprintf("Non-standard artifact source for %s@%s", safeName, safeVer),
						Detail:    fmt.Sprintf("artifact resolved from origin %s instead of the default %s registry", artOrigin, p.Ecosystem),
						File:      p.File,
						Ecosystem: string(p.Ecosystem),
						Package:   safeName,
						Version:   safeVer,
						Source:    artOrigin,
						RawSource: artURL,
					})
				}
			}
			// Detect removed artifacts on the same version (removing a compatible wheel can
			// fall back to an existing sdist and execute build code).
			if sameVer && len(p.PrevArtifactURLs) > 0 {
				seenRemoved := map[string]bool{}
				for _, prevURL := range p.PrevArtifactURLs {
					if prevURL == "" || headArts[prevURL] || seenRemoved[prevURL] {
						continue
					}
					seenRemoved[prevURL] = true
					emittedArt = true
					emittedSameVerSwap = true
					prevOrigin := lockfile.SourceOriginLabel(prevURL)
					findings = append(findings, finding.Finding{
						RuleID:    "VLT004",
						Severity:  finding.SeverityCritical,
						Title:     fmt.Sprintf("Package artifact removed for %s@%s (version unchanged): %s", safeName, safeVer, lockfile.SourceHostLabel(prevURL)),
						Detail:    fmt.Sprintf("artifact from origin %s was removed while version stayed %s (may change selected wheel or sdist)", prevOrigin, safeVer),
						File:      p.File,
						Ecosystem: string(p.Ecosystem),
						Package:   safeName,
						Version:   safeVer,
						Source:    prevOrigin,
						RawSource: prevURL,
					})
				}
			}
			// Also check non-standard DeclaredSource (e.g. custom registry index) when distinct from artifacts.
			if p.DeclaredSource != "" && !seenArt[p.DeclaredSource] && p.Ecosystem == lockfile.EcosystemPyPI && lockfile.IsNonStandardPyPISource(p.DeclaredSource) {
				emittedArt = true
				declOrigin := lockfile.SourceOriginLabel(p.DeclaredSource)
				findings = append(findings, finding.Finding{
					RuleID:    "VLT004",
					Severity:  finding.SeverityHigh,
					Title:     fmt.Sprintf("Non-standard package source for %s@%s", safeName, safeVer),
					Detail:    fmt.Sprintf("resolved from origin %s instead of the default %s registry", declOrigin, p.Ecosystem),
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
					Source:    declOrigin,
					RawSource: p.DeclaredSource,
				})
			}
			// Only skip the generic source check below when no unemitted same-version declared-source swap remains.
			declSwapped := p.PrevDeclaredSource != "" && strings.TrimSpace(p.PrevDeclaredSource) != strings.TrimSpace(p.DeclaredSource)
			if emittedArt && (!hasSwap || emittedSameVerSwap || !declSwapped) && (p.SourceURL == "" || seenArt[p.SourceURL] || p.SourceURL == p.DeclaredSource) {
				continue
			}
		}

		// Files that a lockfile lists by name only (poetry.lock). They get one finding per
		// direction, since a relock can add a dozen wheels at once. If the source changed too,
		// that finding below covers them.
		if sameVer && !hasSwap {
			added, removed := p.ArtifactFileChanges()
			for _, change := range []struct {
				files         []string
				title, detail string
			}{
				{added, "changed", "new artifact file(s) added/swapped while version stayed %s: %s"},
				{removed, "removed", "artifact file(s) removed while version stayed %s (may change selected wheel or sdist): %s"},
			} {
				if len(change.files) == 0 {
					continue
				}
				findings = append(findings, finding.Finding{
					RuleID:    "VLT004",
					Severity:  finding.SeverityCritical,
					Title:     fmt.Sprintf("Package artifact %s for %s@%s (version unchanged): %d file(s)", change.title, safeName, safeVer, len(change.files)),
					Detail:    fmt.Sprintf(change.detail, safeVer, summarizeFileNames(change.files)),
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
					Source:    newOrigin,
					RawSource: p.SourceURL,
				})
			}
		}

		if hasSwap && sameVer {
			findings = append(findings, finding.Finding{
				RuleID:    "VLT004",
				Severity:  finding.SeverityCritical,
				Title:     fmt.Sprintf("Package source changed for %s@%s (version unchanged): %s -> %s", safeName, safeVer, oldHost, newHost),
				Detail:    fmt.Sprintf("source origin changed from %s to %s while version stayed %s", oldOrigin, newOrigin, safeVer),
				File:      p.File,
				Ecosystem: string(p.Ecosystem),
				Package:   safeName,
				Version:   safeVer,
				Source:    newOrigin,
				RawSource: p.SourceURL,
			})
			continue
		}

		// poetry.lock selects an index by name, so switching to another index must always be
		// flagged (unless sameVer && hasSwap already emitted Critical above). allow_registries
		// does not apply because the index name itself is resolved through pyproject.toml.
		if changed, pinned := p.IndexChange(); changed {
			indexes := safeIndexName(p.PrevIndex) + " -> " + safeIndexName(p.Index)
			sev := finding.SeverityHigh
			title := fmt.Sprintf("Package index changed for %s@%s: %s", safeName, safeVer, indexes)
			detail := fmt.Sprintf("the lockfile now takes this package from another index, although its recorded URL is still at %s", newOrigin)
			if hasSwap && oldOrigin != newOrigin {
				detail = fmt.Sprintf("the lockfile now takes this package from another index (%s -> %s)", oldOrigin, newOrigin)
			}
			if pinned {
				sev = finding.SeverityMedium
				title = fmt.Sprintf("Package index changed for %s@%s (version and hashes unchanged): %s", safeName, safeVer, indexes)
			}
			findings = append(findings, finding.Finding{
				RuleID:          "VLT004",
				Severity:        sev,
				Title:           title,
				Detail:          detail,
				File:            p.File,
				Ecosystem:       string(p.Ecosystem),
				Package:         safeName,
				Version:         safeVer,
				Source:          newOrigin,
				RawSource:       p.SourceURL,
				NoRegistryAllow: true,
			})
		}

		if p.NonStandardSource {
			title := fmt.Sprintf("Non-standard package source for %s@%s", safeName, safeVer)
			detail := fmt.Sprintf("resolved from origin %s instead of the default %s registry", newOrigin, p.Ecosystem)
			if p.VerifyPublicIdentity && strings.HasPrefix(p.SourceURL, "https://") {
				detail = fmt.Sprintf("an override or a direct tarball URL selects this package from the default %s registry", p.Ecosystem)
			}
			if hasSwap {
				title = fmt.Sprintf("Non-standard package source for %s@%s (%s -> %s)", safeName, safeVer, oldHost, newHost)
				detail = fmt.Sprintf("source origin changed from %s (%s) to %s", oldOrigin, redactVersion(p.PrevVersion), newOrigin)
			}
			unconfirmed := p.HasUnconfirmedIndex()
			if unconfirmed {
				title = fmt.Sprintf("Unconfirmed package index for %s@%s: %s", safeName, safeVer, safeIndexName(p.Index))
				detail = fmt.Sprintf("the lockfile takes this package from an index named %s and lists no file hashes, so nothing shows that it comes from %s", safeIndexName(p.Index), newOrigin)
			}
			findings = append(findings, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           title,
				Detail:          detail,
				File:            p.File,
				Ecosystem:       string(p.Ecosystem),
				Package:         safeName,
				Version:         safeVer,
				Source:          newOrigin,
				RawSource:       p.SourceURL,
				NoRegistryAllow: unconfirmed,
			})
		} else if hasSwap && !sameVer && p.PrevSourceURL != "" {
			// Compare only confirmed, explicitly recorded origins so regenerating an npm
			// lockfile with `resolved` added or omitted (unknown configured registry) never
			// fabricates a host change against the default public registry.
			oldKnown := isConfirmedRegistryURL(p.Ecosystem, p.PrevSourceURL)
			newKnown := isConfirmedRegistryURL(p.Ecosystem, p.SourceURL)
			if oldKnown && newKnown && oldOrigin != newOrigin {
				findings = append(findings, finding.Finding{
					RuleID:          "VLT004",
					Severity:        finding.SeverityHigh,
					Title:           fmt.Sprintf("Package source changed to default registry for %s@%s (%s -> %s)", safeName, safeVer, oldHost, newHost),
					Detail:          fmt.Sprintf("source origin changed from %s (%s) to %s (verify package was not redirected from private registry to public registry)", oldOrigin, redactVersion(p.PrevVersion), newOrigin),
					File:            p.File,
					Ecosystem:       string(p.Ecosystem),
					Package:         safeName,
					Version:         safeVer,
					Source:          newOrigin,
					RawSource:       p.SourceURL,
					NoRegistryAllow: true,
				})
			}
		}
	}

	if opts.Offline || len(pkgs) == 0 {
		return findings, stats
	}

	// Exclude private_packages BEFORE making any public deps.dev, registry, or OSV request
	// so internal package names and versions never leave the network. Deduplicate identical
	// (file, ecosystem, name, version) entries (e.g. multiple nested node_modules copies in
	// package-lock.json) so VLT001/VLT002/VLT003/VLT015 emit one clean finding per lockfile
	// while VLT004 above still checks every individual entry's resolved URL.
	lookupPkgs := make([]lockfile.Package, 0, len(pkgs))
	seenLookup := make(map[string]int, len(pkgs))
	clonedArts := map[int]bool{}
	integrityParts := map[int]*strings.Builder{}
	integritySeen := map[int]map[string]struct{}{}
	for _, p := range pkgs {
		dedupKey := p.File + "\x00" + p.Key()
		if idx, seen := seenLookup[dedupKey]; seen {
			if idx >= 0 {
				// If a duplicate entry uses the default registry while the earlier copy was
				// non-standard, keep the default-registry copy so cooldown and OSV still run,
				// and always preserve VerifyPublicIdentity if any copy requested it.
				verifyPublic := lookupPkgs[idx].VerifyPublicIdentity || p.VerifyPublicIdentity
				if !p.NonStandardSource && lookupPkgs[idx].NonStandardSource {
					lookupPkgs[idx] = p
					delete(clonedArts, idx)
					delete(integrityParts, idx)
					delete(integritySeen, idx)
				} else if !p.NonStandardSource && !lookupPkgs[idx].NonStandardSource && hasLockedArtifacts(p) {
					if !clonedArts[idx] {
						lookupPkgs[idx].ArtifactURLs = append([]string(nil), lookupPkgs[idx].ArtifactURLs...)
						lookupPkgs[idx].ArtifactFiles = append([]lockfile.ArtifactFile(nil), lookupPkgs[idx].ArtifactFiles...)
						clonedArts[idx] = true
					}
					lookupPkgs[idx].ArtifactURLs = append(lookupPkgs[idx].ArtifactURLs, p.ArtifactURLs...)
					lookupPkgs[idx].ArtifactFiles = append(lookupPkgs[idx].ArtifactFiles, p.ArtifactFiles...)
					if p.Integrity != "" {
						if lookupPkgs[idx].Integrity == "" && integrityParts[idx] == nil {
							lookupPkgs[idx].Integrity = p.Integrity
						} else {
							seenSet := integritySeen[idx]
							sb := integrityParts[idx]
							if seenSet == nil {
								seenSet = make(map[string]struct{})
								sb = &strings.Builder{}
								for _, part := range strings.Split(lookupPkgs[idx].Integrity, ";") {
									if part != "" {
										seenSet[part] = struct{}{}
									}
								}
								sb.WriteString(lookupPkgs[idx].Integrity)
								integritySeen[idx] = seenSet
								integrityParts[idx] = sb
							}
							for _, part := range strings.Split(p.Integrity, ";") {
								if part == "" {
									continue
								}
								if _, exists := seenSet[part]; exists {
									continue
								}
								seenSet[part] = struct{}{}
								if sb.Len() > 0 {
									sb.WriteByte(';')
								}
								sb.WriteString(part)
							}
						}
					}
				}
				lookupPkgs[idx].VerifyPublicIdentity = verifyPublic
			}
			continue
		}
		if opts.IsPrivate != nil && opts.IsPrivate(string(p.Ecosystem), p.Name) {
			seenLookup[dedupKey] = -1
			stats.PrivateSkipped++
			if opts.OnPrivateSkip != nil {
				opts.OnPrivateSkip(p)
			}
			continue
		}
		seenLookup[dedupKey] = len(lookupPkgs)
		lookupPkgs = append(lookupPkgs, p)
	}
	for idx, sb := range integrityParts {
		lookupPkgs[idx].Integrity = sb.String()
	}
	if len(lookupPkgs) == 0 {
		return findings, stats
	}
	// A later copy of the same package may supply a public registry identity.
	for _, p := range lookupPkgs {
		if !isUnsafePublicLookup(p) {
			stats.Eligible++
		}
	}

	// Leave disk-backed scans a small part of the caller's budget to save
	// completed lookups even when another registry runs out of time. The
	// original context still bounds lock acquisition and honors cancellation.
	lookupCtx := ctx
	if deadline, ok := ctx.Deadline(); ok && opts.MinAge > 0 && c.Cache != nil && c.Cache.path != "" {
		if reserve := min(time.Until(deadline)/10, 2*time.Second); reserve > 0 {
			var cancel context.CancelFunc
			lookupCtx, cancel = context.WithDeadline(ctx, deadline.Add(-reserve))
			defer cancel()
		}
	}
	now := c.Now()

	var (
		pubInfos     map[string]publishTimeInfo
		goCutoff     goSumCutoff
		osvHits      map[string][]string
		osvErr       error
		osvRecords   map[string]osvSeverityRecord
		osvSevFailed int
		wg           sync.WaitGroup
	)

	if opts.MinAge > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pubInfos, goCutoff = c.fetchPublishTimes(lookupCtx, lookupPkgs, opts.MinAge, now)
		}()
	}
	if !opts.SkipOSV {
		wg.Add(1)
		go func() {
			defer wg.Done()
			osvHits, osvErr = c.queryOSV(lookupCtx, lookupPkgs)
			var allVulnIDs []string
			for _, p := range lookupPkgs {
				for _, id := range osvHits[p.Key()] {
					if !strings.HasPrefix(strings.ToUpper(id), "MAL-") {
						allVulnIDs = append(allVulnIDs, id)
					}
				}
			}
			if len(allVulnIDs) > 0 {
				osvRecords, osvSevFailed = c.fetchOSVSeverities(lookupCtx, allVulnIDs)
			}
		}()
	}
	wg.Wait()

	if opts.MinAge > 0 {
		var unverified []lockfile.Package
		type freshItem struct {
			pkg             lockfile.Package
			pub             time.Time
			age             time.Duration
			yankedArtifacts []string
			verifiedByGoSum bool
			goSumRecord     int64
			goSumCutoff     int64
		}
		var freshItems []freshItem
		var freshPkgs []lockfile.Package
		for _, p := range lookupPkgs {
			if p.NonStandardSource && !p.VerifyPublicIdentity {
				continue
			}
			info := pubInfos[c.publishLookupKey(p)]
			if len(info.YankedArtifacts) > 0 {
				if info.UnverifiedCause != "" {
					unverified = append(unverified, p)
				}
				if info.Found && !info.PublishedAt.IsZero() {
					age := now.Sub(info.PublishedAt)
					if age < 0 {
						age = 0
					}
					if age < opts.MinAge {
						freshItems = append(freshItems, freshItem{
							pkg:             p,
							pub:             info.PublishedAt,
							age:             age,
							yankedArtifacts: info.YankedArtifacts,
						})
						freshPkgs = append(freshPkgs, p)
						continue
					}
				}
				safeName := redactVersionOrURL(p.Name)
				safeVer := redactVersion(p.Version)
				detail := fmt.Sprintf("locked PyPI artifact(s) yanked on PyPI: %s", strings.Join(info.YankedArtifacts, ", "))
				if info.Found && !info.PublishedAt.IsZero() {
					age := now.Sub(info.PublishedAt)
					if age < 0 {
						age = 0
					}
					detail = fmt.Sprintf("locked PyPI artifact(s) yanked on PyPI: %s (uploaded %s ago on %s)", strings.Join(info.YankedArtifacts, ", "), formatAge(age), info.PublishedAt.Format("2006-01-02 15:04 UTC"))
				}
				findings = append(findings, finding.Finding{
					RuleID:    "VLT002",
					Severity:  finding.SeverityHigh,
					Title:     fmt.Sprintf("High-risk yanked artifact for %s@%s", safeName, safeVer),
					Detail:    detail,
					File:      p.File,
					Ecosystem: string(p.Ecosystem),
					Package:   safeName,
					Version:   safeVer,
				})
				continue
			}
			if !info.Found {
				unverified = append(unverified, p)
				continue
			}
			if info.VerifiedByGoSum {
				if info.WithinCooldown {
					freshItems = append(freshItems, freshItem{
						pkg:             p,
						verifiedByGoSum: true,
						goSumRecord:     info.GoSumRecord,
						goSumCutoff:     info.GoSumCutoff,
					})
					freshPkgs = append(freshPkgs, p)
				}
				continue
			}
			age := now.Sub(info.PublishedAt)
			if age < 0 {
				age = 0
			}
			if info.WithinCooldown || age < opts.MinAge {
				freshItems = append(freshItems, freshItem{pkg: p, pub: info.PublishedAt, age: age})
				freshPkgs = append(freshPkgs, p)
			}
		}

		riskByKey := c.inspectRecentPackages(lookupCtx, freshPkgs, opts.MinAge, now, goCutoff)
		for _, item := range freshItems {
			p := item.pkg
			safeName := redactVersionOrURL(p.Name)
			safeVer := redactVersion(p.Version)
			risk := riskByKey[c.publishLookupKey(p)]
			var reasons []string
			if len(item.yankedArtifacts) > 0 {
				for _, r := range risk.Reasons {
					if r == "locked artifact yanked on PyPI" {
						continue
					}
					reasons = append(reasons, r)
				}
				reasons = append(reasons, fmt.Sprintf("locked PyPI artifact(s) yanked on PyPI: %s", strings.Join(item.yankedArtifacts, ", ")))
			} else {
				reasons = append(reasons, risk.Reasons...)
			}
			isHigh := risk.HighRisk || len(item.yankedArtifacts) > 0
			coverage := ""
			if !risk.Inspected {
				coverage = "cooldown"
				reasons = append(reasons, "could not inspect registry metadata (fail-closed)")
			}
			if ids := osvHits[p.Key()]; len(ids) > 0 {
				isHigh = true
				reasons = append(reasons, fmt.Sprintf("also flagged in OSV (%s)", ids[0]))
			}
			sev := finding.SeverityMedium
			cat := "notice"
			title := fmt.Sprintf("Recent release notice: %s@%s published within cooldown (%s)", safeName, safeVer, formatAge(opts.MinAge))
			note := "double-check release manually"
			if risk.Inspected && risk.SummaryNote != "" {
				note = risk.SummaryNote + "; double-check release"
			}
			if isHigh || !risk.Inspected {
				sev = finding.SeverityHigh
				cat = ""
				if isHigh {
					title = fmt.Sprintf("High-risk recent release %s@%s (newer than %s cooldown)", safeName, safeVer, formatAge(opts.MinAge))
				} else {
					title = fmt.Sprintf("Incomplete registry inspection for recent release %s@%s", safeName, safeVer)
				}
				note = strings.Join(reasons, "; ")
			} else if risk.LowRisk {
				sev = finding.SeverityLow
			}
			detail := fmt.Sprintf("published %s ago on %s (min-age: %s; %s)", formatAge(item.age), item.pub.Format("2006-01-02 15:04 UTC"), formatAge(opts.MinAge), note)
			if item.verifiedByGoSum {
				detail = fmt.Sprintf("first recorded in Go checksum database within cooldown (sumdb record %d >= cutoff %d; min-age: %s; %s)", item.goSumRecord, item.goSumCutoff, formatAge(opts.MinAge), note)
			}
			findings = append(findings, finding.Finding{
				RuleID:        "VLT002",
				CoverageCheck: coverage,
				Severity:      sev,
				Category:      cat,
				Title:         title,
				Detail:        detail,
				File:          p.File,
				Ecosystem:     string(p.Ecosystem),
				Package:       safeName,
				Version:       safeVer,
			})
		}

		// Fail closed when publish timestamps cannot be verified. Emit one per-package
		// finding (sorted deterministically by lockfile) so both ignore_paths and
		// allow_packages in .vetlo.json keep working consistently at any package count.
		if len(unverified) > 0 {
			byFile := make(map[string][]lockfile.Package)
			for _, p := range unverified {
				byFile[p.File] = append(byFile[p.File], p)
			}
			files := make([]string, 0, len(byFile))
			for f := range byFile {
				files = append(files, f)
			}
			sort.Strings(files)
			for _, file := range files {
				for _, p := range byFile[file] {
					safeName := redactVersionOrURL(p.Name)
					safeVer := redactVersion(p.Version)
					detail := fmt.Sprintf("publish timestamp unavailable from deps.dev and %s registry (fail-closed; use --offline to skip network checks explicitly)", p.Ecosystem)
					if cause := pubInfos[c.publishLookupKey(p)].UnverifiedCause; cause != "" {
						detail = fmt.Sprintf("%s (fail-closed; use --offline to skip network checks explicitly)", cause)
					}
					findings = append(findings, finding.Finding{
						RuleID:      "VLT015",
						Severity:    finding.SeverityHigh,
						Category:    "verification",
						Fingerprint: "vlt015:age",
						Title:       fmt.Sprintf("Could not verify release age for %s@%s", safeName, safeVer),
						Detail:      detail,
						File:        p.File,
						Ecosystem:   string(p.Ecosystem),
						Package:     safeName,
						Version:     safeVer,
					})
				}
			}
		}
	}

	if !opts.SkipOSV {
		// Fail closed for packages eligible for public OSV lookup that could not be safely queried
		// (unsafe name/version characters or unsupported ecosystem), including when MinAge == 0.
		for _, p := range lookupPkgs {
			if p.NonStandardSource && !p.VerifyPublicIdentity {
				continue
			}
			unsafe := isUnsafePublicLookup(p)
			unsupportedEco := osvEcosystem(p.Ecosystem) == ""
			if !unsafe && !unsupportedEco {
				continue
			}
			safeName := redactVersionOrURL(p.Name)
			safeVer := redactVersion(p.Version)
			reason := fmt.Sprintf("ecosystem %q is not supported for public OSV lookup (fail-closed)", p.Ecosystem)
			if unsafe {
				reason = "package identity is not safe for public OSV lookup (fail-closed)"
			}
			findings = append(findings, finding.Finding{
				RuleID:      "VLT015",
				Severity:    finding.SeverityHigh,
				Category:    "verification",
				Fingerprint: "vlt015:osv",
				Title:       fmt.Sprintf("Could not verify OSV status for %s@%s", safeName, safeVer),
				Detail:      fmt.Sprintf("%s (use --skip-osv or --offline to skip explicitly)", reason),
				File:        p.File,
				Ecosystem:   string(p.Ecosystem),
				Package:     safeName,
				Version:     safeVer,
			})
		}
	}

	if osvErr != nil {
		findings = append(findings, finding.Finding{
			RuleID:      "VLT015",
			Severity:    finding.SeverityHigh,
			Category:    "verification",
			Fingerprint: "vlt015:osv",
			Title:       "OSV malware and vulnerability verification failed",
			Detail:      fmt.Sprintf("%s (use --skip-osv or --offline to skip explicitly)", lockfile.RedactErrorText(osvErr.Error())),
		})
	}

	if osvSevFailed > 0 {
		findings = append(findings, finding.Finding{
			RuleID:      "VLT015",
			Severity:    finding.SeverityHigh,
			Category:    "verification",
			Fingerprint: "vlt015:osv",
			Title:       fmt.Sprintf("OSV severity verification incomplete for %d advisory(ies)", osvSevFailed),
			Detail:      fmt.Sprintf("could not fetch or verify upstream severity for %d OSV advisory(ies) (lookup error, oversized response, or fan-out cap); use --skip-osv or --offline to skip explicitly", osvSevFailed),
		})
	}

	osvSevChecked := !opts.SkipOSV && !c.osvSingleSkippedByMock()

	for _, p := range lookupPkgs {
		ids := osvHits[p.Key()]
		if len(ids) == 0 {
			continue
		}
		var malware []string
		var vulns []string
		for _, id := range ids {
			if strings.HasPrefix(strings.ToUpper(id), "MAL-") {
				malware = append(malware, id)
			} else {
				vulns = append(vulns, id)
			}
		}
		safeName := redactVersionOrURL(p.Name)
		safeVer := redactVersion(p.Version)
		if len(malware) > 0 {
			findings = append(findings, finding.Finding{
				RuleID:    "VLT001",
				Severity:  finding.SeverityCritical,
				Title:     fmt.Sprintf("Known malicious package %s@%s", safeName, safeVer),
				Detail:    fmt.Sprintf("flagged in OpenSSF Malicious Packages database: %s", strings.Join(malware, ", ")),
				File:      p.File,
				Ecosystem: string(p.Ecosystem),
				Package:   safeName,
				Version:   safeVer,
				HelpURL:   "https://osv.dev/vulnerability/" + url.PathEscape(malware[0]),
			})
		}
		if len(vulns) > 0 {
			vulnSev := make(map[string]string, len(vulns))
			for _, vid := range vulns {
				if rec, ok := osvRecords[vid]; ok {
					vulnSev[vid] = rec.severityFor(p)
				}
			}
			sort.SliceStable(vulns, func(i, j int) bool {
				return osvSeverityRank(vulnSev[vulns[i]]) > osvSeverityRank(vulnSev[vulns[j]])
			})
			maxUpstream := ""
			hasUnknown := false
			unknownCount := 0
			for _, vid := range vulns {
				up := vulnSev[vid]
				if up == "" {
					hasUnknown = true
					unknownCount++
					continue
				}
				if osvSeverityRank(up) > osvSeverityRank(maxUpstream) {
					maxUpstream = up
				}
			}
			sev := finding.SeverityMedium
			switch {
			case maxUpstream == "CRITICAL":
				sev = finding.SeverityHigh
			case (maxUpstream == "LOW" || maxUpstream == "NONE") && !hasUnknown:
				sev = finding.SeverityLow
			}
			display := vulns
			suffix := ""
			if len(display) > 3 {
				suffix = fmt.Sprintf(" (+%d more)", len(display)-3)
				display = display[:3]
			}
			detail := fmt.Sprintf("OSV advisories: %s%s", strings.Join(display, ", "), suffix)
			switch {
			case maxUpstream != "" && !hasUnknown:
				detail += fmt.Sprintf(" (max upstream severity: %s)", maxUpstream)
			case maxUpstream != "" && hasUnknown:
				if osvSevFailed > 0 {
					detail += fmt.Sprintf(" (max upstream severity: %s; %d advisory(ies) unrated or severity lookup incomplete)", maxUpstream, unknownCount)
				} else {
					detail += fmt.Sprintf(" (max upstream severity: %s; %d unrated advisory(ies))", maxUpstream, unknownCount)
				}
			case maxUpstream == "" && hasUnknown:
				if osvSevFailed > 0 {
					detail += fmt.Sprintf(" (%d advisory(ies) unrated or severity lookup incomplete)", unknownCount)
				} else if osvSevChecked {
					detail += fmt.Sprintf(" (%d unrated advisory(ies))", unknownCount)
				}
			}
			findings = append(findings, finding.Finding{
				RuleID:    "VLT003",
				Severity:  sev,
				Title:     fmt.Sprintf("Known vulnerability in %s@%s", safeName, safeVer),
				Detail:    detail,
				File:      p.File,
				Ecosystem: string(p.Ecosystem),
				Package:   safeName,
				Version:   safeVer,
				HelpURL:   "https://osv.dev/vulnerability/" + url.PathEscape(vulns[0]),
			})
		}
	}

	_ = c.Cache.SaveContext(ctx)
	return findings, stats
}

func formatAge(d time.Duration) string {
	if d < time.Hour {
		mins := int(d.Minutes())
		if mins < 1 {
			return "<1m"
		}
		return fmt.Sprintf("%dm", mins)
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	days := d.Hours() / 24
	if days == float64(int(days)) {
		return fmt.Sprintf("%dd", int(days))
	}
	return fmt.Sprintf("%.1fd", days)
}

// isURLReference reports whether s looks like a URL, RFC 3986 scheme-prefixed URI,
// or contains unsafe credential/locator delimiters (':', '?', '#', or '@' after index 0).
func isURLReference(s string) bool {
	if lockfile.IsURIReference(s) || strings.ContainsAny(s, ":?#") {
		return true
	}
	return len(s) > 1 && strings.IndexByte(s[1:], '@') >= 0
}

// redactVersionOrURL returns an origin-only label (or "(unparsed source)") whenever
// a package name or version carries a URL/URI reference or credential delimiters so
// secrets and token-bearing paths never leak through Title, Package, Version, or Detail fields.
func redactVersionOrURL(v string) string {
	if isURLReference(v) {
		return lockfile.SourceOriginLabel(v)
	}
	return v
}

// redactVersion additionally redacts any version containing '@' (including leading '@').
func redactVersion(v string) string {
	if strings.ContainsRune(v, '@') || isURLReference(v) {
		return lockfile.SourceOriginLabel(v)
	}
	return v
}

// safeIndexName quotes a name that the lockfile's author chose, unless it could hold a credential.
func safeIndexName(name string) string {
	return fmt.Sprintf("%q", redactVersion(name))
}

// summarizeFileNames lists at most three names and counts the others.
func summarizeFileNames(names []string) string {
	shown := make([]string, 0, 3)
	for _, name := range names[:min(len(names), 3)] {
		shown = append(shown, redactVersion(name))
	}
	list := strings.Join(shown, ", ")
	if more := len(names) - len(shown); more > 0 {
		list += fmt.Sprintf(" (+%d more)", more)
	}
	return list
}

// isConfirmedRegistryURL reports whether raw is an explicit registry/artifact URL rather
// than an omitted or implicit default label (which leaves the configured registry unknown
// when a lockfile omits resolved URLs, e.g. npm omit-lockfile-registry-resolved).
func isConfirmedRegistryURL(eco lockfile.Ecosystem, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == lockfile.ImplicitDefaultSource(eco) {
		return false
	}
	return strings.Contains(s, "://") || strings.HasPrefix(s, "//")
}
