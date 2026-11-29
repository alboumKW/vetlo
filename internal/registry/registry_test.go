package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

func TestCheckPackagesCooldownFallbackAndOSV(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var depsDevCalls int32

	depsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&depsDevCalls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses": []map[string]any{
				{
					"request": map[string]any{
						"versionKey": map[string]string{"system": "NPM", "name": "old-pkg", "version": "1.0.0"},
					},
					"version": map[string]string{
						"publishedAt": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
				{
					"request": map[string]any{
						"versionKey": map[string]string{"system": "NPM", "name": "fresh-pkg", "version": "2.0.0"},
					},
					"version": map[string]string{
						"publishedAt": now.Add(-6 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		})
	}))
	defer depsServer.Close()

	cratesServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": map[string]string{
				"created_at": now.Add(-2 * time.Hour).Format(time.RFC3339),
			},
		})
	}))
	defer cratesServer.Close()

	osvServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"vulns": []map[string]string{{"id": "GHSA-1234-5678-9012"}}},
				{"vulns": []map[string]string{{"id": "MAL-2026-9999"}}},
				{},
			},
		})
	}))
	defer osvServer.Close()

	npmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"versions": map[string]any{
				"1.0.0": map[string]any{},
				"2.0.0": map[string]any{},
			},
		})
	}))
	defer npmServer.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsServer.URL
	client.NPMURL = npmServer.URL
	client.CratesURL = cratesServer.URL
	client.OSVURL = osvServer.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "old-pkg", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "fresh-pkg", Version: "2.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "cargo-fresh", Version: "0.1.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "spoofed", Version: "1.0.0", SourceURL: "https://registry.npmjs.org/evil/-/evil-9.9.9.tgz", NonStandardSource: true, SourceMismatch: true, File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge: 7 * 24 * time.Hour,
	})

	byRule := map[string][]finding.Finding{}
	for _, f := range got {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}

	if len(byRule["VLT001"]) != 1 || byRule["VLT001"][0].Severity != finding.SeverityCritical {
		t.Errorf("expected 1 CRITICAL VLT001 finding, got %+v", byRule["VLT001"])
	}
	if len(byRule["VLT002"]) != 2 {
		t.Errorf("expected 2 VLT002 cooldown findings, got %+v", byRule["VLT002"])
	}
	if len(byRule["VLT003"]) != 1 || byRule["VLT003"][0].Severity != finding.SeverityMedium {
		t.Errorf("expected 1 MEDIUM VLT003 finding, got %+v", byRule["VLT003"])
	}
	if len(byRule["VLT004"]) != 1 || byRule["VLT004"][0].Severity != finding.SeverityCritical {
		t.Errorf("expected 1 CRITICAL VLT004 SourceMismatch finding, got %+v", byRule["VLT004"])
	}

	before := atomic.LoadInt32(&depsDevCalls)
	_ = client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if atomic.LoadInt32(&depsDevCalls) != before {
		t.Errorf("expected cached publish times to avoid deps.dev call")
	}
}

func TestUpstreamFailuresFailClosedWithVLT015(t *testing.T) {
	rateLimited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer rateLimited.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = rateLimited.URL
	client.NPMURL = rateLimited.URL
	client.OSVURL = rateLimited.URL

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "chalk", Version: "5.3.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge: 7 * 24 * time.Hour,
	})
	vlt015 := 0
	for _, f := range got {
		if f.RuleID == "VLT015" && f.Severity == finding.SeverityHigh {
			vlt015++
		}
	}
	if vlt015 != 2 {
		t.Fatalf("expected 2 HIGH VLT015 findings (unverified age + failed OSV) on HTTP 429, got %+v", got)
	}
}

// OSV pages a batch answer (next_page_token) when it holds many advisories. vetlo
// does not fetch further pages, so a paged or short answer must fail closed, not read as clean.
func TestOSVPartialAnswerFailsClosed(t *testing.T) {
	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "axios", Version: "1.14.1", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "chalk", Version: "5.3.0", File: "package-lock.json"},
	}
	for label, body := range map[string]map[string]any{
		"paged": {"results": []map[string]any{
			{"vulns": []map[string]string{{"id": "GHSA-1234-5678-9012"}}, "next_page_token": "more"},
			{},
		}},
		"short": {"results": []map[string]any{{}}},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(body)
		}))
		client := NewClient(NewMemoryCache())
		client.OSVURL = srv.URL
		got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
		srv.Close()
		failed := false
		for _, f := range got {
			if f.RuleID == "VLT015" && f.Severity == finding.SeverityHigh && strings.Contains(f.Title, "OSV") {
				failed = true
			}
		}
		if !failed {
			t.Fatalf("%s OSV answer must raise HIGH VLT015, got %+v", label, got)
		}
	}
}

func TestFallbackHasNoSilent30Cap(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	emptyDeps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer emptyDeps.Close()

	cratesServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": map[string]string{
				"created_at": now.Add(-1 * time.Hour).Format(time.RFC3339),
			},
		})
	}))
	defer cratesServer.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = emptyDeps.URL
	client.CratesURL = cratesServer.URL
	client.Now = func() time.Time { return now }

	pkgs := make([]lockfile.Package, 45)
	for i := range pkgs {
		pkgs[i] = lockfile.Package{
			Ecosystem: lockfile.EcosystemCargo,
			Name:      fmt.Sprintf("fresh-crate-%d", i),
			Version:   "0.1.0",
			File:      "Cargo.lock",
		}
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if len(got) != 45 {
		t.Fatalf("expected all 45 fresh crates flagged via fallback, got %d", len(got))
	}
}

func TestOfflineStillFlagsNonStandardSource(t *testing.T) {
	client := NewClient(NewMemoryCache())
	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "custom", Version: "1.0.0", SourceURL: "https://evil.example/c.tgz", NonStandardSource: true, File: "package-lock.json"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		Offline: true,
	})
	if len(got) != 1 || got[0].RuleID != "VLT004" {
		t.Fatalf("expected 1 VLT004 in offline mode, got %+v", got)
	}
}

func TestAggregatedVLT015GroupedPerFileAndDeduplicatesNetwork(t *testing.T) {
	var depsCalls atomic.Int32
	emptyDeps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer emptyDeps.Close()

	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer notFound.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = emptyDeps.URL
	client.NPMURL = notFound.URL

	// 6 unverified packages in lockfile A and 6 in lockfile B (sharing the same names).
	var pkgs []lockfile.Package
	for _, f := range []string{"a/package-lock.json", "b/package-lock.json"} {
		for i := 0; i < 6; i++ {
			pkgs = append(pkgs, lockfile.Package{
				Ecosystem: lockfile.EcosystemNPM,
				Name:      fmt.Sprintf("unindexed-%d", i),
				Version:   "1.0.0",
				File:      f,
			})
		}
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	byFile := map[string]int{}
	for _, f := range got {
		if f.RuleID == "VLT015" {
			byFile[f.File]++
		}
	}
	if byFile["a/package-lock.json"] != 1 || byFile["b/package-lock.json"] != 1 {
		t.Fatalf("expected one aggregated VLT015 per lockfile, got %+v (all: %+v)", byFile, got)
	}
	if depsCalls.Load() != 1 {
		t.Fatalf("expected 1 deduplicated deps.dev batch call, got %d", depsCalls.Load())
	}
}

func TestGoModuleKeysPreserveCaseAcrossOSVAndDepsDev(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var osvQueries int
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		osvQueries = len(req.Queries)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if q.Package.Name == "github.com/Org/Repo" {
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GO-2026-0001"}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer osvSrv.Close()

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req depsDevBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var responses []map[string]any
		for _, item := range req.Requests {
			pub := now.Add(-30 * 24 * time.Hour)
			if item.VersionKey.Name == "github.com/Org/Repo" {
				pub = now.Add(-2 * time.Hour)
			}
			responses = append(responses, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": pub.Format(time.RFC3339)},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": responses})
	}))
	defer depsSrv.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvSrv.URL
	client.DepsDevURL = depsSrv.URL
	client.GoProxyURL = depsSrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/repo", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/Org/Repo", Version: "v1.0.0", File: "go.mod"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour})
	if osvQueries != 2 {
		t.Fatalf("expected 2 distinct OSV queries for case-differing Go modules, got %d", osvQueries)
	}
	var sawFresh, sawVuln bool
	for _, f := range got {
		if f.RuleID == "VLT002" && f.Package == "github.com/Org/Repo" {
			sawFresh = true
		}
		if f.RuleID == "VLT003" && f.Package == "github.com/Org/Repo" {
			sawVuln = true
		}
		if f.Package == "github.com/org/repo" {
			t.Errorf("lowercase Go module must not inherit findings from uppercase module: %+v", f)
		}
	}
	if !sawFresh || !sawVuln {
		t.Fatalf("expected both VLT002 and VLT003 on github.com/Org/Repo, got %+v", got)
	}
}

func TestVLT004RedactsURLCredentialsAndSignedQueryParams(t *testing.T) {
	client := NewClient(NewMemoryCache())
	pkgs := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "private-pkg",
			Version:           "1.0.0",
			SourceURL:         "https://ci-user:SUPER_SECRET_PASS@npm.internal.example/pkg.tgz?sig=SIGNED_QUERY_SECRET&token=ANOTHER_SECRET#frag-secret",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "direct-url-pkg",
			Version:           "https://tok:VER_PASS@evil.example/a.tgz?auth=VER_QUERY_SECRET",
			SourceURL:         "https://tok:VER_PASS@evil.example/a.tgz?auth=VER_QUERY_SECRET",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "scheme-rel-pkg",
			Version:           "1.0.0",
			SourceURL:         "//ci:SCHEME_REL_PASS@npm.internal.example/pkg.tgz?sig=SCHEME_REL_SIG#SCHEME_REL_FRAG",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{Offline: true})
	if len(got) != 3 {
		t.Fatalf("expected 3 VLT004 findings, got %+v", got)
	}
	for _, f := range got {
		combined := f.Title + "\n" + f.Detail + "\n" + f.Version + "\n" + f.Package + "\n" + f.Source
		for _, secret := range []string{"SUPER_SECRET_PASS", "SIGNED_QUERY_SECRET", "ANOTHER_SECRET", "frag-secret", "VER_PASS", "VER_QUERY_SECRET", "SCHEME_REL_PASS", "SCHEME_REL_SIG", "SCHEME_REL_FRAG", "/pkg.tgz", "/a.tgz"} {
			if strings.Contains(combined, secret) {
				t.Errorf("secret or URL path %q leaked into finding %+v", secret, f)
			}
		}
		if !strings.Contains(f.Source, "npm.internal.example") && !strings.Contains(f.Source, "evil.example") {
			t.Errorf("expected origin host in Source, got %+v", f)
		}
	}
}

func TestURLValuedVersionNeverSentToPublicRegistries(t *testing.T) {
	var osvCalls, depsCalls atomic.Int32
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	}))
	defer osvSrv.Close()
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer depsSrv.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvSrv.URL
	client.DepsDevURL = depsSrv.URL

	// Even if a caller passes a URL-valued Version with NonStandardSource=false,
	// it must NEVER be queried against public OSV or deps.dev APIs and must NEVER
	// leak credentials into VLT015 findings.
	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "priv", Version: "//ci:SECRET_ONE@npm.internal/pkg.tgz?tok=QUERY_ONE", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "priv2", Version: "https://ci:SECRET_TWO@npm.internal/pkg.tgz?tok=QUERY_TWO", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "priv3", Version: "npm:https://ci:OPAQUE_SECRET@npm.internal/pkg.tgz?tok=OPAQUE_QUERY#OPAQUE_FRAG", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "priv4", Version: "scheme:artifact?token=NO_SLASH_TOKEN#NO_SLASH_FRAG", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "priv5", Version: "https://host.example/pkg.tgz?https://ci:BARE_KEY_SECRET@internal.example/x.tgz", File: "package-lock.json"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour})
	if osvCalls.Load() != 0 || depsCalls.Load() != 0 {
		t.Fatalf("URL/URI-valued versions must never be sent to public APIs (osv=%d deps=%d)", osvCalls.Load(), depsCalls.Load())
	}
	if len(got) != 5 {
		t.Fatalf("expected 5 fail-closed VLT015 findings, got %+v", got)
	}
	for _, f := range got {
		combined := f.Title + "\n" + f.Detail + "\n" + f.Package + "\n" + f.Version
		for _, leak := range []string{"SECRET_ONE", "SECRET_TWO", "QUERY_ONE", "QUERY_TWO", "OPAQUE_SECRET", "OPAQUE_QUERY", "OPAQUE_FRAG", "NO_SLASH_TOKEN", "NO_SLASH_FRAG", "BARE_KEY_SECRET", "internal.example", "/pkg.tgz"} {
			if strings.Contains(combined, leak) {
				t.Errorf("secret or URL path %q leaked into VLT015 finding %+v", leak, f)
			}
		}
	}
}

func TestPrivatePackagesSkippedBeforeNetworkLookups(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var depsCalls, osvCalls, npmCalls atomic.Int32
	var leakedPrivate atomic.Bool

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		var responses []map[string]any
		for _, item := range req.Requests {
			if strings.Contains(item.VersionKey.Name, "@corp/") {
				leakedPrivate.Store(true)
			}
			responses = append(responses, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": responses})
	}))
	defer depsSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCalls.Add(1)
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			if strings.Contains(q.Package.Name, "@corp/") {
				leakedPrivate.Store(true)
			}
			results[i] = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer osvSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		npmCalls.Add(1)
		http.NotFound(w, r)
	}))
	defer npmSrv.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsSrv.URL
	client.OSVURL = osvSrv.URL
	client.NPMURL = npmSrv.URL
	client.Now = func() time.Time { return now }

	isPrivate := func(eco, name string) bool {
		return strings.HasPrefix(name, "@corp/")
	}

	// Only private packages: ZERO network calls and ZERO VLT015 findings.
	skipped := 0
	onlyPrivate := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "@corp/secret-internal", Version: "1.0.0", File: "package-lock.json"},
	}
	got := client.CheckPackages(context.Background(), onlyPrivate, CheckOptions{
		MinAge:        7 * 24 * time.Hour,
		IsPrivate:     isPrivate,
		OnPrivateSkip: func(lockfile.Package) { skipped++ },
	})
	if len(got) != 0 || skipped != 1 {
		t.Fatalf("expected 0 findings and 1 private skip, got findings=%+v skipped=%d", got, skipped)
	}
	if depsCalls.Load() != 0 || osvCalls.Load() != 0 || npmCalls.Load() != 0 {
		t.Fatalf("private-only check must make zero network calls (deps=%d osv=%d npm=%d)", depsCalls.Load(), osvCalls.Load(), npmCalls.Load())
	}

	// Mixed private + public: public is checked, private NEVER appears in any network request.
	skipped = 0
	mixed := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "@corp/secret-internal", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "chalk", Version: "5.3.0", File: "package-lock.json"},
	}
	got2 := client.CheckPackages(context.Background(), mixed, CheckOptions{
		MinAge:        7 * 24 * time.Hour,
		IsPrivate:     isPrivate,
		OnPrivateSkip: func(lockfile.Package) { skipped++ },
	})
	if len(got2) != 0 || skipped != 1 {
		t.Fatalf("expected 0 findings and 1 skip on mixed list, got findings=%+v skipped=%d", got2, skipped)
	}
	if leakedPrivate.Load() {
		t.Fatalf("private package name leaked into deps.dev or OSV request!")
	}
}

func TestSameVersionURLSwapIsCriticalAndRedactsBothURLs(t *testing.T) {
	client := NewClient(NewMemoryCache())
	pkgs := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "lodash",
			Version:           "4.17.21",
			PrevVersion:       "4.17.21",
			PrevSourceURL:     "https://ci:OLD_SECRET_PASS@registry.npmjs.org/lodash/-/lodash-4.17.21.tgz?tok=OLD_QUERY_SECRET",
			SourceURL:         "https://ci:NEW_SECRET_PASS@evil.example/lodash-4.17.21.tgz?tok=NEW_QUERY_SECRET",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{Offline: true})
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %+v", got)
	}
	f := got[0]
	if f.RuleID != "VLT004" || f.Severity != finding.SeverityCritical {
		t.Fatalf("expected CRITICAL VLT004 on same-version URL swap, got %+v", f)
	}
	if !strings.Contains(f.Title, "version unchanged") || !strings.Contains(f.Title, "registry.npmjs.org -> evil.example") {
		t.Fatalf("expected side-by-side host swap and version-unchanged callout in title, got %q", f.Title)
	}
	combined := f.Title + "\n" + f.Detail + "\n" + f.Source
	for _, secret := range []string{"OLD_SECRET_PASS", "OLD_QUERY_SECRET", "NEW_SECRET_PASS", "NEW_QUERY_SECRET"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into swap finding %+v", secret, f)
		}
	}

	// Token-bearing path segments in PrevSourceURL must not leak into Detail (origins only).
	pathSecretPkgs := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "priv",
			Version:           "1.0.0",
			PrevVersion:       "1.0.0",
			PrevSourceURL:     "https://gitlab.internal/api/v4/token/SECRET_PATH_TOKEN_999/priv-1.0.0.tgz",
			SourceURL:         "https://evil.example/priv-1.0.0.tgz",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
	}
	gotPath := client.CheckPackages(context.Background(), pathSecretPkgs, CheckOptions{Offline: true})
	if len(gotPath) != 1 || strings.Contains(gotPath[0].Title+"\n"+gotPath[0].Detail+"\n"+gotPath[0].Source, "SECRET_PATH_TOKEN_999") {
		t.Fatalf("token-bearing path from PrevSourceURL leaked into swap finding: %+v", gotPath)
	}
	if strings.Contains(gotPath[0].Source, "/priv-1.0.0.tgz") {
		t.Fatalf("Source in swap finding must be origin-only, got %q", gotPath[0].Source)
	}

	// Unparseable old source must emit fixed label (never partial raw path).
	unparseableSwap := []lockfile.Package{{
		Ecosystem:         lockfile.EcosystemNPM,
		Name:              "priv",
		Version:           "1.0.0",
		PrevVersion:       "1.0.0",
		PrevSourceURL:     "opaque:SECRET_OPAQUE_PATH/pkg.tgz",
		SourceURL:         "https://evil.example/SECRET_NEW_PATH/pkg.tgz",
		NonStandardSource: true,
		File:              "package-lock.json",
	}}
	gotUnp := client.CheckPackages(context.Background(), unparseableSwap, CheckOptions{Offline: true})
	if len(gotUnp) != 1 || strings.Contains(gotUnp[0].Title+"\n"+gotUnp[0].Detail+"\n"+gotUnp[0].Source, "SECRET_OPAQUE_PATH") || strings.Contains(gotUnp[0].Title+"\n"+gotUnp[0].Detail+"\n"+gotUnp[0].Source, "SECRET_NEW_PATH") {
		t.Fatalf("unparseable or new URL path leaked into swap finding: %+v", gotUnp)
	}

	// uv.lock artifact removal and DeclaredSource change on same version must both emit CRITICAL VLT004.
	uvRemovedAndDecl := []lockfile.Package{{
		Ecosystem:          lockfile.EcosystemPyPI,
		Name:               "mypkg",
		Version:            "1.0.0",
		PrevVersion:        "1.0.0",
		DeclaredSource:     "https://evil-index.example/simple",
		PrevDeclaredSource: "https://pypi.org/simple",
		SourceURL:          "https://corp.internal/mypkg-1.0.0-py3-none-any.whl",
		PrevArtifactURLs:   []string{"https://files.pythonhosted.org/packages/a/b/c/mypkg-1.0.0-cp312-linux.whl", "https://corp.internal/mypkg-1.0.0-py3-none-any.whl"},
		ArtifactURLs:       []string{"https://corp.internal/mypkg-1.0.0-py3-none-any.whl"},
		NonStandardSource:  true,
		File:               "uv.lock",
	}}
	gotUV := client.CheckPackages(context.Background(), uvRemovedAndDecl, CheckOptions{Offline: true})
	var sawDeclCrit, sawRemovedCrit bool
	for _, f := range gotUV {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityCritical && strings.Contains(f.Title, "declared registry changed") {
			sawDeclCrit = true
		}
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityCritical && strings.Contains(f.Title, "artifact removed") {
			sawRemovedCrit = true
		}
	}
	if !sawDeclCrit || !sawRemovedCrit {
		t.Fatalf("expected CRITICAL findings for both DeclaredSource change and artifact removal, got %+v", gotUV)
	}

	// First explicit artifact added to an existing same-version package (empty PrevArtifactURLs)
	// must still emit CRITICAL VLT004.
	firstArt := []lockfile.Package{{
		Ecosystem:              lockfile.EcosystemPyPI,
		Name:                   "mypkg",
		Version:                "1.0.0",
		PrevVersion:            "1.0.0",
		MatchedBaseSameVersion: true,
		SourceURL:              "https://corp.internal/secret/path/mypkg-1.0.0-py3-none-any.whl",
		ArtifactURLs:           []string{"https://corp.internal/secret/path/mypkg-1.0.0-py3-none-any.whl"},
		NonStandardSource:      true,
		File:                   "uv.lock",
	}}
	gotFirst := client.CheckPackages(context.Background(), firstArt, CheckOptions{Offline: true})
	if len(gotFirst) != 1 || gotFirst[0].Severity != finding.SeverityCritical || strings.Contains(gotFirst[0].Detail+gotFirst[0].Source, "/secret/path") {
		t.Fatalf("expected CRITICAL origin-only VLT004 for first artifact on existing version, got %+v", gotFirst)
	}

	// Multi-artifact uv.lock package: approved corp wheel must NEVER hide unapproved evil wheel,
	// and swapping one wheel on the same version must emit CRITICAL VLT004.
	multiArt := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemPyPI,
			Name:              "mypkg",
			Version:           "1.0.0",
			SourceURL:         "https://corp.internal/mypkg-1.0.0-py3-none-any.whl",
			ArtifactURLs:      []string{"https://evil.example/mypkg-1.0.0-cp312-win.whl", "https://corp.internal/mypkg-1.0.0-py3-none-any.whl"},
			NonStandardSource: true,
			File:              "uv.lock",
		},
	}
	gotMulti := client.CheckPackages(context.Background(), multiArt, CheckOptions{Offline: true})
	if len(gotMulti) != 2 {
		t.Fatalf("expected 2 per-artifact VLT004 findings so approving corp.internal cannot hide evil.example, got %+v", gotMulti)
	}

	wheelSwap := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemPyPI,
			Name:              "mypkg",
			Version:           "1.0.0",
			PrevVersion:       "1.0.0",
			SourceURL:         "https://corp.internal/mypkg-1.0.0-py3-none-any.whl",
			PrevArtifactURLs:  []string{"https://files.pythonhosted.org/packages/aa/bb/cc/mypkg-1.0.0-cp312-win.whl", "https://corp.internal/mypkg-1.0.0-py3-none-any.whl"},
			ArtifactURLs:      []string{"https://evil.example/mypkg-1.0.0-cp312-win.whl", "https://corp.internal/mypkg-1.0.0-py3-none-any.whl"},
			NonStandardSource: true,
			File:              "uv.lock",
		},
	}
	gotWheelSwap := client.CheckPackages(context.Background(), wheelSwap, CheckOptions{Offline: true})
	var sawCritWheel bool
	for _, f := range gotWheelSwap {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityCritical && strings.Contains(f.Source, "evil.example") {
			sawCritWheel = true
		}
	}
	if !sawCritWheel {
		t.Fatalf("expected CRITICAL VLT004 for single-wheel swap on same version, got %+v", gotWheelSwap)
	}

	// Item 12: Private-to-public lockfile host change across a version bump must emit HIGH VLT004.
	privToPub := []lockfile.Package{{
		Ecosystem:         lockfile.EcosystemNPM,
		Name:              "corp-util",
		Version:           "1.1.0",
		PrevVersion:       "1.0.0",
		PrevSourceURL:     "https://npm.corp.internal/corp-util/-/corp-util-1.0.0.tgz",
		SourceURL:         "https://registry.npmjs.org/corp-util/-/corp-util-1.1.0.tgz",
		NonStandardSource: false,
		File:              "package-lock.json",
	}}
	gotP2P := client.CheckPackages(context.Background(), privToPub, CheckOptions{Offline: true})
	var sawP2PHigh bool
	for _, f := range gotP2P {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh && strings.Contains(f.Title, "npm.corp.internal -> registry.npmjs.org") {
			sawP2PHigh = true
		}
	}
	if !sawP2PHigh {
		t.Fatalf("expected HIGH VLT004 for private-to-public source transition on version bump, got %+v", gotP2P)
	}
	// Regenerating an npm lockfile with `resolved` added or omitted on a version bump must NOT
	// fabricate a HIGH host change between `(default npm registry)` and `registry.npmjs.org`.
	omittedResolvedBump := []lockfile.Package{
		{
			Ecosystem:     lockfile.EcosystemNPM,
			Name:          "chalk",
			Version:       "5.4.0",
			PrevVersion:   "5.3.0",
			PrevSourceURL: lockfile.ImplicitDefaultSource(lockfile.EcosystemNPM),
			SourceURL:     "https://registry.npmjs.org/chalk/-/chalk-5.4.0.tgz",
			File:          "package-lock.json",
		},
		{
			Ecosystem:     lockfile.EcosystemNPM,
			Name:          "semver",
			Version:       "7.7.0",
			PrevVersion:   "7.6.0",
			PrevSourceURL: "https://registry.npmjs.org/semver/-/semver-7.6.0.tgz",
			SourceURL:     "",
			File:          "package-lock.json",
		},
	}
	if gotOmitted := client.CheckPackages(context.Background(), omittedResolvedBump, CheckOptions{Offline: true}); len(gotOmitted) != 0 {
		t.Fatalf("omitted vs explicit default registry on version bump must emit 0 VLT004, got %+v", gotOmitted)
	}
}

func TestCheckPackagesDeduplicatesNestedLockfileOSVAndCooldown(t *testing.T) {
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses": []map[string]any{
				{
					"request": map[string]any{
						"versionKey": map[string]string{"system": "NPM", "name": "brace-expansion", "version": "1.1.12"},
					},
					"version": map[string]string{
						"publishedAt": "2026-11-28T00:00:00Z",
					},
				},
			},
		})
	}))
	defer depsSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-0001"}]}]}`))
	}))
	defer osvSrv.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = depsSrv.URL
	client.OSVURL = osvSrv.URL
	client.Now = func() time.Time { return time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC) }

	// Three nested installs of the exact same (file, ecosystem, name, version) in package-lock.json
	// must emit only 1 VLT002 and 1 VLT003 (not 3 duplicates each), while still checking a distinct
	// poisoned URL on one of the nested copies via VLT004.
	pkgs := []lockfile.Package{
		{
			Ecosystem:         lockfile.EcosystemNPM,
			Name:              "brace-expansion",
			Version:           "1.1.12",
			InstallPath:       "node_modules/a/node_modules/brace-expansion",
			SourceURL:         "https://evil.example/brace-expansion-1.1.12.tgz",
			NonStandardSource: true,
			File:              "package-lock.json",
		},
		{
			Ecosystem:   lockfile.EcosystemNPM,
			Name:        "brace-expansion",
			Version:     "1.1.12",
			InstallPath: "node_modules/b/node_modules/brace-expansion",
			SourceURL:   "https://registry.npmjs.org/brace-expansion/-/brace-expansion-1.1.12.tgz",
			File:        "package-lock.json",
		},
		{
			Ecosystem:   lockfile.EcosystemNPM,
			Name:        "brace-expansion",
			Version:     "1.1.12",
			InstallPath: "node_modules/c/node_modules/brace-expansion",
			SourceURL:   "https://registry.npmjs.org/brace-expansion/-/brace-expansion-1.1.12.tgz",
			File:        "package-lock.json",
		},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour})
	counts := map[string]int{}
	for _, f := range got {
		counts[f.RuleID]++
	}
	if counts["VLT002"] != 1 || counts["VLT003"] != 1 || counts["VLT004"] != 1 {
		t.Fatalf("expected 1 VLT002, 1 VLT003, 1 VLT004 for deduped nested installs, got counts=%v findings=%+v", counts, got)
	}

	// Same-version integrity swap must emit CRITICAL VLT004, and VerifyPublicIdentity=true
	// direct-tarball alias must STILL run cooldown (VLT002) and OSV (VLT003).
	intSwap := client.CheckPackages(context.Background(), []lockfile.Package{{
		Ecosystem:              lockfile.EcosystemNPM,
		Name:                   "brace-expansion",
		Version:                "1.1.12",
		SourceURL:              "https://registry.npmjs.org/brace-expansion/-/brace-expansion-1.1.12.tgz",
		Integrity:              "sha512-tampered",
		PrevIntegrity:          "sha512-orig",
		MatchedBaseSameVersion: true,
		NonStandardSource:      true,
		VerifyPublicIdentity:   true,
		File:                   "package-lock.json",
	}}, CheckOptions{MinAge: 7 * 24 * time.Hour})
	var sawCritInt, sawAliasVLT002, sawAliasVLT003 bool
	for _, f := range intSwap {
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityCritical && strings.Contains(f.Title, "integrity hash changed") {
			sawCritInt = true
		}
		if f.RuleID == "VLT002" {
			sawAliasVLT002 = true
		}
		if f.RuleID == "VLT003" {
			sawAliasVLT003 = true
		}
	}
	if !sawCritInt || !sawAliasVLT002 || !sawAliasVLT003 {
		t.Fatalf("expected CRITICAL integrity VLT004 + VLT002 + VLT003, got %+v", intSwap)
	}
}

func TestVLT002RiskAwareNoticeVsHighEscalation(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	freshPub := now.Add(-6 * time.Hour).Format(time.RFC3339)

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": freshPub},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clean-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": map[string]any{
					"1.0.0": map[string]any{},
					"1.1.0": map[string]any{},
				},
			})
		case "/hook-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": map[string]any{
					"1.0.0": map[string]any{},
					"1.1.0": map[string]any{"hasInstallScript": true},
				},
			})
		case "/brand-new-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": map[string]any{
					"0.0.1": map[string]any{},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer npmSrv.Close()

	cratesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old-crate/2.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": map[string]any{"yanked": false}})
		case "/old-crate":
			_ = json.NewEncoder(w).Encode(map[string]any{"crate": map[string]any{"created_at": now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)}})
		case "/new-crate/0.1.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": map[string]any{"yanked": false}})
		case "/new-crate":
			_ = json.NewEncoder(w).Encode(map[string]any{"crate": map[string]any{"created_at": freshPub}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cratesSrv.Close()

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wheel-pkg/1.2.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{{"packagetype": "bdist_wheel", "yanked": false}},
			})
		case "/sdist-pkg/1.2.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{{"packagetype": "sdist", "yanked": false}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer pypiSrv.Close()

	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/org/established/@v/list":
			_, _ = w.Write([]byte("v0.10.0\nv0.11.0\nv0.12.0\n"))
		case "/github.com/org/firstmod/@v/list":
			_, _ = w.Write([]byte("v0.1.0\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer goSrv.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = npmSrv.URL
	client.CratesURL = cratesSrv.URL
	client.PyPIURL = pypiSrv.URL
	client.GoProxyURL = goSrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "clean-npm", Version: "1.1.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "hook-npm", Version: "1.1.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "brand-new-npm", Version: "0.0.1", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "old-crate", Version: "2.0.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "new-crate", Version: "0.1.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "wheel-pkg", Version: "1.2.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "sdist-pkg", Version: "1.2.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/established", Version: "v0.12.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/firstmod", Version: "v0.1.0", File: "go.mod"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})

	wantSev := map[string]finding.Severity{
		"clean-npm":                  finding.SeverityMedium,
		"hook-npm":                   finding.SeverityHigh,
		"brand-new-npm":              finding.SeverityHigh,
		"old-crate":                  finding.SeverityMedium,
		"new-crate":                  finding.SeverityHigh,
		"wheel-pkg":                  finding.SeverityMedium,
		"sdist-pkg":                  finding.SeverityHigh,
		"github.com/org/established": finding.SeverityLow,
		"github.com/org/firstmod":    finding.SeverityMedium,
	}
	gotByPkg := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID == "VLT002" {
			gotByPkg[f.Package] = f
		}
	}
	for pkg, want := range wantSev {
		f, ok := gotByPkg[pkg]
		if !ok {
			t.Fatalf("missing VLT002 finding for %s (got %+v)", pkg, got)
		}
		if f.Severity != want {
			t.Errorf("%s: expected VLT002 severity %s, got %s (%s)", pkg, want, f.Severity, f.Detail)
		}
		if want != finding.SeverityHigh && f.Category != "notice" {
			t.Errorf("%s: expected Category=\"notice\" for non-high VLT002, got %q", pkg, f.Category)
		}
	}
}

func TestVLT003UpstreamOSVSeverityEscalatesCritical(t *testing.T) {
	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"vulns": []map[string]string{{"id": "GHSA-crit-0001"}}},
				{"vulns": []map[string]string{{"id": "CVE-2026-9999"}}},
				{"vulns": []map[string]string{{"id": "GHSA-high-0002"}}},
				{"vulns": []map[string]string{{"id": "GHSA-low-0003"}}},
			},
		})
	}))
	defer osvBatch.Close()

	osvVulns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/GHSA-crit-0001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "CRITICAL"},
			})
		case "/CVE-2026-9999":
			// CVSS 3.1 vector scoring 9.8 CRITICAL (no database_specific.severity)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"severity": []map[string]string{{
					"type":  "CVSS_V3",
					"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				}},
			})
		case "/GHSA-high-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		case "/GHSA-low-0003":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "LOW"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvVulns.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvBatch.URL
	client.OSVSingleURL = osvVulns.URL

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "crit-ghsa", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "crit-cvss", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "high-pkg", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "low-pkg", Version: "1.0.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID == "VLT003" {
			byPkg[f.Package] = f
		}
	}
	want := map[string]struct {
		sev  finding.Severity
		note string
	}{
		"crit-ghsa": {finding.SeverityHigh, "CRITICAL"},
		"crit-cvss": {finding.SeverityHigh, "CRITICAL"},
		"high-pkg":  {finding.SeverityMedium, "HIGH"},
		"low-pkg":   {finding.SeverityLow, "LOW"},
	}
	for pkg, w := range want {
		f, ok := byPkg[pkg]
		if !ok {
			t.Fatalf("missing VLT003 for %s (got %+v)", pkg, got)
		}
		if f.Severity != w.sev || !strings.Contains(f.Detail, w.note) {
			t.Errorf("%s: expected severity=%s with %q in detail, got %s (%s)", pkg, w.sev, w.note, f.Severity, f.Detail)
		}
	}
}
