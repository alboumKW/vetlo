package registry

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

type testGoSumRecord struct {
	id   int64
	body string // e.g. "github.com/org/repo v1.0.0 h1:abc=\n"
}

type testGoSumDB struct {
	srv         *httptest.Server
	key         string
	keyID       string
	name        string
	keyHash     [4]byte
	priv        ed25519.PrivateKey
	treeSize    int64
	rootHash    [32]byte
	noteBody    string
	sigLine     string
	levelLeaves [][][32]byte
	records     map[string]testGoSumRecord
}

func (db *testGoSumDB) signTree(treeSize int64, root [32]byte) (string, string) {
	noteBody := fmt.Sprintf("go.sum database tree\n%d\n%s\n", treeSize, base64.StdEncoding.EncodeToString(root[:]))
	sig := ed25519.Sign(db.priv, []byte(noteBody))
	rawSig := append(append([]byte(nil), db.keyHash[:]...), sig...)
	sigLine := fmt.Sprintf("\u2014 %s %s\n", db.name, base64.StdEncoding.EncodeToString(rawSig))
	return noteBody, sigLine
}

func newTestGoSumDB(t *testing.T, treeSize int64, records map[string]testGoSumRecord, onLookup func(w http.ResponseWriter, r *http.Request) bool) *testGoSumDB {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	name := "test.sumdb"
	rawKey := append([]byte{1}, pub...)
	h := sha256.New()
	_, _ = h.Write([]byte(name + "\n"))
	_, _ = h.Write(rawKey)
	var kh [4]byte
	copy(kh[:], h.Sum(nil)[:4])
	vkey := fmt.Sprintf("%s+%s+%s", name, hex.EncodeToString(kh[:]), base64.StdEncoding.EncodeToString(rawKey))

	leaves := make([][32]byte, treeSize)
	for i := int64(0); i < treeSize; i++ {
		leaves[i] = goSumRecordHash([]byte(fmt.Sprintf("filler.invalid/m%d v0.0.0 h1:pad=\n", i)))
	}
	for _, rec := range records {
		if rec.id >= 0 && rec.id < treeSize {
			body := rec.body
			if !strings.HasSuffix(body, "\n") {
				body += "\n"
			}
			leaves[rec.id] = goSumRecordHash([]byte(body))
		}
	}

	// Build tile levels (H=8 -> 256 nodes per tile).
	var levelLeaves [][][32]byte
	cur := leaves
	for len(cur) > 0 {
		levelLeaves = append(levelLeaves, cur)
		if len(cur) < goSumTileWidth {
			break
		}
		nGroups := len(cur) / goSumTileWidth
		next := make([][32]byte, nGroups)
		for g := 0; g < nGroups; g++ {
			blk := make([][32]byte, goSumTileWidth)
			copy(blk, cur[g*goSumTileWidth:(g+1)*goSumTileWidth])
			for len(blk) > 1 {
				folded := make([][32]byte, len(blk)/2)
				for i := range folded {
					folded[i] = goSumNodeHash(blk[2*i], blk[2*i+1])
				}
				blk = folded
			}
			next[g] = blk[0]
		}
		cur = next
	}

	// Compute Merkle root over maximal complete subtrees.
	var subtreeHashes [][32]byte
	var offset int64
	for l := bits.Len64(uint64(treeSize)) - 1; l >= 0; l-- {
		size := int64(1) << l
		if treeSize&size != 0 {
			blk := make([][32]byte, size)
			copy(blk, leaves[offset:offset+size])
			for len(blk) > 1 {
				folded := make([][32]byte, len(blk)/2)
				for i := range folded {
					folded[i] = goSumNodeHash(blk[2*i], blk[2*i+1])
				}
				blk = folded
			}
			subtreeHashes = append(subtreeHashes, blk[0])
			offset += size
		}
	}
	root := subtreeHashes[len(subtreeHashes)-1]
	for i := len(subtreeHashes) - 2; i >= 0; i-- {
		root = goSumNodeHash(subtreeHashes[i], root)
	}

	db := &testGoSumDB{
		key:         vkey,
		keyID:       name + "+" + hex.EncodeToString(kh[:]),
		name:        name,
		keyHash:     kh,
		priv:        priv,
		treeSize:    treeSize,
		rootHash:    root,
		levelLeaves: levelLeaves,
		records:     records,
	}
	db.noteBody, db.sigLine = db.signTree(treeSize, root)

	db.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/tile/8/") {
			rest := strings.TrimPrefix(r.URL.Path, "/tile/8/")
			pathPart, widthPart, hasPartial := strings.Cut(rest, ".p/")
			segs := strings.Split(pathPart, "/")
			if len(segs) < 2 {
				http.NotFound(w, r)
				return
			}
			lvl, err := strconv.Atoi(segs[0])
			if err != nil || lvl < 0 || lvl >= len(db.levelLeaves) {
				http.NotFound(w, r)
				return
			}
			var tileN int64
			for _, seg := range segs[1:] {
				v, err := strconv.ParseInt(strings.TrimPrefix(seg, "x"), 10, 64)
				if err != nil {
					http.NotFound(w, r)
					return
				}
				tileN = tileN*1000 + v
			}
			width := goSumTileWidth
			if hasPartial {
				width, err = strconv.Atoi(widthPart)
				if err != nil || width < 1 || width >= goSumTileWidth {
					http.NotFound(w, r)
					return
				}
			}
			start := int(tileN) * goSumTileWidth
			end := start + width
			if start < 0 || end > len(db.levelLeaves[lvl]) {
				http.NotFound(w, r)
				return
			}
			buf := make([]byte, 0, width*sha256.Size)
			for _, h := range db.levelLeaves[lvl][start:end] {
				buf = append(buf, h[:]...)
			}
			_, _ = w.Write(buf)
			return
		}
		if onLookup != nil && onLookup(w, r) {
			return
		}
		lookupPath := strings.TrimPrefix(r.URL.Path, "/lookup")
		rec, ok := db.records[lookupPath]
		if !ok {
			http.NotFound(w, r)
			return
		}
		body := rec.body
		if !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		_, _ = fmt.Fprintf(w, "%d\n%s\n%s\n%s", rec.id, body, db.noteBody, db.sigLine)
	}))
	t.Cleanup(db.srv.Close)
	return db
}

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
			if f.Fingerprint != "vlt015:age" {
				t.Errorf("expected vlt015:age fingerprint, got %+v", f)
			}
			if f.Package == "" || f.Ecosystem == "" {
				t.Errorf("expected per-package VLT015 to preserve Package and Ecosystem for allow_packages, got %+v", f)
			}
			byFile[f.File]++
		}
	}
	if byFile["a/package-lock.json"] != 6 || byFile["b/package-lock.json"] != 6 {
		t.Fatalf("expected 6 per-package VLT015 findings per lockfile, got %+v (all: %+v)", byFile, got)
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

	var depsCalls atomic.Int32
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer depsSrv.Close()

	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/Org/Repo","Version":"v1.0.0","Timestamp":%q}`+"\n", now.Add(-6*24*time.Hour).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/cutoff@v1.0.0":    {id: 1000, body: "example.com/cutoff v1.0.0 h1:abc=\n"},
		"/github.com/org/repo@v1.0.0":   {id: 500, body: "github.com/org/repo v1.0.0 h1:low=\n"},
		"/github.com/!org/!repo@v1.0.0": {id: 1500, body: "github.com/Org/Repo v1.0.0 h1:up=\n"},
	}, nil)

	goProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/github.com/!org/!repo/@v/list" {
			_, _ = w.Write([]byte("v1.0.0\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer goProxySrv.Close()

	cache := NewMemoryCache()
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-7*24*time.Hour), 1000)
	client := NewClient(cache)
	client.OSVURL = osvSrv.URL
	client.DepsDevURL = depsSrv.URL
	client.GoProxyURL = goProxySrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/repo", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/Org/Repo", Version: "v1.0.0", File: "go.mod"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour})
	if depsCalls.Load() != 0 {
		t.Fatalf("expected Go modules never to query deps.dev for cooldown, got %d calls", depsCalls.Load())
	}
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
	var ageCount, osvCount int
	for _, f := range got {
		if f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT015 finding, got %+v", f)
		}
		switch f.Fingerprint {
		case "vlt015:age":
			ageCount++
		case "vlt015:osv":
			osvCount++
		default:
			t.Errorf("unexpected VLT015 fingerprint %q in %+v", f.Fingerprint, f)
		}
		combined := f.Title + "\n" + f.Detail + "\n" + f.Package + "\n" + f.Version
		for _, leak := range []string{"SECRET_ONE", "SECRET_TWO", "QUERY_ONE", "QUERY_TWO", "OPAQUE_SECRET", "OPAQUE_QUERY", "OPAQUE_FRAG", "NO_SLASH_TOKEN", "NO_SLASH_FRAG", "BARE_KEY_SECRET", "internal.example", "/pkg.tgz"} {
			if strings.Contains(combined, leak) {
				t.Errorf("secret or URL path %q leaked into VLT015 finding %+v", leak, f)
			}
		}
	}
	if ageCount != 5 || osvCount != 5 {
		t.Fatalf("expected 5 vlt015:age and 5 vlt015:osv findings, got age=%d osv=%d (all: %+v)", ageCount, osvCount, got)
	}

	// Even with MinAge == 0, unsafe package identities must still fail closed on OSV (vlt015:osv).
	gotMinAgeZero := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	if osvCalls.Load() != 0 || depsCalls.Load() != 0 {
		t.Fatalf("MinAge=0 unsafe lookups must not hit public APIs (osv=%d deps=%d)", osvCalls.Load(), depsCalls.Load())
	}
	if len(gotMinAgeZero) != 5 {
		t.Fatalf("expected 5 fail-closed vlt015:osv findings when MinAge=0, got %+v", gotMinAgeZero)
	}
	for _, f := range gotMinAgeZero {
		if f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh || f.Fingerprint != "vlt015:osv" {
			t.Errorf("expected HIGH VLT015 with vlt015:osv fingerprint, got %+v", f)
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
	got, stats := client.CheckPackagesWithStats(context.Background(), onlyPrivate, CheckOptions{
		MinAge:        7 * 24 * time.Hour,
		IsPrivate:     isPrivate,
		OnPrivateSkip: func(lockfile.Package) { skipped++ },
	})
	if len(got) != 0 || skipped != 1 {
		t.Fatalf("expected 0 findings and 1 private skip, got findings=%+v skipped=%d", got, skipped)
	}
	if stats != (CheckStats{PrivateSkipped: 1}) {
		t.Fatalf("private-only package counts: %+v", stats)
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
	got2, stats := client.CheckPackagesWithStats(context.Background(), mixed, CheckOptions{
		MinAge:        7 * 24 * time.Hour,
		IsPrivate:     isPrivate,
		OnPrivateSkip: func(lockfile.Package) { skipped++ },
	})
	if len(got2) != 0 || skipped != 1 {
		t.Fatalf("expected 0 findings and 1 skip on mixed list, got findings=%+v skipped=%d", got2, skipped)
	}
	if stats != (CheckStats{PrivateSkipped: 1, Eligible: 1}) || depsCalls.Load() != 1 || osvCalls.Load() != 1 {
		t.Fatalf("mixed lookup counts: %+v, deps=%d osv=%d", stats, depsCalls.Load(), osvCalls.Load())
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
			pub := freshPub
			if item.VersionKey.System == "GO" && item.VersionKey.Name == "github.com/org/established" && item.VersionKey.Version == "v0.10.0" {
				pub = now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)
			}
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": pub},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clean-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "clean-npm",
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": "clean-npm", "version": "1.0.0"},
					"1.1.0": map[string]any{"name": "clean-npm", "version": "1.1.0"},
				},
			})
		case "/hook-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "hook-npm",
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": "hook-npm", "version": "1.0.0"},
					"1.1.0": map[string]any{"name": "hook-npm", "version": "1.1.0", "hasInstallScript": true},
				},
			})
		case "/brand-new-npm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "brand-new-npm",
				"versions": map[string]any{
					"0.0.1": map[string]any{"name": "brand-new-npm", "version": "0.0.1"},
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

	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/org/established","Version":"v0.12.0","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/org/firstmod","Version":"v0.1.0","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/cutoff@v1.0.0":          {id: 1000, body: "example.com/cutoff v1.0.0 h1:abc=\n"},
		"/github.com/org/established@v0.10.0": {id: 400, body: "github.com/org/established v0.10.0 h1:old=\n"},
		"/github.com/org/established@v0.12.0": {id: 1500, body: "github.com/org/established v0.12.0 h1:new=\n"},
		"/github.com/org/firstmod@v0.1.0":     {id: 1600, body: "github.com/org/firstmod v0.1.0 h1:new=\n"},
	}, nil)

	cache := NewMemoryCache()
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-7*24*time.Hour), 1000)
	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = npmSrv.URL
	client.CratesURL = cratesSrv.URL
	client.PyPIURL = pypiSrv.URL
	client.GoProxyURL = goSrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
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

func TestCVSS2AndCVSS4ScoringAndOSVSeverityEdgeCases(t *testing.T) {
	// 1. CVSS v2.0 base score vectors (with and without outer parentheses).
	cvss2Cases := []struct {
		vec  string
		want float64
		ok   bool
	}{
		{"AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0, true},
		{"(AV:N/AC:L/Au:N/C:P/I:P/A:P)", 7.5, true},
		{"AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3, true},
		{"(AV:N/AC:L/Au:N/C:P/I:N/A:N)", 5.0, true},
		{"AV:L/AC:H/Au:M/C:P/I:N/A:N", 0.8, true},
		{"AV:L/AC:H/Au:M/C:N/I:N/A:N", 0.0, true},
		{"(AV:N/AC:L/Au:N/C:C/I:C/A:C", 0.0, false}, // unbalanced parens
		{"not-a-vector", 0.0, false},
	}
	for _, tc := range cvss2Cases {
		got, ok := computeCVSS2BaseScore(tc.vec)
		if ok != tc.ok || (ok && math.Abs(got-tc.want) > 1e-9) {
			t.Errorf("computeCVSS2BaseScore(%q) = (%.2f, %v), want (%.2f, %v)", tc.vec, got, ok, tc.want, tc.ok)
		}
	}

	// 2. CVSS v4.0 base score vectors (official FIRST CVSS v4.0 examples).
	cvss4Cases := []struct {
		vec  string
		want float64
		ok   bool
	}{
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, true},
		{"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3, true},
		{"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7, true},
		// Boundary rounding parity with FIRST's official JS CVSS v4.0 calculator:
		// 8.6 - 0.05 evaluates to 8.549999999999999 in IEEE-754 float64 -> 8.5 (not 8.6),
		// and float64 level-distance math on AV:L/AC:H/PR:H yields 4.949999999999999 -> 4.9 (not 5.0).
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H", 8.5, true},
		{"CVSS:4.0/AV:L/AC:H/AT:N/PR:H/UI:N/VC:L/VI:L/VA:L/SC:H/SI:H/SA:H", 4.9, true},
		{"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0, true},
		// Optional Threat/Supplemental suffixes must still parse and return the Base score.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/S:P", 9.3, true},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N", 0.0, false},
		{"CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 0.0, false},
	}
	for _, tc := range cvss4Cases {
		got, ok := computeCVSS4BaseScore(tc.vec)
		if ok != tc.ok || (ok && math.Abs(got-tc.want) > 1e-9) {
			t.Errorf("computeCVSS4BaseScore(%q) = (%.2f, %v), want (%.2f, %v)", tc.vec, got, ok, tc.want, tc.ok)
		}
	}

	// 3. End-to-end OSV severity evaluation: affected[].severity, CVSS v2/v4, NONE/0.0,
	// hasUnknown preventing LOW downgrade, descending sort before [:3] truncation and HelpURL
	// with url.PathEscape, and fail-closed VLT015 on severity fetch failure/truncation.
	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				// Pkg 1: affected[].severity with CVSS v4.0 9.3 CRITICAL
				{"vulns": []map[string]string{{"id": "GHSA-aff-v4"}}},
				// Pkg 2: CVSS v2.0 10.0 CRITICAL
				{"vulns": []map[string]string{{"id": "CVE-v2-crit"}}},
				// Pkg 3: LOW + unrated advisory -> must stay MEDIUM (not LOW) and note unrated
				{"vulns": []map[string]string{{"id": "GHSA-low-only"}, {"id": "GHSA-unrated"}}},
				// Pkg 4: explicit NONE / 0.0 only -> downgrades to LOW
				{"vulns": []map[string]string{{"id": "GHSA-none-zero"}}},
				// Pkg 5: 4 advisories with lowest first and CRITICAL last + special char in ID ->
				// must sort CRITICAL first, truncate to 3, and PathEscape HelpURL
				{"vulns": []map[string]string{
					{"id": "GHSA-low-only"},
					{"id": "GHSA-mod-1"},
					{"id": "GHSA-high-1"},
					{"id": "GHSA-crit/escape"},
				}},
				// Pkg 6: malware with special char in ID -> PathEscape HelpURL
				{"vulns": []map[string]string{{"id": "MAL-2026/evil?x=1"}}},
			},
		})
	}))
	defer osvBatch.Close()

	osvVulns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/GHSA-aff-v4":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{{
					"severity": []map[string]string{{
						"type":  "CVSS_V4",
						"score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
					}},
				}},
			})
		case "/CVE-v2-crit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"severity": []map[string]string{{
					"type":  "CVSS_V2",
					"score": "(AV:N/AC:L/Au:N/C:C/I:C/A:C)",
				}},
			})
		case "/GHSA-low-only":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "LOW"},
			})
		case "/GHSA-unrated":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case "/GHSA-none-zero":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "0.0"}},
			})
		case "/GHSA-mod-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "MODERATE"},
			})
		case "/GHSA-high-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		case "/GHSA-crit%2Fescape":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "CRITICAL"},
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
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-v4", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-v2", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-low-unrated", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-none", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-sorted", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-mal", Version: "1.0.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID == "VLT015" {
			t.Fatalf("unexpected VLT015 when all severity lookups succeeded: %+v", f)
		}
		byPkg[f.Package] = f
	}
	if byPkg["pkg-v4"].Severity != finding.SeverityHigh || !strings.Contains(byPkg["pkg-v4"].Detail, "CRITICAL") {
		t.Errorf("expected affected[].severity CVSS v4 9.3 to escalate to HIGH/CRITICAL, got %+v", byPkg["pkg-v4"])
	}
	if byPkg["pkg-v2"].Severity != finding.SeverityHigh || !strings.Contains(byPkg["pkg-v2"].Detail, "CRITICAL") {
		t.Errorf("expected CVSS v2 10.0 to escalate to HIGH/CRITICAL, got %+v", byPkg["pkg-v2"])
	}
	if byPkg["pkg-low-unrated"].Severity != finding.SeverityMedium || !strings.Contains(byPkg["pkg-low-unrated"].Detail, "unrated") {
		t.Errorf("LOW + unrated must stay MEDIUM and mention unrated, got %+v", byPkg["pkg-low-unrated"])
	}
	if byPkg["pkg-none"].Severity != finding.SeverityLow || !strings.Contains(byPkg["pkg-none"].Detail, "NONE") {
		t.Errorf("all NONE/0.0 advisories must map to LOW/NONE, got %+v", byPkg["pkg-none"])
	}
	sortedF := byPkg["pkg-sorted"]
	if sortedF.Severity != finding.SeverityHigh {
		t.Errorf("expected HIGH for pkg-sorted, got %+v", sortedF)
	}
	if !strings.HasPrefix(sortedF.Detail, "OSV advisories: GHSA-crit/escape, GHSA-high-1, GHSA-mod-1 (+1 more)") {
		t.Errorf("expected vulns sorted descending by severity before [:3], got %q", sortedF.Detail)
	}
	if sortedF.HelpURL != "https://osv.dev/vulnerability/GHSA-crit%2Fescape" {
		t.Errorf("expected escaped HelpURL for highest-severity vuln, got %q", sortedF.HelpURL)
	}
	if byPkg["pkg-mal"].HelpURL != "https://osv.dev/vulnerability/MAL-2026%2Fevil%3Fx=1" {
		t.Errorf("expected escaped HelpURL for malware, got %q", byPkg["pkg-mal"].HelpURL)
	}
}

func TestOSVSeverityTruncationFanOutCapAndParallelStart(t *testing.T) {
	// 1. Oversized (>8 MiB) /v1/vulns/{id} response and fan-out > maxOSVSeverityLookups
	// must fail closed with HIGH VLT015 (vlt015:osv) and annotate affected VLT003 detail.
	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vulns := make([]map[string]string, 0, maxOSVSeverityLookups+3)
		vulns = append(vulns, map[string]string{"id": "GHSA-oversized"})
		for i := 0; i < maxOSVSeverityLookups+2; i++ {
			vulns = append(vulns, map[string]string{"id": fmt.Sprintf("GHSA-ok-%03d", i)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{"vulns": vulns}},
		})
	}))
	defer osvBatch.Close()

	var singleCalls atomic.Int32
	osvSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		singleCalls.Add(1)
		if r.URL.Path == "/GHSA-oversized" {
			// Exceed maxOSVSingleBodyBytes (8 MiB) with valid trailing JSON padding.
			_, _ = w.Write([]byte(`{"database_specific":{"severity":"LOW"},"pad":"`))
			chunk := strings.Repeat("a", 64*1024)
			for i := 0; i < (maxOSVSingleBodyBytes/(64*1024))+2; i++ {
				_, _ = w.Write([]byte(chunk))
			}
			_, _ = w.Write([]byte(`"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"database_specific": map[string]string{"severity": "LOW"},
		})
	}))
	defer osvSingle.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvBatch.URL
	client.OSVSingleURL = osvSingle.URL

	got := client.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "many-vulns", Version: "1.0.0", File: "package-lock.json"},
	}, CheckOptions{MinAge: 0})

	if singleCalls.Load() != maxOSVSeverityLookups {
		t.Fatalf("expected fan-out capped at %d lookups, got %d", maxOSVSeverityLookups, singleCalls.Load())
	}
	var sawVLT015, sawVLT003 bool
	for _, f := range got {
		if f.RuleID == "VLT015" && f.Severity == finding.SeverityHigh && f.Fingerprint == "vlt015:osv" && f.Category == "verification" {
			// 1 truncated + 3 skipped beyond cap = 4 incomplete advisories
			if !strings.Contains(f.Title, "4 advisory(ies)") {
				t.Errorf("expected 4 incomplete advisories in VLT015 title, got %q", f.Title)
			}
			sawVLT015 = true
		}
		if f.RuleID == "VLT003" {
			if f.Severity != finding.SeverityMedium {
				t.Errorf("expected MEDIUM (not downgraded to LOW) when severity lookup incomplete, got %+v", f)
			}
			if !strings.Contains(f.Detail, "severity lookup incomplete") {
				t.Errorf("expected VLT003 detail annotated with incomplete severity lookup, got %q", f.Detail)
			}
			sawVLT003 = true
		}
	}
	if !sawVLT015 || !sawVLT003 {
		t.Fatalf("expected both HIGH VLT015 (vlt015:osv) and annotated VLT003, got %+v", got)
	}

	// 2. fetchOSVSeverities must start inside the OSV goroutine immediately after queryOSV,
	// without waiting for a slow deps.dev / publish-time lookup to finish.
	sevStarted := make(chan struct{})
	releaseDeps := make(chan struct{})

	slowDeps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-releaseDeps:
		case <-r.Context().Done():
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses": []map[string]any{{
				"request": map[string]any{"versionKey": map[string]string{"system": "NPM", "name": "parallel-pkg", "version": "1.0.0"}},
				"version": map[string]string{"publishedAt": "2020-01-01T00:00:00Z"},
			}},
		})
	}))
	defer slowDeps.Close()

	fastOSVBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{"vulns": []map[string]string{{"id": "GHSA-parallel-1"}}}},
		})
	}))
	defer fastOSVBatch.Close()

	fastOSVSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-sevStarted:
		default:
			close(sevStarted)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"database_specific": map[string]string{"severity": "CRITICAL"},
		})
	}))
	defer fastOSVSingle.Close()

	pClient := NewClient(NewMemoryCache())
	pClient.DepsDevURL = slowDeps.URL
	pClient.NPMURL = slowDeps.URL
	pClient.OSVURL = fastOSVBatch.URL
	pClient.OSVSingleURL = fastOSVSingle.URL

	done := make(chan []finding.Finding, 1)
	go func() {
		done <- pClient.CheckPackages(context.Background(), []lockfile.Package{
			{Ecosystem: lockfile.EcosystemNPM, Name: "parallel-pkg", Version: "1.0.0", File: "package-lock.json"},
		}, CheckOptions{MinAge: 7 * 24 * time.Hour})
	}()

	select {
	case <-sevStarted:
		close(releaseDeps)
	case <-time.After(3 * time.Second):
		close(releaseDeps)
		t.Fatal("fetchOSVSeverities did not start in parallel while publish-time lookup was blocked")
	}
	res := <-done
	if len(res) != 1 || res[0].RuleID != "VLT003" || res[0].Severity != finding.SeverityHigh {
		t.Fatalf("expected 1 HIGH VLT003 from parallel severity fetch, got %+v", res)
	}
}

func TestVLT002RegistryFixesStreamingNPMAndFailClosed(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	freshPub := now.Add(-6 * time.Hour).Format(time.RFC3339)
	oldPub := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	// 1. Verify User-Agent string and Cargo/npm/PyPI/Go inspection edge cases + fail-closed.
	var sawUA atomic.Value
	var sawScopedSingle, sawCorgiHeader, sawGoEarliestSumDB atomic.Bool

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawUA.Store(r.Header.Get("User-Agent"))
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			if item.VersionKey.Name == "huge-npm-pkg" || item.VersionKey.Name == "pypi-latest-pkg" || item.VersionKey.Name == "pypi-matched-pkg" {
				// Leave unindexed so direct registry fallback runs.
				continue
			}
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": freshPub},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "install-v1") {
			sawCorgiHeader.Store(true)
		}
		switch r.URL.EscapedPath() {
		case "/@scope%2Fhook-pkg/1.2.0":
			sawScopedSingle.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "@scope/hook-pkg",
				"version": "1.2.0",
				"scripts": map[string]string{"postinstall": "node evil.js"},
			})
		case "/@scope%2Fhook-pkg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "@scope/hook-pkg",
				"time":     map[string]any{"created": oldPub, "1.0.0": oldPub, "1.2.0": freshPub, "unpublished": map[string]any{"time": oldPub}},
				"versions": map[string]any{"1.0.0": map[string]any{}, "1.2.0": map[string]any{}},
			})
		case "/brand-new-multi/0.0.3":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "brand-new-multi",
				"version": "0.0.3",
				"scripts": map[string]string{},
			})
		case "/brand-new-multi":
			// Multiple versions, but time.created is within minAge -> must escalate to HIGH!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "brand-new-multi",
				"time": map[string]string{
					"created": now.Add(-12 * time.Hour).Format(time.RFC3339),
					"0.0.1":   now.Add(-12 * time.Hour).Format(time.RFC3339),
					"0.0.2":   now.Add(-8 * time.Hour).Format(time.RFC3339),
					"0.0.3":   freshPub,
				},
				"versions": map[string]any{"0.0.1": map[string]any{}, "0.0.2": map[string]any{}, "0.0.3": map[string]any{}},
			})
		case "/huge-npm-pkg":
			// >16 MiB packument with giant readme and versions BEFORE "time" -> streaming decoder must succeed!
			_, _ = w.Write([]byte(`{"name":"huge-npm-pkg","readme":"`))
			chunk := strings.Repeat("x", 64*1024)
			for i := 0; i < 270; i++ { // ~17.3 MiB
				_, _ = w.Write([]byte(chunk))
			}
			_, _ = w.Write([]byte(`","versions":{"1.0.0":{"name":"huge-npm-pkg","version":"1.0.0"}},"time":{"created":"` + oldPub + `","unpublished":{"time":"` + oldPub + `"},"1.0.0":"` + oldPub + `"}}`))
		case "/fail-inspect-npm/1.0.0", "/fail-inspect-npm":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer npmSrv.Close()

	cratesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/partial-crate/1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": map[string]any{"yanked": false}})
		case "/partial-crate":
			// Crate metadata fails -> must NOT claim Inspected=true / established; fail closed to HIGH!
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/bad-date-crate/1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": map[string]any{"yanked": false}})
		case "/bad-date-crate":
			_ = json.NewEncoder(w).Encode(map[string]any{"crate": map[string]any{"created_at": "not-a-timestamp"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cratesSrv.Close()

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/yanked-wheel-pkg/1.0.0/json":
			// Only wheel is yanked while sdist is active -> hasWheel must be false -> HIGH!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"packagetype": "bdist_wheel", "yanked": true},
					{"packagetype": "sdist", "yanked": false},
				},
			})
		case "/empty-urls-pkg/1.0.0/json":
			// Empty urls -> uninspected -> fail closed to HIGH!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{},
			})
		case "/pypi-latest-pkg/1.0.0/json":
			// Old original wheel + newly uploaded malicious wheel -> must pick LATEST non-yanked!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"filename": "pypi_latest_pkg-1.0.0-cp311.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": oldPub, "yanked": false},
					{"filename": "pypi_latest_pkg-1.0.0-cp312.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": freshPub, "yanked": false},
					{"filename": "pypi_latest_pkg-1.0.0-yanked.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": now.Add(-1 * time.Minute).Format(time.RFC3339), "yanked": true},
				},
			})
		case "/pypi-matched-pkg/1.0.0/json":
			// Matches old locked URL while unrelated wheel is fresh -> must prefer matched artifact (old -> no VLT002)!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{
						"filename":             "pypi_matched_pkg-1.0.0-cp311.whl",
						"url":                  "https://files.pythonhosted.org/packages/aa/bb/cc/pypi_matched_pkg-1.0.0-cp311.whl",
						"packagetype":          "bdist_wheel",
						"upload_time_iso_8601": oldPub,
						"yanked":               false,
					},
					{
						"filename":             "pypi_matched_pkg-1.0.0-other.whl",
						"url":                  "https://files.pythonhosted.org/packages/dd/ee/ff/pypi_matched_pkg-1.0.0-other.whl",
						"packagetype":          "bdist_wheel",
						"upload_time_iso_8601": freshPub,
						"yanked":               false,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer pypiSrv.Close()

	var sawGoInfoCall atomic.Bool
	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".info") {
			sawGoInfoCall.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]string{"Time": oldPub})
			return
		}
		switch r.URL.Path {
		case "/github.com/!org/untagged/@v/list":
			_, _ = w.Write([]byte(""))
		case "/github.com/!org/spamtags/@v/list":
			_, _ = w.Write([]byte("v0.2.0\nv0.1.0-RC1\nv0.3.0\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer goSrv.Close()

	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/Org/untagged","Version":"v0.0.0-20261129060000-abcdef123456","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/Org/spamtags","Version":"v0.3.0","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/cutoff@v1.0.0":                                   {id: 1000, body: "example.com/cutoff v1.0.0 h1:abc=\n"},
		"/github.com/!org/untagged@v0.0.0-20261129060000-abcdef123456": {id: 1500, body: "github.com/Org/untagged v0.0.0-20261129060000-abcdef123456 h1:un=\n"},
		"/github.com/!org/spamtags@v0.3.0":                             {id: 1600, body: "github.com/Org/spamtags v0.3.0 h1:s3=\n"},
		"/github.com/!org/spamtags@v0.1.0-!r!c1":                       {id: 1200, body: "github.com/Org/spamtags v0.1.0-RC1 h1:s1=\n"},
	}, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.TrimPrefix(r.URL.Path, "/lookup") == "/github.com/!org/spamtags@v0.1.0-!r!c1" {
			sawGoEarliestSumDB.Store(true)
		}
		return false
	})

	cache := NewMemoryCache()
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-7*24*time.Hour), 1000)
	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = npmSrv.URL
	client.CratesURL = cratesSrv.URL
	client.PyPIURL = pypiSrv.URL
	client.GoProxyURL = goSrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "@scope/hook-pkg", Version: "1.2.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "brand-new-multi", Version: "0.0.3", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "huge-npm-pkg", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "fail-inspect-npm", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "partial-crate", Version: "1.0.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "bad-date-crate", Version: "1.0.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "yanked-wheel-pkg", Version: "1.0.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "empty-urls-pkg", Version: "1.0.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "pypi-latest-pkg", Version: "1.0.0", File: "uv.lock"},
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "pypi-matched-pkg",
			Version:      "1.0.0",
			ArtifactURLs: []string{"https://files.pythonhosted.org/packages/aa/bb/cc/pypi_matched_pkg-1.0.0-cp311.whl"},
			File:         "uv.lock",
		},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/Org/untagged", Version: "v0.0.0-20261129060000-abcdef123456", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/Org/spamtags", Version: "v0.3.0", File: "go.mod"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})

	if ua, _ := sawUA.Load().(string); ua != "vetlo (+https://github.com/alboumKW/vetlo)" {
		t.Errorf("unexpected User-Agent: %q", ua)
	}
	if !sawScopedSingle.Load() {
		t.Errorf("expected single-version npm request to keep %%2F for @scope/hook-pkg")
	}
	if sawCorgiHeader.Load() {
		t.Errorf("expected npm inspection NOT to send corgi Accept header")
	}
	if sawGoInfoCall.Load() {
		t.Errorf("expected Go inspection NOT to trust Go proxy .info commit timestamps")
	}
	if !sawGoEarliestSumDB.Load() {
		t.Errorf("expected Go earliest tag publication age to be checked via sum.golang.org (v0.1.0-RC1)")
	}
	if escapeGoModulePath("v0.1.0-RC1") != "v0.1.0-!r!c1" {
		t.Errorf("unexpected escapeGoModulePath: %q", escapeGoModulePath("v0.1.0-RC1"))
	}
	if !isLiveCratesHost(defaultCratesURL) || isLiveCratesHost(cratesSrv.URL) {
		t.Errorf("isLiveCratesHost must distinguish crates.io from httptest.Server")
	}

	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}

	if _, exists := byPkg["huge-npm-pkg"]; exists {
		t.Errorf("expected >16 MiB old npm packument to pass cooldown via streaming parser, got %+v", byPkg["huge-npm-pkg"])
	}
	if _, exists := byPkg["pypi-matched-pkg"]; exists {
		t.Errorf("expected PyPI package matching old artifact filename to pass cooldown, got %+v", byPkg["pypi-matched-pkg"])
	}

	wantHigh := []string{
		"@scope/hook-pkg",
		"brand-new-multi",
		"fail-inspect-npm",
		"partial-crate",
		"bad-date-crate",
		"yanked-wheel-pkg",
		"empty-urls-pkg",
	}
	for _, name := range wantHigh {
		f, ok := byPkg[name]
		if !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh {
			t.Errorf("%s: expected HIGH VLT002, got %+v (present=%v)", name, f, ok)
		}
	}
	for _, name := range []string{"fail-inspect-npm", "partial-crate", "bad-date-crate"} {
		if f := byPkg[name]; f.CoverageCheck != "cooldown" || !strings.Contains(f.Title, "Incomplete registry inspection") {
			t.Errorf("%s: expected incomplete inspection, got %+v", name, f)
		}
	}
	if f, ok := byPkg["pypi-latest-pkg"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityMedium {
		t.Errorf("pypi-latest-pkg: expected fresh VLT002 from latest non-yanked upload, got %+v (present=%v)", f, ok)
	}
	if f, ok := byPkg["github.com/Org/untagged"]; !ok || f.Severity != finding.SeverityMedium || !strings.Contains(f.Detail, "no tagged versions on Go proxy (pseudo-version or untagged module)") {
		t.Errorf("untagged Go module: expected MEDIUM with untagged detail, got %+v (present=%v)", f, ok)
	}
	if f, ok := byPkg["github.com/Org/spamtags"]; !ok || f.Severity != finding.SeverityMedium {
		t.Errorf("Go module with all tags inside minAge: must stay MEDIUM (not LOW), got %+v (present=%v)", f, ok)
	}
}

func TestRedactionDedupPaginationCancellationAndCacheBounds(t *testing.T) {
	// 1. Redaction & isUnsafePublicLookup for '@' after index 0 and ':' in Name/Version,
	// plus unsupported ecosystem fail-closed OSV VLT015 with MinAge == 0.
	if isUnsafePublicLookup(lockfile.Package{Ecosystem: lockfile.EcosystemNPM, Name: "@scope/pkg", Version: "1.2.3"}) {
		t.Errorf("valid scoped npm package must not be treated as unsafe")
	}
	if redactVersionOrURL("@scope/pkg") != "@scope/pkg" {
		t.Errorf("valid scoped npm name must not be redacted, got %q", redactVersionOrURL("@scope/pkg"))
	}
	unsafeCases := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "foo@SECRET_NAME", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "@scope/pkg@SECRET_AT2", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "123:SECRET_COLON", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "ok-pkg", Version: "123:SECRET_VER_COLON", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "ok-pkg2", Version: "@SECRET_VER_AT", File: "package-lock.json"},
		{Ecosystem: lockfile.Ecosystem("unknown-eco"), Name: "weird-pkg", Version: "1.0.0", File: "weird.lock"},
	}
	var anyNet atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		anyNet.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer sink.Close()

	cUnsafe := NewClient(NewMemoryCache())
	cUnsafe.OSVURL = sink.URL
	cUnsafe.DepsDevURL = sink.URL
	gotUnsafe := cUnsafe.CheckPackages(context.Background(), unsafeCases, CheckOptions{MinAge: 0})
	if anyNet.Load() != 0 {
		t.Fatalf("unsafe and unsupported-ecosystem packages must never be queried on public APIs")
	}
	if len(gotUnsafe) != len(unsafeCases) {
		t.Fatalf("expected %d fail-closed vlt015:osv findings, got %+v", len(unsafeCases), gotUnsafe)
	}
	for _, f := range gotUnsafe {
		if f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh || f.Fingerprint != "vlt015:osv" {
			t.Errorf("expected HIGH VLT015 vlt015:osv, got %+v", f)
		}
		combined := f.Title + "\n" + f.Detail + "\n" + f.Package + "\n" + f.Version
		for _, leak := range []string{"SECRET_NAME", "SECRET_AT2", "SECRET_COLON", "SECRET_VER_COLON", "SECRET_VER_AT"} {
			if strings.Contains(combined, leak) {
				t.Errorf("secret %q leaked into finding %+v", leak, f)
			}
		}
	}

	// 2. CheckPackages deduplication preserves VerifyPublicIdentity=true across duplicates.
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	var osvChecked atomic.Bool
	osvDedup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvChecked.Store(true)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{{"vulns": []map[string]string{{"id": "GHSA-dedup-1"}}}},
		})
	}))
	defer osvDedup.Close()

	cDedup := NewClient(NewMemoryCache())
	cDedup.OSVURL = osvDedup.URL
	dedupFindings := cDedup.CheckPackages(context.Background(), []lockfile.Package{
		{
			Ecosystem:            lockfile.EcosystemNPM,
			Name:                 "alias-pkg",
			Version:              "1.0.0",
			SourceURL:            "https://evil.example/a.tgz",
			NonStandardSource:    true,
			VerifyPublicIdentity: false,
			File:                 "package-lock.json",
		},
		{
			Ecosystem:            lockfile.EcosystemNPM,
			Name:                 "alias-pkg",
			Version:              "1.0.0",
			SourceURL:            "https://registry.npmjs.org/alias-pkg/-/alias-pkg-1.0.0.tgz",
			NonStandardSource:    true,
			VerifyPublicIdentity: true,
			File:                 "package-lock.json",
		},
	}, CheckOptions{MinAge: 0})
	if !osvChecked.Load() {
		t.Fatalf("expected VerifyPublicIdentity=true from second duplicate to trigger OSV lookup")
	}
	sawVLT003 := false
	for _, f := range dedupFindings {
		if f.RuleID == "VLT003" {
			sawVLT003 = true
		}
	}
	if !sawVLT003 {
		t.Fatalf("expected VLT003 after preserving VerifyPublicIdentity=true, got %+v", dedupFindings)
	}

	// 3. depsDevLookupKey PyPI normalization + queryDepsDevBatch seenTokens & maxDepsDevPages cap.
	if depsDevLookupKey("PYPI", "My_Pkg.Name", "1.0.0") != depsDevLookupKey("PYPI", "my-pkg-name", "1.0.0") {
		t.Errorf("depsDevLookupKey must apply PEP 503 PyPI normalization")
	}
	var repeatCalls atomic.Int32
	repeatTokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repeatCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses":     []any{},
			"nextPageToken": "loop-forever",
		})
	}))
	defer repeatTokenSrv.Close()

	cPage := NewClient(NewMemoryCache())
	cPage.DepsDevURL = repeatTokenSrv.URL
	cPage.queryDepsDevBatch(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemPyPI, Name: "My_Pkg", Version: "1.0.0"},
	}, map[string]time.Time{})
	if repeatCalls.Load() != 2 {
		t.Fatalf("expected repeated nextPageToken to stop after 2 calls, got %d", repeatCalls.Load())
	}

	var capCalls atomic.Int32
	infinitePagesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := capCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses":     []any{},
			"nextPageToken": fmt.Sprintf("page-%d", n),
		})
	}))
	defer infinitePagesSrv.Close()

	cPage.DepsDevURL = infinitePagesSrv.URL
	cPage.queryDepsDevBatch(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemPyPI, Name: "My_Pkg", Version: "1.0.0"},
	}, map[string]time.Time{})
	if capCalls.Load() != maxDepsDevPages {
		t.Fatalf("expected pagination cap at %d pages, got %d", maxDepsDevPages, capCalls.Load())
	}

	// Verify PyPI name normalization matches deps.dev response when casing/separators differ.
	pypiNormDeps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses": []map[string]any{{
				"request": map[string]any{
					"versionKey": map[string]string{"system": "PYPI", "name": "my-pkg-name", "version": "1.0.0"},
				},
				"version": map[string]string{"publishedAt": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)},
			}},
		})
	}))
	defer pypiNormDeps.Close()
	cNorm := NewClient(NewMemoryCache())
	cNorm.DepsDevURL = pypiNormDeps.URL
	outNorm := map[string]time.Time{}
	cNorm.queryDepsDevBatch(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemPyPI, Name: "My_Pkg.Name", Version: "1.0.0"},
	}, outNorm)
	if len(outNorm) != 1 {
		t.Fatalf("expected PyPI deps.dev response to match normalized package key, got %+v", outNorm)
	}

	// 4. Context cancellation stops queryOSV batch loop and worker pools cleanly without hanging.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	var osvCancelCalls atomic.Int32
	osvCancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		osvCancelCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer osvCancelSrv.Close()

	cCancel := NewClient(NewMemoryCache())
	cCancel.OSVURL = osvCancelSrv.URL
	cCancel.OSVSingleURL = osvCancelSrv.URL
	_, err := cCancel.queryOSV(cancelCtx, []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "chalk", Version: "5.3.0"},
	})
	if err == nil || osvCancelCalls.Load() != 0 {
		t.Fatalf("expected cancelled queryOSV to fail closed immediately without HTTP calls, err=%v calls=%d", err, osvCancelCalls.Load())
	}
	_, failedCount := cCancel.fetchOSVSeverities(cancelCtx, []string{"GHSA-1", "GHSA-2"})
	if failedCount != 2 {
		t.Fatalf("expected cancelled fetchOSVSeverities to report 2 failed lookups, got %d", failedCount)
	}

	// 5. PublishCache bounds file read size (16 MiB), caps entries, and merges concurrent saves.
	cacheDir := t.TempDir()
	cachePath := filepath.Join(cacheDir, "publish-cache.json")

	cA := OpenCache(cachePath)
	cA.maxEntries = 3
	cB := OpenCache(cachePath)
	cB.maxEntries = 3

	t1 := now.Add(-4 * time.Hour)
	t2 := now.Add(-3 * time.Hour)
	t3 := now.Add(-2 * time.Hour)
	t4 := now.Add(-1 * time.Hour)

	cA.Set(npmCachePrefix+"a@1.0.0", t1)
	cA.Set(npmCachePrefix+"b@1.0.0", t2)
	if err := cA.Save(); err != nil {
		t.Fatalf("cA.Save: %v", err)
	}
	// cB opened before cA saved; saving cB must merge cA's entries AND enforce entry cap (3 newest).
	cB.Set(npmCachePrefix+"c@1.0.0", t3)
	cB.Set(npmCachePrefix+"d@1.0.0", t4)
	if err := cB.Save(); err != nil {
		t.Fatalf("cB.Save: %v", err)
	}

	reopened := OpenCache(cachePath)
	if _, ok := reopened.Get(npmCachePrefix + "b@1.0.0"); !ok {
		t.Errorf("expected merged entry npm:v2:b@1.0.0 from process A to survive process B save")
	}
	if _, ok := reopened.Get(npmCachePrefix + "c@1.0.0"); !ok {
		t.Errorf("expected entry npm:v2:c@1.0.0 from process B")
	}
	if _, ok := reopened.Get(npmCachePrefix + "d@1.0.0"); !ok {
		t.Errorf("expected entry npm:v2:d@1.0.0 from process B")
	}
	if _, ok := reopened.Get(npmCachePrefix + "a@1.0.0"); ok {
		t.Errorf("expected oldest entry npm:v2:a@1.0.0 to be evicted by entry cap")
	}

	// Oversized cache file (>16 MiB) must be ignored cleanly by OpenCache.
	bigPath := filepath.Join(cacheDir, "huge-cache.json")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"npm:v2:ok@1.0.0":"2026-11-29T00:00:00Z","pad":"`)
	pad := strings.Repeat("z", 64*1024)
	for i := 0; i < (maxCacheFileBytes/(64*1024))+2; i++ {
		_, _ = f.WriteString(pad)
	}
	_, _ = f.WriteString(`"}`)
	_ = f.Close()

	oversized := OpenCache(bigPath)
	if _, ok := oversized.Get(npmCachePrefix + "ok@1.0.0"); ok {
		t.Errorf("expected oversized >16 MiB cache file to be rejected cleanly")
	}
	if maxCacheEntries != 50000 || maxCacheFileBytes != 16*1024*1024 {
		t.Errorf("unexpected cache limits: entries=%d bytes=%d", maxCacheEntries, maxCacheFileBytes)
	}
}

func TestPyPILockedArtifactCooldownYankedAndMissing(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old90d := now.Add(-90 * 24 * time.Hour)
	old30d := now.Add(-30 * 24 * time.Hour)
	fresh2h := now.Add(-2 * time.Hour)

	var depsCalls, pypiFreshCalls atomic.Int32
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			// deps.dev always claims 90-day-old version age; locked PyPI artifacts must NOT trust it.
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": old90d.Format(time.RFC3339)},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cached-wheel-pkg/1.0.0/json":
			pypiFreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"filename": "cached_wheel_pkg-1.0.0-cp311.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/cached_wheel_pkg-1.0.0-cp311.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": old90d.Format(time.RFC3339), "yanked": false},
					{"filename": "cached_wheel_pkg-1.0.0-cp312.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/cached_wheel_pkg-1.0.0-cp312.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": fresh2h.Format(time.RFC3339), "yanked": false},
				},
			})
		case "/yanked-locked-fresh/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"filename": "yanked_locked_fresh-1.0.0-cp311.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/yanked_locked_fresh-1.0.0-cp311.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": old30d.Format(time.RFC3339), "yanked": false},
					{"filename": "yanked_locked_fresh-1.0.0-cp312.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/yanked_locked_fresh-1.0.0-cp312.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": fresh2h.Format(time.RFC3339), "yanked": true},
				},
			})
		case "/yanked-locked-old/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"filename": "yanked_locked_old-1.0.0-cp311.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/yanked_locked_old-1.0.0-cp311.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": old30d.Format(time.RFC3339), "yanked": false},
					{"filename": "yanked_locked_old-1.0.0-cp312.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/yanked_locked_old-1.0.0-cp312.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": old30d.Format(time.RFC3339), "yanked": true},
				},
			})
		case "/missing-locked-pkg/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{"filename": "missing_locked_pkg-1.0.0-cp311.whl", "url": "https://files.pythonhosted.org/packages/a/b/c/missing_locked_pkg-1.0.0-cp311.whl", "packagetype": "bdist_wheel", "upload_time_iso_8601": old30d.Format(time.RFC3339), "yanked": false},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer pypiSrv.Close()

	cache := NewMemoryCache()
	// Pre-populate bare version-only cache key with 90-day-old timestamp.
	cache.Set("pypi:cached-wheel-pkg@1.0.0", old90d)

	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.PyPIURL = pypiSrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{
			Ecosystem: lockfile.EcosystemPyPI,
			Name:      "cached-wheel-pkg",
			Version:   "1.0.0",
			ArtifactURLs: []string{
				"https://files.pythonhosted.org/packages/a/b/c/cached_wheel_pkg-1.0.0-cp311.whl",
				"https://files.pythonhosted.org/packages/a/b/c/cached_wheel_pkg-1.0.0-cp312.whl",
			},
			File: "uv.lock",
		},
		{
			Ecosystem: lockfile.EcosystemPyPI,
			Name:      "yanked-locked-fresh",
			Version:   "1.0.0",
			ArtifactURLs: []string{
				"https://files.pythonhosted.org/packages/a/b/c/yanked_locked_fresh-1.0.0-cp312.whl",
			},
			File: "uv.lock",
		},
		{
			Ecosystem: lockfile.EcosystemPyPI,
			Name:      "yanked-locked-old",
			Version:   "1.0.0",
			ArtifactURLs: []string{
				"https://files.pythonhosted.org/packages/a/b/c/yanked_locked_old-1.0.0-cp312.whl",
			},
			File: "uv.lock",
		},
		{
			Ecosystem: lockfile.EcosystemPyPI,
			Name:      "missing-locked-pkg",
			Version:   "1.0.0",
			ArtifactURLs: []string{
				"https://files.pythonhosted.org/packages/a/b/c/missing_locked_pkg-1.0.0-cp311.whl",
				"https://files.pythonhosted.org/packages/a/b/c/missing_locked_pkg-1.0.0-cp312.whl",
			},
			File: "uv.lock",
		},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})

	if depsCalls.Load() != 0 {
		t.Fatalf("expected locked PyPI packages to bypass deps.dev version-level lookup, got %d deps.dev calls", depsCalls.Load())
	}

	byPkg := map[string][]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = append(byPkg[f.Package], f)
	}

	// (a) 90-day cached version + wheel uploaded today -> triggers cooldown VLT002.
	if fs := byPkg["cached-wheel-pkg"]; len(fs) != 1 || fs[0].RuleID != "VLT002" {
		t.Fatalf("cached-wheel-pkg: expected 1 VLT002 cooldown finding from today's wheel, got %+v", fs)
	}
	// Bare version cache entry must remain untouched, and locked PyPI artifacts must NOT skip revalidation via cache.
	if bare, ok := cache.Get("pypi:cached-wheel-pkg@1.0.0"); !ok || !bare.Equal(old90d) {
		t.Errorf("bare version cache entry should remain intact, got %v (ok=%v)", bare, ok)
	}

	// (b) Locked yanked wheel alongside 30-day unrelated wheel -> HIGH VLT002 (never inherits 30-day age).
	for _, name := range []string{"yanked-locked-fresh", "yanked-locked-old"} {
		fs := byPkg[name]
		if len(fs) != 1 || fs[0].RuleID != "VLT002" || fs[0].Severity != finding.SeverityHigh || !strings.Contains(fs[0].Detail, "yanked") {
			t.Fatalf("%s: expected 1 HIGH VLT002 flagging yanked locked wheel, got %+v", name, fs)
		}
	}

	// (c) Missing locked artifact -> unverified HIGH VLT015 naming the missing wheel.
	if fs := byPkg["missing-locked-pkg"]; len(fs) != 1 || fs[0].RuleID != "VLT015" || fs[0].Severity != finding.SeverityHigh || !strings.Contains(fs[0].Detail, "missing_locked_pkg-1.0.0-cp312.whl") {
		t.Fatalf("missing-locked-pkg: expected 1 HIGH VLT015 naming missing wheel, got %+v", fs)
	}

	// Repeat check on cached-wheel-pkg MUST revalidate against PyPI (never skipping via c.Cache).
	beforeCalls := pypiFreshCalls.Load()
	_ = client.CheckPackages(context.Background(), pkgs[:1], CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if pypiFreshCalls.Load()-beforeCalls < 2 {
		t.Errorf("expected second run to revalidate locked PyPI artifacts directly against PyPI (fetch + inspect), got %d extra calls", pypiFreshCalls.Load()-beforeCalls)
	}
}

func TestSameVersionIntegrityRemovalIsCriticalVLT004(t *testing.T) {
	client := NewClient(NewMemoryCache())
	pkgs := []lockfile.Package{
		{
			Ecosystem:              lockfile.EcosystemPyPI,
			Name:                   "requests",
			Version:                "2.32.3",
			MatchedBaseSameVersion: true,
			PrevIntegrity:          "sha256:abc",
			Integrity:              "",
			File:                   "uv.lock",
		},
		{
			Ecosystem:              lockfile.EcosystemPyPI,
			Name:                   "unchanged-ok",
			Version:                "1.0.0",
			MatchedBaseSameVersion: true,
			PrevIntegrity:          "sha256:same",
			Integrity:              "sha256:same",
			File:                   "uv.lock",
		},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{Offline: true})
	if len(got) != 1 {
		t.Fatalf("expected 1 CRITICAL VLT004 finding for removed integrity hash, got %+v", got)
	}
	f := got[0]
	if f.RuleID != "VLT004" || f.Severity != finding.SeverityCritical {
		t.Fatalf("expected CRITICAL VLT004, got %+v", f)
	}
	if f.Title != "Package integrity hash removed for requests@2.32.3 (version unchanged)" {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if f.Detail != "integrity digest was removed while version stayed 2.32.3" {
		t.Errorf("unexpected detail: %q", f.Detail)
	}
}

func TestOSVSeverityIsolatedPerAffectedPackage(t *testing.T) {
	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"vulns": []map[string]string{{"id": "GHSA-shared-multi-0001"}}},
				{"vulns": []map[string]string{{"id": "GHSA-shared-multi-0001"}}},
				{"vulns": []map[string]string{{"id": "GHSA-ver-split-0002"}}},
				{"vulns": []map[string]string{{"id": "GHSA-ver-split-0002"}}},
			},
		})
	}))
	defer osvBatch.Close()

	osvSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/GHSA-shared-multi-0001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{
					{
						"package":           map[string]string{"ecosystem": "npm", "name": "pkg-low"},
						"database_specific": map[string]string{"severity": "LOW"},
					},
					{
						"package":           map[string]string{"ecosystem": "npm", "name": "pkg-crit"},
						"database_specific": map[string]string{"severity": "CRITICAL"},
					},
				},
			})
		case "/GHSA-ver-split-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{
					{
						"package":            map[string]string{"ecosystem": "PyPI", "name": "My_Pkg"},
						"versions":           []string{"1.0.0"},
						"ecosystem_specific": map[string]string{"severity": "LOW"},
					},
					{
						"package":            map[string]string{"ecosystem": "PyPI", "name": "my-pkg"},
						"versions":           []string{"2.0.0"},
						"ecosystem_specific": map[string]string{"severity": "CRITICAL"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSingle.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvBatch.URL
	client.OSVSingleURL = osvSingle.URL

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-low", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "pkg-crit", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "my-pkg", Version: "1.0.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "my-pkg", Version: "2.0.0", File: "uv.lock"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	byKey := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID != "VLT003" {
			t.Fatalf("unexpected non-VLT003 finding: %+v", f)
		}
		byKey[f.Package+"@"+f.Version] = f
	}

	if f := byKey["pkg-low@1.0.0"]; f.Severity != finding.SeverityLow || !strings.Contains(f.Detail, "LOW") {
		t.Errorf("pkg-low must get SeverityLow without leaking CRITICAL from pkg-crit, got %+v", f)
	}
	if f := byKey["pkg-crit@1.0.0"]; f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "CRITICAL") {
		t.Errorf("pkg-crit must get SeverityHigh (CRITICAL), got %+v", f)
	}
	if f := byKey["my-pkg@1.0.0"]; f.Severity != finding.SeverityLow || !strings.Contains(f.Detail, "LOW") {
		t.Errorf("my-pkg@1.0.0 must match normalized PyPI name and version 1.0.0 -> LOW, got %+v", f)
	}
	if f := byKey["my-pkg@2.0.0"]; f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "CRITICAL") {
		t.Errorf("my-pkg@2.0.0 must match version 2.0.0 -> HIGH/CRITICAL, got %+v", f)
	}
}

func TestIncompleteRegistryMetadataFailsClosed(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	freshPub := now.Add(-4 * time.Hour).Format(time.RFC3339)
	oldPub := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			if item.VersionKey.Name == "npm-trunc-time" || item.VersionKey.Name == "npm-trailing-garbage" {
				// Unindexed on deps.dev so fetchNPMPackumentTimeMap runs directly.
				continue
			}
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": freshPub},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	cratesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/empty-ver-crate/1.0.0":
			// Empty JSON object lacks version.yanked -> must NOT count as inspected!
			_, _ = w.Write([]byte(`{}`))
		case "/empty-ver-crate":
			_ = json.NewEncoder(w).Encode(map[string]any{"crate": map[string]any{"created_at": oldPub}})
		case "/missing-yanked-crate/1.0.0":
			_, _ = w.Write([]byte(`{"version":{}}`))
		case "/missing-yanked-crate":
			_ = json.NewEncoder(w).Encode(map[string]any{"crate": map[string]any{"created_at": oldPub}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cratesSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm-mismatched-ver/2.0.0":
			// Wrong version returned by single-version endpoint -> must NOT satisfy verOK!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "npm-mismatched-ver",
				"version": "1.0.0",
			})
		case "/npm-mismatched-ver":
			// Established packument (2 versions) lacking 2.0.0, so fallback cannot verify 2.0.0 either.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "npm-mismatched-ver",
				"time":     map[string]string{"created": oldPub, "1.0.0": oldPub, "1.1.0": oldPub},
				"versions": map[string]any{"1.0.0": map[string]any{}, "1.1.0": map[string]any{}},
			})
		case "/npm-mismatched-name/2.0.0":
			// Wrong package name returned by single-version endpoint -> must NOT satisfy verOK!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "some-other-pkg",
				"version": "2.0.0",
			})
		case "/npm-mismatched-name":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "npm-mismatched-name",
				"time":     map[string]string{"created": oldPub, "1.0.0": oldPub, "1.1.0": oldPub},
				"versions": map[string]any{"1.0.0": map[string]any{}, "1.1.0": map[string]any{}},
			})
		case "/npm-trunc-inspect/1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "npm-trunc-inspect",
				"version": "1.0.0",
			})
		case "/npm-trunc-inspect":
			// Truncated stream immediately after "time" (no closing '}') -> must fail closed!
			_, _ = w.Write([]byte(`{"time":{"created":"` + oldPub + `","1.0.0":"` + freshPub + `"},"versions":{"1.0.0":{`))
		case "/npm-trunc-time":
			// Truncated stream immediately after "time" -> fetchNPMPackumentTimeMap must reject!
			_, _ = w.Write([]byte(`{"time":{"created":"` + oldPub + `","1.0.0":"` + oldPub + `"},"versions":`))
		case "/npm-trailing-garbage":
			// Malformed trailing token after closing '}' -> fetchNPMPackumentTimeMap must reject!
			_, _ = w.Write([]byte(`{"time":{"created":"` + oldPub + `","1.0.0":"` + oldPub + `"}} trailing`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer npmSrv.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsSrv.URL
	client.CratesURL = cratesSrv.URL
	client.NPMURL = npmSrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemCargo, Name: "empty-ver-crate", Version: "1.0.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemCargo, Name: "missing-yanked-crate", Version: "1.0.0", File: "Cargo.lock"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "npm-mismatched-ver", Version: "2.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "npm-mismatched-name", Version: "2.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "npm-trunc-inspect", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "npm-trunc-time", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "npm-trailing-garbage", Version: "1.0.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}

	for _, name := range []string{"empty-ver-crate", "missing-yanked-crate", "npm-mismatched-ver", "npm-mismatched-name", "npm-trunc-inspect"} {
		f, ok := byPkg[name]
		if !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "fail-closed") {
			t.Errorf("%s: expected fail-closed HIGH VLT002, got %+v (ok=%v)", name, f, ok)
		}
	}
	for _, name := range []string{"npm-trunc-time", "npm-trailing-garbage"} {
		if f, ok := byPkg[name]; !ok || f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
			t.Errorf("%s: expected HIGH VLT015 on truncated/malformed packument, got %+v (ok=%v)", name, f, ok)
		}
	}
}

func TestGoCommitTimeNeverBypassesCooldownOrDowngradesToLow(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old2y := now.Add(-2 * 365 * 24 * time.Hour).Format(time.RFC3339)
	old60d := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	var depsCalls atomic.Int32
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			// Even if deps.dev returns a 60-day-old commit timestamp, Go modules must ignore deps.dev.
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": old60d},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	var infoCalls atomic.Int32
	goSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".info") {
			infoCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"Time": old2y})
			return
		}
		switch r.URL.Path {
		case "/github.com/org/unverified-earliest/@v/list", "/github.com/org/verified-earliest/@v/list":
			_, _ = w.Write([]byte("v0.1.0\nv0.2.0\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer goSrv.Close()

	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/org/unverified-earliest","Version":"v0.2.0","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/org/verified-earliest","Version":"v0.2.0","Timestamp":%q}`+"\n", now.Add(-6*time.Hour).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/cutoff@v1.0.0":                 {id: 1000, body: "example.com/cutoff v1.0.0 h1:cut=\n"},
		"/github.com/org/unverified-earliest@v0.2.0": {id: 1501, body: "github.com/org/unverified-earliest v0.2.0 h1:new=\n"},
		"/github.com/org/verified-earliest@v0.2.0":   {id: 1500, body: "github.com/org/verified-earliest v0.2.0 h1:new=\n"},
		"/github.com/org/verified-earliest@v0.1.0":   {id: 400, body: "github.com/org/verified-earliest v0.1.0 h1:old=\n"},
	}, nil)

	cache := NewMemoryCache()
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-7*24*time.Hour), 1000)
	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.GoProxyURL = goSrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/unindexed-mod", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/unverified-earliest", Version: "v0.2.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/verified-earliest", Version: "v0.2.0", File: "go.mod"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if infoCalls.Load() != 0 {
		t.Fatalf("expected zero Go proxy .info requests, got %d", infoCalls.Load())
	}
	if depsCalls.Load() != 0 {
		t.Fatalf("expected zero deps.dev requests for Go modules, got %d", depsCalls.Load())
	}

	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}

	if f, ok := byPkg["github.com/org/unindexed-mod"]; !ok || f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
		t.Errorf("unindexed Go module must fail closed with VLT015 rather than trusting .info.Time or deps.dev, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["github.com/org/unverified-earliest"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityMedium || !strings.Contains(f.Detail, "Go proxy only exposes commit timestamps; earliest tag publication age unverified") {
		t.Errorf("unverified earliest Go tag must stay MEDIUM with commit-timestamp note, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["github.com/org/verified-earliest"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityLow {
		t.Errorf("Go module with earliest tag confirmed old by sum.golang.org must downgrade to LOW, got %+v (ok=%v)", f, ok)
	}
}

func TestPublishCachePersistsWhenOSVTimesOut(t *testing.T) {
	pkg := lockfile.Package{Ecosystem: lockfile.EcosystemNPM, Name: "demo", Version: "1.0.0", File: "package-lock.json"}
	published := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "cache.json")
	c := NewClient(OpenCache(path))
	c.Now = func() time.Time { return published.Add(30 * 24 * time.Hour) }
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/osv" {
			<-ctx.Done()
			return
		}
		var req depsDevBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Requests) != 1 {
			t.Errorf("unexpected publish-time request: %+v, %v", req, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{map[string]any{
			"request": req.Requests[0], "version": map[string]string{"publishedAt": published.Format(time.RFC3339)},
		}}})
	}))
	defer srv.Close()
	defer cancel()
	c.DepsDevURL, c.NPMURL, c.OSVURL = srv.URL, srv.URL, srv.URL+"/osv"
	got := c.CheckPackages(ctx, []lockfile.Package{pkg}, CheckOptions{MinAge: 7 * 24 * time.Hour})
	if len(got) != 1 || got[0].Fingerprint != "vlt015:osv" {
		t.Fatalf("expected only incomplete OSV coverage, got %+v", got)
	}
	if saved, ok := OpenCache(path).Get(publishCacheKey(pkg)); !ok || !saved.Equal(published) {
		t.Fatalf("reopened cache has publish time %v, want %v", saved, published)
	}
}

func TestPublishCacheConcurrentSavesAndStaleLock(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "publish-cache.json")
	baseTime := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	const (
		numInstances   = 4
		entriesPerInst = 12
	)

	caches := make([]*PublishCache, numInstances)
	for i := range caches {
		caches[i] = OpenCache(cachePath)
	}

	start := make(chan struct{})
	errCh := make(chan error, numInstances*entriesPerInst)
	var wg sync.WaitGroup
	for i := 0; i < numInstances; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for j := 0; j < entriesPerInst; j++ {
				key := fmt.Sprintf("%sworker-%d-pkg-%d@1.0.0", npmCachePrefix, idx, j)
				caches[idx].Set(key, baseTime.Add(time.Duration(idx*100+j)*time.Second))
				goKey := fmt.Sprintf("%sgithub.com/org/worker-%d-mod-%d@v1.0.0", goSumCachePrefix, idx, j)
				caches[idx].SetGoSumRecord(goKey, int64(idx*100+j+1))
				if err := caches[idx].Save(); err != nil {
					errCh <- fmt.Errorf("instance %d save %d: %w", idx, j, err)
					return
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Save failed: %v", err)
	}

	lockPath := cachePath + ".lock"
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected stable OS lockfile %s to remain in place (never unlinked), stat err=%v", lockPath, err)
	}

	reopened := OpenCache(cachePath)
	for i := 0; i < numInstances; i++ {
		for j := 0; j < entriesPerInst; j++ {
			key := fmt.Sprintf("%sworker-%d-pkg-%d@1.0.0", npmCachePrefix, i, j)
			if _, ok := reopened.Get(key); !ok {
				t.Errorf("lost timestamp entry %q across concurrent PublishCache.Save calls", key)
			}
			goKey := fmt.Sprintf("%sgithub.com/org/worker-%d-mod-%d@v1.0.0", goSumCachePrefix, i, j)
			wantRec := int64(i*100 + j + 1)
			if rec, ok := reopened.GetGoSumRecord(goKey); !ok || rec != wantRec {
				t.Errorf("lost or mismatched Go sumdb entry %q: got (%d, %v), want (%d, true)", goKey, rec, ok, wantRec)
			}
		}
	}

	// Verify a held OS lock genuinely blocks a second saver until released, even if the
	// stable lockfile's mtime is old (no 30s stale-timeout lock stealing/unlinking).
	unlock, err := acquireCacheLock(lockPath)
	if err != nil {
		t.Fatalf("acquireCacheLock: %v", err)
	}
	oldMod := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(lockPath, oldMod, oldMod)

	reopened.Set(npmCachePrefix+"after-held-lock@1.0.0", baseTime)
	saveDone := make(chan error, 1)
	go func() {
		saveDone <- reopened.Save()
	}()

	select {
	case err := <-saveDone:
		unlock()
		t.Fatalf("second Save completed while OS lock was still held (err=%v)", err)
	case <-time.After(120 * time.Millisecond):
		// Expected: blocked by kernel lock.
	}

	unlock()

	select {
	case err := <-saveDone:
		if err != nil {
			t.Fatalf("second Save failed after OS lock release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("second Save did not unblock after OS lock release")
	}

	finalCache := OpenCache(cachePath)
	if _, ok := finalCache.Get(npmCachePrefix + "after-held-lock@1.0.0"); !ok {
		t.Fatalf("expected entry saved after OS lock release to persist")
	}
}

func TestPyPILockedArtifactRevalidationURLDigestAndSdistRisk(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old30d := now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	fresh2h := now.Add(-2 * time.Hour).Format(time.RFC3339)

	const (
		validSHA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		otherSHA  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		yankURL   = "https://files.pythonhosted.org/packages/11/22/33/later_yanked-1.0.0-py3-none-any.whl"
		removeURL = "https://files.pythonhosted.org/packages/11/22/33/later_removed-1.0.0-py3-none-any.whl"
		realURL   = "https://files.pythonhosted.org/packages/aa/bb/cc/url_check-1.0.0-py3-none-any.whl"
		staleURL  = "https://files.pythonhosted.org/packages/99/88/77/url_check-1.0.0-py3-none-any.whl"
		sdistURL  = "https://files.pythonhosted.org/packages/aa/bb/cc/sdist_lock-1.0.0.tar.gz"
		unSelWhl  = "https://files.pythonhosted.org/packages/aa/bb/cc/sdist_lock-1.0.0-py3-none-any.whl"
		selWhlURL = "https://files.pythonhosted.org/packages/aa/bb/cc/wheel_lock-1.0.0-py3-none-any.whl"
		selSdist  = "https://files.pythonhosted.org/packages/aa/bb/cc/wheel_lock-1.0.0.tar.gz"
	)

	var phase atomic.Int32
	phase.Store(1)

	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		curPhase := phase.Load()
		switch r.URL.Path {
		case "/later-yanked/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{{
					"filename":             "later_yanked-1.0.0-py3-none-any.whl",
					"url":                  yankURL,
					"packagetype":          "bdist_wheel",
					"upload_time_iso_8601": old30d,
					"yanked":               curPhase >= 2,
				}},
			})
		case "/later-removed/1.0.0/json":
			urls := []map[string]any{}
			if curPhase < 2 {
				urls = append(urls, map[string]any{
					"filename":             "later_removed-1.0.0-py3-none-any.whl",
					"url":                  removeURL,
					"packagetype":          "bdist_wheel",
					"upload_time_iso_8601": old30d,
					"yanked":               false,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": urls,
			})
		case "/url-check/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{{
					"filename":             "url_check-1.0.0-py3-none-any.whl",
					"url":                  realURL,
					"packagetype":          "bdist_wheel",
					"upload_time_iso_8601": old30d,
					"yanked":               false,
					"digests":              map[string]string{"sha256": validSHA},
				}},
			})
		case "/sdist-lock/1.0.0/json":
			// Release offers both a wheel and an sdist, but the lockfile selected ONLY the sdist.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{
						"filename":             "sdist_lock-1.0.0-py3-none-any.whl",
						"url":                  unSelWhl,
						"packagetype":          "bdist_wheel",
						"upload_time_iso_8601": fresh2h,
						"yanked":               false,
					},
					{
						"filename":             "sdist_lock-1.0.0.tar.gz",
						"url":                  sdistURL,
						"packagetype":          "sdist",
						"upload_time_iso_8601": fresh2h,
						"yanked":               false,
					},
				},
			})
		case "/wheel-lock/1.0.0/json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"yanked": false},
				"urls": []map[string]any{
					{
						"filename":             "wheel_lock-1.0.0-py3-none-any.whl",
						"url":                  selWhlURL,
						"packagetype":          "bdist_wheel",
						"upload_time_iso_8601": fresh2h,
						"yanked":               false,
					},
					{
						"filename":             "wheel_lock-1.0.0.tar.gz",
						"url":                  selSdist,
						"packagetype":          "sdist",
						"upload_time_iso_8601": fresh2h,
						"yanked":               false,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer pypiSrv.Close()

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer depsSrv.Close()

	cache := NewMemoryCache()
	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.PyPIURL = pypiSrv.URL
	client.Now = func() time.Time { return now }

	// (a) Scan 1: 30-day-old locked wheels pass cleanly.
	revalPkgs := []lockfile.Package{
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "later-yanked",
			Version:      "1.0.0",
			ArtifactURLs: []string{yankURL},
			File:         "uv.lock",
		},
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "later-removed",
			Version:      "1.0.0",
			ArtifactURLs: []string{removeURL},
			File:         "uv.lock",
		},
	}
	got1 := client.CheckPackages(context.Background(), revalPkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if len(got1) != 0 {
		t.Fatalf("scan 1 expected 0 findings for clean 30d locked wheels, got %+v", got1)
	}

	// Scan 2 with SAME cache after yank and removal on PyPI: must catch both immediately.
	phase.Store(2)
	got2 := client.CheckPackages(context.Background(), revalPkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	byPkg2 := map[string]finding.Finding{}
	for _, f := range got2 {
		byPkg2[f.Package] = f
	}
	if f, ok := byPkg2["later-yanked"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "yanked") {
		t.Errorf("scan 2 must immediately catch newly yanked locked wheel with HIGH VLT002, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg2["later-removed"]; !ok || f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
		t.Errorf("scan 2 must immediately catch removed locked wheel with HIGH VLT015, got %+v (ok=%v)", f, ok)
	}

	// (b) Strict full normalized URL or verified sha256 match (never filename-only).
	// Stale URL with identical filename at a different URL path (no matching sha256) -> VLT015.
	gotStaleURL := client.CheckPackages(context.Background(), []lockfile.Package{{
		Ecosystem:    lockfile.EcosystemPyPI,
		Name:         "url-check",
		Version:      "1.0.0",
		ArtifactURLs: []string{staleURL},
		File:         "uv.lock",
	}}, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	if len(gotStaleURL) != 1 || gotStaleURL[0].RuleID != "VLT015" || gotStaleURL[0].Severity != finding.SeverityHigh {
		t.Fatalf("stale locked URL sharing only filename must fail verification with HIGH VLT015, got %+v", gotStaleURL)
	}

	// Different URL path WITH verified url=sha256:... matching PyPI digests.sha256 -> passes!
	gotDigestMatch := client.CheckPackages(context.Background(), []lockfile.Package{{
		Ecosystem:    lockfile.EcosystemPyPI,
		Name:         "url-check",
		Version:      "1.0.0",
		ArtifactURLs: []string{staleURL},
		Integrity:    staleURL + "=sha256:" + validSHA,
		File:         "uv.lock",
	}}, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	if len(gotDigestMatch) != 0 {
		t.Fatalf("verified url=sha256 match against PyPI digests.sha256 should pass cooldown, got %+v", gotDigestMatch)
	}

	// Exact URL match WITH conflicting sha256 digest -> fails verification (VLT015).
	gotDigestConflict := client.CheckPackages(context.Background(), []lockfile.Package{{
		Ecosystem:    lockfile.EcosystemPyPI,
		Name:         "url-check",
		Version:      "1.0.0",
		ArtifactURLs: []string{realURL},
		Integrity:    realURL + "=sha256:" + otherSHA,
		File:         "uv.lock",
	}}, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	if len(gotDigestConflict) != 1 || gotDigestConflict[0].RuleID != "VLT015" || gotDigestConflict[0].Severity != finding.SeverityHigh {
		t.Fatalf("same URL with conflicting sha256 digest must fail verification with HIGH VLT015, got %+v", gotDigestConflict)
	}

	// (c) Fresh lock selecting ONLY an sdist while PyPI also offers an unselected wheel -> HIGH VLT002;
	// paired with true-negative where lock selects the wheel -> MEDIUM VLT002.
	gotSdistAndWheel := client.CheckPackages(context.Background(), []lockfile.Package{
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "sdist-lock",
			Version:      "1.0.0",
			ArtifactURLs: []string{sdistURL},
			File:         "uv.lock",
		},
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "wheel-lock",
			Version:      "1.0.0",
			ArtifactURLs: []string{selWhlURL},
			File:         "uv.lock",
		},
	}, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	byPkg3 := map[string]finding.Finding{}
	for _, f := range gotSdistAndWheel {
		byPkg3[f.Package] = f
	}
	if f, ok := byPkg3["sdist-lock"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "sdist") {
		t.Errorf("fresh lock selecting only sdist must escalate VLT002 to HIGH even when unselected wheel exists, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg3["wheel-lock"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityMedium {
		t.Errorf("fresh lock selecting prebuilt wheel should remain MEDIUM VLT002, got %+v (ok=%v)", f, ok)
	}
}

func TestGoSumDBCooldownTransparencyLogAndVersionedCache(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old60d := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	var depsCalls, sumLookupsForOld atomic.Int32
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		depsCalls.Add(1)
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": old60d},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	goProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/github.com/coreos/go-semver/@v/list":
			_, _ = w.Write([]byte("v0.3.1\n"))
		case "/github.com/example/oldmod/@v/list":
			_, _ = w.Write([]byte("v1.0.0\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer goProxySrv.Close()

	// index.golang.org serves different cutoff records based on the requested `since` query.
	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sinceRaw := r.URL.Query().Get("since")
		since, err := time.Parse(time.RFC3339Nano, sinceRaw)
		if err != nil {
			http.Error(w, "bad since", http.StatusBadRequest)
			return
		}
		if since.Before(now.Add(-14 * 24 * time.Hour)) {
			// Stricter --min-age (e.g. 30d): oldmod not in index -> must fail closed as VLT015.
			_, _ = fmt.Fprintf(w, `{"Path":"example.com/c30","Version":"v1.0.0","Timestamp":%q}`+"\n", since.Add(time.Minute).Format(time.RFC3339Nano))
			return
		}
		// Standard 7d cutoff: include one stale entry with Timestamp < cutoffTime (must be ignored),
		// plus github.com/coreos/go-semver@v0.3.1 observed within cooldown.
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/too-old","Version":"v0.1.0","Timestamp":%q}`+"\n", since.Add(-time.Hour).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"github.com/coreos/go-semver","Version":"v0.3.1","Timestamp":%q}`+"\n", since.Add(time.Minute).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/too-old@v0.1.0":          {id: 100, body: "example.com/too-old v0.1.0 h1:stale=\n"},
		"/example.com/c7-high@v1.0.0":          {id: 1200, body: "example.com/c7-high v1.0.0 h1:c1=\n"},
		"/example.com/c7-min@v1.0.0":           {id: 1000, body: "example.com/c7-min v1.0.0 h1:c2=\n"},
		"/example.com/c7-higher@v1.0.0":        {id: 1400, body: "example.com/c7-higher v1.0.0 h1:c3=\n"},
		"/example.com/c30@v1.0.0":              {id: 500, body: "example.com/c30 v1.0.0 h1:c30=\n"},
		"/github.com/coreos/go-semver@v0.3.1":  {id: 1100, body: "github.com/coreos/go-semver v0.3.1 h1:yi21=\n"},
		"/github.com/example/oldmod@v1.0.0":    {id: 800, body: "github.com/example/oldmod v1.0.0 h1:old=\n"},
		"/github.com/example/malformed@v1.0.0": {id: 500, body: "github.com/other/mod v1.0.0 h1:bad=\n"},
	}, func(w http.ResponseWriter, r *http.Request) bool {
		switch strings.TrimPrefix(r.URL.Path, "/lookup") {
		case "/github.com/example/oldmod@v1.0.0":
			sumLookupsForOld.Add(1)
		case "/github.com/example/gone@v1.0.0":
			w.WriteHeader(http.StatusGone)
			return true
		}
		return false
	})

	// Seed a legacy flat publish-cache.json on disk containing stale "go:...", legacy "npm:...", and "cargo:..." entries.
	cacheDir := t.TempDir()
	cachePath := filepath.Join(cacheDir, "publish-cache.json")
	legacyJSON := fmt.Sprintf(`{"go:github.com/coreos/go-semver@v0.3.1":%q,"npm:chalk@5.3.0":%q,"cargo:serde@1.0.0":%q}`, old60d, old60d, old60d)
	if err := os.WriteFile(cachePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy cache: %v", err)
	}

	cache := OpenCache(cachePath)
	// Legacy "go:..." and unversioned "npm:..." entries must be ignored on load, while cargo entry survives.
	if _, ok := cache.Get("go:github.com/coreos/go-semver@v0.3.1"); ok {
		t.Fatalf("legacy go: entry must be ignored by OpenCache/Get")
	}
	if _, ok := cache.Get("npm:chalk@5.3.0"); ok {
		t.Fatalf("legacy unversioned npm: entry must be ignored by OpenCache/Get")
	}
	if _, ok := cache.Get("cargo:serde@1.0.0"); !ok {
		t.Fatalf("existing cargo legacy cache entry should remain readable")
	}
	// Attempting to Set a legacy "go:..." or unversioned "npm:..." key in memory must also be ignored.
	cache.Set("go:github.com/coreos/go-semver@v0.3.1", now.Add(-90*24*time.Hour))
	cache.Set("npm:chalk@5.3.0", now.Add(-90*24*time.Hour))
	// Seed observed sum.golang.org checkpoints at the 30d and 7d boundaries so checkpoint-proven
	// cooldown classification is tested cleanly (rec 800 < 1000 at 7d, rec 800 >= 500 at 30d).
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-30*24*time.Hour), 500)
	cache.RecordGoSumCheckpoint(goSumDB.keyID, now.Add(-7*24*time.Hour), 1000)

	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.GoProxyURL = goProxySrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/coreos/go-semver", Version: "v0.3.1", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/example/oldmod", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/example/malformed", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/example/gone", Version: "v1.0.0", File: "go.mod"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if depsCalls.Load() != 0 {
		t.Fatalf("Go cooldown verification must never call deps.dev, got %d calls", depsCalls.Load())
	}

	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}
	if f, ok := byPkg["github.com/coreos/go-semver"]; !ok || f.RuleID != "VLT002" {
		t.Errorf("fresh Go module observed in index.golang.org must emit VLT002, got %+v (ok=%v)", f, ok)
	}
	if f, exists := byPkg["github.com/example/oldmod"]; exists {
		t.Errorf("old Go module (rec 800 < cutoff 1000) should pass 7d cooldown, got %+v", f)
	}
	for _, failPkg := range []string{"github.com/example/malformed", "github.com/example/gone"} {
		if f, ok := byPkg[failPkg]; !ok || f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
			t.Errorf("%s must fail closed with HIGH VLT015, got %+v (ok=%v)", failPkg, f, ok)
		}
	}

	// Re-open persisted versioned cache and run with stricter 30d --min-age:
	// oldmod's immutable record (800) must be read from verifier-scoped go:sumdb:v3 cache (0 new sumdb lookup)
	// and fail closed as VLT015 against the 30d cutoff (500 <= 800)!
	reopened := OpenCache(cachePath)
	oldKey := goSumCacheKey(goSumDB.keyID, "github.com/example/oldmod", "v1.0.0")
	if rec, ok := reopened.GetGoSumRecord(oldKey); !ok || rec != 800 {
		t.Fatalf("expected persisted go:sumdb:v3 record 800 for oldmod, got (%d, %v)", rec, ok)
	}
	client2 := NewClient(reopened)
	client2.DepsDevURL = depsSrv.URL
	client2.GoProxyURL = goProxySrv.URL
	client2.GoIndexURL = goIndexSrv.URL
	client2.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client2.GoSumDBKey = goSumDB.key
	client2.Now = func() time.Time { return now }

	beforeOldLookups := sumLookupsForOld.Load()
	gotStrict := client2.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/example/oldmod", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{
		MinAge:  30 * 24 * time.Hour,
		SkipOSV: true,
	})
	if sumLookupsForOld.Load() != beforeOldLookups {
		t.Errorf("expected cached go:sumdb:v3 record to avoid re-fetching oldmod from sum.golang.org")
	}
	if len(gotStrict) != 1 || gotStrict[0].RuleID != "VLT015" {
		t.Fatalf("stricter 30d --min-age (cutoff 500 <= rec 800) must fail closed as VLT015, got %+v", gotStrict)
	}

	// Unreachable index.golang.org / sum.golang.org must fail closed as HIGH VLT015.
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()

	downClient := NewClient(NewMemoryCache())
	downClient.DepsDevURL = depsSrv.URL
	downClient.GoIndexURL = downSrv.URL
	downClient.GoSumDBURL = downSrv.URL
	downClient.Now = func() time.Time { return now }
	gotDown := downClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/example/oldmod", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	if len(gotDown) != 1 || gotDown[0].RuleID != "VLT015" || gotDown[0].Severity != finding.SeverityHigh {
		t.Fatalf("unreachable index.golang.org/sum.golang.org must fail closed as HIGH VLT015, got %+v", gotDown)
	}
}

func TestOSVAffectedRangesSemverAndPEP440(t *testing.T) {
	// Unit checks for PEP-440 and SemVer ordering edge cases.
	pepOrder := []string{
		"1.0.dev0", "1.0.dev1",
		"1.0a0.dev0", "1.0a0", "1.0a0.post0.dev0", "1.0a0.post0", "1.0a1",
		"1.0b1", "1.0rc1",
		"1.0", "1.0.post0.dev0", "1.0.post0", "1.0.post1",
		"1.0.1", "1!0.1",
	}
	for i := 0; i < len(pepOrder)-1; i++ {
		c, ok := comparePEP440(pepOrder[i], pepOrder[i+1])
		if !ok || c >= 0 {
			t.Errorf("comparePEP440(%q, %q) = (%d, %v), want (<0, true)", pepOrder[i], pepOrder[i+1], c, ok)
		}
	}
	if c, ok := comparePEP440("1.0", "1.0.0"); !ok || c != 0 {
		t.Errorf("comparePEP440(1.0, 1.0.0) = (%d, %v), want (0, true)", c, ok)
	}
	if c, ok := compareSemver("1.0.0-alpha.1", "1.0.0-alpha.beta"); !ok || c >= 0 {
		t.Errorf("compareSemver(1.0.0-alpha.1, 1.0.0-alpha.beta) = (%d, %v), want (<0, true)", c, ok)
	}
	if c, ok := compareSemver("v1.2.3+build1", "1.2.3+build2"); !ok || c != 0 {
		t.Errorf("compareSemver(v1.2.3+build1, 1.2.3+build2) = (%d, %v), want (0, true)", c, ok)
	}

	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"vulns": []map[string]string{{"id": "GHSA-npm-range-split"}}},
				{"vulns": []map[string]string{{"id": "GHSA-npm-range-split"}}},
				{"vulns": []map[string]string{{"id": "GHSA-pypi-pep440-range"}}},
				{"vulns": []map[string]string{{"id": "GHSA-pypi-pep440-range"}}},
				{"vulns": []map[string]string{{"id": "GHSA-pypi-pep440-range"}}},
				{"vulns": []map[string]string{{"id": "GHSA-go-range-split"}}},
				{"vulns": []map[string]string{{"id": "GHSA-git-only-conservative"}}},
			},
		})
	}))
	defer osvBatch.Close()

	osvSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/GHSA-npm-range-split":
			// One advisory with [1.0.0, 2.0.0) = LOW and [2.0.0, 3.0.0) = CRITICAL (plus companion GIT range).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{
					{
						"package": map[string]string{"ecosystem": "npm", "name": "range-pkg"},
						"ranges": []map[string]any{{
							"type": "SEMVER",
							"events": []map[string]string{
								{"introduced": "1.0.0"},
								{"fixed": "2.0.0"},
							},
						}},
						"database_specific": map[string]string{"severity": "LOW"},
					},
					{
						"package": map[string]string{"ecosystem": "npm", "name": "range-pkg"},
						"ranges": []map[string]any{
							{
								"type": "SEMVER",
								"events": []map[string]string{
									{"introduced": "2.0.0"},
									{"fixed": "3.0.0"},
								},
							},
							{
								"type": "GIT",
								"events": []map[string]string{
									{"introduced": "0"},
									{"fixed": "deadbeef"},
								},
							},
						},
						"database_specific": map[string]string{"severity": "CRITICAL"},
					},
				},
			})
		case "/GHSA-pypi-pep440-range":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{
					{
						"package": map[string]string{"ecosystem": "PyPI", "name": "py-range"},
						"ranges": []map[string]any{{
							"type": "ECOSYSTEM",
							"events": []map[string]string{
								{"introduced": "0"},
								{"last_affected": "1.0a2"},
							},
						}},
						"ecosystem_specific": map[string]string{"severity": "LOW"},
					},
					{
						"package": map[string]string{"ecosystem": "PyPI", "name": "py-range"},
						"ranges": []map[string]any{{
							"type": "ECOSYSTEM",
							"events": []map[string]string{
								{"introduced": "1.0.0"},
								{"fixed": "2.0.0"},
							},
						}},
						"ecosystem_specific": map[string]string{"severity": "CRITICAL"},
					},
				},
			})
		case "/GHSA-go-range-split":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{
					{
						"package": map[string]string{"ecosystem": "Go", "name": "github.com/org/rangemod"},
						"ranges": []map[string]any{{
							"type": "SEMVER",
							"events": []map[string]string{
								{"introduced": "1.0.0"},
								{"fixed": "2.0.0"},
							},
						}},
						"ecosystem_specific": map[string]string{"severity": "LOW"},
					},
					{
						"package": map[string]string{"ecosystem": "Go", "name": "github.com/org/rangemod"},
						"ranges": []map[string]any{{
							"type": "SEMVER",
							"events": []map[string]string{
								{"introduced": "2.0.0"},
								{"fixed": "3.0.0"},
							},
						}},
						"ecosystem_specific": map[string]string{"severity": "CRITICAL"},
					},
				},
			})
		case "/GHSA-git-only-conservative":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "npm", "name": "git-only-pkg"},
					"ranges": []map[string]any{{
						"type":   "GIT",
						"events": []map[string]string{{"introduced": "0"}, {"fixed": "abcdef1234"}},
					}},
					"database_specific": map[string]string{"severity": "CRITICAL"},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSingle.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvBatch.URL
	client.OSVSingleURL = osvSingle.URL

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "range-pkg", Version: "1.5.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "range-pkg", Version: "2.5.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "py-range", Version: "1.0a1", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "py-range", Version: "1.0a2", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemPyPI, Name: "py-range", Version: "1.0.0", File: "uv.lock"},
		{Ecosystem: lockfile.EcosystemGo, Name: "github.com/org/rangemod", Version: "v1.5.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "git-only-pkg", Version: "1.0.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	byKey := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID != "VLT003" {
			t.Fatalf("unexpected non-VLT003 finding: %+v", f)
		}
		byKey[f.Package+"@"+f.Version] = f
	}

	if f := byKey["range-pkg@1.5.0"]; f.Severity != finding.SeverityLow || !strings.Contains(f.Detail, "LOW") {
		t.Errorf("range-pkg@1.5.0 must match [1.0.0, 2.0.0) -> SeverityLow (ignoring companion GIT range on [2.0.0, 3.0.0)), got %+v", f)
	}
	if f := byKey["range-pkg@2.5.0"]; f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "CRITICAL") {
		t.Errorf("range-pkg@2.5.0 must match [2.0.0, 3.0.0) -> SeverityHigh, got %+v", f)
	}
	if f := byKey["py-range@1.0a1"]; f.Severity != finding.SeverityLow {
		t.Errorf("py-range@1.0a1 must match [0, 1.0a2] -> SeverityLow, got %+v", f)
	}
	if f := byKey["py-range@1.0a2"]; f.Severity != finding.SeverityLow {
		t.Errorf("py-range@1.0a2 must match inclusive last_affected 1.0a2 -> SeverityLow, got %+v", f)
	}
	if f := byKey["py-range@1.0.0"]; f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "CRITICAL") {
		t.Errorf("py-range@1.0.0 must match [1.0.0, 2.0.0) -> SeverityHigh, got %+v", f)
	}
	if f := byKey["github.com/org/rangemod@v1.5.0"]; f.Severity != finding.SeverityLow {
		t.Errorf("Go v1.5.0 must match SEMVER [1.0.0, 2.0.0) -> SeverityLow, got %+v", f)
	}
	if f := byKey["git-only-pkg@1.0.0"]; f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "CRITICAL") {
		t.Errorf("GIT-only range with no versions must fail conservatively to CRITICAL/HIGH, got %+v", f)
	}
}

func TestIncompleteNPMMetadataFallbackAndWrongNameRejected(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	fresh2h := now.Add(-2 * time.Hour).Format(time.RFC3339)
	old60d := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resps := make([]map[string]any, 0, len(req.Requests))
		for _, item := range req.Requests {
			if item.VersionKey.Name == "wrong-name-time" || item.VersionKey.Name == "missing-name-time" {
				continue
			}
			resps = append(resps, map[string]any{
				"request": item,
				"version": map[string]string{"publishedAt": fresh2h},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/empty-ver-fallback":
			// Single-version /empty-ver-fallback/1.0.0 returns 404; packument has empty {} version objects!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":     "empty-ver-fallback",
				"time":     map[string]string{"created": old60d, "0.9.0": old60d, "1.0.0": fresh2h},
				"versions": map[string]any{"0.9.0": map[string]any{}, "1.0.0": map[string]any{}},
			})
		case "/missing-pack-name/1.0.0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "missing-pack-name",
				"version": "1.0.0",
			})
		case "/missing-pack-name":
			// Missing top-level "name" on packument -> must fail closed!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"time":     map[string]string{"created": old60d, "0.9.0": old60d, "1.0.0": fresh2h},
				"versions": map[string]any{"0.9.0": map[string]any{"version": "0.9.0"}, "1.0.0": map[string]any{"version": "1.0.0"}},
			})
		case "/valid-fallback":
			// Single-version /valid-fallback/1.0.0 returns 404; packument has matching name + populated version object -> MEDIUM.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "valid-fallback",
				"time": map[string]string{"created": old60d, "0.9.0": old60d, "1.0.0": fresh2h},
				"versions": map[string]any{
					"0.9.0": map[string]any{"name": "valid-fallback", "version": "0.9.0"},
					"1.0.0": map[string]any{"name": "valid-fallback", "version": "1.0.0"},
				},
			})
		case "/wrong-name-time":
			// fetchNPMPackumentTimeMap receives a packument for a DIFFERENT package name -> must reject!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "unrelated-other-pkg",
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
			})
		case "/missing-name-time":
			// fetchNPMPackumentTimeMap receives a packument with NO top-level "name" -> must reject!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer npmSrv.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = npmSrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "empty-ver-fallback", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "missing-pack-name", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "valid-fallback", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "wrong-name-time", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "missing-name-time", Version: "1.0.0", File: "package-lock.json"},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}

	if f, ok := byPkg["empty-ver-fallback"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "fail-closed") {
		t.Errorf("empty {} version object on 404 single-version fallback must fail closed to HIGH VLT002, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["missing-pack-name"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityHigh || !strings.Contains(f.Detail, "fail-closed") {
		t.Errorf("packument missing top-level name must fail closed to HIGH VLT002, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["valid-fallback"]; !ok || f.RuleID != "VLT002" || f.Severity != finding.SeverityMedium {
		t.Errorf("valid populated fallback version object with matching name should stay MEDIUM VLT002, got %+v (ok=%v)", f, ok)
	}
	for _, name := range []string{"wrong-name-time", "missing-name-time"} {
		if f, ok := byPkg[name]; !ok || f.RuleID != "VLT015" || f.Severity != finding.SeverityHigh {
			t.Errorf("%s: wrong or missing top-level name in fetchNPMPackumentTimeMap must fail closed as HIGH VLT015, got %+v (ok=%v)", name, f, ok)
		}
	}
}

func TestGoSumCutoffPartialFailureAndNPMIncompleteTimeCache(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	oldPub := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	// 1. Go cutoff: index returns rec 500 and rec 501 just after cutoff. First lookup for 500
	// returns 503; retry succeeds. vetlo must NOT select 501 as cutoff to clear 500:
	// 500 must be flagged fresh via its observed index timestamp, and unrelated targets must emit VLT015.
	var mod500Calls atomic.Int32
	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/mod500","Version":"v1.0.0","Timestamp":%q}`+"\n", now.Add(-6*24*time.Hour).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/mod501","Version":"v1.0.0","Timestamp":%q}`+"\n", now.Add(-5*24*time.Hour).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 1000, map[string]testGoSumRecord{
		"/example.com/mod500@v1.0.0": {id: 500, body: "example.com/mod500 v1.0.0 h1:a=\n"},
		"/example.com/mod501@v1.0.0": {id: 501, body: "example.com/mod501 v1.0.0 h1:b=\n"},
		"/example.com/other@v1.0.0":  {id: 400, body: "example.com/other v1.0.0 h1:c=\n"},
	}, func(w http.ResponseWriter, r *http.Request) bool {
		if strings.TrimPrefix(r.URL.Path, "/lookup") == "/example.com/mod500@v1.0.0" && mod500Calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	})

	goProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("v1.0.0\n"))
	}))
	defer goProxySrv.Close()

	// 2. npm fallback: deps.dev misses, packument has matching name + old time["1.0.0"] but
	// versions["1.0.0"] == {} -> must fail closed as VLT015 and NOT enter cache.
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer depsSrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":     "incomplete-npm",
			"time":     map[string]string{"created": oldPub, "1.0.0": oldPub},
			"versions": map[string]any{"1.0.0": map[string]any{}},
		})
	}))
	defer npmSrv.Close()

	cache := NewMemoryCache()
	client := NewClient(cache)
	client.DepsDevURL = depsSrv.URL
	client.NPMURL = npmSrv.URL
	client.GoIndexURL = goIndexSrv.URL
	client.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	client.GoSumDBKey = goSumDB.key
	client.GoProxyURL = goProxySrv.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/mod500", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/other", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "incomplete-npm", Version: "1.0.0", File: "package-lock.json"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	byPkg := map[string]finding.Finding{}
	for _, f := range got {
		byPkg[f.Package] = f
	}
	if f, ok := byPkg["example.com/mod500"]; !ok || f.RuleID != "VLT002" {
		t.Errorf("mod500 observed after cutoff must emit VLT002 even after cutoff lookup 503, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["example.com/other"]; !ok || f.RuleID != "VLT015" {
		t.Errorf("other Go module without valid cutoff must fail closed as VLT015, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byPkg["incomplete-npm"]; !ok || f.RuleID != "VLT015" {
		t.Errorf("npm packument with empty versions[1.0.0]={} must emit VLT015, got %+v (ok=%v)", f, ok)
	}
	if _, cached := cache.Get(npmCachePrefix + "incomplete-npm@1.0.0"); cached {
		t.Errorf("incomplete npm packument timestamp must not be cached")
	}
}

func TestOSVMultipleLimitsAndEcosystemWildcardSeverity(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "multi-limit-pkg":
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-multi-limit"}}}
			case "example":
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-eco-wildcard"}}}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer osvBatch.Close()

	osvSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/GHSA-multi-limit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "LOW"},
				"affected": []map[string]any{
					{
						"package":           map[string]string{"ecosystem": "npm", "name": "multi-limit-pkg"},
						"database_specific": map[string]string{"severity": "CRITICAL"},
						"ranges": []map[string]any{
							{
								"type": "SEMVER",
								"events": []map[string]string{
									{"introduced": "0"},
									{"limit": "2.0.0"},
									{"limit": "3.0.0"},
								},
							},
						},
					},
				},
			})
		case "/GHSA-eco-wildcard":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"database_specific": map[string]string{"severity": "LOW"},
				"affected": []map[string]any{
					{
						"package":           map[string]string{"ecosystem": "npm", "name": "*"},
						"database_specific": map[string]string{"severity": "CRITICAL"},
						"ranges": []map[string]any{
							{
								"type": "SEMVER",
								"events": []map[string]string{
									{"introduced": "1.0.0"},
									{"fixed": "2.0.0"},
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSingle.Close()

	client := NewClient(NewMemoryCache())
	client.OSVURL = osvBatch.URL
	client.OSVSingleURL = osvSingle.URL
	client.Now = func() time.Time { return now }

	pkgs := []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "multi-limit-pkg", Version: "2.5.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "multi-limit-pkg", Version: "3.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "example", Version: "1.5.0", File: "package-lock.json"},
	}
	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 0})
	byKey := map[string]finding.Finding{}
	for _, f := range got {
		if f.RuleID == "VLT003" {
			byKey[f.Package+"@"+f.Version] = f
		}
	}
	if f := byKey["multi-limit-pkg@2.5.0"]; f.Severity != finding.SeverityHigh {
		t.Errorf("multi-limit-pkg@2.5.0 must match BeforeLimits(<3.0.0) -> HIGH, got %+v", f)
	}
	if f := byKey["multi-limit-pkg@3.0.0"]; f.Severity != finding.SeverityLow {
		t.Errorf("multi-limit-pkg@3.0.0 must fall outside limits -> fallback LOW, got %+v", f)
	}
	if f := byKey["example@1.5.0"]; f.Severity != finding.SeverityHigh {
		t.Errorf("ecosystem-wide npm:* entry must apply CRITICAL -> HIGH to npm:example@1.5.0, got %+v", f)
	}
}

func TestGoCheckpointCooldownExactBoundaryNPMCacheAndOSVWildcard(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	minAge := 7 * 24 * time.Hour
	cutoffTime := now.Add(-minAge)
	old60d := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	// 1. Six-entry Go index fixture: entries 1..5 resolve to records 501..505; entry 6 was indexed
	// 5 minutes after cutoff and has record 500. Without a pre-cutoff sum.golang.org checkpoint,
	// CheckPackages must emit VLT015 (never clear fresh6). Also verify exact-cutoff index timestamp
	// (Timestamp == now - MinAge) emits VLT002, and signed tree-head checkpoints persist and clear
	// older records once observed at or before cutoffTime.
	goIndexSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/exact","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/e1","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Add(time.Minute).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/e2","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Add(2*time.Minute).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/e3","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Add(3*time.Minute).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/e4","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Add(4*time.Minute).Format(time.RFC3339Nano))
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/fresh6","Version":"v1.0.0","Timestamp":%q}`+"\n", cutoffTime.Add(5*time.Minute).Format(time.RFC3339Nano))
	}))
	defer goIndexSrv.Close()

	goSumDB := newTestGoSumDB(t, 9000, map[string]testGoSumRecord{
		"/example.com/fresh6@v1.0.0":     {id: 500, body: "example.com/fresh6 v1.0.0 h1:f6=\n"},
		"/example.com/proven-old@v1.0.0": {id: 499, body: "example.com/proven-old v1.0.0 h1:old=\n"},
		"/example.com/exact@v1.0.0":      {id: 501, body: "example.com/exact v1.0.0 h1:ex=\n"},
	}, nil)

	goProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("v1.0.0\n"))
	}))
	defer goProxySrv.Close()

	cacheDir := t.TempDir()
	goCachePath := filepath.Join(cacheDir, "go-cache.json")
	goClient := NewClient(OpenCache(goCachePath))
	goClient.GoIndexURL = goIndexSrv.URL
	goClient.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	goClient.GoSumDBKey = goSumDB.key
	goClient.GoProxyURL = goProxySrv.URL
	goClient.Now = func() time.Time { return now }

	gotGo := goClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/fresh6", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/exact", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	byGoPkg := map[string]finding.Finding{}
	for _, f := range gotGo {
		byGoPkg[f.Package] = f
	}
	if f, ok := byGoPkg["example.com/fresh6"]; !ok || f.RuleID != "VLT015" {
		t.Errorf("fresh6 (6th index entry, rec 500) without pre-cutoff checkpoint must emit VLT015, got %+v (ok=%v)", f, ok)
	}
	if f, ok := byGoPkg["example.com/exact"]; !ok || f.RuleID != "VLT002" {
		t.Errorf("exact-cutoff index observation (ts == now - MinAge) must emit VLT002, got %+v (ok=%v)", f, ok)
	}

	// Verify signed & Merkle-verified tree-head checkpoint (9000 at `now`) was persisted and clears rec 500 eight days later.
	reopenedGo := OpenCache(goCachePath)
	cps := reopenedGo.GoSumCheckpoints(goSumDB.keyID)
	if len(cps) == 0 || cps[len(cps)-1].TreeSize != 9000 {
		t.Fatalf("expected persisted verified go.sum checkpoint with TreeSize=9000, got %+v", cps)
	}
	goIndexEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer goIndexEmpty.Close()
	futureClient := NewClient(reopenedGo)
	futureClient.GoIndexURL = goIndexEmpty.URL
	futureClient.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	futureClient.GoSumDBKey = goSumDB.key
	futureClient.GoProxyURL = goProxySrv.URL
	futureClient.Now = func() time.Time { return now.Add(8 * 24 * time.Hour) }
	gotFuture := futureClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/fresh6", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotFuture) != 0 {
		t.Errorf("expected rec 500 to clear once verified checkpoint (TreeSize=9000) is older than cutoff, got %+v", gotFuture)
	}

	// Verify only-post-cutoff checkpoint does NOT clear rec 499, while pre-cutoff checkpoint DOES.
	postOnlyCache := NewMemoryCache()
	postOnlyCache.RecordGoSumCheckpoint(goSumDB.keyID, cutoffTime.Add(time.Hour), 600)
	postClient := NewClient(postOnlyCache)
	postClient.GoIndexURL = goIndexEmpty.URL
	postClient.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	postClient.GoSumDBKey = goSumDB.key
	postClient.GoProxyURL = goProxySrv.URL
	postClient.Now = func() time.Time { return now }
	gotPost := postClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/proven-old", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotPost) != 1 || gotPost[0].RuleID != "VLT015" {
		t.Errorf("only post-cutoff checkpoint must not clear rec 499; want VLT015, got %+v", gotPost)
	}

	preCache := NewMemoryCache()
	preCache.RecordGoSumCheckpoint(goSumDB.keyID, cutoffTime, 500)
	preClient := NewClient(preCache)
	preClient.GoIndexURL = goIndexEmpty.URL
	preClient.GoSumDBURL = goSumDB.srv.URL + "/lookup"
	preClient.GoSumDBKey = goSumDB.key
	preClient.GoProxyURL = goProxySrv.URL
	preClient.Now = func() time.Time { return now }
	gotPre := preClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/proven-old", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/fresh6", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	byPre := map[string]finding.Finding{}
	for _, f := range gotPre {
		byPre[f.Package] = f
	}
	if f, exists := byPre["example.com/proven-old"]; exists {
		t.Errorf("rec 499 < pre-cutoff checkpoint 500 must clear, got %+v", f)
	}
	if f, ok := byPre["example.com/fresh6"]; !ok || f.RuleID != "VLT015" {
		t.Errorf("rec 500 >= exact-cutoff checkpoint 500 without index observation must emit VLT015, got %+v (ok=%v)", f, ok)
	}

	// 2. Legacy npm cache entry revalidation + explicit empty/null version name rejection.
	npmCachePath := filepath.Join(cacheDir, "legacy-npm-cache.json")
	legacyNPMJSON := fmt.Sprintf(`{"version":2,"entries":{"npm:example@1.0.0":%q,"cargo:oldcrate@1.0.0":%q}}`, old60d, old60d)
	if err := os.WriteFile(npmCachePath, []byte(legacyNPMJSON), 0o600); err != nil {
		t.Fatalf("write legacy npm cache: %v", err)
	}

	var npmRevalCalls atomic.Int32
	depsEmptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
	}))
	defer depsEmptySrv.Close()

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example":
			npmRevalCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "example",
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": "example", "version": "1.0.0"},
				},
			})
		case "/empty-ver-name":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "empty-ver-name",
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": "", "version": "1.0.0"},
				},
			})
		case "/null-ver-name":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "null-ver-name",
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": nil, "version": "1.0.0"},
				},
			})
		case "/omitted-ver-name":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "omitted-ver-name",
				"time": map[string]string{"created": old60d, "1.0.0": old60d},
				"versions": map[string]any{
					"1.0.0": map[string]any{"version": "1.0.0"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer npmSrv.Close()

	npmCache := OpenCache(npmCachePath)
	if _, ok := npmCache.Get("cargo:oldcrate@1.0.0"); !ok {
		t.Fatalf("non-npm cache entry must survive cache version upgrade")
	}
	npmClient := NewClient(npmCache)
	npmClient.DepsDevURL = depsEmptySrv.URL
	npmClient.NPMURL = npmSrv.URL
	npmClient.Now = func() time.Time { return now }

	gotNPM := npmClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "example", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "empty-ver-name", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "null-ver-name", Version: "1.0.0", File: "package-lock.json"},
		{Ecosystem: lockfile.EcosystemNPM, Name: "omitted-ver-name", Version: "1.0.0", File: "package-lock.json"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if npmRevalCalls.Load() != 1 {
		t.Errorf("legacy npm:example@1.0.0 cache entry must trigger 1 revalidation request, got %d", npmRevalCalls.Load())
	}
	byNPM := map[string]finding.Finding{}
	for _, f := range gotNPM {
		byNPM[f.Package] = f
	}
	if f, exists := byNPM["example"]; exists {
		t.Errorf("valid revalidated npm example@1.0.0 should pass, got %+v", f)
	}
	if f, exists := byNPM["omitted-ver-name"]; exists {
		t.Errorf("npm version object omitting name (with matching top-level name) should pass, got %+v", f)
	}
	for _, bad := range []string{"empty-ver-name", "null-ver-name"} {
		if f, ok := byNPM[bad]; !ok || f.RuleID != "VLT015" {
			t.Errorf("%s with explicit empty/null version name must emit VLT015, got %+v (ok=%v)", bad, f, ok)
		}
		if _, cached := npmCache.Get(npmCachePrefix + bad + "@1.0.0"); cached {
			t.Errorf("%s must not enter cache", bad)
		}
	}
	// Second scan must hit versioned npm:v2:example@1.0.0 cache with zero extra requests.
	npmClient2 := NewClient(OpenCache(npmCachePath))
	npmClient2.DepsDevURL = depsEmptySrv.URL
	npmClient2.NPMURL = npmSrv.URL
	npmClient2.Now = func() time.Time { return now }
	_ = npmClient2.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "example", Version: "1.0.0", File: "package-lock.json"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if npmRevalCalls.Load() != 1 {
		t.Errorf("revalidated npm:v2:example@1.0.0 should hit cache on second scan, got %d total calls", npmRevalCalls.Load())
	}

	// 3. OSV wildcard "*" without ecosystem must NOT downgrade top-level HIGH severity.
	osvBatch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"vulns": []map[string]string{{"id": "GHSA-wild-no-eco"}}},
			},
		})
	}))
	defer osvBatch.Close()

	osvSingle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"database_specific": map[string]string{"severity": "HIGH"},
			"affected": []map[string]any{
				{
					"package":           map[string]string{"ecosystem": "", "name": "*"},
					"database_specific": map[string]string{"severity": "LOW"},
				},
			},
		})
	}))
	defer osvSingle.Close()

	osvClient := NewClient(NewMemoryCache())
	osvClient.OSVURL = osvBatch.URL
	osvClient.OSVSingleURL = osvSingle.URL
	gotOSV := osvClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "example", Version: "1.0.0", File: "package-lock.json"},
	}, CheckOptions{MinAge: 0})
	if len(gotOSV) != 1 || gotOSV[0].RuleID != "VLT003" || gotOSV[0].Severity != finding.SeverityMedium || !strings.Contains(gotOSV[0].Detail, "max upstream severity: HIGH") {
		t.Errorf("OSV wildcard name=\"*\" with empty ecosystem must not downgrade top-level HIGH, got %+v", gotOSV)
	}
}

func TestGoSumDBSignatureInclusionTimingStaleTreeAndCacheLockDeadline(t *testing.T) {
	baseNow := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	minAge := 7 * 24 * time.Hour

	goIndexEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer goIndexEmpty.Close()
	goProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("v1.0.0\n"))
	}))
	defer goProxySrv.Close()

	// 1. Unsigned tree head and tampered record inclusion must BOTH fail closed (VLT015)
	// and never persist checkpoints or cache records.
	var clockMu sync.Mutex
	curClock := baseNow
	getClock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curClock
	}

	var sumDB *testGoSumDB
	sumDB = newTestGoSumDB(t, 300, map[string]testGoSumRecord{
		"/example.com/valid-slow@v1.0.0": {id: 110, body: "example.com/valid-slow v1.0.0 h1:ok=\n"},
	}, func(w http.ResponseWriter, r *http.Request) bool {
		switch strings.TrimPrefix(r.URL.Path, "/lookup") {
		case "/example.com/unsigned@v1.0.0":
			// Unsigned tree of size 9000 must be rejected and NOT persisted.
			_, _ = w.Write([]byte("500\nexample.com/unsigned v1.0.0 h1:u=\n\ngo.sum database tree\n9000\nAAAA\n"))
			return true
		case "/example.com/forged-rec@v1.0.0":
			// Real signed tree head from sumDB, but claims record 0 with data that is NOT leaf 0!
			_, _ = fmt.Fprintf(w, "0\nexample.com/forged-rec v1.0.0 h1:fake=\n\n%s\n%s", sumDB.noteBody, sumDB.sigLine)
			return true
		case "/example.com/valid-slow@v1.0.0":
			// Simulate response arriving 10 seconds after scan start.
			clockMu.Lock()
			curClock = baseNow.Add(10 * time.Second)
			clockMu.Unlock()
			return false
		}
		return false
	})

	// 1a. Unsigned & forged-record lookups must fail closed and persist 0 checkpoints.
	badCache := NewMemoryCache()
	badClient := NewClient(badCache)
	badClient.GoIndexURL = goIndexEmpty.URL
	badClient.GoSumDBURL = sumDB.srv.URL + "/lookup"
	badClient.GoSumDBKey = sumDB.key
	badClient.GoProxyURL = goProxySrv.URL
	badClient.Now = func() time.Time { return baseNow }

	gotBad := badClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/unsigned", Version: "v1.0.0", File: "go.mod"},
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/forged-rec", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotBad) != 2 || gotBad[0].RuleID != "VLT015" || gotBad[1].RuleID != "VLT015" {
		t.Fatalf("unsigned tree and forged record inclusion must both emit VLT015, got %+v", gotBad)
	}
	if cps := badCache.GoSumCheckpoints(sumDB.keyID); len(cps) != 0 {
		t.Fatalf("unsigned or forged lookup must not record any checkpoint, got %+v", cps)
	}
	if _, cached := badCache.GetGoSumRecord(goSumCacheKey(sumDB.keyID, "example.com/forged-rec", "v1.0.0")); cached {
		t.Fatalf("forged record must not be cached")
	}

	// 2. Slow lookup arriving at baseNow+10s must record ObservedAt=baseNow+10s (NOT scan start baseNow),
	// so a future scan whose cutoff falls at baseNow+5s cannot clear record 110 using that checkpoint.
	timingCache := NewMemoryCache()
	timingClient := NewClient(timingCache)
	timingClient.GoIndexURL = goIndexEmpty.URL
	timingClient.GoSumDBURL = sumDB.srv.URL + "/lookup"
	timingClient.GoSumDBKey = sumDB.key
	timingClient.GoProxyURL = goProxySrv.URL
	timingClient.Now = getClock

	_ = timingClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/valid-slow", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})

	cps := timingCache.GoSumCheckpoints(sumDB.keyID)
	if len(cps) != 1 || !cps[0].ObservedAt.Equal(baseNow.Add(10*time.Second)) || cps[0].TreeSize != 300 {
		t.Fatalf("expected checkpoint ObservedAt=baseNow+10s TreeSize=300, got %+v", cps)
	}

	// Future scan with cutoff at baseNow+5s (before response arrived at baseNow+10s): must NOT clear rec 110!
	cutoffInsideWindowClient := NewClient(timingCache)
	cutoffInsideWindowClient.GoIndexURL = goIndexEmpty.URL
	cutoffInsideWindowClient.GoSumDBURL = sumDB.srv.URL + "/lookup"
	cutoffInsideWindowClient.GoSumDBKey = sumDB.key
	cutoffInsideWindowClient.GoProxyURL = goProxySrv.URL
	cutoffInsideWindowClient.Now = func() time.Time { return baseNow.Add(minAge + 5*time.Second) }
	gotInside := cutoffInsideWindowClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/valid-slow", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotInside) != 1 || gotInside[0].RuleID != "VLT015" {
		t.Fatalf("checkpoint observed at +10s must not clear record against cutoff at +5s (want VLT015), got %+v", gotInside)
	}

	// 3. Stale post-cutoff tree (TreeSize=100 after pre-cutoff TreeSize=120) must NEVER reverse
	// proven pre-cutoff age for record 110.
	staleCache := NewMemoryCache()
	staleCache.RecordGoSumCheckpoint(sumDB.keyID, baseNow.Add(-minAge-time.Hour), 120)
	staleCache.RecordGoSumCheckpoint(sumDB.keyID, baseNow.Add(-minAge+time.Hour), 100)
	staleCache.SetGoSumRecord(goSumCacheKey(sumDB.keyID, "example.com/valid-slow", "v1.0.0"), 110)

	staleClient := NewClient(staleCache)
	staleClient.GoIndexURL = goIndexEmpty.URL
	staleClient.GoSumDBURL = sumDB.srv.URL + "/lookup"
	staleClient.GoSumDBKey = sumDB.key
	staleClient.GoProxyURL = goProxySrv.URL
	staleClient.Now = func() time.Time { return baseNow }

	gotStale := staleClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/valid-slow", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotStale) != 0 {
		t.Fatalf("stale post-cutoff tree (100) must never override pre-cutoff tree (120) for rec 110; want 0 findings, got %+v", gotStale)
	}

	// 4. Held cache lock must NOT cause CheckPackages to block past the caller's context deadline.
	lockDir := t.TempDir()
	lockCachePath := filepath.Join(lockDir, "publish-cache.json")
	unlock, err := acquireCacheLock(lockCachePath + ".lock")
	if err != nil {
		t.Fatalf("acquireCacheLock: %v", err)
	}
	defer unlock()

	dirtyCache := OpenCache(lockCachePath)
	dirtyCache.Set(npmCachePrefix+"locked-pkg@1.0.0", baseNow.Add(-30*24*time.Hour))
	lockClient := NewClient(dirtyCache)
	lockClient.Now = func() time.Time { return baseNow }

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = lockClient.CheckPackages(ctx, []lockfile.Package{
		{Ecosystem: lockfile.EcosystemNPM, Name: "locked-pkg", Version: "1.0.0", File: "package-lock.json"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("CheckPackages blocked past 100ms context deadline while cache lock was held (elapsed=%v)", elapsed)
	}

	// 5. Verifier switching on a shared cache must NEVER return record 0 from verifier A when verifier B signs record 2.
	dbA := newTestGoSumDB(t, 4, map[string]testGoSumRecord{
		"/example.com/switched@v1.0.0": {id: 0, body: "example.com/switched v1.0.0 h1:a=\n"},
	}, nil)
	dbB := newTestGoSumDB(t, 4, map[string]testGoSumRecord{
		"/example.com/switched@v1.0.0": {id: 2, body: "example.com/switched v1.0.0 h1:b=\n"},
	}, nil)
	sharedCache := NewMemoryCache()
	cA := NewClient(sharedCache)
	cA.GoSumDBURL = dbA.srv.URL + "/lookup"
	cA.GoSumDBKey = dbA.key
	cA.Now = func() time.Time { return baseNow }
	if rec, ok := cA.lookupGoSumRecord(context.Background(), "example.com/switched", "v1.0.0"); !ok || rec != 0 {
		t.Fatalf("verifier A lookup: got (%d, %v), want (0, true)", rec, ok)
	}
	cB := NewClient(sharedCache)
	cB.GoSumDBURL = dbB.srv.URL + "/lookup"
	cB.GoSumDBKey = dbB.key
	cB.Now = func() time.Time { return baseNow }
	if rec, ok := cB.lookupGoSumRecord(context.Background(), "example.com/switched", "v1.0.0"); !ok || rec != 2 {
		t.Fatalf("verifier B lookup on shared cache must return 2 (not verifier A's 0), got (%d, %v)", rec, ok)
	}

	// 6. Partial tile 404 must fall back to fetching the available full tile and succeed.
	fullDB := newTestGoSumDB(t, 256, map[string]testGoSumRecord{
		"/example.com/partial-fb@v1.0.0": {id: 4, body: "example.com/partial-fb v1.0.0 h1:pf=\n"},
	}, nil)
	// Build signed tree head for prefix of size 5 using fullDB's first 5 leaves.
	p5Sub1 := fullDB.levelLeaves[0][0:4]
	for len(p5Sub1) > 1 {
		next := make([][32]byte, len(p5Sub1)/2)
		for i := range next {
			next[i] = goSumNodeHash(p5Sub1[2*i], p5Sub1[2*i+1])
		}
		p5Sub1 = next
	}
	p5Root := goSumNodeHash(p5Sub1[0], fullDB.levelLeaves[0][4])
	p5Note, p5Sig := fullDB.signTree(5, p5Root)
	var sawPartialReq, sawFullFallbackReq atomic.Int32
	partialFallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lookup/example.com/partial-fb@v1.0.0":
			_, _ = fmt.Fprintf(w, "4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s", p5Note, p5Sig)
		case "/tile/8/0/000.p/5":
			sawPartialReq.Add(1)
			http.NotFound(w, r)
		case "/tile/8/0/000":
			sawFullFallbackReq.Add(1)
			buf := make([]byte, 0, 256*sha256.Size)
			for _, h := range fullDB.levelLeaves[0][:256] {
				buf = append(buf, h[:]...)
			}
			_, _ = w.Write(buf)
		default:
			http.NotFound(w, r)
		}
	}))
	defer partialFallbackSrv.Close()
	cPF := NewClient(NewMemoryCache())
	cPF.GoSumDBURL = partialFallbackSrv.URL + "/lookup"
	cPF.GoSumDBKey = fullDB.key
	cPF.Now = func() time.Time { return baseNow }
	if rec, ok := cPF.lookupGoSumRecord(context.Background(), "example.com/partial-fb", "v1.0.0"); !ok || rec != 4 {
		t.Fatalf("partial tile 404 must fall back to full tile and verify rec 4, got (%d, %v)", rec, ok)
	}
	if sawPartialReq.Load() != 1 || sawFullFallbackReq.Load() != 1 {
		t.Fatalf("expected 1 partial request and 1 full-tile fallback request, got partial=%d full=%d", sawPartialReq.Load(), sawFullFallbackReq.Load())
	}

	// 7. Signature line missing final LF must be rejected.
	verifier, ok := parseGoSumDBVerifierKey(fullDB.key)
	if !ok {
		t.Fatalf("parseGoSumDBVerifierKey failed")
	}
	noLF := fmt.Sprintf("4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s", p5Note, strings.TrimSuffix(p5Sig, "\n"))
	if _, ok := parseGoSumLookupResponse(noLF, "example.com/partial-fb", "v1.0.0", verifier); ok {
		t.Fatalf("signature line missing trailing LF must be rejected")
	}

	// 8. Historical /lookup returning size-1 tree after cutoff must NOT emit false VLT002 for record 1.
	histDB := newTestGoSumDB(t, 2, map[string]testGoSumRecord{
		"/example.com/r0@v1.0.0": {id: 0, body: "example.com/r0 v1.0.0 h1:r0=\n"},
		"/example.com/r1@v1.0.0": {id: 1, body: "example.com/r1 v1.0.0 h1:r1=\n"},
	}, nil)
	histCache := NewMemoryCache()
	// Record size-1 historical tree observed AFTER cutoff (no pre-cutoff checkpoint).
	histCache.RecordGoSumCheckpoint(histDB.keyID, baseNow.Add(-minAge+time.Hour), 1)
	histClient := NewClient(histCache)
	histClient.GoIndexURL = goIndexEmpty.URL
	histClient.GoSumDBURL = histDB.srv.URL + "/lookup"
	histClient.GoSumDBKey = histDB.key
	histClient.GoProxyURL = goProxySrv.URL
	histClient.Now = func() time.Time { return baseNow }
	gotHist := histClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/r1", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotHist) != 1 || gotHist[0].RuleID != "VLT015" {
		t.Fatalf("historical size-1 tree observed after cutoff must emit VLT015 (not false VLT002) for rec 1, got %+v", gotHist)
	}

	// 9. Repeated lookups of the same tree size (512) must NEVER evict its earliest pre-cutoff observation.
	retainDB := newTestGoSumDB(t, 512, map[string]testGoSumRecord{
		"/example.com/retained@v1.0.0": {id: 1, body: "example.com/retained v1.0.0 h1:r1=\n"},
	}, nil)
	retainCache := NewMemoryCache()
	retainCache.RecordGoSumCheckpoint(retainDB.keyID, baseNow.Add(-minAge-time.Hour), 512)
	for i := 1; i <= 260; i++ {
		retainCache.RecordGoSumCheckpoint(retainDB.keyID, baseNow.Add(-minAge+time.Duration(i)*time.Minute), 512)
	}
	retainIndex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/retained","Version":"v1.0.0","Timestamp":%q}`+"\n", baseNow.Add(-time.Hour).Format(time.RFC3339Nano))
	}))
	defer retainIndex.Close()
	retainClient := NewClient(retainCache)
	retainClient.GoIndexURL = retainIndex.URL
	retainClient.GoSumDBURL = retainDB.srv.URL + "/lookup"
	retainClient.GoSumDBKey = retainDB.key
	retainClient.GoProxyURL = goProxySrv.URL
	retainClient.Now = func() time.Time { return baseNow }
	if gotRetain := retainClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/retained", Version: "v1.0.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true}); len(gotRetain) != 0 {
		t.Fatalf("earliest observation of tree 512 must survive 260 later identical observations; want 0 findings, got %+v", gotRetain)
	}

	// 10. Earliest tag at rec 110 (>= pre-cutoff tree 100) without its own index observation must be
	// reported as unverified (NOT "within cooldown").
	noteDB := newTestGoSumDB(t, 200, map[string]testGoSumRecord{
		"/example.com/twotag@v0.1.0": {id: 110, body: "example.com/twotag v0.1.0 h1:t1=\n"},
		"/example.com/twotag@v0.2.0": {id: 120, body: "example.com/twotag v0.2.0 h1:t2=\n"},
	}, nil)
	noteIndex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"Path":"example.com/twotag","Version":"v0.2.0","Timestamp":%q}`+"\n", baseNow.Add(-time.Hour).Format(time.RFC3339Nano))
	}))
	defer noteIndex.Close()
	noteProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("v0.1.0\nv0.2.0\n"))
	}))
	defer noteProxy.Close()
	noteCache := NewMemoryCache()
	noteCache.RecordGoSumCheckpoint(noteDB.keyID, baseNow.Add(-minAge-time.Hour), 100)
	noteClient := NewClient(noteCache)
	noteClient.GoIndexURL = noteIndex.URL
	noteClient.GoSumDBURL = noteDB.srv.URL + "/lookup"
	noteClient.GoSumDBKey = noteDB.key
	noteClient.GoProxyURL = noteProxy.URL
	noteClient.Now = func() time.Time { return baseNow }
	gotNote := noteClient.CheckPackages(context.Background(), []lockfile.Package{
		{Ecosystem: lockfile.EcosystemGo, Name: "example.com/twotag", Version: "v0.2.0", File: "go.mod"},
	}, CheckOptions{MinAge: minAge, SkipOSV: true})
	if len(gotNote) != 1 || gotNote[0].RuleID != "VLT002" || strings.Contains(gotNote[0].Detail, "is within cooldown") || !strings.Contains(gotNote[0].Detail, "earliest tag publication age unverified") {
		t.Fatalf("earliest tag >= cutoff without index entry must say unverified (not within cooldown), got %+v", gotNote)
	}

	// 11. Extra trailing LF after a valid signature line must be rejected.
	extraLF := fmt.Sprintf("4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s\n", p5Note, p5Sig)
	if _, ok := parseGoSumLookupResponse(extraLF, "example.com/partial-fb", "v1.0.0", verifier); ok {
		t.Fatalf("extra blank line after valid signature must be rejected")
	}

	// 12. A full tile that fails Merkle verification must NOT stay cached; retry after server recovery succeeds on the same client.
	var serveCorruptTile atomic.Bool
	serveCorruptTile.Store(true)
	tileDB := newTestGoSumDB(t, 256, map[string]testGoSumRecord{
		"/example.com/recover@v1.0.0": {id: 7, body: "example.com/recover v1.0.0 h1:rec=\n"},
	}, nil)
	recoverSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tile/8/0/000" && serveCorruptTile.Load() {
			_, _ = w.Write(make([]byte, 256*sha256.Size))
			return
		}
		tileDB.srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer recoverSrv.Close()
	recClient := NewClient(NewMemoryCache())
	recClient.GoSumDBURL = recoverSrv.URL + "/lookup"
	recClient.GoSumDBKey = tileDB.key
	recClient.Now = func() time.Time { return baseNow }
	if _, ok := recClient.lookupGoSumRecord(context.Background(), "example.com/recover", "v1.0.0"); ok {
		t.Fatalf("corrupt full tile must fail Merkle verification")
	}
	serveCorruptTile.Store(false)
	if rec, ok := recClient.lookupGoSumRecord(context.Background(), "example.com/recover", "v1.0.0"); !ok || rec != 7 {
		t.Fatalf("same client retry after server tile recovery must refetch and succeed (rec 7), got (%d, %v)", rec, ok)
	}

	// 13. Partial-tile fallback on a 5-record tree must NOT cache the 251 unauthenticated
	// trailing entries of the full tile (even if they are corrupt); a later lookup on the same
	// client for rec 10 once the full tree is served must succeed.
	var serveCorruptTail atomic.Bool
	serveCorruptTail.Store(true)
	tailDB := newTestGoSumDB(t, 256, map[string]testGoSumRecord{
		"/example.com/tail4@v1.0.0":  {id: 4, body: "example.com/tail4 v1.0.0 h1:t4=\n"},
		"/example.com/tail10@v1.0.0": {id: 10, body: "example.com/tail10 v1.0.0 h1:t10=\n"},
	}, nil)
	t5Sub := tailDB.levelLeaves[0][0:4]
	for len(t5Sub) > 1 {
		next := make([][32]byte, len(t5Sub)/2)
		for i := range next {
			next[i] = goSumNodeHash(t5Sub[2*i], t5Sub[2*i+1])
		}
		t5Sub = next
	}
	t5Root := goSumNodeHash(t5Sub[0], tailDB.levelLeaves[0][4])
	t5Note, t5Sig := tailDB.signTree(5, t5Root)
	tailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lookup/example.com/tail4@v1.0.0":
			_, _ = fmt.Fprintf(w, "4\nexample.com/tail4 v1.0.0 h1:t4=\n\n%s\n%s", t5Note, t5Sig)
		case "/tile/8/0/000.p/5":
			http.NotFound(w, r)
		case "/tile/8/0/000":
			buf := make([]byte, 256*sha256.Size)
			if serveCorruptTail.Load() {
				// First 5 hashes valid, remaining 251 hashes all zero (corrupt!).
				for i := 0; i < 5; i++ {
					copy(buf[i*sha256.Size:], tailDB.levelLeaves[0][i][:])
				}
			} else {
				for i := 0; i < 256; i++ {
					copy(buf[i*sha256.Size:], tailDB.levelLeaves[0][i][:])
				}
			}
			_, _ = w.Write(buf)
		default:
			tailDB.srv.Config.Handler.ServeHTTP(w, r)
		}
	}))
	defer tailSrv.Close()
	tailClient := NewClient(NewMemoryCache())
	tailClient.GoSumDBURL = tailSrv.URL + "/lookup"
	tailClient.GoSumDBKey = tailDB.key
	tailClient.Now = func() time.Time { return baseNow }
	if rec, ok := tailClient.lookupGoSumRecord(context.Background(), "example.com/tail4", "v1.0.0"); !ok || rec != 4 {
		t.Fatalf("partial fallback lookup for tail4 must succeed, got (%d, %v)", rec, ok)
	}
	tailClient.goSumTileMu.Lock()
	cachedTilesCount := len(tailClient.goSumTiles)
	tailClient.goSumTileMu.Unlock()
	if cachedTilesCount != 0 {
		t.Fatalf("partial-tile fallback must not populate shared full-tile cache, got %d entries", cachedTilesCount)
	}
	serveCorruptTail.Store(false)
	if rec, ok := tailClient.lookupGoSumRecord(context.Background(), "example.com/tail10", "v1.0.0"); !ok || rec != 10 {
		t.Fatalf("later lookup for tail10 on same client after server recovers must succeed (rec 10), got (%d, %v)", rec, ok)
	}

	// 14. A second signature line with invalid Base64, Unicode whitespace (U+00A0), or invalid UTF-8
	// in its signer name after a valid signature must be rejected.
	badSecondSig := fmt.Sprintf("4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s\u2014 other.signer !!!invalid-base64!!!\n", p5Note, p5Sig)
	if _, ok := parseGoSumLookupResponse(badSecondSig, "example.com/partial-fb", "v1.0.0", verifier); ok {
		t.Fatalf("second signature line with invalid Base64 must be rejected even after a valid signature")
	}
	validDummyB64 := base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	nbspSignerSig := fmt.Sprintf("4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s\u2014 other\u00a0signer %s\n", p5Note, p5Sig, validDummyB64)
	if _, ok := parseGoSumLookupResponse(nbspSignerSig, "example.com/partial-fb", "v1.0.0", verifier); ok {
		t.Fatalf("second signature line with U+00A0 in signer name must be rejected")
	}
	badUTF8SignerSig := fmt.Sprintf("4\nexample.com/partial-fb v1.0.0 h1:pf=\n\n%s\n%s\u2014 bad\xffsigner %s\n", p5Note, p5Sig, validDummyB64)
	if _, ok := parseGoSumLookupResponse(badUTF8SignerSig, "example.com/partial-fb", "v1.0.0", verifier); ok {
		t.Fatalf("second signature line with invalid UTF-8 in signer name must be rejected")
	}

	// 15. Verifier keys with leading/trailing Unicode or ASCII whitespace must be rejected
	// (never silently trimmed), and Client.GoSumDBKey with leading whitespace must fail closed.
	for _, badKey := range []string{
		"\u00a0" + defaultGoSumDBKey,
		" " + defaultGoSumDBKey,
		defaultGoSumDBKey + "\u00a0",
		defaultGoSumDBKey + "\n",
		"   ",
	} {
		if _, ok := parseGoSumDBVerifierKey(badKey); ok {
			t.Fatalf("parseGoSumDBVerifierKey(%q) must return false", badKey)
		}
	}
	badKeyClient := NewClient(NewMemoryCache())
	badKeyClient.GoSumDBURL = dbA.srv.URL + "/lookup"
	badKeyClient.GoSumDBKey = "\u00a0" + dbA.key
	badKeyClient.Now = func() time.Time { return baseNow }
	if _, ok := badKeyClient.lookupGoSumRecord(context.Background(), "example.com/switched", "v1.0.0"); ok {
		t.Fatalf("Client with leading U+00A0 in GoSumDBKey must fail closed")
	}
}

func TestDuplicateArtifactAndIntegrityMerge(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-60 * 24 * time.Hour).Format(time.RFC3339)

	// PyPI returns both files, with the second sdist having a mismatched digest compared
	// to the second duplicate lockfile entry. Merging must preserve both ArtifactURLs and
	// both Integrity entries without mutating caller slices and fail closed as VLT015.
	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"info": map[string]any{"name": "dup-pkg", "version": "1.0.0"},
			"urls": []map[string]any{
				{
					"filename":        "dup_pkg-1.0.0-py3-none-any.whl",
					"packagetype":     "bdist_wheel",
					"url":             "https://files.pythonhosted.org/packages/aa/bb/dup_pkg-1.0.0-py3-none-any.whl",
					"upload_time_iso": oldTime,
					"digests":         map[string]string{"sha256": strings.Repeat("a", 64)},
				},
				{
					"filename":        "dup_pkg-1.0.0.tar.gz",
					"packagetype":     "sdist",
					"url":             "https://files.pythonhosted.org/packages/cc/dd/dup_pkg-1.0.0.tar.gz",
					"upload_time_iso": oldTime,
					"digests":         map[string]string{"sha256": strings.Repeat("c", 64)},
				},
			},
		})
	}))
	defer pypiSrv.Close()

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responses": []map[string]any{
				{"version": map[string]string{"publishedAt": oldTime}},
			},
		})
	}))
	defer depsSrv.Close()

	client := NewClient(NewMemoryCache())
	client.PyPIURL = pypiSrv.URL
	client.DepsDevURL = depsSrv.URL
	client.Now = func() time.Time { return now }

	origArts := []string{"https://files.pythonhosted.org/packages/aa/bb/dup_pkg-1.0.0-py3-none-any.whl"}
	pkgs := []lockfile.Package{
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "dup-pkg",
			Version:      "1.0.0",
			File:         "uv.lock",
			ArtifactURLs: origArts,
			Integrity:    "https://files.pythonhosted.org/packages/aa/bb/dup_pkg-1.0.0-py3-none-any.whl=sha256:" + strings.Repeat("a", 64),
		},
		{
			Ecosystem:    lockfile.EcosystemPyPI,
			Name:         "dup-pkg",
			Version:      "1.0.0",
			File:         "uv.lock",
			ArtifactURLs: []string{"https://files.pythonhosted.org/packages/cc/dd/dup_pkg-1.0.0.tar.gz"},
			Integrity:    "https://files.pythonhosted.org/packages/cc/dd/dup_pkg-1.0.0.tar.gz=sha256:" + strings.Repeat("b", 64),
		},
	}

	got := client.CheckPackages(context.Background(), pkgs, CheckOptions{
		MinAge:  7 * 24 * time.Hour,
		SkipOSV: true,
	})
	if len(origArts) != 1 {
		t.Fatalf("caller ArtifactURLs slice was mutated: len=%d", len(origArts))
	}
	if len(got) == 0 || got[0].RuleID != "VLT015" || !strings.Contains(got[0].Detail, "dup_pkg-1.0.0.tar.gz") {
		t.Fatalf("expected VLT015 for mismatched second duplicate artifact digest, got %+v", got)
	}
}

func TestYarnLockLookups(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	const lock = `# yarn lockfile v1


"app-lib@link:./lib":
  version "0.0.0"

corp@^1.0.0:
  version "1.0.0"
  resolved "https://npm.corp.example/corp/-/corp-1.0.0.tgz"

"fresh-alias@npm:fresh-pkg@^2.0.0":
  version "2.0.0"
  resolved "https://registry.yarnpkg.com/fresh-pkg/-/fresh-pkg-2.0.0.tgz"

from-git@owner/from-git:
  version "1.0.0"
  resolved "https://codeload.github.com/owner/from-git/tar.gz/d8b93b1c20d4820323477f2c60db016ab3e73192"

old-pkg@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/old-pkg/-/old-pkg-1.0.0.tgz"

wanted@^1.0.0, "wanted@npm:replacement@3.0.0":
  version "3.0.0"
  resolved "https://registry.yarnpkg.com/replacement/-/replacement-3.0.0.tgz"
`
	pkgs, err := lockfile.Parse("yarn.lock", []byte(lock))
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	depsQueried, osvQueried := map[string]bool{}, map[string]bool{}
	depsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Requests []struct {
				VersionKey map[string]string `json:"versionKey"`
			} `json:"requests"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		responses := []map[string]any{}
		mu.Lock()
		defer mu.Unlock()
		for _, q := range req.Requests {
			depsQueried[q.VersionKey["name"]] = true
			age := 400 * 24 * time.Hour
			if q.VersionKey["name"] == "fresh-pkg" {
				age = 24 * time.Hour
			}
			responses = append(responses, map[string]any{
				"request": map[string]any{"versionKey": q.VersionKey},
				"version": map[string]string{"publishedAt": now.Add(-age).Format(time.RFC3339)},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": responses})
	}))
	defer depsServer.Close()
	osvServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		for _, q := range req.Queries {
			osvQueried[q.Package.Name] = true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": make([]struct{}, len(req.Queries))})
	}))
	defer osvServer.Close()
	npmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":     strings.TrimPrefix(r.URL.Path, "/"),
			"versions": map[string]any{"1.0.0": map[string]any{}, "2.0.0": map[string]any{}, "3.0.0": map[string]any{}},
		})
	}))
	defer npmServer.Close()

	client := NewClient(NewMemoryCache())
	client.DepsDevURL, client.OSVURL, client.NPMURL = depsServer.URL, osvServer.URL, npmServer.URL
	client.Now = func() time.Time { return now }
	details := map[string]string{}
	var got []string
	for _, f := range client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour}) {
		got = append(got, f.RuleID+" "+f.Package)
		details[f.Package] = f.Detail
	}
	slices.Sort(got)
	if want := []string{"VLT002 fresh-pkg", "VLT004 corp", "VLT004 from-git", "VLT004 replacement"}; !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
	if strings.Contains(details["replacement"], "instead of the default") || !strings.Contains(details["corp"], "https://npm.corp.example instead of the default") {
		t.Errorf("only corp comes from another registry, got %q", details)
	}
	want := map[string]bool{"fresh-pkg": true, "old-pkg": true, "replacement": true}
	if !maps.Equal(depsQueried, want) || !maps.Equal(osvQueried, want) {
		t.Errorf("queried deps.dev=%v OSV=%v, want the real registry names %v", depsQueried, osvQueried, want)
	}
}

func TestYarnReviewRegressionFindings(t *testing.T) {
	const sha = "71a831146ee02732b4a61d2d3c11204564753454"
	client := NewClient(NewMemoryCache())

	// Finding 1: spoofed %2f@ userinfo triggers HIGH VLT004 in check and CRITICAL same-version swap in diff,
	// while legitimate /@scope%2fname/ passes with 0 findings.
	for _, host := range []string{"registry.npmjs.org", "registry.yarnpkg.com"} {
		spoofLock := "# yarn lockfile v1\n\n\n\"@evil.example/pkg@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://" + host + "%2f@evil.example/pkg/-/pkg-1.0.0.tgz#" + sha + "\"\n  integrity sha512-abc==\n"
		spoofPkgs, err := lockfile.Parse("yarn.lock", []byte(spoofLock))
		if err != nil {
			t.Fatalf("%s spoof parse: %v", host, err)
		}
		checkFindings := client.CheckPackages(context.Background(), spoofPkgs, CheckOptions{Offline: true})
		if len(checkFindings) != 1 || checkFindings[0].RuleID != "VLT004" || checkFindings[0].Severity != finding.SeverityHigh {
			t.Fatalf("%s spoof check: want 1 HIGH VLT004, got %+v", host, checkFindings)
		}

		baseLock := "# yarn lockfile v1\n\n\n\"@evil.example/pkg@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://" + host + "/@evil.example/pkg/-/pkg-1.0.0.tgz#" + sha + "\"\n  integrity sha512-abc==\n"
		basePkgs, err := lockfile.Parse("yarn.lock", []byte(baseLock))
		if err != nil {
			t.Fatalf("%s base parse: %v", host, err)
		}
		diffPkgs := lockfile.DiffAddedOrUpdated(basePkgs, spoofPkgs)
		diffFindings := client.CheckPackages(context.Background(), diffPkgs, CheckOptions{Offline: true})
		if len(diffFindings) != 1 || diffFindings[0].RuleID != "VLT004" || diffFindings[0].Severity != finding.SeverityCritical || !strings.Contains(diffFindings[0].Title, "Package source changed") {
			t.Fatalf("%s spoof diff: want 1 CRITICAL same-version source swap VLT004, got %+v", host, diffFindings)
		}
	}

	benignEncoded := "# yarn lockfile v1\n\n\n\"@scope/name@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/@scope%2fname/-/name-1.0.0.tgz#" + sha + "\"\n"
	benignPkgs, err := lockfile.Parse("yarn.lock", []byte(benignEncoded))
	if err != nil {
		t.Fatalf("benign encoded scope parse: %v", err)
	}
	if fs := client.CheckPackages(context.Background(), benignPkgs, CheckOptions{Offline: true}); len(fs) != 0 {
		t.Fatalf("benign encoded scope check: want 0 findings, got %+v", fs)
	}

	// Finding 4: Yarn 4.9+ @std/assert@jsr:1.0.19 passes cleanly with 0 findings, while forged jsr: mismatch triggers CRITICAL VLT004.
	sum := "10c0/" + strings.Repeat("a", 128)
	validJSR := "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\"@std/assert@jsr:^1.0.0\":\n  version: 1.0.19\n  resolution: \"@std/assert@jsr:1.0.19\"\n  checksum: " + sum + "\n  languageName: node\n  linkType: hard\n"
	jsrPkgs, err := lockfile.Parse("yarn.lock", []byte(validJSR))
	if err != nil {
		t.Fatalf("valid JSR parse: %v", err)
	}
	if len(jsrPkgs) != 1 || jsrPkgs[0].Name != "@jsr/std__assert" || jsrPkgs[0].Version != "1.0.19" {
		t.Fatalf("valid JSR parsed = %+v, want @jsr/std__assert@1.0.19", jsrPkgs)
	}
	if fs := client.CheckPackages(context.Background(), jsrPkgs, CheckOptions{Offline: true}); len(fs) != 0 {
		t.Fatalf("valid JSR offline check: want 0 findings, got %+v", fs)
	}

	forgedJSR := "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\"@std/assert@jsr:^1.0.0\":\n  version: 1.0.19\n  resolution: \"@evil/assert@jsr:1.0.19\"\n  checksum: " + sum + "\n  languageName: node\n  linkType: hard\n"
	forgedPkgs, err := lockfile.Parse("yarn.lock", []byte(forgedJSR))
	if err != nil {
		t.Fatalf("forged JSR parse: %v", err)
	}
	forgedFindings := client.CheckPackages(context.Background(), forgedPkgs, CheckOptions{Offline: true})
	if len(forgedFindings) != 1 || forgedFindings[0].RuleID != "VLT004" || forgedFindings[0].Severity != finding.SeverityCritical {
		t.Fatalf("forged JSR check: want 1 CRITICAL VLT004, got %+v", forgedFindings)
	}

	// Finding 5: edited .patch file (hash= + checksum: change, and hash= change + checksum deletion) triggers CRITICAL VLT004 in diff.
	sumA := "10c0/" + strings.Repeat("a", 128)
	sumB := "10c0/" + strings.Repeat("b", 128)
	sumC := "10c0/" + strings.Repeat("c", 128)
	makePatched := func(hash, patchSum string) string {
		s := "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n" +
			"\"ms@npm:^2.0.0\":\n  version: 2.1.3\n  resolution: \"ms@npm:2.1.3\"\n  checksum: " + sumA + "\n  languageName: node\n  linkType: hard\n\n" +
			"\"ms@patch:ms@npm%3A^2.0.0#./ms.patch\":\n  version: 2.1.3\n  resolution: \"ms@patch:ms@npm%3A2.1.3#./ms.patch::version=2.1.3&hash=" + hash + "\"\n"
		if patchSum != "" {
			s += "  checksum: " + patchSum + "\n"
		}
		return s + "  languageName: node\n  linkType: hard\n"
	}
	basePatchPkgs, err := lockfile.Parse("yarn.lock", []byte(makePatched("b5f058", sumB)))
	if err != nil {
		t.Fatal(err)
	}
	editedPatchPkgs, err := lockfile.Parse("yarn.lock", []byte(makePatched("deadbe", sumC)))
	if err != nil {
		t.Fatal(err)
	}
	editedFindings := client.CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(basePatchPkgs, editedPatchPkgs), CheckOptions{Offline: true})
	if len(editedFindings) != 1 || editedFindings[0].RuleID != "VLT004" || editedFindings[0].Severity != finding.SeverityCritical || !strings.Contains(editedFindings[0].Title, "integrity hash changed") {
		t.Fatalf("edited patch diff: want 1 CRITICAL integrity hash changed VLT004, got %+v", editedFindings)
	}

	deletedSumPkgs, err := lockfile.Parse("yarn.lock", []byte(makePatched("deadbe", "")))
	if err != nil {
		t.Fatal(err)
	}
	deletedFindings := client.CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(basePatchPkgs, deletedSumPkgs), CheckOptions{Offline: true})
	if len(deletedFindings) != 1 || deletedFindings[0].RuleID != "VLT004" || deletedFindings[0].Severity != finding.SeverityCritical || !strings.Contains(deletedFindings[0].Title, "integrity hash removed") {
		t.Fatalf("edited patch + deleted checksum diff: want 1 CRITICAL integrity hash removed VLT004, got %+v", deletedFindings)
	}
}
