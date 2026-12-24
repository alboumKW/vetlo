package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

func fullGoSumHistory(now time.Time) []GoSumCheckpoint {
	key := builtInGoSumAnchor.KeyID
	var points []GoSumCheckpoint
	// Only size 1001 covers record 1000 at the seven-day cutoff.
	for i := 0; i < 3; i++ {
		at := now.Add(-168*time.Hour + time.Duration(15*i-20)*time.Minute)
		points = append(points, GoSumCheckpoint{key, at, 1000 + int64(i)})
	}
	for i := 0; i < 253; i++ {
		at := now.Add(time.Duration(i-252) * 30 * time.Minute)
		points = append(points, GoSumCheckpoint{key, at, 1003 + int64(i)})
	}
	return points
}

func TestGoSumRecordCoverageAcrossRestart(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "cache.json")
	cache := OpenCache(path)
	key := builtInGoSumAnchor.KeyID
	pkg := lockfile.Package{Ecosystem: lockfile.EcosystemGo, Name: "example.com/lib", Version: "v1.0.0", File: "go.mod"}
	history := fullGoSumHistory(now)
	for _, cp := range history {
		cache.RecordGoSumCheckpoint(cp.KeyID, cp.ObservedAt, cp.TreeSize)
	}
	cache.SetGoSumRecord(goSumCacheKey(key, pkg.Name, pkg.Version), 1000)
	save := func() {
		t.Helper()
		if err := cache.Save(); err != nil {
			t.Fatal(err)
		}
		cache = OpenCache(path)
	}
	check := func(age time.Duration, wantPass bool) {
		t.Helper()
		client := NewClient(cache)
		client.GoSumDBURL, client.GoIndexURL = "", ""
		client.Now = func() time.Time { return now }
		got := client.CheckPackages(context.Background(), []lockfile.Package{pkg}, CheckOptions{MinAge: age, SkipOSV: true})
		if wantPass && len(got) != 0 || !wantPass && (len(got) != 1 || got[0].RuleID != "VLT015") {
			t.Errorf("age %s, want pass=%t, got %+v", age, wantPass, got)
		}
	}
	save()
	check(168*time.Hour, true)
	now = now.Add(time.Minute)
	cache.RecordGoSumCheckpoint(key, now, 1256)
	save()
	check(168*time.Hour, true)
	boundary := now.Sub(history[1].ObservedAt)
	check(boundary, true)
	check(boundary+time.Nanosecond, false)
	if len(cache.goSumCheckpoints) != maxGoSumCheckpoints || len(cache.goSumCoverage) != 1 || cache.goSumCoverage[0] != history[1] {
		t.Fatalf("shared history=%d, record coverage=%+v", len(cache.goSumCheckpoints), cache.goSumCoverage)
	}
}

func TestGoSumRecordCoverageMergeAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 789, time.UTC)
	path := filepath.Join(t.TempDir(), "cache.json")
	history := fullGoSumHistory(now)
	key := builtInGoSumAnchor.KeyID
	record := goSumCacheKey(key, "example.com/lib", "v1.0.0")
	data, err := json.Marshal(publishCacheDisk{Version: 4, GoSumCheckpoints: history})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// One writer contributes the record. The other compacts its own copy
	// of the old history without knowing that the record was added.
	a, b := OpenCache(path), OpenCache(path)
	a.SetGoSumRecord(record, 1000)
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	b.RecordGoSumCheckpoint(key, now.Add(time.Minute), 1256)
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	cache := OpenCache(path)
	if got := cache.goSumCheckpointAt(key, history[1].ObservedAt).TreeSize; got != 1001 {
		t.Fatalf("merged cutoff = %d, want 1001", got)
	}
	if got := cache.goSumCheckpointAt(key, history[1].ObservedAt.Add(-time.Nanosecond)).TreeSize; got != 1000 {
		t.Fatalf("observation was backdated, got cutoff %d", got)
	}
	// The same record number for another verifier cannot retain this proof.
	cache.maxEntries = 1
	cache.SetGoSumRecord(goSumCacheKey("another", "example.com/lib", "v1.0.0"), 1000)
	if err := cache.Save(); err != nil {
		t.Fatal(err)
	}
	cache = OpenCache(path)
	if _, ok := cache.GetGoSumRecord(record); ok || len(cache.goSumCoverage) != 0 {
		t.Fatalf("evicted record or its coverage survived: %+v, %+v", cache.goSumRecords, cache.goSumCoverage)
	}
	if got := cache.goSumCheckpointAt("another", now).TreeSize; got != 0 {
		t.Fatalf("other verifier inherited cutoff %d", got)
	}
}

func TestGoSumRecordCoverageUnderSustainedTraffic(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	key := builtInGoSumAnchor.KeyID
	path := filepath.Join(t.TempDir(), "cache.json")
	cache := OpenCache(path)
	cache.SetGoSumRecord(goSumCacheKey(key, "example.com/lib", "v1.0.0"), 100)
	for i := 0; i <= 60*24; i++ {
		cache.RecordGoSumCheckpoint(key, start.Add(time.Duration(i)*time.Hour), int64(i+1))
	}
	check := func(c *PublishCache) {
		t.Helper()
		if got := c.goSumCheckpointAt(key, start.Add(100*time.Hour)).TreeSize; got != 101 {
			t.Errorf("cutoff after repeated compaction = %d, want 101", got)
		}
		if len(c.goSumCoverage) > len(c.goSumRecords) || len(c.goSumCheckpoints) > maxGoSumCheckpoints || len(c.goSumEvicted) > maxGoSumCheckpoints {
			t.Errorf("unbounded history: %d extra, %d shared, %d pending", len(c.goSumCoverage), len(c.goSumCheckpoints), len(c.goSumEvicted))
		}
	}
	check(cache)
	if err := cache.Save(); err != nil {
		t.Fatal(err)
	}
	check(OpenCache(path))
}

func TestGoSumRecordCoverageDuringLookup(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "cache.json")
	cache := OpenCache(path)
	pkg := lockfile.Package{Ecosystem: lockfile.EcosystemGo, Name: "example.com/lib", Version: "v1.0.0", File: "go.mod"}
	var db *testGoSumDB
	db = newTestGoSumDB(t, 2000, map[string]testGoSumRecord{
		"/example.com/lib@v1.0.0": {id: 1000, body: "example.com/lib v1.0.0 h1:test=\n"},
	}, func(http.ResponseWriter, *http.Request) bool {
		// Other lookups compact the history while this record is in flight.
		for i := 0; i < maxGoSumCheckpoints; i++ {
			cache.RecordGoSumCheckpoint(db.keyID, now.Add(time.Duration(i+1)*time.Second), 1256+int64(i))
		}
		return false
	})
	for _, cp := range fullGoSumHistory(now) {
		cache.RecordGoSumCheckpoint(db.keyID, cp.ObservedAt, cp.TreeSize)
	}
	client := NewClient(cache)
	client.GoSumDBKey, client.GoIndexURL, client.GoSumDBURL = db.key, "", db.srv.URL+"/lookup"
	client.Now = func() time.Time { return now.Add(5 * time.Minute) }
	opts := CheckOptions{MinAge: 168 * time.Hour, SkipOSV: true}
	if got := client.CheckPackages(context.Background(), []lockfile.Package{pkg}, opts); len(got) != 0 {
		t.Fatalf("first lookup: %+v", got)
	}
	client.Cache = OpenCache(path)
	client.GoSumDBURL = ""
	if got := client.CheckPackages(context.Background(), []lockfile.Package{pkg}, opts); len(got) != 0 {
		t.Fatalf("cached lookup: %+v", got)
	}
}
