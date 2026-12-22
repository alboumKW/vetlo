package registry

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestGoSumCheckpointRetentionAcrossSaves(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	key := builtInGoSumAnchor.KeyID
	path := filepath.Join(t.TempDir(), "publish-cache.json")
	cache, other := OpenCache(path), OpenCache(path)

	cache.RecordGoSumCheckpoint(key, now.Add(-90*day), 100)
	cache.RecordGoSumCheckpoint(key, now.Add(-8*day), 1000)
	for i := 1; i <= 2*maxGoSumCheckpoints; i++ {
		cache.RecordGoSumCheckpoint(key, now.Add(-7*day+time.Duration(i)*time.Minute), 1000+int64(i))
	}

	check := func(cache *PublishCache) {
		t.Helper()
		client := NewClient(cache)
		client.GoIndexURL, client.GoSumDBURL = "", "" // Exclude the index and built-in anchor.
		for _, tc := range []struct {
			age  time.Duration
			want int64
		}{
			{7 * day, 1000},
			{8 * day, 1000},
			{8*day + time.Nanosecond, 100},
			{90*day + time.Nanosecond, 0},
		} {
			got := client.resolveGoSumCutoff(context.Background(), tc.age, now)
			if got.Valid != (tc.want > 0) || got.CutoffRec != tc.want {
				t.Errorf("age %v: got cutoff %+v, want tree size %d", tc.age, got, tc.want)
			}
		}
	}
	check(cache)

	// A second writer saved another verifier's history after this cache was opened.
	other.RecordGoSumCheckpoint("other", now.Add(-8*day), 5000)
	if err := other.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cache.Save(); err != nil {
		t.Fatal(err)
	}
	reopened := OpenCache(path)
	check(reopened)
	if cps := reopened.GoSumCheckpoints("other"); len(cps) != 1 || cps[0].TreeSize != 5000 {
		t.Fatalf("lost the other verifier's checkpoint: %+v", cps)
	}
	if len(reopened.goSumCheckpoints) > maxGoSumCheckpoints {
		t.Fatalf("reopened cache has %d checkpoints", len(reopened.goSumCheckpoints))
	}
}

func TestGoSumCheckpointRetentionUnderSustainedTraffic(t *testing.T) {
	const hours = 120 * 24
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cache := NewMemoryCache()
	key := builtInGoSumAnchor.KeyID
	for i := 0; i <= hours; i++ {
		cache.RecordGoSumCheckpoint(key, start.Add(time.Duration(i)*time.Hour), int64(i+1))
	}
	cps := cache.GoSumCheckpoints(key)
	if len(cps) < 2 || len(cps) > maxGoSumCheckpoints || len(cache.goSumCheckpointAdd) > maxGoSumCheckpoints {
		t.Fatalf("unexpected history sizes: %d retained, %d pending", len(cps), len(cache.goSumCheckpointAdd))
	}
	if cps[0].TreeSize != 1 || cps[len(cps)-1].TreeSize != hours+1 {
		t.Fatalf("lost an endpoint: first %+v, last %+v", cps[0], cps[len(cps)-1])
	}
	for _, cp := range cps {
		if !cp.ObservedAt.Equal(start.Add(time.Duration(cp.TreeSize-1) * time.Hour)) {
			t.Fatalf("changed observation time for tree %d: %v", cp.TreeSize, cp.ObservedAt)
		}
	}

	// Hourly traffic must leave evidence near each cutoff, even after many compactions.
	client := NewClient(cache)
	client.GoIndexURL, client.GoSumDBURL = "", ""
	now := start.Add(hours * time.Hour)
	for _, days := range []int64{2, 7, 30, 90} {
		age := time.Duration(days) * 24 * time.Hour
		got := client.resolveGoSumCutoff(context.Background(), age, now)
		last := hours + 1 - days*24
		first := last - days*24/10
		if !got.Valid || got.CutoffRec > last || got.CutoffRec < first {
			t.Errorf("age %v: got cutoff %+v, want tree size in [%d, %d]", age, got, first, last)
		}
	}
}

func TestGoSumCheckpointRetentionAcrossVerifiers(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	history := []GoSumCheckpoint{
		{KeyID: "b", ObservedAt: start, TreeSize: 100},
		{KeyID: "a", ObservedAt: start.Add(time.Hour), TreeSize: 1},
		{KeyID: "b", ObservedAt: start.Add(2 * time.Hour), TreeSize: 200},
		{KeyID: "a", ObservedAt: start.Add(3 * time.Hour), TreeSize: 2},
		{KeyID: "b", ObservedAt: start.Add(4 * time.Hour), TreeSize: 300},
		{KeyID: "a", ObservedAt: start.Add(5 * time.Hour), TreeSize: 3},
	}
	// Preserve both endpoints per verifier, falling back to the newest when necessary.
	endpoints := []GoSumCheckpoint{history[0], history[1], history[4], history[5]}
	for limit := len(endpoints); limit > 0; limit-- {
		got := normalizeGoSumCheckpoints(history, limit)
		want := endpoints[len(endpoints)-limit:]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("limit %d: got %+v, want %+v", limit, got, want)
		}
	}
}
