package registry

import (
	"context"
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

func TestRegistryWorkersRejoinAfterCratesDrain(t *testing.T) {
	var pkgs []lockfile.Package
	for range 4 {
		pkgs = append(pkgs, lockfile.Package{Ecosystem: lockfile.EcosystemCargo})
	}
	for range 3 * maxFallbackWorkers {
		pkgs = append(pkgs, lockfile.Package{Ecosystem: lockfile.EcosystemPyPI})
	}
	// The first wave of Python lookups can finish only once every worker
	// has joined them. No wall-clock throughput assumption is needed.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var crates, python atomic.Int32
	full := make(chan struct{})
	runRegistryLookups(ctx, pkgs, func(p lockfile.Package) {
		if p.Ecosystem == lockfile.EcosystemCargo {
			crates.Add(1)
			return
		}
		if python.Add(1) == maxFallbackWorkers {
			close(full)
		}
		select {
		case <-full:
		case <-ctx.Done():
		}
	})
	if ctx.Err() != nil || crates.Load() != 4 || python.Load() != 3*maxFallbackWorkers {
		t.Fatalf("workers did not drain both queues: crates=%d python=%d err=%v", crates.Load(), python.Load(), ctx.Err())
	}
}

func TestRecentCratesLeaveWorkersForNPM(t *testing.T) {
	const count = 30
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	npmReady := make(chan struct{})
	var crateCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/demo/2.0.0":
			fmt.Fprint(w, `{"name":"demo","version":"2.0.0"}`)
		case "/npm/demo":
			close(npmReady)
			fmt.Fprint(w, `{"name":"demo","versions":{"1.0.0":{},"2.0.0":{}},"time":{"created":"2018-01-01T00:00:00Z"}}`)
		default:
			crateCalls.Add(1)
			if r.URL.Query().Get("include") != "default_version" {
				t.Errorf("missing default release request: %s", r.URL)
			}
			// A shared queue with all workers blocked on Cargo cannot reach npm.
			select {
			case <-npmReady:
			case <-ctx.Done():
				return
			}
			name := strings.TrimPrefix(r.URL.Path, "/crates/")
			fmt.Fprintf(w, `{"crate":{"id":%[1]q,"name":%[1]q,"created_at":"2018-01-01T00:00:00Z","default_version":"2.0.0","versions":null},
				"versions":[{"crate":%[1]q,"num":"2.0.0","yanked":false,"created_at":"2026-12-23T00:00:00Z"}]}`, name)
		}
	}))
	defer srv.Close()
	defer cancel()
	c := NewClient(NewMemoryCache())
	c.Now = func() time.Time { return now }
	c.CratesURL, c.NPMURL = srv.URL+"/crates", srv.URL+"/npm"
	var pkgs []lockfile.Package
	for i := range count {
		pkgs = append(pkgs, lockfile.Package{Ecosystem: lockfile.EcosystemCargo, Name: fmt.Sprintf("crate-%d", i), Version: "2.0.0", File: "Cargo.lock"})
	}
	pkgs = append(pkgs, lockfile.Package{Ecosystem: lockfile.EcosystemNPM, Name: "demo", Version: "2.0.0", File: "package-lock.json"})
	for _, p := range pkgs {
		c.Cache.Set(publishCacheKey(p), now.Add(-24*time.Hour))
	}
	got := c.CheckPackages(ctx, pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour, SkipOSV: true})
	if len(got) != len(pkgs) || crateCalls.Load() != count {
		t.Fatalf("got %d findings and %d crate requests, want %d and %d", len(got), crateCalls.Load(), len(pkgs), count)
	}
	for _, f := range got {
		if f.RuleID != "VLT002" || f.Severity != finding.SeverityMedium {
			t.Fatalf("expected a recent release notice, got %+v", f)
		}
	}
}

func TestCrateInspectionRequiresExactReleaseAndCreationDate(t *testing.T) {
	const (
		old     = `{"name":"test","created_at":"2018-01-01T00:00:00Z","yanked":false}`
		target  = `{"crate":"test","num":"1.0.0","yanked":false}`
		yanked  = `{"crate":"test","num":"1.0.0","yanked":true}`
		foreign = `{"crate":"other","num":"1.0.0","yanked":false}`
		other   = `{"crate":"test","num":"1.0.0+build","yanked":false}`
	)
	for _, tt := range []struct {
		name, crate, versions, fallback string
		inspected, high                 bool
	}{
		{"selected release yanked", old, other + "," + yanked, "", true, true},
		{"missing crate date", `{"name":"test"}`, target, "", false, false},
		{"invalid date retains yank", `{"name":"test","created_at":"bad"}`, yanked, "", false, true},
		{"wrong crate metadata", `{"name":"other","created_at":"2018-01-01T00:00:00Z"}`, target, target, false, false},
		{"different version", old, other, yanked, true, true},
		{"different crate", old, foreign, yanked, true, true},
		{"unknown crate", old, `{"num":"1.0.0","yanked":false}`, yanked, true, true},
		{"conflicting entries", old, target + "," + yanked, "null", false, false},
		{"missing yank", old, `{"crate":"test","num":"1.0.0"}`, target, true, false},
		{"null yank", old, `{"crate":"test","num":"1.0.0","yanked":null}`, "{}", false, false},
		{"singular field ignored", old, "", yanked, true, true},
		{"fallback wrong crate", old, "", foreign, false, false},
		{"fallback wrong version", old, "", other, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/test":
					fmt.Fprintf(w, `{"crate":%s,"versions":[%s],"version":{"yanked":false}}`, tt.crate, tt.versions)
				case "/test/1.0.0":
					requests.Add(1)
					fmt.Fprintf(w, `{"version":%s}`, tt.fallback)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			c := NewClient(NewMemoryCache())
			c.CratesURL = srv.URL
			p := lockfile.Package{Ecosystem: lockfile.EcosystemCargo, Name: "test", Version: "1.0.0"}
			got := c.inspectRecentCrate(t.Context(), p, 7*24*time.Hour, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
			wantCalls := int32(0)
			if tt.fallback != "" {
				wantCalls = 1
			}
			if got.Inspected != tt.inspected || got.HighRisk != tt.high || requests.Load() != wantCalls {
				t.Fatalf("got %+v and %d fallback requests, want inspected=%v high=%v requests=%d", got, requests.Load(), tt.inspected, tt.high, wantCalls)
			}
		})
	}
}

func TestCanceledCrateLookupDoesNotReserveAnotherSlot(t *testing.T) {
	c := NewClient(NewMemoryCache())
	next := time.Now().Add(time.Hour)
	c.cratesNext = next
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c.paceCratesRequest(ctx) || c.cratesNext != next {
		t.Fatalf("canceled request changed next slot from %v to %v", next, c.cratesNext)
	}
}
