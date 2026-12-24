package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxCacheFileBytes   = 16 * 1024 * 1024
	maxCacheEntries     = 50000
	maxGoSumCheckpoints = 256
	publishCacheVersion = 5
	npmCachePrefix      = "npm:v2:"
)

type GoSumCheckpoint struct {
	KeyID      string    `json:"key_id,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	TreeSize   int64     `json:"tree_size"`
}

type publishCacheDisk struct {
	Version          int               `json:"version,omitempty"`
	Entries          map[string]string `json:"entries,omitempty"`
	GoSumRecords     map[string]int64  `json:"go_sum_records,omitempty"`
	GoSumCheckpoints []GoSumCheckpoint `json:"go_sum_checkpoints,omitempty"`
	GoSumCoverage    []GoSumCheckpoint `json:"go_sum_coverage,omitempty"`
}

type PublishCache struct {
	path               string
	maxEntries         int
	saveSem            chan struct{}
	mu                 sync.RWMutex
	entries            map[string]time.Time
	updates            map[string]time.Time
	goSumRecords       map[string]int64
	goSumUpdates       map[string]int64
	goSumCheckpoints   []GoSumCheckpoint
	goSumCheckpointAdd []GoSumCheckpoint
	goSumCoverage      []GoSumCheckpoint
	goSumEvicted       []GoSumCheckpoint
	dirty              bool
	gen                uint64
}

func isLegacyPublishCacheKey(k string) bool {
	if k == "" || strings.HasPrefix(k, "go:") {
		return true
	}
	if strings.HasPrefix(k, "npm:") && !strings.HasPrefix(k, npmCachePrefix) {
		return true
	}
	return false
}

func OpenDefaultCache() *PublishCache {
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		return NewMemoryCache()
	}
	return OpenCache(filepath.Join(dir, "vetlo", "publish-cache.json"))
}

func NewMemoryCache() *PublishCache {
	return &PublishCache{
		maxEntries:   maxCacheEntries,
		saveSem:      make(chan struct{}, 1),
		entries:      map[string]time.Time{},
		updates:      map[string]time.Time{},
		goSumRecords: map[string]int64{},
		goSumUpdates: map[string]int64{},
	}
}

func OpenCache(path string) *PublishCache {
	entries, goSum, checkpoints, coverage := readCacheFile(path, maxCacheEntries)
	return &PublishCache{
		path:             path,
		maxEntries:       maxCacheEntries,
		saveSem:          make(chan struct{}, 1),
		entries:          entries,
		updates:          map[string]time.Time{},
		goSumRecords:     goSum,
		goSumUpdates:     map[string]int64{},
		goSumCheckpoints: checkpoints,
		goSumCoverage:    coverage,
	}
}

func (c *PublishCache) limit() int {
	if c.maxEntries > 0 {
		return c.maxEntries
	}
	return maxCacheEntries
}

func readCacheFile(path string, limit int) (map[string]time.Time, map[string]int64, []GoSumCheckpoint, []GoSumCheckpoint) {
	out := map[string]time.Time{}
	goSum := map[string]int64{}
	var checkpoints, coverage []GoSumCheckpoint
	f, err := os.Open(path)
	if err != nil {
		return out, goSum, nil, nil
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxCacheFileBytes+1))
	if err != nil || int64(len(data)) > maxCacheFileBytes {
		return out, goSum, nil, nil
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return out, goSum, nil, nil
	}

	isVersioned := false
	if raw, ok := probe["entries"]; ok {
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '{' {
			isVersioned = true
		}
	}
	if raw, ok := probe["go_sum_records"]; ok {
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '{' {
			isVersioned = true
		}
	}
	if raw, ok := probe["go_sum_checkpoints"]; ok {
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '[' {
			isVersioned = true
		}
	}
	if raw, ok := probe["version"]; ok {
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] != '"' {
			isVersioned = true
		}
	}

	if isVersioned {
		var disk publishCacheDisk
		if json.Unmarshal(data, &disk) != nil {
			return out, goSum, nil, nil
		}
		for k, v := range disk.Entries {
			// Legacy "go:..." (commit-time) and unversioned "npm:..." (pre-version-validation) keys are ignored.
			if isLegacyPublishCacheKey(k) {
				continue
			}
			if t, err := time.Parse(time.RFC3339, v); err == nil && !t.IsZero() {
				out[k] = t.UTC()
			}
		}
		for k, rec := range disk.GoSumRecords {
			if strings.HasPrefix(k, goSumCachePrefix) && rec >= 0 {
				goSum[k] = rec
			}
		}
		checkpoints = disk.GoSumCheckpoints
		coverage = disk.GoSumCoverage
	} else {
		var raw map[string]string
		if json.Unmarshal(data, &raw) != nil {
			return out, goSum, nil, nil
		}
		for k, v := range raw {
			if isLegacyPublishCacheKey(k) {
				continue
			}
			if t, err := time.Parse(time.RFC3339, v); err == nil && !t.IsZero() {
				out[k] = t.UTC()
			}
		}
	}
	goSum = capGoSumRecords(goSum, limit)
	history, evicted := splitGoSumCheckpoints(checkpoints, maxGoSumCheckpoints)
	coverage = goSumRecordCoverage(goSum, history, append(coverage, evicted...))
	return capCacheEntries(out, limit), goSum, history, coverage
}

// goSumRecordCoverage keeps the first observation covering each retained
// record, omitting points still present in the shared history. Many records
// can use the same checkpoint. Keep its real verifier, time and tree size.
func goSumRecordCoverage(records map[string]int64, history, observations []GoSumCheckpoint) []GoSumCheckpoint {
	if len(records) == 0 || len(observations) == 0 {
		return nil
	}
	all := normalizeGoSumCheckpoints(append(observations, history...), 0)
	shared := make(map[GoSumCheckpoint]bool, len(history))
	for _, cp := range history {
		shared[cp] = true
	}
	byVerifier := make(map[string][]GoSumCheckpoint)
	for _, cp := range all {
		byVerifier[cp.KeyID] = append(byVerifier[cp.KeyID], cp)
	}
	// Normalization makes both time and tree size increasing per verifier.
	// Search once per record instead of scanning the cache for each point.
	needed := make(map[GoSumCheckpoint]bool)
	for key, rec := range records {
		name, ok := strings.CutPrefix(key, goSumCachePrefix)
		i := strings.LastIndexByte(name, '|')
		if !ok || i <= 0 || rec < 0 {
			continue
		}
		points := byVerifier[name[:i]]
		j := sort.Search(len(points), func(j int) bool { return points[j].TreeSize > rec })
		if j < len(points) && !shared[points[j]] {
			needed[points[j]] = true
		}
	}
	var coverage []GoSumCheckpoint
	for _, cp := range all {
		if needed[cp] {
			coverage = append(coverage, cp)
		}
	}
	return coverage
}

func normalizeGoSumCheckpoints(in []GoSumCheckpoint, limit int) []GoSumCheckpoint {
	kept, _ := splitGoSumCheckpoints(in, limit)
	return kept
}

// Only compaction can lose a useful observation. Normalization alone drops
// points already covered by an equal or larger tree observed no later.
func splitGoSumCheckpoints(in []GoSumCheckpoint, limit int) ([]GoSumCheckpoint, []GoSumCheckpoint) {
	if len(in) == 0 {
		return nil, nil
	}
	list := make([]GoSumCheckpoint, 0, len(in))
	for _, cp := range in {
		keyID := strings.TrimSpace(cp.KeyID)
		if keyID == "" || cp.ObservedAt.IsZero() || cp.TreeSize <= 0 {
			continue
		}
		list = append(list, GoSumCheckpoint{KeyID: keyID, ObservedAt: cp.ObservedAt.UTC(), TreeSize: cp.TreeSize})
	}
	if len(list) == 0 {
		return nil, nil
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].KeyID != list[j].KeyID {
			return list[i].KeyID < list[j].KeyID
		}
		if !list[i].ObservedAt.Equal(list[j].ObservedAt) {
			return list[i].ObservedAt.Before(list[j].ObservedAt)
		}
		return list[i].TreeSize < list[j].TreeSize
	})
	dedup := list[:0]
	var curKey string
	var maxTree int64
	for _, cp := range list {
		if cp.KeyID != curKey {
			curKey = cp.KeyID
			maxTree = 0
		}
		if n := len(dedup); n > 0 && dedup[n-1].KeyID == cp.KeyID && dedup[n-1].ObservedAt.Equal(cp.ObservedAt) {
			if cp.TreeSize > dedup[n-1].TreeSize {
				dedup[n-1].TreeSize = cp.TreeSize
				if cp.TreeSize > maxTree {
					maxTree = cp.TreeSize
				}
			}
			continue
		}
		// Discard provably stale or redundant checkpoints whose tree size does not exceed
		// an earlier-observed tree head for the same verifier key so repeated lookups of
		// the same tree preserve its earliest observation time.
		if cp.TreeSize <= maxTree {
			continue
		}
		maxTree = cp.TreeSize
		dedup = append(dedup, cp)
	}
	var evicted []GoSumCheckpoint
	if limit > 0 && len(dedup) > limit {
		dedup, evicted = compactGoSumCheckpoints(dedup, limit)
	}
	sort.Slice(dedup, func(i, j int) bool {
		if !dedup[i].ObservedAt.Equal(dedup[j].ObservedAt) {
			return dedup[i].ObservedAt.Before(dedup[j].ObservedAt)
		}
		if dedup[i].KeyID != dedup[j].KeyID {
			return dedup[i].KeyID < dedup[j].KeyID
		}
		return dedup[i].TreeSize < dedup[j].TreeSize
	})
	return dedup, evicted
}

// compactGoSumCheckpoints takes observations ordered by verifier, then time.
// Keep each verifier's first and last observations whenever they fit. Process
// disk merges one observation at a time so each eviction considers at most
// limit+1 points, including the gaps left by previous evictions.
func compactGoSumCheckpoints(history []GoSumCheckpoint, limit int) ([]GoSumCheckpoint, []GoSumCheckpoint) {
	kept := make([]GoSumCheckpoint, limit, limit+1)
	evicted := make([]GoSumCheckpoint, 0, len(history)-limit)
	copy(kept, history)
	for pos := limit; pos < len(history); pos++ {
		cp := history[pos]
		kept = append(kept, cp)
		latest := cp.ObservedAt
		drop := -1
		var smallest float64
		for i := len(kept) - 2; i > 0; i-- {
			if kept[i].KeyID != kept[i+1].KeyID {
				latest = kept[i].ObservedAt
				continue
			}
			if kept[i].KeyID != kept[i-1].KeyID {
				continue
			}
			// Remove the point leaving the smallest gap relative to its age.
			// The one-hour offset keeps dense bursts near the latest observation
			// from consuming the history. Never adjust observation times.
			prev := kept[i-1].ObservedAt
			gap := kept[i+1].ObservedAt.Sub(prev)
			score := float64(gap) / (float64(latest.Sub(prev)) + float64(time.Hour))
			if drop < 0 || score < smallest {
				drop, smallest = i, score
			}
		}
		if drop < 0 {
			// Only endpoints fit. Skip an incoming point if a later one
			// will replace it in the same verifier's group.
			if pos+1 < len(history) && history[pos-1].KeyID == history[pos+1].KeyID {
				evicted = append(evicted, cp)
				kept = kept[:limit]
				continue
			}
			// Prefer the newest endpoints if they cannot all fit.
			drop = 0
			for i := range kept {
				if kept[i].ObservedAt.Before(kept[drop].ObservedAt) {
					drop = i
				}
			}
		}
		evicted = append(evicted, kept[drop])
		kept = append(kept[:drop], kept[drop+1:]...)
	}
	return kept, evicted
}

type cacheEntry struct {
	key string
	t   time.Time
}

func capCacheEntries(entries map[string]time.Time, limit int) map[string]time.Time {
	if limit <= 0 || len(entries) <= limit {
		return entries
	}
	list := make([]cacheEntry, 0, len(entries))
	for k, t := range entries {
		list = append(list, cacheEntry{key: k, t: t})
	}
	// Keep the most recently published entries; tie-break deterministically by key.
	sort.Slice(list, func(i, j int) bool {
		if !list[i].t.Equal(list[j].t) {
			return list[i].t.After(list[j].t)
		}
		return list[i].key < list[j].key
	})
	trimmed := make(map[string]time.Time, limit)
	for _, item := range list[:limit] {
		trimmed[item.key] = item.t
	}
	return trimmed
}

type goSumCacheEntry struct {
	key string
	rec int64
}

func capGoSumRecords(records map[string]int64, limit int) map[string]int64 {
	if limit <= 0 || len(records) <= limit {
		return records
	}
	list := make([]goSumCacheEntry, 0, len(records))
	for k, rec := range records {
		list = append(list, goSumCacheEntry{key: k, rec: rec})
	}
	// Keep the highest (most recent) sumdb record numbers; tie-break deterministically by key.
	sort.Slice(list, func(i, j int) bool {
		if list[i].rec != list[j].rec {
			return list[i].rec > list[j].rec
		}
		return list[i].key < list[j].key
	})
	trimmed := make(map[string]int64, limit)
	for _, item := range list[:limit] {
		trimmed[item.key] = item.rec
	}
	return trimmed
}

func (c *PublishCache) Get(key string) (time.Time, bool) {
	if c == nil || isLegacyPublishCacheKey(key) {
		return time.Time{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.entries[key]
	return t, ok
}

func (c *PublishCache) Set(key string, t time.Time) {
	if c == nil || t.IsZero() || isLegacyPublishCacheKey(key) {
		return
	}
	utc := t.UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]time.Time{}
	}
	if c.updates == nil {
		c.updates = map[string]time.Time{}
	}
	c.entries[key] = utc
	c.updates[key] = utc
	limit := c.limit()
	if len(c.entries) > limit {
		target := limit
		if limit >= 100 {
			target = limit - limit/20
		}
		c.entries = capCacheEntries(c.entries, target)
		if len(c.updates) > limit {
			c.updates = capCacheEntries(c.updates, target)
		}
	}
	c.dirty = true
	c.gen++
}

func (c *PublishCache) GetGoSumRecord(key string) (int64, bool) {
	if c == nil || !strings.HasPrefix(key, goSumCachePrefix) {
		return 0, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	rec, ok := c.goSumRecords[key]
	if !ok || rec < 0 {
		return 0, false
	}
	return rec, true
}

func (c *PublishCache) SetGoSumRecord(key string, rec int64) {
	if c == nil || !strings.HasPrefix(key, goSumCachePrefix) || rec < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.goSumRecords == nil {
		c.goSumRecords = map[string]int64{}
	}
	if c.goSumUpdates == nil {
		c.goSumUpdates = map[string]int64{}
	}
	c.goSumRecords[key] = rec
	c.goSumUpdates[key] = rec
	limit := c.limit()
	if len(c.goSumRecords) > limit {
		target := limit
		if limit >= 100 {
			target = limit - limit/20
		}
		c.goSumRecords = capGoSumRecords(c.goSumRecords, target)
		c.compactGoSumCoverage()
		if len(c.goSumUpdates) > limit {
			c.goSumUpdates = capGoSumRecords(c.goSumUpdates, target)
		}
	}
	c.dirty = true
	c.gen++
}

func (c *PublishCache) compactGoSumCoverage() {
	c.goSumCoverage = goSumRecordCoverage(c.goSumRecords, c.goSumCheckpoints, append(c.goSumCoverage, c.goSumEvicted...))
	c.goSumEvicted = nil
}

func (c *PublishCache) RecordGoSumCheckpoint(keyID string, observedAt time.Time, treeSize int64) {
	keyID = strings.TrimSpace(keyID)
	if c == nil || keyID == "" || observedAt.IsZero() || treeSize <= 0 {
		return
	}
	cp := GoSumCheckpoint{KeyID: keyID, ObservedAt: observedAt.UTC(), TreeSize: treeSize}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Batch evictions so a verified lookup never needs a full record scan
	// for each new tree. Save also folds any partial batch into coverage.
	var evicted []GoSumCheckpoint
	c.goSumCheckpoints, evicted = splitGoSumCheckpoints(append(c.goSumCheckpoints, cp), maxGoSumCheckpoints)
	c.goSumEvicted = append(c.goSumEvicted, evicted...)
	c.goSumCheckpointAdd = normalizeGoSumCheckpoints(append(c.goSumCheckpointAdd, cp), maxGoSumCheckpoints)
	if len(c.goSumEvicted) >= maxGoSumCheckpoints {
		c.compactGoSumCoverage()
	}
	c.dirty = true
	c.gen++
}

func (c *PublishCache) goSumCheckpointAt(keyID string, cutoff time.Time) GoSumCheckpoint {
	if c == nil || keyID == "" {
		return GoSumCheckpoint{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var best GoSumCheckpoint
	for _, points := range [][]GoSumCheckpoint{c.goSumCheckpoints, c.goSumCoverage, c.goSumEvicted} {
		for _, cp := range points {
			if cp.KeyID != keyID || cp.ObservedAt.IsZero() || cp.ObservedAt.After(cutoff) {
				continue
			}
			if cp.TreeSize > best.TreeSize || cp.TreeSize == best.TreeSize && cp.ObservedAt.Before(best.ObservedAt) {
				best = cp
			}
		}
	}
	return best
}

func (c *PublishCache) GoSumCheckpoints(keyID string) []GoSumCheckpoint {
	keyID = strings.TrimSpace(keyID)
	if c == nil || keyID == "" {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.goSumCheckpoints) == 0 {
		return nil
	}
	var out []GoSumCheckpoint
	for _, cp := range c.goSumCheckpoints {
		if cp.KeyID == keyID {
			out = append(out, cp)
		}
	}
	return out
}

// acquireCacheLock acquires an OS-held exclusive lock on a stable lockfile that is
// never unlinked, so concurrent savers serialize on the same inode/handle and a crash
// releases the lock automatically without stale-timeout lock deletion races.
func acquireCacheLock(lockPath string) (func(), error) {
	return acquireCacheLockContext(context.Background(), lockPath)
}

func acquireCacheLockContext(ctx context.Context, lockPath string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	delay := 5 * time.Millisecond
	for {
		locked, err := tryLockFile(f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if locked {
			return func() {
				_ = unlockFile(f)
				_ = f.Close()
			}, nil
		}
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if delay < 20*time.Millisecond {
			delay *= 2
			if delay > 20*time.Millisecond {
				delay = 20 * time.Millisecond
			}
		}
	}
}

func marshalCacheDisk(entries map[string]time.Time, goSum map[string]int64, checkpoints, coverage []GoSumCheckpoint) ([]byte, error) {
	var rawEntries map[string]string
	if len(entries) > 0 {
		rawEntries = make(map[string]string, len(entries))
		for k, v := range entries {
			if isLegacyPublishCacheKey(k) {
				continue
			}
			rawEntries[k] = v.UTC().Format(time.RFC3339)
		}
	}
	var rawGoSum map[string]int64
	if len(goSum) > 0 {
		rawGoSum = make(map[string]int64, len(goSum))
		for k, rec := range goSum {
			if strings.HasPrefix(k, goSumCachePrefix) && rec >= 0 {
				rawGoSum[k] = rec
			}
		}
	}
	return json.Marshal(publishCacheDisk{
		Version:          publishCacheVersion,
		Entries:          rawEntries,
		GoSumRecords:     rawGoSum,
		GoSumCheckpoints: normalizeGoSumCheckpoints(checkpoints, maxGoSumCheckpoints),
		GoSumCoverage:    coverage,
	})
}

func (c *PublishCache) Save() error {
	return c.SaveContext(context.Background())
}

func (c *PublishCache) SaveContext(ctx context.Context) error {
	if c == nil || c.path == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.saveSem != nil {
		select {
		case c.saveSem <- struct{}{}:
			defer func() { <-c.saveSem }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	c.mu.RLock()
	dirty := c.dirty
	c.mu.RUnlock()
	if !dirty {
		return nil
	}

	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	unlock, err := acquireCacheLockContext(ctx, c.path+".lock")
	if err != nil {
		return err
	}
	defer unlock()

	c.mu.RLock()
	if !c.dirty {
		c.mu.RUnlock()
		return nil
	}
	savedGen := c.gen
	limit := c.limit()
	memSnapshot := make(map[string]time.Time, len(c.entries))
	for k, v := range c.entries {
		memSnapshot[k] = v
	}
	updatesSnapshot := make(map[string]time.Time, len(c.updates))
	for k, v := range c.updates {
		updatesSnapshot[k] = v
	}
	goMemSnapshot := make(map[string]int64, len(c.goSumRecords))
	for k, v := range c.goSumRecords {
		goMemSnapshot[k] = v
	}
	goUpdatesSnapshot := make(map[string]int64, len(c.goSumUpdates))
	for k, v := range c.goSumUpdates {
		goUpdatesSnapshot[k] = v
	}
	cpSnapshot := append([]GoSumCheckpoint(nil), c.goSumCheckpoints...)
	cpAddSnapshot := append([]GoSumCheckpoint(nil), c.goSumCheckpointAdd...)
	coverageSnapshot := append([]GoSumCheckpoint(nil), c.goSumCoverage...)
	coverageSnapshot = append(coverageSnapshot, c.goSumEvicted...)
	c.mu.RUnlock()

	// Re-read and merge any entries written concurrently by other vetlo processes.
	merged, mergedGoSum, mergedCP, coverage := readCacheFile(c.path, limit)
	for k, v := range memSnapshot {
		if _, exists := merged[k]; !exists {
			merged[k] = v
		}
	}
	for k, v := range updatesSnapshot {
		merged[k] = v
	}
	for k, v := range goMemSnapshot {
		if _, exists := mergedGoSum[k]; !exists {
			mergedGoSum[k] = v
		}
	}
	for k, v := range goUpdatesSnapshot {
		mergedGoSum[k] = v
	}
	merged = capCacheEntries(merged, limit)
	mergedGoSum = capGoSumRecords(mergedGoSum, limit)
	// Choose coverage from both writers' observations before the merged
	// history loses any points, using only the records that survived eviction.
	mergedCP, evicted := splitGoSumCheckpoints(append(append(mergedCP, cpSnapshot...), cpAddSnapshot...), maxGoSumCheckpoints)
	coverage = append(coverage, coverageSnapshot...)
	coverage = goSumRecordCoverage(mergedGoSum, mergedCP, append(coverage, evicted...))

	data, err := marshalCacheDisk(merged, mergedGoSum, mergedCP, coverage)
	if err != nil {
		return err
	}
	for int64(len(data)) > maxCacheFileBytes && (len(merged) > 1 || len(mergedGoSum) > 1) {
		if len(merged) > 1 {
			merged = capCacheEntries(merged, len(merged)/2)
		}
		if len(mergedGoSum) > 1 {
			mergedGoSum = capGoSumRecords(mergedGoSum, len(mergedGoSum)/2)
			coverage = goSumRecordCoverage(mergedGoSum, mergedCP, coverage)
		}
		data, err = marshalCacheDisk(merged, mergedGoSum, mergedCP, coverage)
		if err != nil {
			return err
		}
	}
	if int64(len(data)) > maxCacheFileBytes {
		return nil
	}

	tmp, err := os.CreateTemp(dir, "publish-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	if err := replaceFile(tmpName, c.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}

	c.mu.Lock()
	if c.gen == savedGen {
		c.entries = merged
		c.updates = map[string]time.Time{}
		c.goSumRecords = mergedGoSum
		c.goSumUpdates = map[string]int64{}
		c.goSumCheckpoints = mergedCP
		c.goSumCheckpointAdd = nil
		c.goSumCoverage = coverage
		c.goSumEvicted = nil
		c.dirty = false
	}
	c.mu.Unlock()
	return nil
}
