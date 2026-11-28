package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type PublishCache struct {
	path    string
	saveMu  sync.Mutex
	mu      sync.RWMutex
	entries map[string]time.Time
	dirty   bool
	gen     uint64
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
		entries: map[string]time.Time{},
	}
}

func OpenCache(path string) *PublishCache {
	c := &PublishCache{
		path:    path,
		entries: map[string]time.Time{},
	}
	data, err := os.ReadFile(path)
	if err == nil {
		var raw map[string]string
		if json.Unmarshal(data, &raw) == nil {
			for k, v := range raw {
				if t, err := time.Parse(time.RFC3339, v); err == nil && !t.IsZero() {
					c.entries[k] = t.UTC()
				}
			}
		}
	}
	return c
}

func (c *PublishCache) Get(key string) (time.Time, bool) {
	if c == nil {
		return time.Time{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.entries[key]
	return t, ok
}

func (c *PublishCache) Set(key string, t time.Time) {
	if c == nil || t.IsZero() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = t.UTC()
	c.dirty = true
	c.gen++
}

func (c *PublishCache) Save() error {
	if c == nil || c.path == "" {
		return nil
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.RLock()
	if !c.dirty {
		c.mu.RUnlock()
		return nil
	}
	savedGen := c.gen
	raw := make(map[string]string, len(c.entries))
	for k, v := range c.entries {
		raw[k] = v.UTC().Format(time.RFC3339)
	}
	c.mu.RUnlock()

	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return err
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

	if err := os.Rename(tmpName, c.path); err != nil {
		// On Windows os.Rename can fail if destination is momentarily locked/present; retry after remove.
		_ = os.Remove(c.path)
		if err2 := os.Rename(tmpName, c.path); err2 != nil {
			_ = os.Remove(tmpName)
			return err2
		}
	}

	c.mu.Lock()
	if c.gen == savedGen {
		c.dirty = false
	}
	c.mu.Unlock()
	return nil
}
