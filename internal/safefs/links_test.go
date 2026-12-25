package safefs

import (
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLinkFinderMatchesIsSymlink(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"a/b/c", "a/bb", "d"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"a/f", "a/b/c/f", "d/f"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(file)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"l": "a", "a/b/l": "../../d", "a/b/c/l": "f", "d/l": "missing"} {
		if err := os.Symlink(filepath.FromSlash(target), filepath.Join(root, filepath.FromSlash(link))); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlinks require elevated privileges on Windows: %v", err)
			}
			t.Fatal(err)
		}
	}
	d, err := OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	want := map[string]bool{
		"a": false, "a/b": false, "a/b/c": false, "a/b/c/f": false, "a/bb": false, "a/bb/f": false,
		"a/f": false, "a/f/x": false, "d": false, "d/f": false, "missing": false, "missing/x/y": false,
		"l": true, "l/b": true, "a/b/l": true, "a/b/l/f": true, "a/b/c/l": true, "a/b/c/l/x": true, "d/l": true,
		"": false, "../a": false, "a/../l": false, "/l": false,
	}
	var paths []string
	for p, isLink := range want {
		if got := d.IsSymlink(filepath.FromSlash(p)); got != isLink {
			t.Errorf("Dir.IsSymlink(%q) = %v, want %v", p, got, isLink)
		}
		paths = append(paths, p, p)
	}
	rng := rand.New(rand.NewSource(1))
	for range 200 {
		rng.Shuffle(len(paths), func(i, j int) { paths[i], paths[j] = paths[j], paths[i] })
		f := NewLinkFinder(d)
		for i, p := range paths {
			if got := f.IsSymlink(filepath.FromSlash(p)); got != want[p] {
				t.Fatalf("IsSymlink(%q) = %v, want %v, after %q", p, got, want[p], paths[:i])
			}
		}
		f.Close()
	}
	if NewLinkFinder(nil).IsSymlink("a") {
		t.Error("a finder without a directory must find nothing")
	}
}
