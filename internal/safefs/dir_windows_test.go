//go:build windows

package safefs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenPinnedDirHandleIndependentlyBlocksRename(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "repo")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Open ONLY the dedicated pinHandle (no os.Root open) and verify it independently
	// prevents renaming the directory at the Windows kernel level.
	h, err := openPinnedDirHandle(dir, info)
	if err != nil {
		t.Fatalf("openPinnedDirHandle: %v", err)
	}
	if h == 0 || h == syscall.InvalidHandle {
		t.Fatalf("expected valid pinHandle, got %v", h)
	}

	moved := filepath.Join(parent, "repo_moved")
	if err := os.Rename(dir, moved); err == nil {
		_ = syscall.CloseHandle(h)
		_ = os.Rename(moved, dir)
		t.Fatalf("expected isolated pinHandle to block os.Rename on %s", dir)
	}

	if err := syscall.CloseHandle(h); err != nil {
		t.Fatalf("CloseHandle: %v", err)
	}
	if err := os.Rename(dir, moved); err != nil {
		t.Fatalf("expected os.Rename to succeed after closing pinHandle, got: %v", err)
	}
	_ = os.Rename(moved, dir)
}

func TestWindowsTrailingSpaceAndDotEntriesFailClosed(t *testing.T) {
	parent := t.TempDir()
	spaceDir := `\\?\` + parent + `\ `
	dotDir := `\\?\` + parent + `\hidden.`
	if err := os.Mkdir(spaceDir, 0o755); err != nil {
		t.Fatalf("mkdir space dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(spaceDir) })
	if err := os.Mkdir(dotDir, 0o755); err != nil {
		t.Fatalf("mkdir dot dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dotDir) })

	d, err := OpenDir(parent)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	defer d.Close()

	entries, err := d.ReadEntries()
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	seen := map[string]bool{}
	for _, ent := range entries {
		if ent.Name == " " || ent.Name == "hidden." {
			seen[ent.Name] = true
			if ent.Kind != EntryOther || ent.Err == nil {
				t.Fatalf("expected EntryOther with non-nil Err for %q, got %+v", ent.Name, ent)
			}
		}
	}
	if !seen[" "] || !seen["hidden."] {
		t.Fatalf("expected both space and trailing-dot entries, got %+v", entries)
	}
	if _, _, err := d.OpenSubdirNoFollow(" "); err == nil {
		t.Fatalf("expected OpenSubdirNoFollow(%q) to fail closed", " ")
	}
	if _, _, err := d.OpenSubdirNoFollow("hidden."); err == nil {
		t.Fatalf("expected OpenSubdirNoFollow(%q) to fail closed", "hidden.")
	}
}
