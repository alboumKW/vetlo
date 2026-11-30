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

func TestOpenPinnedDirHandleRelativeAndLongPath(t *testing.T) {
	if got := windowsLongPath(`C:\short`); got != `C:\short` {
		t.Fatalf("windowsLongPath short = %q", got)
	}
	longDrive := `C:\` + string(make([]byte, 0))
	for len(longDrive) < 260 {
		longDrive += `aaaaaaaaaa\`
	}
	longDrive += "leaf"
	if got := windowsLongPath(longDrive); got != `\\?\`+longDrive {
		t.Fatalf("windowsLongPath drive = %q, want %q", got, `\\?\`+longDrive)
	}
	longUNC := `\\server\share\`
	for len(longUNC) < 260 {
		longUNC += `bbbbbbbbbb\`
	}
	longUNC += "leaf"
	if got := windowsLongPath(longUNC); got != `\\?\UNC\`+longUNC[2:] {
		t.Fatalf("windowsLongPath UNC = %q, want %q", got, `\\?\UNC\`+longUNC[2:])
	}

	// Relative "." must resolve via filepath.Abs so it is pinned (not misclassified as volume root).
	parent := t.TempDir()
	relDir := filepath.Join(parent, "relpin")
	if err := os.Mkdir(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(relDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	info, err := os.Lstat(".")
	if err != nil {
		t.Fatal(err)
	}
	h, err := openPinnedDirHandle(".", info)
	if err != nil {
		t.Fatalf("openPinnedDirHandle(.): %v", err)
	}
	if h == 0 || h == syscall.InvalidHandle {
		t.Fatalf("expected valid pinHandle for relative '.', got %v", h)
	}
	_ = syscall.CloseHandle(h)
	_ = os.Chdir(origWD)

	// Long directory path (>= 248 chars) must also pin cleanly via \\?\.
	deep := parent
	for len(deep) < 255 {
		deep = filepath.Join(deep, "segment_1234567890_abcdefghij")
		if err := os.Mkdir(windowsLongPath(deep), 0o755); err != nil {
			t.Fatalf("mkdir long path %d chars: %v", len(deep), err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(windowsLongPath(parent)) })
	deepInfo, err := os.Lstat(windowsLongPath(deep))
	if err != nil {
		t.Fatalf("Lstat long dir: %v", err)
	}
	lh, err := openPinnedDirHandle(deep, deepInfo)
	if err != nil {
		t.Fatalf("openPinnedDirHandle long dir (%d chars): %v", len(deep), err)
	}
	if lh == 0 || lh == syscall.InvalidHandle {
		t.Fatalf("expected valid pinHandle for long dir, got %v", lh)
	}
	_ = syscall.CloseHandle(lh)
}

func TestWindowsTrailingSpaceAndDotLeafGuardsAndSameAsPath(t *testing.T) {
	parent := t.TempDir()
	regFile := filepath.Join(parent, "real")
	if err := os.WriteFile(regFile, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	d, err := OpenDir(parent)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	defer d.Close()

	for _, badLeaf := range []string{"real.", "real ", "out.", "out "} {
		if f, err := d.OpenFileReadOnly(badLeaf); err == nil {
			_ = f.Close()
			t.Errorf("expected OpenFileReadOnly(%q) to fail closed", badLeaf)
		}
		if _, err := d.Readlink(badLeaf); err == nil {
			t.Errorf("expected Readlink(%q) to fail closed", badLeaf)
		}
		if f, err := d.CreateReportFile(badLeaf); err == nil {
			_ = f.Close()
			t.Errorf("expected CreateReportFile(%q) to fail closed", badLeaf)
		}
		if d.IsSymlink(badLeaf) {
			t.Errorf("expected IsSymlink(%q) = false", badLeaf)
		}
	}

	if d.SameAsPath(regFile) {
		t.Fatalf("expected SameAsPath on regular file to return false")
	}

	// If NTFS directory symlinks are permitted, SameAsPath must reject a symlink targeting d.Path().
	symDir := filepath.Join(t.TempDir(), "sym_to_parent")
	if err := os.Symlink(parent, symDir); err == nil {
		if d.SameAsPath(symDir) {
			t.Fatalf("expected SameAsPath on directory symlink to return false")
		}
	}
}
