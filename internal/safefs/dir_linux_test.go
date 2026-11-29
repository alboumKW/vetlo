//go:build linux

package safefs

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLinuxReadEntriesAndIsSymlinkAvoidOpeningSpecialAndMode0000Files(t *testing.T) {
	root := t.TempDir()

	if err := os.WriteFile(filepath.Join(root, "regular.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	zeroPath := filepath.Join(root, "zero.txt")
	if err := os.WriteFile(zeroPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(zeroPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(zeroPath, 0o600) })

	if err := os.Mkdir(filepath.Join(root, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("regular.txt", filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(root, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(root, "app.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	d, err := OpenDirNoFollow(root, root)
	if err != nil {
		t.Fatalf("OpenDirNoFollow: %v", err)
	}
	defer d.Close()

	entries, err := d.ReadEntries()
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	byName := map[string]Entry{}
	for _, ent := range entries {
		byName[ent.Name] = ent
	}

	checks := []struct {
		name string
		kind EntryKind
	}{
		{"regular.txt", EntryRegular},
		{"zero.txt", EntryRegular},
		{"subdir", EntryDir},
		{"link.txt", EntrySymlink},
		{"pipe.fifo", EntryOther},
		{"app.sock", EntryOther},
	}
	for _, tc := range checks {
		ent, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing entry %q in ReadEntries result: %+v", tc.name, entries)
		}
		if ent.Err != nil {
			t.Errorf("entry %q had unexpected Err: %v", tc.name, ent.Err)
		}
		if ent.Kind != tc.kind {
			t.Errorf("entry %q kind = %v, want %v", tc.name, ent.Kind, tc.kind)
		}
	}

	if d.IsSymlink("pipe.fifo") {
		t.Errorf("expected IsSymlink(pipe.fifo) = false")
	}
	if d.IsSymlink("app.sock") {
		t.Errorf("expected IsSymlink(app.sock) = false")
	}
	if d.IsSymlink("zero.txt") {
		t.Errorf("expected IsSymlink(zero.txt) = false")
	}
	if !d.IsSymlink("link.txt") {
		t.Errorf("expected IsSymlink(link.txt) = true")
	}

	if f, err := d.OpenFileReadOnly("pipe.fifo"); err == nil {
		_ = f.Close()
		t.Errorf("expected OpenFileReadOnly(pipe.fifo) to fail on non-regular FIFO")
	}
	if f, err := d.OpenFileReadOnly("subdir"); err == nil {
		_ = f.Close()
		t.Errorf("expected OpenFileReadOnly(subdir) to fail on directory")
	}
}
