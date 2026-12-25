package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"syscall"
	"testing"
)

func TestSplitRelPathStrictValidation(t *testing.T) {
	valid := []struct {
		in   string
		want []string
	}{
		{"file.txt", []string{"file.txt"}},
		{"a/b/c.json", []string{"a", "b", "c.json"}},
		{"./a/b.json", []string{"a", "b.json"}},
		{"./single", []string{"single"}},
	}
	if runtime.GOOS == "windows" {
		valid = append(valid,
			struct {
				in   string
				want []string
			}{`a\b\c.json`, []string{"a", "b", "c.json"}},
			struct {
				in   string
				want []string
			}{`.\a\b.json`, []string{"a", "b.json"}},
		)
	}
	for _, tc := range valid {
		got, err := splitRelPath(tc.in)
		if err != nil {
			t.Errorf("splitRelPath(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitRelPath(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		".",
		"./",
		"./.",
		"././a",
		"..",
		"../secret",
		"a/b/../c",
		"a/./b",
		"a//b",
		"a/b/",
		"/etc/passwd",
		"a\x00b",
	}
	if runtime.GOOS == "windows" {
		invalid = append(invalid,
			`C:foo`,
			`C:\foo`,
			`C:/foo`,
			`\root\file`,
			`\\server\share\file`,
			`a\..\b`,
		)
	}
	for _, bad := range invalid {
		if got, err := splitRelPath(bad); err == nil {
			t.Errorf("splitRelPath(%q) expected error, got %v", bad, got)
		}
	}
}

func TestOpenSubdirNoFollowWrapsENOTDIRAndOpenFileRejectsDir(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "plain.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	d, err := OpenDir(root)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	defer d.Close()

	sub, isSym, err := d.OpenSubdirNoFollow("plain.txt")
	if err == nil {
		_ = sub.Close()
		t.Fatalf("expected OpenSubdirNoFollow on regular file to fail")
	}
	if isSym {
		t.Fatalf("expected isSym=false for regular file, got true")
	}
	if !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("expected OpenSubdirNoFollow error to wrap syscall.ENOTDIR, got: %v", err)
	}

	f, err := d.OpenFileReadOnly("subdir")
	if err == nil {
		_ = f.Close()
		t.Fatalf("expected OpenFileReadOnly on directory to fail")
	}
}

func TestNilDirSafeMethods(t *testing.T) {
	var d *Dir
	if d.IsSymlink("pkg_a") {
		t.Fatalf("expected nil Dir.IsSymlink to return false")
	}
	if _, err := d.Readlink("pkg_a"); err == nil {
		t.Fatalf("expected nil Dir.Readlink to return error")
	}
}

func TestSameFile(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("same content"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !d.SameFile("a", "./a") {
		t.Error("two spellings of one path must be the same file")
	}
	if d.SameFile("a", "b") || d.SameFile("a", "missing") {
		t.Error("different or missing files must not be the same file")
	}
}
