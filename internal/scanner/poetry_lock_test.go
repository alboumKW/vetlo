package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestScanRepoReadsPoetryLock(t *testing.T) {
	const lock = "[[package]]\nname = \"six\"\nversion = \"1.17.0\"\nfiles = []\n\n[metadata]\nlock-version = \"2.1\"\n"
	dir := t.TempDir()
	for name, content := range map[string]string{
		"poetry.lock":     lock,
		"bad/poetry.lock": lock + "lock-version = \"2.0\"\n",
		"pdm.lock":        "",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(res.Lockfiles)
	if want := []string{"bad/poetry.lock", "poetry.lock"}; !slices.Equal(res.Lockfiles, want) {
		t.Errorf("got lockfiles %q, want %q", res.Lockfiles, want)
	}
	if want := []string{"pdm.lock"}; !slices.Equal(res.UnsupportedLockfiles, want) {
		t.Errorf("got unsupported lockfiles %q, want %q", res.UnsupportedLockfiles, want)
	}
	if len(res.Packages) != 1 || res.Packages[0].Key() != "pypi:six@1.17.0" || res.Packages[0].File != "poetry.lock" {
		t.Errorf("unexpected packages: %+v", res.Packages)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "VLT014" || res.Findings[0].File != "bad/poetry.lock" || res.Findings[0].CoverageCheck != "lockfiles" {
		t.Errorf("unexpected findings: %+v", res.Findings)
	}
}
