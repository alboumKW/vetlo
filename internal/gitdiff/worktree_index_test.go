package gitdiff

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWorkingTreeRegeneratedLockfile(t *testing.T) {
	dir, git, write := initTestRepo(t)
	const file = "package-lock.json"
	writeLock := func(version string) {
		write(file, fmt.Sprintf(`{"lockfileVersion":3,"packages":{
			"node_modules/demo":{"version":%q},
			"node_modules/unchanged":{"version":"2.0.0"}}}`, version))
	}
	writeLock("1.0.0")
	git("add", file)
	git("commit", "-m", "baseline")
	git("rm", file)
	git("commit", "-m", "remove lockfile")

	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	analyze := func() DiffResult {
		t.Helper()
		res, err := AnalyzeDirContext(t.Context(), repo, ParsedRange{Base: "HEAD~1"})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	deleted := analyze()
	if len(deleted.ChangedFiles) != 0 || len(deleted.Lockfiles) != 0 || len(deleted.NewPackages) != 0 ||
		len(deleted.NewFindings) != 1 || deleted.NewFindings[0].RuleID != "VLT014" ||
		deleted.NewFindings[0].File != file || deleted.NewFindings[0].CoverageCheck != "lockfiles" {
		t.Fatalf("expected only a lockfile removal finding, got %+v", deleted)
	}
	writeLock("1.1.0")
	for _, phase := range []string{"untracked", "staged"} {
		if phase == "staged" {
			git("add", file)
		}
		res := analyze()
		if len(res.ChangedFiles) != 1 || res.ChangedFiles[0] != file || len(res.Lockfiles) != 1 || res.Lockfiles[0] != file ||
			len(res.NewPackages) != 1 || res.NewPackages[0].Name != "demo" || res.NewPackages[0].Version != "1.1.0" ||
			len(res.NewFindings) != 0 {
			t.Errorf("%s replacement should report only the updated package, got %+v", phase, res)
		}
	}
}

func TestWorkingTreeRegeneratedRenameAndUnchangedScript(t *testing.T) {
	dir, git, write := initTestRepo(t)
	git("config", "diff.renames", "true")
	git("config", "core.autocrlf", "false")
	var lock strings.Builder
	for i := range 12 {
		fmt.Fprintf(&lock, "[[package]]\nname = \"demo-%d\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n", i)
	}
	write("Cargo.lock", lock.String())
	write("package.json", `{"scripts":{"postinstall":"node setup.js"}}`)
	write("setup.js", "// original script\n")
	git("add", ".")
	git("commit", "-m", "base")
	git("mv", "Cargo.lock", "Cargo.lock.bak")
	git("rm", "--cached", "setup.js")
	git("commit", "-m", "move lockfile and untrack script")
	write("Cargo.lock", strings.Replace(lock.String(), "1.0.0", "1.1.0", 1))

	for _, phase := range []string{"untracked", "staged"} {
		if phase == "staged" {
			git("add", "Cargo.lock", "setup.js")
		}
		res, err := Analyze(dir, ParsedRange{Base: "HEAD~1"})
		if err != nil {
			t.Fatal(err)
		}
		res.Close()
		if !slices.Equal(res.ChangedFiles, []string{"Cargo.lock", "Cargo.lock.bak"}) ||
			!slices.Equal(res.Lockfiles, []string{"Cargo.lock"}) || len(res.NewFindings) != 0 ||
			len(res.NewPackages) != 1 || res.NewPackages[0].Name != "demo-0" || res.NewPackages[0].Version != "1.1.0" {
			t.Errorf("%s: expected just one updated crate and no script change, got %+v", phase, res)
		}
	}
}

func TestWorkingTreeIndexLiveSymlinks(t *testing.T) {
	dir, git, write := initTestRepo(t)
	const parent = "project/scripts/"
	write(parent+"a.js", "a")
	write(parent+"b.js", "b")
	write(parent+"nested/run.js", "run")
	write(parent+"deleted.js", "old")
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, parent+name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	link("a.js", "staged-link.js")
	git("-c", "core.symlinks=true", "add", ".")
	for _, name := range []string{"b.js", "staged-link.js", "deleted.js"} {
		if err := os.Remove(filepath.Join(dir, parent+name)); err != nil {
			t.Fatal(err)
		}
	}
	write(parent+"staged-link.js", "regular")
	link("a.js", "b.js")
	link("a.js", "untracked.js")
	if err := os.Rename(filepath.Join(dir, parent+"nested"), filepath.Join(dir, parent+"moved")); err != nil {
		t.Fatal(err)
	}
	link("moved", "nested")

	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	idx := loadRepoFileIndex(newRepoExec(t.Context(), repo), "", map[string]bool{parent + "deleted.js": true})
	if idx.loadErr != nil {
		t.Fatal(idx.loadErr)
	}
	for _, name := range []string{"b.js", "nested/run.js", "untracked.js"} {
		if !idx.symlinkSet[parent+name] || idx.fileSet[parent+name] {
			t.Errorf("%q should be classified as a symlink", name)
		}
	}
	for _, name := range []string{"a.js", "staged-link.js", "moved/run.js"} {
		if !idx.fileSet[parent+name] || idx.symlinkSet[parent+name] {
			t.Errorf("%q should be classified as a regular file", name)
		}
	}
	if len(idx.allByLower[parent+"deleted.js"]) != 0 {
		t.Error("deleted file included in working-tree index")
	}
}

// Cancel during a scan without depending on filesystem or Git process timing.
type cancelAfterChecks struct {
	context.Context
	cancel context.CancelFunc
	left   atomic.Int32
}

func (c *cancelAfterChecks) Err() error {
	if c.left.Add(-1) == 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestWorkingTreeIndexCancellation(t *testing.T) {
	dir, git, write := initTestRepo(t)
	const files = 128
	for i := 0; i < files; i++ {
		write(fmt.Sprintf("project/src/file-%03d.txt", i), "content")
	}
	write("package.json", `{"scripts":{"postinstall":"node setup.js"}}`)
	write("setup.js", "// setup")
	write("README.md", "before")
	git("add", ".")
	git("commit", "-m", "workspace")
	write("README.md", "after")
	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	budget := func(checks int32) context.Context {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		c := &cancelAfterChecks{Context: ctx, cancel: cancel}
		c.left.Store(checks)
		return c
	}
	idx := loadRepoFileIndex(newRepoExec(budget(files/2), repo), "", nil)
	if !errors.Is(idx.loadErr, context.Canceled) || len(idx.fileSet) >= files {
		t.Fatalf("indexing continued through cancellation: files=%d err=%v", len(idx.fileSet), idx.loadErr)
	}
	// Allow the initial pass that discovers manifests before Node resolution
	// requests the working-tree index.
	res, err := AnalyzeDirContext(budget(files+files/2), repo, ParsedRange{Base: "HEAD"})
	if !errors.Is(err, context.Canceled) || len(res.NewFindings) != 0 {
		t.Fatalf("expected cancellation without coverage findings, got %v, %+v", err, res.NewFindings)
	}
}
