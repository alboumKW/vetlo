package gitdiff

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func writeDiffTree(t *testing.T, rx repoExec) string {
	t.Helper()
	out, err := rx.runGit("write-tree", "--missing-ok")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestChangedBlobBatchChecksBothTrees(t *testing.T) {
	dir, git, write := initTestRepo(t)
	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	rx := newRepoExec(t.Context(), repo)
	const pkg = "a [1]/package.json"
	const missing = "b/package.json"
	write(pkg, "{}")
	write("b/.npmrc/keep", "directory")
	git("add", ".")
	base := writeDiffTree(t, rx)
	write(pkg, `{"version":"1.1.0"}`)
	write("CHANGELOG.md", "{}")
	write("large.md", strings.Repeat("x", maxDiffFileBytes+1))
	git("add", ".")
	git("update-index", "--add", "--cacheinfo", "100644,"+strings.Repeat("f", len(base))+","+missing)
	head := writeDiffTree(t, rx)

	changed, err := listChangedFiles(rx, base, head)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newDiffBlobBatch(rx.ctx, base, head, changed)
	if err != nil {
		t.Fatal(err)
	}
	rx.blobs = b
	for _, ref := range []string{base, head} {
		if _, _, _, err := listTreeSpecialEntriesAtRef(rx, ref, false); err != nil {
			t.Fatal(err)
		}
	}
	b.selectors(base, head, []string{"a [1]", "b"})
	if exists, sym, err := pathExistsAtHead(rx, base, pkg, nil); !exists || sym || err != nil {
		t.Fatalf("package lookup = %t, %t, %v", exists, sym, err)
	}
	if len(b.batch.sizes) != 3 || len(b.batch.data) != 0 {
		t.Fatalf("selector lookup checked %d IDs and loaded %d contents", len(b.batch.sizes), len(b.batch.data))
	}
	if exists, _, err := pathExistsAtHead(rx, head, missing, nil); exists || !errors.Is(err, ErrMissingGitObject) {
		t.Fatalf("missing selector object = %t, %v", exists, err)
	}
	if exists, _, err := pathExistsAtHead(rx, base, missing, nil); exists || err != nil {
		t.Fatalf("absent selector = %t, %v", exists, err)
	}
	if _, err := readFileAt(rx, base, missing, maxDiffFileBytes); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("absent path = %v", err)
	}
	if _, err := readFileAt(rx, head, "b/.npmrc", maxDiffFileBytes); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("directory read = %v", err)
	}

	b.changes(base, head, changed)
	b.batch = manifestBatch{}
	if data, err := readFileAt(rx, head, "CHANGELOG.md", maxDiffFileBytes); string(data) != "{}" || err != nil {
		t.Fatalf("changelog = %q, %v", data, err)
	}
	// The changelog and the baseline package share an object. The missing
	// and oversized objects should have metadata only.
	if len(b.batch.sizes) != 4 || len(b.batch.data) != 2 {
		t.Fatalf("checked %d IDs and loaded %d contents", len(b.batch.sizes), len(b.batch.data))
	}
	if data, err := readFileAt(rx, head, pkg, maxDiffFileBytes); string(data) != `{"version":"1.1.0"}` || err != nil {
		t.Fatalf("head package = %q, %v", data, err)
	}
	if data, err := readFileAt(rx, base, pkg, maxDiffFileBytes); string(data) != "{}" || err != nil {
		t.Fatalf("base package = %q, %v", data, err)
	}
	if _, err := readFileAt(rx, head, missing, maxDiffFileBytes); !errors.Is(err, ErrMissingGitObject) || !strings.Contains(err.Error(), head+":"+missing) {
		t.Fatalf("missing blob = %v", err)
	}
	if _, err := readFileAt(rx, head, "large.md", maxDiffFileBytes); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("oversized file = %v", err)
	}
	if data, err := readFileAt(rx, head, "large.md", maxDiffLockfileBytes); len(data) != maxDiffFileBytes+1 || err != nil {
		t.Fatalf("larger limit = %d bytes, %v", len(data), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rx.ctx = ctx
	if _, err := readFileAt(rx, head, pkg, maxDiffFileBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled cached read = %v", err)
	}
}

func TestAnalyzeChangedWorkspacesAcrossBatches(t *testing.T) {
	dir, git, write := initTestRepo(t)
	repo, err := OpenRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	rx := newRepoExec(t.Context(), repo)
	var want []string
	for i := 0; i <= diffBatchWindow; i++ {
		prefix := fmt.Sprintf("pkgs/%03d/", i)
		write(prefix+"package.json", `{"version":"1.0.0","packageManager":"pnpm@10.0.0"}`)
		write(prefix+"CHANGELOG.md", "1.0.0")
		if i == 0 || i == diffBatchWindow {
			write(prefix+".npmrc", "pnpmfile=legacy.cjs")
			write(prefix+"legacy.cjs", "module.exports = {}")
			write(prefix+".pnpmfile.mjs", "export default { hooks: {} }")
			want = append(want, prefix+"CHANGELOG.md")
		}
	}
	git("add", ".")
	base := writeDiffTree(t, rx)
	for i := 0; i <= diffBatchWindow; i++ {
		prefix := fmt.Sprintf("pkgs/%03d/", i)
		version, notes := 10, "1.1.0"
		if i == 0 || i == diffBatchWindow {
			version, notes = 11, "1.1.0\u202e"
			want = append(want, prefix+".pnpmfile.mjs")
		}
		write(prefix+"package.json", fmt.Sprintf(`{"version":"1.1.0","packageManager":"pnpm@%d.0.0"}`, version))
		write(prefix+"CHANGELOG.md", notes)
	}
	git("add", ".")
	head := writeDiffTree(t, rx)
	write("pkgs/000/package.json", "{}")
	res, err := AnalyzeDirContext(t.Context(), repo, ParsedRange{Base: base, Head: head})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	var got []string
	for _, f := range res.NewFindings {
		if f.RuleID != "VLT005" && f.RuleID != "VLT008" {
			t.Fatalf("unexpected finding: %+v", f)
		}
		got = append(got, f.File)
	}
	if !slices.Equal(got, want) || len(res.ChangedFiles) != 2*(diffBatchWindow+1) {
		t.Fatalf("changed %d files, findings %v, want %v", len(res.ChangedFiles), got, want)
	}
}
