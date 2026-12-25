package gitdiff

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

func TestPoetryLockDiffOutcomes(t *testing.T) {
	dir, git, write := initTestRepo(t)
	const meta = "\n[metadata]\nlock-version = \"2.1\"\n"
	six := func(version, digest string) string {
		return fmt.Sprintf("[[package]]\nname = \"six\"\nversion = %q\nfiles = [\n    {file = \"six-%s.tar.gz\", hash = \"sha256:%s\"},\n]\n", version, version, digest)
	}
	write("poetry.lock", six("1.16.0", "aa")+meta)
	git("add", ".")
	git("commit", "-m", "base")
	git("branch", "base")

	for _, tc := range []struct {
		name, head string // an empty head deletes poetry.lock
		change     func()
		packages   []string
		finding    string
	}{
		{name: "hash swap", head: six("1.16.0", "bb") + meta, packages: []string{"six@1.16.0 swapped"}},
		{name: "version bump", head: six("1.17.0", "cc") + meta, packages: []string{"six@1.17.0"}},
		{name: "comment only", head: "# note\n" + six("1.16.0", "aa") + meta},
		{name: "truncated", head: "package = []\n" + meta, finding: "Lockfile had packages at base but parsed 0 packages at head"},
		{name: "malformed", head: six("1.16.0", "aa"), finding: "Changed lockfile could not be parsed"},
		{name: "deleted", finding: "Lockfile removed or moved in diff"},
		{name: "moved", change: func() { git("mv", "poetry.lock", "old.txt") }, finding: "Lockfile removed or moved in diff"},
		{name: "symlink", change: func() {
			git("update-index", "--cacheinfo", "120000,"+mustGitHashObject(t, dir, "other.lock")+",poetry.lock")
		}, finding: "Symlinked security-relevant path added or modified in diff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			git("checkout", "-q", "-f", "-B", "head", "base")
			switch {
			case tc.change != nil:
				tc.change()
			case tc.head == "":
				git("rm", "-q", "poetry.lock")
			default:
				write("poetry.lock", tc.head)
				git("add", ".")
			}
			git("commit", "-m", "head")

			rng, err := ParseRange("base...head")
			if err != nil {
				t.Fatal(err)
			}
			res, err := Analyze(dir, rng)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Close()
			var packages, findings []string
			for _, p := range res.NewPackages {
				id := p.Name + "@" + p.Version
				if changed, _ := p.IntegrityChanges(); changed && p.MatchedBaseSameVersion {
					id += " swapped"
				}
				if p.Ecosystem != lockfile.EcosystemPyPI || p.File != "poetry.lock" {
					t.Errorf("unexpected package: %+v", p)
				}
				packages = append(packages, id)
			}
			for _, f := range res.NewFindings {
				if f.RuleID != "VLT014" || f.CoverageCheck != "lockfiles" || f.File != "poetry.lock" {
					t.Errorf("unexpected finding: %+v", f)
				}
				findings = append(findings, f.Title)
			}
			if !slices.Equal(packages, tc.packages) || strings.Join(findings, "\n") != tc.finding {
				t.Errorf("got packages %q and findings %q, want %q and %q", packages, findings, tc.packages, tc.finding)
			}
			if len(res.UnsupportedLockfiles) != 0 {
				t.Errorf("reported as unsupported: %q", res.UnsupportedLockfiles)
			}
		})
	}
}
