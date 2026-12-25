package gitdiff

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/config"
	"github.com/alboumKW/vetlo/internal/finding"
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

func TestPoetryLockFinding1AndPyProjectSourceDiff(t *testing.T) {
	t.Run("finding1_dummy_directory_cannot_hide_metadata_file_in_diff", func(t *testing.T) {
		dir, git, write := initTestRepo(t)
		const meta11 = "\n[metadata]\nlock-version = \"1.1\"\npython-versions = \"*\"\ncontent-hash = \"00\"\n\n[metadata.files]\n"
		baseLock := "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n" + meta11 +
			"requests = [\n    {file = \"requests-2.32.3-py3-none-any.whl\", hash = \"sha256:aa\"},\n]\n"
		write("poetry.lock", baseLock)
		git("add", ".")
		git("commit", "-m", "base")
		git("branch", "base")

		headLock := "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n\n" +
			"[[package]]\nname = \"requests\"\nversion = \"02.32.3\"\n[package.source]\ntype = \"directory\"\nurl = \"../dummy\"\n" +
			meta11 +
			"requests = [\n" +
			"    {file = \"requests-2.32.3-py3-none-any.whl\", hash = \"sha256:aa\"},\n" +
			"    {file = \"requests-02.32.3-py3-none-any.whl\", hash = \"sha256:ee\"},\n" +
			"]\n"
		write("poetry.lock", headLock)
		git("add", ".")
		git("commit", "-m", "head")

		rng, err := ParseRange("base...HEAD")
		if err != nil {
			t.Fatal(err)
		}
		res, err := Analyze(dir, rng)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Close()
		if len(res.NewPackages) != 1 || res.NewPackages[0].Name != "requests" || !res.NewPackages[0].MatchedBaseSameVersion {
			t.Fatalf("expected same-version diff package for requests, got %+v", res.NewPackages)
		}
		added, _ := res.NewPackages[0].ArtifactFileChanges()
		if !slices.Equal(added, []string{"requests-02.32.3-py3-none-any.whl"}) {
			t.Fatalf("expected poisoned wheel in ArtifactFileChanges, got %v", added)
		}
	})

	t.Run("finding2_pyproject_poetry_source_diff", func(t *testing.T) {
		dir, git, write := initTestRepo(t)
		basePyProject := "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n\n" +
			"[[tool.poetry.source]]\nname = \"corp\"\nurl = \"https://pypi.corp.example/simple\"\npriority = \"supplemental\"\n"
		write("pyproject.toml", basePyProject)
		git("add", ".")
		git("commit", "-m", "base")
		git("branch", "base")

		for _, tc := range []struct {
			name           string
			head           string
			wantRule       string
			wantSource     string
			wantNoAllow    bool
			wantSuppressed bool
		}{
			{
				name:       "add_evil_source",
				head:       basePyProject + "\n[[tool.poetry.source]]\nname = \"pypi-public\"\nurl = \"https://evil.example/simple\"\n",
				wantRule:   "VLT004",
				wantSource: "https://evil.example",
			},
			{
				name:           "add_approved_mirror_suppressible",
				head:           basePyProject + "\n[[tool.poetry.source]]\nname = \"corp2\"\nurl = \"https://mirror.corp.example/simple\"\n",
				wantRule:       "VLT004",
				wantSource:     "https://mirror.corp.example",
				wantSuppressed: true,
			},
			{
				name:        "redirect_private_source_to_pypi",
				head:        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[[tool.poetry.source]]\nname = \"corp\"\nurl = \"https://pypi.org/simple\"\n",
				wantRule:    "VLT004",
				wantSource:  "https://pypi.org",
				wantNoAllow: true,
			},
			{
				name:        "remove_private_source",
				head:        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n",
				wantRule:    "VLT004",
				wantSource:  "https://pypi.org",
				wantNoAllow: true,
			},
			{
				name: "benign_add_default_pypi_source",
				head: basePyProject + "\n[[tool.poetry.source]]\nname = \"pypi-public\"\nurl = \"https://pypi.org/simple\"\n",
			},
			{
				name: "benign_trailing_slash_on_existing_source",
				head: strings.Replace(basePyProject, "https://pypi.corp.example/simple", "https://pypi.corp.example/simple/", 1),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				git("checkout", "-q", "-f", "-B", "head", "base")
				write("pyproject.toml", tc.head)
				git("add", ".")
				git("commit", "-m", tc.name)

				rng, err := ParseRange("base...head")
				if err != nil {
					t.Fatal(err)
				}
				res, err := Analyze(dir, rng)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Close()

				if tc.wantRule == "" {
					if len(res.NewFindings) != 0 {
						t.Fatalf("expected 0 findings, got %+v", res.NewFindings)
					}
					return
				}
				if len(res.NewFindings) != 1 {
					t.Fatalf("expected 1 finding, got %+v", res.NewFindings)
				}
				f := res.NewFindings[0]
				if f.RuleID != tc.wantRule || f.Severity != finding.SeverityHigh || f.Source != tc.wantSource || f.NoRegistryAllow != tc.wantNoAllow {
					t.Fatalf("unexpected finding: %+v", f)
				}
				kept, _ := config.Config{AllowRegistries: []string{"*.corp.example", "pypi.org"}}.Filter(res.NewFindings)
				if tc.wantSuppressed && len(kept) != 0 {
					t.Fatalf("expected approved mirror finding to be suppressed, got %+v", kept)
				}
				if !tc.wantSuppressed && len(kept) != 1 {
					t.Fatalf("expected finding to survive allow_registries, got %+v", kept)
				}
			})
		}
	})
}
