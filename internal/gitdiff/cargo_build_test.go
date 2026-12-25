package gitdiff

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/scanner"
)

// caseVariants returns names from i to j that differ only in letter case. The first is in
// lower case.
func caseVariants(i, j int) []string {
	var out []string
	for ; i < j; i++ {
		name := []byte("abcdefgh.rs")
		for bit := range 8 {
			if i>>bit&1 == 1 {
				name[bit] -= 'a' - 'A'
			}
		}
		out = append(out, string(name))
	}
	return out
}

func TestDiffCargoBuildScripts(t *testing.T) {
	const (
		ok      = "fn main() {\n    println!(\"cargo:rerun-if-changed=src\");\n}\n"
		evil    = "fn main() {\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status();\n}\n"
		more    = evil + "fn more() {\n    let _ = std::process::Command::new(\"curl\").status();\n}\n"
		comment = "// comment\n"
		remove  = "\x00"
		gitlink = "\x01" // a submodule that is not checked out
	)
	manifest := func(lines ...string) string {
		return "[package]\nname = \"p\"\nversion = \"0.1.0\"\n" + strings.Join(lines, "\n") + "\n"
	}
	custom := manifest(`build = "tools/gen.rs"`)
	oversized := custom + strings.Repeat("# padding\n", maxDiffFileBytes/9)
	bigScript := ok + strings.Repeat("// padding\n", maxDiffFileBytes/10)

	type tree map[string]string // a value starting with "->" is a symlink
	manyVariants := tree{"p/Cargo.toml": manifest(`build = "abcdefgh.rs"`)}
	for _, name := range caseVariants(0, scanner.MaxCargoCaseVariants+1) {
		manyVariants["p/"+name] = ok
	}
	cases := []struct {
		name          string
		base, head    tree
		caseSensitive bool
		worktree      bool // also run against uncommitted changes
		want          string
	}{
		{name: "script changed, manifest untouched", worktree: true, base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": evil}, want: "VLT009 p/tools/gen.rs"},
		{name: "key added, script untouched", worktree: true, base: tree{"p/Cargo.toml": manifest(), "p/tools/gen.rs": evil}, head: tree{"p/Cargo.toml": custom}, want: "VLT009 p/tools/gen.rs"},
		{name: "script added for an existing key", base: tree{"p/Cargo.toml": custom}, head: tree{"p/tools/gen.rs": evil}, want: "VLT009 p/tools/gen.rs"},
		{name: "second pattern added", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil}, head: tree{"p/tools/gen.rs": more}, want: "VLT009 p/tools/gen.rs"},
		{name: "comment added to an old finding", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil}, head: tree{"p/tools/gen.rs": comment + evil}},
		{name: "benign edit", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": ok + comment}},
		{name: "unrelated edit", worktree: true, base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil, "a.txt": "1"}, head: tree{"a.txt": "2"}},
		{name: "manifest edited, key kept", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil}, head: tree{"p/Cargo.toml": custom + "links = \"z\"\n"}},
		{name: "key removed", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil}, head: tree{"p/Cargo.toml": manifest()}},
		{name: "script deleted", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evil}, head: tree{"p/tools/gen.rs": remove}},
		{name: "build false removed", base: tree{"p/Cargo.toml": manifest("build = false"), "p/build.rs": evil}, head: tree{"p/Cargo.toml": manifest()}, want: "VLT009 p/build.rs"},
		{name: "build false removed, build.rs edited", base: tree{"p/Cargo.toml": manifest("build = false"), "p/build.rs": evil}, head: tree{"p/Cargo.toml": manifest(), "p/build.rs": evil + comment}, want: "VLT009 p/build.rs"},
		{name: "manifest added beside build.rs", base: tree{"p/build.rs": evil}, head: tree{"p/Cargo.toml": manifest()}, want: "VLT009 p/build.rs"},
		{name: "new crate naming build.rs", base: tree{"a.txt": "1"}, head: tree{"p/Cargo.toml": manifest(`build = "build.rs"`), "p/build.rs": evil}, want: "VLT009 p/build.rs"},
		{name: "outside the package, no extension", base: tree{"p/Cargo.toml": manifest(`build = "../shared/gen"`), "shared/gen": ok}, head: tree{"shared/gen": evil}, want: "VLT009 shared/gen"},
		{name: "array", base: tree{"p/Cargo.toml": manifest(), "p/a.rs": ok, "p/b.rs": evil}, head: tree{"p/Cargo.toml": manifest(`build = ["a.rs", "b.rs"]`)}, want: "VLT009 p/b.rs"},
		{name: "two manifests, one script", base: tree{"p/Cargo.toml": manifest(`build = "../gen.rs"`), "q/Cargo.toml": manifest(`build = "../gen.rs"`), "gen.rs": ok}, head: tree{"gen.rs": evil}, want: "VLT009 gen.rs"},
		{name: "new crate reuses a build.rs", worktree: true, base: tree{"a/Cargo.toml": manifest(`build = "../build.rs"`), "build.rs": evil}, head: tree{"b/Cargo.toml": manifest(`build = "../build.rs"`)}},
		{name: "new crate reuses a custom script", base: tree{"b/Cargo.toml": manifest(`build = "../shared/gen.rs"`), "shared/gen.rs": evil}, head: tree{"a/Cargo.toml": manifest(`build = "../shared/gen.rs"`)}},
		{name: "new crate reuses the default script of a crate", base: tree{"a/Cargo.toml": manifest(), "a/build.rs": evil}, head: tree{"b/Cargo.toml": manifest(`build = "../a/build.rs"`)}},
		{name: "new crate reuses a script that changes", base: tree{"a/Cargo.toml": manifest(`build = "../gen.rs"`), "gen.rs": evil}, head: tree{"b/Cargo.toml": manifest(`build = "../gen.rs"`), "gen.rs": more}, want: "VLT009 gen.rs"},
		{name: "new crate names a script that is turned off", base: tree{"a/Cargo.toml": manifest("build = false"), "a/build.rs": evil}, head: tree{"b/Cargo.toml": manifest(`build = "../a/build.rs"`)}, want: "VLT009 a/build.rs"},
		{name: "script too large to read", worktree: true, base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": bigScript}, want: "VLT014 p/tools/gen.rs"},
		{name: "script inside a submodule", base: tree{"p/Cargo.toml": manifest(), "sub": gitlink}, head: tree{"p/Cargo.toml": manifest(`build = "../sub/gen.rs"`)}, want: "VLT014 sub/gen.rs"},
		{name: "script inside a submodule, different letter case", base: tree{"p/Cargo.toml": manifest(), "sub": gitlink}, head: tree{"p/Cargo.toml": manifest(`build = "../SUB/gen.rs"`)}, want: "VLT014 SUB/gen.rs"},
		{name: "script in sibling of submodule", base: tree{"p/Cargo.toml": manifest(), "sub": gitlink, "sub2/gen.rs": ok}, head: tree{"p/Cargo.toml": manifest(`build = "../sub2/gen.rs"`)}},
		{name: "existing submodule script, unrelated edit", base: tree{"p/Cargo.toml": manifest(`build = "../SUB/gen.rs"`), "sub": gitlink, "a.txt": "1"}, head: tree{"a.txt": "2"}},
		{name: "path leaves the repository", base: tree{"p/Cargo.toml": manifest()}, head: tree{"p/Cargo.toml": manifest(`build = "../../gen.rs"`)}, want: "VLT014 p/Cargo.toml"},
		{name: "old bad path moves to another line", base: tree{"p/Cargo.toml": manifest(`build = "../../gen.rs"`)}, head: tree{"p/Cargo.toml": manifest(`license = "MIT"`, `build = "../../gen.rs"`)}},
		{name: "old bad path changes", base: tree{"p/Cargo.toml": manifest(`build = "../../gen.rs"`)}, head: tree{"p/Cargo.toml": manifest(`build = "../../other.rs"`)}, want: "VLT014 p/Cargo.toml"},
		{name: "untouched manifest is too large to read", base: tree{"p/Cargo.toml": oversized, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": evil}, want: "VLT014 p/Cargo.toml"},
		{name: "script behind a symlinked directory", base: tree{"p/Cargo.toml": custom, "p/tools": "->../shared", "shared/gen.rs": ok}, head: tree{"shared/gen.rs": evil}, want: "VLT009 shared/gen.rs"},
		{name: "implicit build.rs symlink, target changed", worktree: true, base: tree{"p/Cargo.toml": manifest(), "p/build.rs": "->../shared/gen.rs", "shared/gen.rs": ok}, head: tree{"shared/gen.rs": evil}, want: "VLT009 shared/gen.rs"},
		{name: "build = true symlink, target changed", base: tree{"p/Cargo.toml": manifest("build = true"), "p/build.rs": "->../shared/gen.rs", "shared/gen.rs": ok}, head: tree{"shared/gen.rs": evil}, want: "VLT009 shared/gen.rs"},
		{name: "implicit build.rs symlink, unrelated edit", base: tree{"p/Cargo.toml": manifest(), "p/build.rs": "->../shared/gen.rs", "shared/gen.rs": evil, "a.txt": "1"}, head: tree{"a.txt": "2"}},
		{name: "build = true symlink, benign target edit", base: tree{"p/Cargo.toml": manifest("build = true"), "p/build.rs": "->../shared/gen.rs", "shared/gen.rs": ok}, head: tree{"shared/gen.rs": ok + comment}},
		{name: "symlink retargeted", worktree: true, base: tree{"p/Cargo.toml": custom, "p/tools": "->../shared", "shared/gen.rs": ok, "other/gen.rs": evil}, head: tree{"p/tools": "->../other"}, want: "VLT009 other/gen.rs"},
		{name: "symlink leaves the repository", base: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": "->../../../gen.rs"}, want: "VLT014 p/tools/gen.rs"},
		{name: "dot-dot after a symlink", base: tree{"p/Cargo.toml": manifest(), "p/ln": "->../shared", "shared/x": "1", "gen.rs": evil, "p/gen.rs": evil}, head: tree{"p/Cargo.toml": manifest(`build = "ln/../gen.rs"`)}, want: "VLT009 gen.rs; VLT009 p/gen.rs"},
		{name: "array dot-dot symlink retargeted to package script", worktree: true, base: tree{"p/Cargo.toml": manifest(`build = ["ln/../gen.rs"]`), "p/ln": "->../shared", "shared/x": "1", "p/sub/x": "1", "gen.rs": ok, "p/gen.rs": evil}, head: tree{"p/ln": "->sub"}, want: "VLT009 p/gen.rs"},
		{name: "array dot-dot symlink replaced with real directory", worktree: true, base: tree{"p/Cargo.toml": manifest(`build = ["ln/../gen.rs"]`), "p/ln": "->../shared", "shared/x": "1", "gen.rs": ok, "p/gen.rs": evil}, head: tree{"p/ln": remove, "p/ln/x": "1"}, want: "VLT009 p/gen.rs"},
		{name: "array dot-dot symlink replaced with real directory, benign", base: tree{"p/Cargo.toml": manifest(`build = ["ln/../gen.rs"]`), "p/ln": "->../shared", "shared/x": "1", "gen.rs": ok, "p/gen.rs": ok}, head: tree{"p/ln": remove, "p/ln/x": "1"}},
		{name: "array dot-dot symlink, unrelated edit", base: tree{"p/Cargo.toml": manifest(`build = ["ln/../gen.rs"]`), "p/ln": "->../shared", "shared/x": "1", "gen.rs": ok, "p/gen.rs": evil, "a.txt": "1"}, head: tree{"a.txt": "2"}},
		{name: "symlinked manifest, key added in its target", base: tree{"p/Cargo.toml": "->../m.toml", "m.toml": manifest(), "p/gen.rs": evil}, head: tree{"m.toml": manifest(`build = "gen.rs"`)}, want: "VLT009 p/gen.rs"},
		{name: "symlinked manifest, bad path added in its target", base: tree{"p/Cargo.toml": "->../m.toml", "m.toml": manifest()}, head: tree{"m.toml": manifest(`build = "../../gen.rs"`)}, want: "VLT014 p/Cargo.toml"},
		{name: "symlinked manifest, script changed", worktree: true, base: tree{"p/Cargo.toml": "->../m.toml", "m.toml": custom, "p/tools/gen.rs": ok}, head: tree{"p/tools/gen.rs": evil}, want: "VLT009 p/tools/gen.rs"},
		{name: "symlinked manifest, benign edit", base: tree{"p/Cargo.toml": "->../m.toml", "m.toml": custom, "p/tools/gen.rs": evil}, head: tree{"m.toml": custom + "links = \"z\"\n"}},
		{name: "symlinked manifest, target too large to read", base: tree{"p/Cargo.toml": "->../m.toml", "m.toml": oversized, "a.txt": "1"}, head: tree{"a.txt": "2"}, want: "VLT014 p/Cargo.toml"},
		{name: "symlinked manifest outside the repository", base: tree{"p/Cargo.toml": "->../../m.toml", "a.txt": "1"}, head: tree{"a.txt": "2"}, want: "VLT014 p/Cargo.toml"},
		// A harmless case variant must not hide the file that a case-sensitive Cargo runs.
		{name: "case variant is a symlinked directory", caseSensitive: true, base: tree{"p/Cargo.toml": manifest(`build = "Tools/gen.rs"`), "p/Tools/gen.rs": ok, "p/tools": "->../shared", "shared/gen.rs": ok}, head: tree{"p/Tools/gen.rs": evil}, want: "VLT009 p/Tools/gen.rs"},
		{name: "case variant symlink added", caseSensitive: true, base: tree{"p/Cargo.toml": manifest(`build = "Tools/gen.rs"`), "p/Tools/gen.rs": ok}, head: tree{"p/TOOLS": "->../shared", "shared/gen.rs": evil}, want: "VLT014 p/Tools/gen.rs"},
		{name: "symlink deleted to unmask uppercase directory", caseSensitive: true, base: tree{"p/Cargo.toml": manifest(`build = "tools/gen.rs"`), "p/tools": "->../shared", "shared/gen.rs": ok, "p/TOOLS/gen.rs": evil}, head: tree{"p/tools": remove}, want: "VLT009 p/TOOLS/gen.rs"},
		{name: "too many case variants, unrelated edit", caseSensitive: true, base: manyVariants, head: tree{"a.txt": "1"}},
		{name: "too many case variants, one changed", caseSensitive: true, worktree: true, base: manyVariants, head: tree{"p/ABcdefgh.rs": evil}, want: "VLT014 p/abcdefgh.rs"},
		{name: "too many case variants, named one changed", caseSensitive: true, base: manyVariants, head: tree{"p/abcdefgh.rs": evil}, want: "VLT009 p/abcdefgh.rs; VLT014 p/abcdefgh.rs"},
	}
	for _, tc := range cases {
		for _, worktree := range []bool{false, true} {
			if worktree && !tc.worktree {
				continue
			}
			name := tc.name
			if worktree {
				name += " (working tree)"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				dir, git, write := initTestRepo(t)
				if tc.caseSensitive {
					write("probe", "")
					if _, err := os.Stat(filepath.Join(dir, "PROBE")); err == nil {
						t.Skip("case-insensitive filesystem")
					}
				}
				apply := func(files tree) {
					keys := make([]string, 0, len(files))
					for rel := range files {
						keys = append(keys, rel)
					}
					sort.Slice(keys, func(i, j int) bool {
						ri := files[keys[i]] == remove
						rj := files[keys[j]] == remove
						if ri != rj {
							return ri
						}
						return keys[i] < keys[j]
					})
					for _, rel := range keys {
						content := files[rel]
						p := filepath.Join(dir, filepath.FromSlash(rel))
						if content == gitlink {
							if err := os.Mkdir(p, 0o755); err != nil {
								t.Fatal(err)
							}
							git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+","+rel)
							continue
						}
						target, isLink := strings.CutPrefix(content, "->")
						if !isLink && content != remove {
							write(rel, content)
							continue
						}
						if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
							t.Fatal(err)
						}
						if !isLink {
							continue
						}
						if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(filepath.FromSlash(target), p); err != nil {
							if runtime.GOOS == "windows" {
								t.Skipf("symlinks require elevated privileges on Windows: %v", err)
							}
							t.Fatal(err)
						}
					}
				}
				apply(tc.base)
				git("add", "-A")
				git("commit", "-q", "-m", "base")
				apply(tc.head)
				spec := "HEAD"
				if !worktree {
					git("add", "-A")
					git("commit", "-q", "-m", "head")
					spec = "HEAD~1..HEAD"
				}
				rng, err := ParseRange(spec)
				if err != nil {
					t.Fatal(err)
				}
				res, err := Analyze(dir, rng)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Close()
				var got []string
				for _, f := range res.NewFindings {
					got = append(got, f.RuleID+" "+f.File)
				}
				sort.Strings(got)
				if g := strings.Join(got, "; "); g != tc.want {
					t.Fatalf("got %q, want %q\n%+v", g, tc.want, res.NewFindings)
				}
			})
		}
	}
}

// A build key can name any local file, so a report must not quote what is in it.
func TestDiffCargoBuildScriptOmitsSource(t *testing.T) {
	dir, git, write := initTestRepo(t)
	write(".gitignore", ".env\n")
	write(".env", "# local\nOPENAI_API_KEY=sk-canary\n")
	write("p/Cargo.toml", "[package]\nname = \"p\"\n")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	write("p/Cargo.toml", "[package]\nname = \"p\"\nbuild = \"../.env\"\n")
	rng, err := ParseRange("HEAD")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Analyze(dir, rng)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()
	const want = "reads OPENAI_API_KEY inside the build script (line 2; source text omitted); build script of p/Cargo.toml"
	if fs := res.NewFindings; len(fs) != 1 || fs[0].File != ".env" || fs[0].Detail != want {
		t.Fatalf("want one finding with %q, got %+v", want, fs)
	}
}

// Resolving a path must not open every directory from the root again for each of its prefixes,
// or for each file that differs only in letter case.
func TestDiffCargoBuildDeepScriptPaths(t *testing.T) {
	for _, variants := range []int{0, scanner.MaxCargoCaseVariants} {
		t.Run(fmt.Sprintf("%d case variants", variants), func(t *testing.T) {
			dir, git, write := initTestRepo(t)
			write("probe", "")
			if _, err := os.Stat(filepath.Join(dir, "PROBE")); variants > 0 && err == nil {
				t.Skip("case-insensitive filesystem")
			}
			deep := "../" + strings.Repeat("a/", 50)
			var paths []string
			for _, name := range caseVariants(variants, variants+64) {
				paths = append(paths, fmt.Sprintf("%q", deep+name))
			}
			for _, name := range caseVariants(0, variants) {
				write("p/"+deep+name, "fn main() {}\n")
			}
			write("p/Cargo.toml", "[package]\nname = \"p\"\nbuild = ["+strings.Join(paths, ", ")+"]\n")
			write("p/"+deep+"x", "1")
			git("add", "-A")
			git("commit", "-q", "-m", "base")
			write("p/"+deep+"x", "2")
			rng, err := ParseRange("HEAD")
			if err != nil {
				t.Fatal(err)
			}
			allocs := testing.AllocsPerRun(1, func() {
				res, err := Analyze(dir, rng)
				if err != nil {
					t.Error(err)
					return
				}
				res.Close()
				if len(res.NewFindings) != 0 {
					t.Errorf("unexpected findings: %+v", res.NewFindings)
				}
			})
			t.Logf("%.0f allocations", allocs)
			if allocs > 150_000 {
				t.Errorf("%.0f allocations for %d script paths", allocs, len(paths))
			}
		})
	}
}

// Each script path can get its own finding, so its text must not grow with the repository.
func TestResolveHookTargetInRepoKeepsReasonShort(t *testing.T) {
	links := make([]string, 1000)
	for i := range links {
		links[i] = fmt.Sprintf("s/link%d", i)
	}
	byLower := map[string][]string{"s/x": links}
	_, traversed, reason := resolveHookTargetInRepo(repoExec{}, "HEAD", nil, byLower, nil, "s/x", true)
	if !strings.Contains(reason, "s/link7 and 992 more") || strings.Contains(reason, "s/link8") {
		t.Errorf("unexpected reason %q", reason)
	}
	if len(traversed) != len(links) || traversed[0] != "s/link0" {
		t.Errorf("expected colliding symlink paths in traversed, got %d items", len(traversed))
	}

	// Single symlink colliding with a tracked prefix surfaces both paths in traversed.
	_, dirTraversed, dirReason := resolveHookTargetInRepo(
		repoExec{}, "HEAD", nil,
		map[string][]string{"s/tools": {"s/TOOLS"}},
		map[string][]string{"s/tools": {"s/TOOLS", "s/tools"}},
		"s/tools/gen.rs", true,
	)
	if !strings.Contains(dirReason, "case-colliding symlink and directory") {
		t.Errorf("unexpected reason %q", dirReason)
	}
	sort.Strings(dirTraversed)
	if got := strings.Join(dirTraversed, ","); got != "s/TOOLS,s/tools" {
		t.Errorf("expected colliding paths in traversed, got %q", got)
	}
}

// TestDiffCargoBuildCommitTrees exercises case-colliding symlinks, unmasked case variants,
// and >MaxCargoCaseVariants trees via git commit objects so the tests execute on both
// case-sensitive and case-insensitive filesystems (including Windows and macOS).
func TestDiffCargoBuildCommitTrees(t *testing.T) {
	const (
		ok   = "fn main() {\n    println!(\"cargo:rerun-if-changed=src\");\n}\n"
		evil = "fn main() {\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status();\n}\n"
	)
	manifest := func(lines ...string) string {
		return "[package]\nname = \"p\"\nversion = \"0.1.0\"\n" + strings.Join(lines, "\n") + "\n"
	}

	dir, _, _ := initTestRepo(t)
	gitIn := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	blobOIDs := map[string]string{}
	hashBlob := func(content string) string {
		if oid, ok := blobOIDs[content]; ok {
			return oid
		}
		oid := gitIn(content, "hash-object", "-w", "--stdin")
		blobOIDs[content] = oid
		return oid
	}

	type tree map[string]string
	type treeNode struct {
		children map[string]*treeNode
		content  string
		isFile   bool
	}
	var writeTree func(n *treeNode) string
	writeTree = func(n *treeNode) string {
		names := make([]string, 0, len(n.children))
		for name := range n.children {
			names = append(names, name)
		}
		sort.Strings(names)
		var buf strings.Builder
		for _, name := range names {
			child := n.children[name]
			if !child.isFile {
				oid := writeTree(child)
				fmt.Fprintf(&buf, "040000 tree %s\t%s\n", oid, name)
				continue
			}
			if target, isLink := strings.CutPrefix(child.content, "->"); isLink {
				fmt.Fprintf(&buf, "120000 blob %s\t%s\n", hashBlob(target), name)
				continue
			}
			fmt.Fprintf(&buf, "100644 blob %s\t%s\n", hashBlob(child.content), name)
		}
		return gitIn(buf.String(), "mktree")
	}
	commitFrom := func(files tree, parent string) string {
		root := &treeNode{children: map[string]*treeNode{}}
		for rel, content := range files {
			parts := strings.Split(rel, "/")
			cur := root
			for _, part := range parts[:len(parts)-1] {
				next := cur.children[part]
				if next == nil {
					next = &treeNode{children: map[string]*treeNode{}}
					cur.children[part] = next
				}
				cur = next
			}
			cur.children[parts[len(parts)-1]] = &treeNode{content: content, isFile: true}
		}
		treeOID := writeTree(root)
		args := []string{"commit-tree", treeOID}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		return gitIn("test commit", args...)
	}
	cloneWith := func(base, patch tree) tree {
		out := make(tree, len(base)+len(patch))
		for k, v := range base {
			out[k] = v
		}
		for k, v := range patch {
			if v == "\x00" {
				delete(out, k)
			} else {
				out[k] = v
			}
		}
		return out
	}

	manyVariantsOK := tree{"p/Cargo.toml": manifest(`build = "abcdefgh.rs"`), "a.txt": "1"}
	for _, name := range caseVariants(0, scanner.MaxCargoCaseVariants+1) {
		manyVariantsOK["p/"+name] = ok
	}
	manyVariantsEvilBase := cloneWith(manyVariantsOK, tree{"p/abcdefgh.rs": evil})

	cases := []struct {
		name  string
		base  tree
		patch tree
		want  string
	}{
		// Finding 1: case-variant implicit build.rs symlinks and baseSymlinks unmasking.
		{
			name:  "implicit uppercase BUILD.RS symlink target modified",
			base:  tree{"p/Cargo.toml": manifest(), "p/BUILD.RS": "->../shared/gen.rs", "shared/gen.rs": ok},
			patch: tree{"shared/gen.rs": evil},
			want:  "VLT009 shared/gen.rs",
		},
		{
			name:  "implicit build.rs symlink deleted to unmask uppercase BUILD.RS",
			base:  tree{"p/Cargo.toml": manifest(), "p/build.rs": "->../shared/ok.rs", "shared/ok.rs": ok, "p/BUILD.RS": evil},
			patch: tree{"p/build.rs": "\x00"},
			want:  "VLT009 p/BUILD.RS",
		},
		{
			name:  "implicit build.rs with case-variant ancestor symlink added",
			base:  tree{"p/Cargo.toml": manifest(), "p/build.rs": ok},
			patch: tree{"P": "->shared", "shared/build.rs": ok},
			want:  "VLT014 p/build.rs",
		},
		{
			name:  "implicit build.rs with pre-existing case-variant ancestor symlink, unrelated edit",
			base:  tree{"p/Cargo.toml": manifest(), "p/build.rs": ok, "P": "->shared", "shared/build.rs": ok, "a.txt": "1"},
			patch: tree{"a.txt": "2"},
		},
		// Finding 3: case-colliding symlink behind an unchanged parent symlink.
		{
			name:  "colliding symlink and directory behind unchanged parent symlink",
			base:  tree{"p/Cargo.toml": manifest(`build = "a/Tools/gen.rs"`), "p/a": "->../shared", "shared/Tools/gen.rs": ok},
			patch: tree{"shared/TOOLS": "->../evil", "evil/gen.rs": evil},
			want:  "VLT014 p/a/Tools/gen.rs",
		},
		{
			name:  "two colliding symlinks behind unchanged parent symlink",
			base:  tree{"p/Cargo.toml": manifest(`build = "a/tools/gen.rs"`), "p/a": "->../shared", "shared/tools": "->../okdir", "okdir/gen.rs": ok},
			patch: tree{"shared/TOOLS": "->../evil", "evil/gen.rs": evil},
			want:  "VLT014 p/a/tools/gen.rs",
		},
		{
			name:  "colliding file added next to symlink behind unchanged parent symlink",
			base:  tree{"p/Cargo.toml": manifest(`build = "a/gen.rs"`), "p/a": "->../shared", "shared/gen.rs": "->../ok.rs", "ok.rs": ok},
			patch: tree{"shared/GEN.rs": evil},
			want:  "VLT014 p/a/gen.rs",
		},
		{
			name:  "pre-existing symlink collision behind unchanged parent symlink, unrelated edit",
			base:  tree{"p/Cargo.toml": manifest(`build = "a/Tools/gen.rs"`), "p/a": "->../shared", "shared/Tools/gen.rs": ok, "shared/TOOLS": "->../evil", "evil/gen.rs": evil, "a.txt": "1"},
			patch: tree{"a.txt": "2"},
		},
		// Finding 4: deleting a symlink to unmask p/TOOLS/gen.rs and nested symlink replacement.
		{
			name:  "deleting symlink unmasks p/TOOLS/gen.rs",
			base:  tree{"p/Cargo.toml": manifest(`build = "tools/gen.rs"`), "p/tools": "->../shared", "shared/gen.rs": ok, "p/TOOLS/gen.rs": evil},
			patch: tree{"p/tools": "\x00"},
			want:  "VLT009 p/TOOLS/gen.rs",
		},
		{
			name:  "nested array dot-dot symlink replaced with directory behind unchanged parent symlink",
			base:  tree{"p/Cargo.toml": manifest(`build = ["a/ln/../gen.rs"]`), "p/a": "->../shared", "shared/ln": "->../other", "other/x": "1", "gen.rs": ok, "shared/gen.rs": evil},
			patch: tree{"shared/ln": "\x00", "shared/ln/x": "1"},
			want:  "VLT009 shared/gen.rs",
		},
		// Finding 7: >MaxCargoCaseVariants gating and preserving d.inBase[resolved].
		{
			name:  "too many case variants, unrelated edit emits nothing",
			base:  manyVariantsEvilBase,
			patch: tree{"a.txt": "2"},
		},
		{
			name:  "too many case variants, new crate reuses base script preserves inBase",
			base:  manyVariantsEvilBase,
			patch: tree{"q/Cargo.toml": manifest(`build = "../p/abcdefgh.rs"`)},
			want:  "VLT014 p/abcdefgh.rs",
		},
		{
			name:  "too many case variants, new build key emits VLT014",
			base:  cloneWith(manyVariantsOK, tree{"p/Cargo.toml": manifest()}),
			patch: tree{"p/Cargo.toml": manifest(`build = "abcdefgh.rs"`)},
			want:  "VLT014 p/abcdefgh.rs",
		},
		{
			name:  "too many case variants, other variant changed does not re-report unchanged base script",
			base:  manyVariantsEvilBase,
			patch: tree{"p/ABcdefgh.rs": evil},
			want:  "VLT014 p/abcdefgh.rs",
		},
		{
			name:  "too many case variants, named variant changed emits VLT009 and VLT014",
			base:  manyVariantsOK,
			patch: tree{"p/abcdefgh.rs": evil},
			want:  "VLT009 p/abcdefgh.rs; VLT014 p/abcdefgh.rs",
		},
	}

	type commitCase struct {
		name string
		spec string
		want string
	}
	prepared := make([]commitCase, 0, len(cases))
	for _, tc := range cases {
		c1 := commitFrom(tc.base, "")
		c2 := commitFrom(cloneWith(tc.base, tc.patch), c1)
		prepared = append(prepared, commitCase{name: tc.name, spec: c1 + ".." + c2, want: tc.want})
	}

	for _, tc := range prepared {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rng, err := ParseRange(tc.spec)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Analyze(dir, rng)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Close()
			var got []string
			for _, f := range res.NewFindings {
				got = append(got, f.RuleID+" "+f.File)
			}
			sort.Strings(got)
			if g := strings.Join(got, "; "); g != tc.want {
				t.Fatalf("got %q, want %q\n%+v", g, tc.want, res.NewFindings)
			}
		})
	}
}
