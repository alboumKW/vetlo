package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/safefs"
)

const (
	evilBuildScript = "fn main() {\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status();\n}\n"
	okBuildScript   = "fn main() {\n    println!(\"cargo:rerun-if-changed=src\");\n    let _ = std::process::Command::new(\"git\").arg(\"describe\").output();\n}\n"
)

func cargoPackage(lines ...string) string {
	return "[package]\nname = \"p\"\nversion = \"0.1.0\"\n" + strings.Join(lines, "\n") + "\n"
}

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

func ruleFiles(findings []finding.Finding) string {
	var got []string
	for _, f := range findings {
		got = append(got, f.RuleID+" "+f.File)
	}
	sort.Strings(got)
	return strings.Join(got, "; ")
}

func TestScanRepoCargoBuildScripts(t *testing.T) {
	type tree map[string]string // a value starting with "->" is a symlink
	custom := cargoPackage(`build = "tools/gen.rs"`)
	manyVariants := func(n int) tree {
		files := tree{"p/Cargo.toml": cargoPackage(`build = "abcdefgh.rs"`)}
		for _, name := range caseVariants(1, n+1) {
			files["p/"+name] = okBuildScript
		}
		files["p/Abcdefgh.rs"] = evilBuildScript
		return files
	}
	big := strings.Repeat("// padding\n", maxScanFileBytes/10)
	cases := []struct {
		name          string
		files         tree
		skipDeps      bool
		caseSensitive bool
		want          string
	}{
		{name: "custom path", files: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": evilBuildScript}, want: "VLT009 p/tools/gen.rs"},
		{name: "custom path, benign script", files: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": okBuildScript}},
		{name: "script no manifest names", files: tree{"p/Cargo.toml": cargoPackage(), "p/tools/gen.rs": evilBuildScript}},
		{name: "outside the package, no extension", files: tree{"p/Cargo.toml": cargoPackage(`build = "../shared/gen"`), "shared/gen": evilBuildScript}, want: "VLT009 shared/gen"},
		{name: "hidden Unicode without a text extension", files: tree{"p/Cargo.toml": cargoPackage(`build = "gen"`), "p/gen": "// \u202e\n" + okBuildScript}, want: "VLT005 p/gen"},
		{name: "hidden Unicode reported once", files: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": "// \u202e\n" + okBuildScript}, want: "VLT005 p/tools/gen.rs"},
		{name: "build false", files: tree{"p/Cargo.toml": cargoPackage(`build = false`), "p/tools/gen.rs": evilBuildScript}},
		{name: "build true", files: tree{"p/Cargo.toml": cargoPackage(`build = true`), "p/build.rs": evilBuildScript}, want: "VLT009 p/build.rs"},
		{name: "build.rs named explicitly", files: tree{"p/Cargo.toml": cargoPackage(`build = "./build.rs"`), "p/build.rs": evilBuildScript}, want: "VLT009 p/build.rs"},
		{name: "other file called build.rs", files: tree{"p/Cargo.toml": cargoPackage(`build = "tools/build.rs"`), "p/tools/build.rs": evilBuildScript}, want: "VLT009 p/tools/build.rs"},
		{name: "array", files: tree{"p/Cargo.toml": cargoPackage(`build = ["a.rs", "b.rs"]`), "p/a.rs": okBuildScript, "p/b.rs": evilBuildScript}, want: "VLT009 p/b.rs"},
		{name: "two manifests, one script", files: tree{"p/Cargo.toml": cargoPackage(`build = "../gen.rs"`), "q/Cargo.toml": cargoPackage(`build = "../gen.rs"`), "gen.rs": evilBuildScript}, want: "VLT009 gen.rs"},
		{name: "other letter case", files: tree{"p/Cargo.toml": cargoPackage(`build = "Tools/Gen.rs"`), "p/tools/gen.rs": evilBuildScript}, want: "VLT009 p/tools/gen.rs"},
		{name: "backslash separator", files: tree{"p/Cargo.toml": cargoPackage(`build = 'tools\gen.rs'`), "p/tools/gen.rs": evilBuildScript}, want: "VLT009 p/tools/gen.rs"},
		{name: "backslash dot-dot inside the repository", files: tree{"p/Cargo.toml": cargoPackage(`build = '..\shared\gen.rs'`), "shared/gen.rs": evilBuildScript}, want: "VLT009 shared/gen.rs"},
		{name: "backslash dot-dot inside the repository, benign", files: tree{"p/Cargo.toml": cargoPackage(`build = '..\shared\gen.rs'`), "shared/gen.rs": okBuildScript}},
		{name: "backslash outside the repository", files: tree{"p/Cargo.toml": cargoPackage(`build = '..\..\gen.rs'`)}, want: "VLT014 p/Cargo.toml"},
		{name: "backslash dot-dot no file name", files: tree{"p/Cargo.toml": cargoPackage(`build = 'a\..'`)}, want: "VLT014 p/Cargo.toml"},
		{name: "backslash symlink error reported once", files: tree{"p/Cargo.toml": cargoPackage(`build = 'tools\gen.rs'`), "p/tools": "->/nonexistent"}, want: "VLT014 p/tools/gen.rs"},
		{name: "skipped directory", files: tree{"p/Cargo.toml": cargoPackage(`build = "target/build.rs"`), "p/target/build.rs": evilBuildScript}, skipDeps: true, want: "VLT009 p/target/build.rs"},
		{name: "missing script", files: tree{"p/Cargo.toml": custom}},
		{name: "directory", files: tree{"p/Cargo.toml": cargoPackage(`build = "tools"`), "p/tools/x": "1"}, want: "VLT014 p/tools"},
		{name: "oversized script", files: tree{"p/Cargo.toml": custom, "p/tools/gen.rs": big}, want: "VLT014 p/tools/gen.rs"},
		{name: "oversized manifest", files: tree{"p/Cargo.toml": custom + strings.ReplaceAll(big, "//", "##")}, want: "VLT014 p/Cargo.toml"},
		{name: "outside the repository", files: tree{"p/Cargo.toml": cargoPackage(`build = "../../gen.rs"`)}, want: "VLT014 p/Cargo.toml"},
		{name: "symlinked manifest", files: tree{"p/Cargo.toml": "->m.toml", "p/m.toml": custom}, want: "VLT014 p/Cargo.toml"},
		{name: "symlinked directory", files: tree{"p/Cargo.toml": custom, "p/tools": "->../shared", "shared/gen.rs": evilBuildScript}, want: "VLT009 shared/gen.rs"},
		{name: "symlinked directory, benign script", files: tree{"p/Cargo.toml": custom, "p/tools": "->../shared", "shared/gen.rs": okBuildScript}},
		{name: "symlink out of the repository", files: tree{"p/Cargo.toml": custom, "p/tools": "->../../shared"}, want: "VLT014 p/tools/gen.rs"},
		{name: "absolute symlink", files: tree{"p/Cargo.toml": custom, "p/tools": "->/nonexistent"}, want: "VLT014 p/tools/gen.rs"},
		{name: "absolute symlink outside the package, reported once", files: tree{"p/Cargo.toml": cargoPackage(`build = "../x/gen.rs"`), "x": "->/nonexistent"}, want: "VLT014 x/gen.rs"},
		{name: "symlink loop", files: tree{"p/Cargo.toml": custom, "p/tools": "->loop", "p/loop": "->tools"}, want: "VLT014 p/tools/gen.rs"},
		{name: "symlinked build.rs named explicitly", files: tree{"p/Cargo.toml": cargoPackage(`build = "build.rs"`), "p/build.rs": "->/nonexistent"}, want: "VLT014 p/build.rs"},
		{name: "dot-dot after a symlink", files: tree{"p/Cargo.toml": cargoPackage(`build = ["ln/../gen.rs"]`), "p/ln": "->../shared", "shared/x": "1", "gen.rs": evilBuildScript}, want: "VLT009 gen.rs"},
		// A harmless case variant must not hide the file that a case-sensitive Cargo runs,
		// and a symlink colliding in letter case with a regular directory or file fails closed.
		{name: "case variant is a symlinked directory", files: tree{"p/Cargo.toml": cargoPackage(`build = "Tools/gen.rs"`), "p/Tools/gen.rs": evilBuildScript, "p/tools": "->../shared", "shared/gen.rs": okBuildScript}, caseSensitive: true, want: "VLT009 p/Tools/gen.rs; VLT014 p/Tools/gen.rs"},
		{name: "case variant is a symlinked file", files: tree{"p/Cargo.toml": cargoPackage(`build = "gen.rs"`), "p/gen.rs": evilBuildScript, "p/GEN.rs": "->../shared/ok.rs", "shared/ok.rs": okBuildScript}, caseSensitive: true, want: "VLT009 p/gen.rs; VLT014 p/gen.rs"},
		{name: "symlinked directory collides with uppercase directory", files: tree{"p/Cargo.toml": cargoPackage(`build = "tools/gen.rs"`), "p/tools": "->../shared", "shared/gen.rs": okBuildScript, "p/TOOLS/gen.rs": evilBuildScript}, caseSensitive: true, want: "VLT014 p/tools/gen.rs"},
		{name: "symlinked file collides with uppercase file", files: tree{"p/Cargo.toml": cargoPackage(`build = "gen.rs"`), "p/gen.rs": "->../shared/ok.rs", "shared/ok.rs": okBuildScript, "p/GEN.rs": evilBuildScript}, caseSensitive: true, want: "VLT014 p/gen.rs"},
		{name: "case-different symlink without collision, benign", files: tree{"p/Cargo.toml": cargoPackage(`build = "Tools/gen.rs"`), "p/tools": "->../shared", "shared/gen.rs": okBuildScript}, caseSensitive: true},
		{name: "case-different symlink without collision, evil", files: tree{"p/Cargo.toml": cargoPackage(`build = "Tools/gen.rs"`), "p/tools": "->../shared", "shared/gen.rs": evilBuildScript}, caseSensitive: true, want: "VLT009 shared/gen.rs"},
		{name: "case variant outside a skipped directory", files: tree{"p/Cargo.toml": cargoPackage(`build = "target/gen.rs"`), "p/target/gen.rs": evilBuildScript, "p/Target/gen.rs": okBuildScript}, skipDeps: true, caseSensitive: true, want: "VLT009 p/target/gen.rs"},
		{name: "many case variants", files: manyVariants(MaxCargoCaseVariants), caseSensitive: true, want: "VLT009 p/Abcdefgh.rs"},
		{name: "too many case variants", files: manyVariants(MaxCargoCaseVariants + 1), caseSensitive: true, want: "VLT014 p/abcdefgh.rs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.caseSensitive && !isCaseSensitiveDir(t, dir) {
				t.Skip("case-insensitive filesystem")
			}
			for rel, content := range tc.files {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if target, ok := strings.CutPrefix(content, "->"); ok {
					if err := os.Symlink(filepath.FromSlash(target), p); err != nil {
						if runtime.GOOS == "windows" {
							t.Skipf("symlinks require elevated privileges on Windows: %v", err)
						}
						t.Fatal(err)
					}
				} else if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ScanRepoWithOptions(dir, ScanOptions{SkipInstalledDeps: tc.skipDeps})
			if err != nil {
				t.Fatal(err)
			}
			if got := ruleFiles(res.Findings); got != tc.want {
				t.Fatalf("got %q, want %q\n%+v", got, tc.want, res.Findings)
			}
		})
	}
}

// A build key can name any local file, so a report must not quote what is in it.
func TestScanRepoCargoBuildScriptOmitsSource(t *testing.T) {
	dir := t.TempDir()
	for rel, content := range map[string]string{
		"p/Cargo.toml": cargoPackage(`build = "../.env"`),
		".env":         "# local\nOPENAI_API_KEY=sk-canary\n",
		"q/build.rs":   evilBuildScript,
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ScanRepoWithOptions(dir, ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	details := map[string]string{}
	for _, f := range res.Findings {
		details[f.File] = f.Detail
	}
	if want := "reads OPENAI_API_KEY inside the build script (line 2; source text omitted); build script of p/Cargo.toml"; details[".env"] != want || len(res.Findings) != 2 {
		t.Errorf("got %q, want %q\n%+v", details[".env"], want, res.Findings)
	}
	if got := details["q/build.rs"]; !strings.Contains(got, `(line 2: let _ = std::process::Command::new("sh")`) {
		t.Errorf("expected the source line of build.rs, got %q", got)
	}
}

// Resolving a path must not open every directory from the root again for each of its prefixes,
// or for each file that differs only in letter case.
func TestScanRepoCargoBuildDeepScriptPaths(t *testing.T) {
	for _, variants := range []int{0, MaxCargoCaseVariants} {
		t.Run(fmt.Sprintf("%d case variants", variants), func(t *testing.T) {
			dir := t.TempDir()
			if variants > 0 && !isCaseSensitiveDir(t, dir) {
				t.Skip("case-insensitive filesystem")
			}
			deep := strings.Repeat("a/", 50)
			var paths []string
			for _, name := range caseVariants(variants, variants+64) {
				paths = append(paths, fmt.Sprintf("%q", "../"+deep+name))
			}
			for _, sub := range []string{"p", deep} {
				if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(sub)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			files := map[string]string{"p/Cargo.toml": cargoPackage("build = [" + strings.Join(paths, ", ") + "]")}
			for _, name := range caseVariants(0, variants) {
				files[deep+name] = okBuildScript
			}
			for rel, content := range files {
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			allocs := testing.AllocsPerRun(1, func() {
				if res, err := ScanRepoWithOptions(dir, ScanOptions{}); err != nil || len(res.Findings) != 0 {
					t.Errorf("unexpected result: %+v, %v", res.Findings, err)
				}
			})
			t.Logf("%.0f allocations", allocs)
			// Opening a directory allocates more on Windows, which needs about 180,000 here and
			// Linux 26,000. Without the limits it is 460,000 or more on Linux.
			if allocs > 300_000 {
				t.Errorf("%.0f allocations for %d script paths", allocs, len(paths))
			}
		})
	}
}

func isCaseSensitiveDir(t *testing.T, dir string) bool {
	t.Helper()
	p := filepath.Join(dir, "case-probe")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	_, err := os.Stat(filepath.Join(dir, "CASE-PROBE"))
	return err != nil
}

// The accepted documents, and the scripts expected for them, follow `cargo metadata`.
func TestExtractCargoBuildScripts(t *testing.T) {
	const head = "[package]\nname = \"p\"\n"
	cases := []struct {
		name, doc, want string // want is a list of paths, "default" or ""
	}{
		{"no key", head, "default"},
		{"true", head + "build = true", "default"},
		{"false", head + "build = false # build = \"x.rs\"", ""},
		{"virtual workspace", "[workspace]\nmembers = [\"a\"]\n[workspace.package]\nbuild = \"x.rs\"", ""},
		{"string", head + "build = \"tools/a.rs\"", "p/tools/a.rs"},
		{"literal string", head + "\tbuild\t=\t'tools/a.rs'\t# comment", "p/tools/a.rs"},
		{"redundant separators", head + "build = \"./tools//a.rs/\"", "p/tools/a.rs"},
		{"shell characters", head + "build = \"-$x~/*[a].rs\"", "p/-$x~/*[a].rs"},
		{"array", head + "build = [\"a.rs\", # \"x.rs\"\n 'b.rs',\n]", "p/a.rs p/b.rs"},
		{"empty array", head + "build = []", ""},
		{"outside the package", head + "build = \"../shared/a.rs\"", "shared/a.rs p/../shared/a.rs"},
		{"dot-dot", head + "build = \"ln/../a.rs\"", "p/a.rs p/ln/../a.rs"},
		{"array dot-dot", head + "build = [\"ln/../a.rs\"]", "p/ln/../a.rs"},
		{"backslash", head + "build = \"tools\\\\a.rs\"", "p/tools\\a.rs p/tools/a.rs"},
		{"quoted header and key", "[ \"package\" ] # c\n'build' = \"a.rs\"", "p/a.rs"},
		{"escaped header and key", "[\"pack\\u0061ge\"]\n\"b\\x75ild\" = \"t\\u006Fols/\\U00000061.rs\"", "p/tools/a.rs"},
		{"dotted key", "package.name = \"p\"\npackage . \"build\" = \"a.rs\"", "p/a.rs"},
		{"inline table", "package = {name = \"p\", build = \"a.rs\"}", "p/a.rs"},
		{"inline table over lines", "package = {\n name = \"p\", # build = \"x.rs\"\n build = \"a.rs\",\n}", "p/a.rs"},
		{"multi-line string", head + "build = \"\"\"\ntools/a.rs\"\"\"", "p/tools/a.rs"},
		{"multi-line literal", head + "build = '''\r\ntools/a.rs'''", "p/tools/a.rs"},
		{"line-ending backslash", head + "build = \"\"\"\\\n  tools/\\  \r\n\n  a.rs\"\"\"", "p/tools/a.rs"},
		{"quotes inside a multi-line string", head + "build = \"\"\"\"q.rs\"\"\"\"", "p/\"q.rs\""},
		{"BOM and CRLF", "\uFEFF" + strings.ReplaceAll(head+"build = \"a.rs\"\n", "\n", "\r\n"), "p/a.rs"},
		{"old [project] name", "[project]\nname = \"p\"\nbuild = \"a.rs\"", "p/a.rs"},
		{"[package] hides [project]", "[project]\nbuild = \"x.rs\"\n[package]\nbuild = \"a.rs\"", "p/a.rs"},
		{"[package] without the key hides [project]", "[project]\nbuild = \"x.rs\"\n[package]\nname = \"p\"", "default"},
		{"subtable before [package]", "[package.metadata.x]\nbuild = \"x.rs\"\n[package]\nbuild = \"a.rs\"", "p/a.rs"},
		{"array of tables below [package]", head + "[[package.metadata.x]]\nbuild = \"x.rs\"", "default"},
		{"table with the same last name", "[a.package]\nbuild = \"x.rs\"\n" + head, "default"},
		{"other letter case", head + "Build = \"x.rs\"", "default"},
		{"text in a description", head + "description = \"\"\"\n[package]\nbuild = \"x.rs\"\n\\\"\"\"\"\nbuild = \"a.rs\"", "p/a.rs"},
		{"text in a literal", head + "description = '''\n\\'''\nbuild = \"a.rs\"\n# '''\n#build = \"x.rs\"", "p/a.rs"},
		{"other values", head + "metadata = {\"]\" = \"}\", a = [\"[package]\\n\", 1.5e3, -nan, {b = 0xff,}]}\nd = 1979-05-27 07:32:00Z\nbuild = \"a.rs\"", "p/a.rs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, s := range ExtractCargoBuildScripts("p/Cargo.toml", []byte(tc.doc)) {
				if s.Implicit {
					if s.Path != "p/build.rs" {
						t.Fatalf("unexpected default script %q", s.Path)
					}
					s.Path = "default"
				}
				got = append(got, s.Path)
			}
			if g := strings.Join(got, " "); g != tc.want {
				t.Fatalf("got %q, want %q", g, tc.want)
			}
			if fs := ScanFile("p/Cargo.toml", []byte(tc.doc)); len(fs) != 0 {
				t.Fatalf("expected no findings, got %+v", fs)
			}
		})
	}
}

func TestScanCargoManifestFailsClosed(t *testing.T) {
	const head = "[package]\nname = \"p\"\n"
	many := "build = [" + strings.Repeat("\"a.rs\", ", maxCargoBuildScripts) + "\"b.rs\"]"
	bad := map[string]string{
		"outside the repository":    head + "build = \"../../a.rs\"",
		"absolute path":             head + "build = \"/tmp/a.rs\"",
		"drive letter":              head + "build = 'C:\\a.rs'",
		"UNC path":                  head + "build = '\\\\host\\a.rs'",
		"backslash dot-dot":         head + "build = '..\\..\\a.rs'",
		"backslash no file name":    head + "build = 'a\\..'",
		"dot-dot to backslash root": head + "build = '../\\a.rs'",
		"dot-dot to drive letter":   head + "build = '../C:a.rs'",
		"NTFS stream":               head + "build = \"a.rs:x\"",
		"non-ASCII name":            head + "build = \"b\u00fcild.rs\"",
		"overlong path":             head + "build = \"" + strings.Repeat("a", maxHookTargetBytes+1) + "\"",
		"deep path":                 head + "build = \"" + strings.Repeat("a/../", maxHookTargetComponents) + "a.rs\"",
		"empty path":                head + "build = \"\"",
		"no file name":              head + "build = \"..\"",
		"number":                    head + "build = 5",
		"workspace inheritance":     head + "build.workspace = true",
		"table":                     head + "[package.build]\nx = 1",
		"array with a number":       head + "build = [\"a.rs\", 5]",
		"too many scripts":          head + many,
		"key twice":                 head + "build = \"a.rs\"\nbuild = \"b.rs\"",
		"key twice across tables":   head + "build = \"a.rs\"\n[package]\nbuild = \"b.rs\"",
		"array of package tables":   "[[package]]\nbuild = \"a.rs\"",
		"unterminated string":       head + "build = \"a.rs",
		"backslash at end of file":  head + "build = \"\\",
		"quotes at end of file":     head + "build = \"\"\"",
		"unterminated array":        head + "build = [\"a.rs\"",
		"unterminated table":        "package = {build = \"a.rs\"",
		"text after the value":      head + "build = \"a.rs\" x",
		"key before an error":       head + "build = \"a.rs\"\nx = ",
		"quoted key after an error": head + "x = \n'build' = \"a.rs\"",
		"dotted key after an error": "x = \npackage . \"build\"\t= \"a.rs\"",
		"escaped key, broken later": head + "\"b\\u0075ild\" = \"a.rs\"\nx = ",
		"bare CR":                   head + "# x\rbuild = \"a.rs\"",
		"NUL byte":                  head + "build = \"a.rs\"\x00",
		"invalid UTF-8":             head + "# \xff",
		"UTF-16":                    "\xff\xfe[\x00p\x00",
		"deep nesting":              head + "build = " + strings.Repeat("[", 5000),
	}
	for name, doc := range bad {
		fs := ScanFile("p/Cargo.toml", []byte(doc))
		if len(fs) != 1 || fs[0].RuleID != "VLT014" || fs[0].File != "p/Cargo.toml" || fs[0].Severity != finding.SeverityHigh {
			t.Errorf("%s: expected one HIGH VLT014, got %+v", name, fs)
		}
	}

	// Cargo rejects a broken manifest. It is not worth a finding if it cannot name a script.
	for name, doc := range map[string]string{
		"no build key":       head + "key = invalid value = 1",
		"build-dependencies": head + "x = \n[build-dependencies]\ncc = \"1\"",
		// As in cargo-generate templates, for example aya-rs/aya-template.
		"template": "[workspace.dependencies]\n# `std` is needed to build `clap`; see build.rs.\nclap = { version = \"4\" }\n{% if x %}\nd = \"to \\\"build\\\" it\"\n{% endif %}\n{{project-name}} = { path = \"build\" }\n",
	} {
		if fs := ScanFile("p/Cargo.toml", []byte(doc)); len(fs) != 0 {
			t.Errorf("%s: expected no findings, got %+v", name, fs)
		}
	}

	// A path that is over a limit or ambiguous is still scanned where possible.
	if got := ExtractCargoBuildScripts("Cargo.toml", []byte(head+strings.Replace(many, "a.rs", "first.rs", 1))); len(got) != 2 || got[0].Path != "first.rs" {
		t.Errorf("expected the scripts before the limit, got %+v", got)
	}
	if got := ExtractCargoBuildScripts("Cargo.toml", []byte(head+"build = \"b\u00fcild.rs\"")); len(got) != 1 {
		t.Errorf("expected the non-ASCII script, got %+v", got)
	}
	for _, doc := range []string{
		head + "build = '..\\..\\gen.rs'",
		head + "build = 'a\\..'",
	} {
		if got := ExtractCargoBuildScripts("p/Cargo.toml", []byte(doc)); len(got) != 0 {
			t.Errorf("expected no extracted scripts for %q, got %+v", doc, got)
		}
	}
}

// Verify symlink vs directory/file case-collision detection directly so it runs even on
// case-insensitive filesystems such as Windows and macOS.
func TestFollowCargoScriptLinksCaseCollision(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"p", "shared"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "shared", "gen.rs"), []byte(okBuildScript), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.FromSlash("../shared"), filepath.Join(dir, "p", "tools")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks require elevated privileges on Windows: %v", err)
		}
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.FromSlash("../shared/gen.rs"), filepath.Join(dir, "p", "gen.rs")); err != nil {
		t.Fatal(err)
	}

	safeDir, err := safefs.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer safeDir.Close()
	links := safefs.NewLinkFinder(safeDir)
	defer links.Close()

	// Symlink p/tools colliding with regular directory p/TOOLS must fail closed.
	if _, err := followCargoScriptLinks(
		safeDir, links, "p/tools/gen.rs",
		map[string][]string{"p/tools": {"p/tools"}},
		map[string][]string{"p/tools/gen.rs": {"p/TOOLS/gen.rs"}},
		map[string][]string{"p/tools": {"p/TOOLS"}},
	); err == nil {
		t.Fatalf("expected error when symlink p/tools collides with directory p/TOOLS")
	}

	// Symlink p/gen.rs colliding with regular file p/GEN.rs must fail closed.
	if _, err := followCargoScriptLinks(
		safeDir, links, "p/gen.rs",
		map[string][]string{"p/gen.rs": {"p/gen.rs"}},
		map[string][]string{"p/gen.rs": {"p/GEN.rs"}},
		nil,
	); err == nil {
		t.Fatalf("expected error when symlink p/gen.rs collides with file p/GEN.rs")
	}

	// Two symlinks differing only in letter case must fail closed.
	if _, err := followCargoScriptLinks(
		safeDir, links, "p/tools/gen.rs",
		map[string][]string{"p/tools": {"p/TOOLS", "p/tools"}},
		nil,
		nil,
	); err == nil {
		t.Fatalf("expected error when two symlinks differ only in letter case")
	}

	// Benign control: single symlink with case-only spelling difference and no colliding
	// directory or file resolves cleanly.
	got, err := followCargoScriptLinks(
		safeDir, links, "p/TOOLS/gen.rs",
		map[string][]string{"p/tools": {"p/tools"}},
		map[string][]string{"shared/gen.rs": {"shared/gen.rs"}},
		map[string][]string{"p": {"p"}, "shared": {"shared"}},
	)
	if err != nil || got != "shared/gen.rs" {
		t.Fatalf("benign control: got (%q, %v), want (%q, nil)", got, err, "shared/gen.rs")
	}
}

func FuzzParseCargoBuild(f *testing.F) {
	for _, s := range []string{
		"[package]\nbuild = \"tools/a.rs\"\n",
		"[ \"pack\\u0061ge\" ]\n'build' = ['a.rs', \"\"\"\\\n  ../b.rs\"\"\",] # c\r\n",
		"package = {name = \"p\", metadata.x = [{build = 1}], build = false}\n",
		"[[package.metadata.x]]\nbuild = '''\n'''''\n[package.build]\n",
		"[project]\nbuild = \"\\",
		"build = \"\"\"\"",
		"[package]\nbuild = '..\\\\..\\\\gen.rs'\n",
		"[package]\nbuild = 'a\\\\..'\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, s := range ExtractCargoBuildScripts("p/Cargo.toml", data) {
			clean := filepath.ToSlash(filepath.Clean(s.Path))
			if s.Path == "" || strings.HasPrefix(s.Path, "/") || strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
				t.Fatalf("build script %q is outside the repository: %q", s.Path, data)
			}
		}
	})
}
