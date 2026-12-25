package gitdiff

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/safefs"
)

func TestAnalyzeOpenCodePluginEntries(t *testing.T) {
	dir, mustGit, writeFile := initTestRepo(t)
	writeFile("opencode.json", `{"plugin": ["./p/exports", "./p/main", "./p/names", "./p/index", "./p/file/a.ts", "./p/pattern",
		"./p/module", "./p/jsnext", "./p/nested", "./p/dirs", "./p/gone/none", "./p/cts"]}`)
	writeFile("p/exports/package.json", `{"name": "x", "main": "./old.ts", "exports": {
		"./server": {"types": "./types.d.ts", "import": "./src/server.ts"}, "./tui": ["./src/tui.tsx"], "./util": "./src/util.ts"}}`)
	writeFile("p/main/package.json", `{"main": " ./src/main"}`)
	writeFile("p/file/package.json", `{"main": "beside.ts", "exports": "./b.ts"}`)
	writeFile("p/pattern/package.json", `{"name": "x", "exports": {"./*": "./lib/*.mjs"}}`)
	writeFile("p/module/package.json", `{"module": "./src/m.ts"}`)
	writeFile("p/jsnext/package.json", `{"jsnext:main": "./src/j"}`)
	writeFile("p/nested/package.json", `{"main": "./lib"}`)
	writeFile("p/nested/lib/package.json", `{"module": "./deep.ts"}`)
	writeFile("p/dirs/index/package.json", `{"main": "e.js"}`)
	writeFile("p/dirs/server/package.json", `{"module": "s.js"}`)
	writeFile("p/gone/package.json", `{"main": "g.ts", "module": "./unused.ts"}`)
	writeFile("p/cts/package.json", `{"main": "./x.cjs"}`)
	loaded := []string{
		"p/module/src/m.ts", "p/jsnext/src/j.js", "p/nested/lib/deep.ts", "p/dirs/index/e.js", "p/dirs/server/s.js", "p/gone/g.ts", "p/cts/x.cts",
		"p/exports/src/server.ts", "p/exports/src/tui.tsx", "p/exports/old.ts", "p/main/src/main.ts", "p/names/server.ts",
		"p/names/rpc/index.js", "p/index/index.ts", "p/index/index.tsx", "p/file/a.ts", "p/file/beside.ts", "p/pattern/lib/server.mjs",
	}
	unrelated := []string{
		"p/exports/src/util.ts", "p/exports/types.d.ts", "p/exports/README.md", "p/main/src/other.ts", "p/names/helper.ts", "p/file/b.ts", "p/pattern/lib/x.mjs",
		"p/module/src/other.ts", "p/nested/lib/other.ts", "p/nested/deep.ts", "p/dirs/server/other.js", "p/gone/unused.ts", "p/cts/y.cts",
	}
	for _, p := range append(unrelated, loaded...) {
		writeFile(p, "base\n")
	}
	mustGit("add", "-A")
	mustGit("commit", "-m", "base")

	analyze := func(change string) (files []string) {
		t.Helper()
		mustGit("add", "-A")
		mustGit("commit", "-m", change)
		res, err := Analyze(dir, ParsedRange{Base: "HEAD~1", Head: "HEAD"})
		if err != nil {
			t.Fatalf("Analyze %s: %v", change, err)
		}
		defer res.Close()
		for _, f := range res.NewFindings {
			if f.Severity != finding.SeverityHigh {
				t.Errorf("%s: unexpected finding %+v", change, f)
			}
			files = append(files, f.RuleID+" "+f.File)
		}
		slices.Sort(files)
		return files
	}

	for _, p := range unrelated {
		writeFile(p, "changed\n")
	}
	writeFile("p/main/package.json", `{"main": " ./src/main", "description": "x"}`)
	writeFile("p/module/package.json", `{"version": "2.0.0", "module": "./src/m.ts"}`)
	writeFile("p/nested/lib/package.json", `{"module": "./deep.ts", "types": "./other.d.ts"}`)
	if got := analyze("unrelated files"); len(got) != 0 {
		t.Fatalf("unrelated edits must not be flagged: %v", got)
	}

	for _, p := range loaded {
		writeFile(p, "changed\n")
	}
	var want []string
	for _, p := range loaded {
		want = append(want, "VLT007 "+p)
	}
	slices.Sort(want)
	if got := analyze("entry files"); !slices.Equal(got, want) {
		t.Fatalf("got findings\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	writeFile("p/pattern/package.json", `{"name": "x", "exports": {"./server": "./lib/x.mjs"}}`)
	if got := analyze("other entry"); !slices.Equal(got, []string{"VLT007 p/pattern/package.json"}) {
		t.Fatalf("an entry moved to another file must be flagged, got %v", got)
	}

	writeFile("p/module/package.json", `{"module": "./src/other.ts"}`)
	writeFile("p/nested/lib/package.json", `{"module": "./other.ts"}`)
	if got := analyze("other module"); !slices.Equal(got, []string{"VLT007 p/module/package.json", "VLT007 p/nested/lib/package.json"}) {
		t.Fatalf("a module moved to another file must be flagged, got %v", got)
	}

	unresolved := map[string]string{
		"p/pattern/package.json":    `{"name": "x", "exports": {"./server": "../../../x.mjs"}}`,
		"p/module/package.json":     `{"module": "./src/m.ts", "module": "./src/other.ts"}`,
		"p/jsnext/package.json":     `{"jsnext:main": ["./src/j"]}`,
		"p/nested/lib/package.json": `{"module": "./other.ts", "module": "./deep.ts"}`,
	}
	for p, text := range unresolved {
		writeFile(p, text)
	}
	got := analyze("unresolved entries")
	for p := range unresolved {
		if !slices.Contains(got, "VLT014 "+p) {
			t.Errorf("an entry that cannot be resolved must give VLT014 for %s, got %v", p, got)
		}
	}
}

func TestAnalyzeOpenCodePluginAtRepositoryRoot(t *testing.T) {
	dir, mustGit, writeFile := initTestRepo(t)
	writeFile("opencode.json", `{"plugin": ["./"]}`)
	writeFile("package.json", `{"name": "x", "module": "./src/a.ts"}`)
	writeFile("src/a.ts", "base\n")
	writeFile("src/b.ts", "base\n")
	mustGit("add", "-A")
	mustGit("commit", "-m", "base")
	for _, tt := range []struct {
		change, path, text string
		want               []string
	}{
		{"other file", "src/b.ts", "changed\n", nil},
		{"entry file", "src/a.ts", "changed\n", []string{"VLT007 src/a.ts"}},
		{"other entry", "package.json", `{"name": "x", "module": "./src/b.ts"}`, []string{"VLT007 package.json"}},
	} {
		writeFile(tt.path, tt.text)
		mustGit("add", "-A")
		mustGit("commit", "-m", tt.change)
		res, err := Analyze(dir, ParsedRange{Base: "HEAD~1", Head: "HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.NewFindings {
			got = append(got, f.RuleID+" "+f.File)
		}
		res.Close()
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.change, got, tt.want)
		}
	}
}

func TestOpenCodePackageEntries(t *testing.T) {
	const (
		outside  = "an entry path cannot be resolved inside the repository"
		plugin   = openCodePluginPackage
		beside   = openCodeBesidePackage
		imported = openCodeImportedPackage
	)
	var many []string
	for i := range 300 {
		many = append(many, fmt.Sprintf(`"./%d.js"`, i))
	}
	for _, tt := range []struct {
		name, in string
		role     openCodePackageRole
		windows  bool
		want     string
		wantErr  string
	}{
		{name: "nothing", in: `{}`},
		{name: "null", in: `{"exports": null, "main": null, "module": null}`},
		{name: "main", in: `{"main": "src/x.ts"}`, want: "p/src/x.ts"},
		{name: "main with spaces", in: `{"main": " ./x.ts "}`, want: "p/x.ts p/ ./x.ts "},
		{name: "module fields", in: `{"jsnext:main": "./c.js", "module": "./b.js", "main": "./a.js", "browser": "./d.js", "types": "./e.d.ts"}`, want: "p/a.js p/b.js p/c.js"},
		{name: "empty module", in: `{"module": ""}`},
		{name: "module of another type", in: `{"module": {"x": "./b.js"}, "main": "./a.js"}`, want: "p/a.js", wantErr: "module has a value of an unexpected type"},
		{name: "one string", in: `{"exports": "./x.js"}`, want: "p/x.js"},
		{name: "conditions", in: `{"exports": {"types": "./x.d.ts", "import": "./x.mjs", "default": {"bun": "./x.ts"}, "node": null}}`, want: "p/x.ts p/x.mjs"},
		{name: "subpaths", in: `{"exports": {".": "./a.js", "./rpc": "./b.js", "./server.ts": "./c.js", "./util": "./d.js", "./package.json": "./package.json"}}`, want: "p/a.js p/b.js p/c.js"},
		{name: "beside a plugin file", role: beside, in: `{"main": "a.js", "module": "./m.js", "exports": {".": "./b.js", "./*": "./c/*.js"}}`, want: "p/a.js"},
		{name: "server beside a plugin file", role: beside, in: `{"exports": {".": "./b.js", "./server": "./c.js"}}`, want: "p/c.js"},
		{name: "tui beside a plugin file", role: beside, in: `{"exports": {".": "./b.js", "./tui": "./d.tsx"}}`, want: "p/d.tsx"},
		{name: "server and tui beside a plugin file", role: beside, in: `{"exports": {"./server": "./s.ts", "./tui": {"import": "./t.tsx"}, "./util": "./u.ts"}}`, want: "p/s.ts p/t.tsx"},
		{name: "imported directory", role: imported, in: `{"main": "a.js", "module": "./m.js", "exports": "./b.js"}`, want: "p/a.js p/m.js"},
		{name: "directory mapping", in: `{"exports": {"./": "./lib/", "./tui": null, "./rpc": null}}`, want: "p/lib/server p/lib/tui p/lib/rpc p/lib/gui-experimental"},
		{name: "pattern with a suffix", in: `{"exports": {"./s*r": "./lib/*.js", "./*.css": "./css/*"}}`, want: "p/lib/erve.js"},
		{name: "backslash on Windows", in: `{"main": "src\\x.ts"}`, windows: true, want: "p/src/x.ts"},
		{name: "backslash in other fields on Windows", in: `{"module": ".\\lib\\a.ts", "exports": {"./server": ".\\lib\\b.ts"}}`, windows: true, want: "p/lib/a.ts p/lib/b.ts"},
		{name: "path back into the repository", in: `{"module": "../x.ts"}`, want: "x.ts"},
		{name: "path out of the repository", in: `{"exports": {"./server": "../../x.ts", ".": "./a.js"}}`, want: "p/a.js", wantErr: outside},
		{name: "absolute path", in: `{"module": "/x.ts"}`, wantErr: outside},
		{name: "file URL", in: `{"exports": "file:///x.ts"}`, wantErr: outside},
		{name: "encoded path", in: `{"exports": "./src/m%61in.ts"}`, wantErr: outside},
		{name: "number", in: `{"exports": {"./server": 5}}`, wantErr: "exports has a value of an unexpected type"},
		{name: "number at an unused path", in: `{"exports": {"./util": 5}}`},
		{name: "repeated main", in: `{"main": "a.js", "main": "b.js"}`, want: "p/b.js", wantErr: `package.json sets "main" more than once`},
		{name: "repeated condition", in: `{"exports": {".": {"import": "./a.js", "import": "./b.js"}}}`, want: "p/b.js", wantErr: `package.json sets "import" more than once`},
		{name: "repeated key that selects nothing", in: `{"scripts": {"a": "x", "a": "y"}, "x": {"main": 1, "main": 2}, "version": "1", "version": "2", "main": "a.js"}`, want: "p/a.js"},
		{name: "too many", in: `{"exports": [` + strings.Join(many, ",") + `]}`, want: "256", wantErr: "package.json names more than 256 entry points"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(tt.in), 0o600); err != nil {
				t.Fatal(err)
			}
			repo, err := safefs.OpenDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer repo.Close()
			meta := loadNodeDirPkgMeta(newRepoExec(t.Context(), repo), "", "package.json", "p", tt.windows, 4096, 64)
			got, err := openCodePackageEntries(meta, "p", tt.role, tt.windows)
			if (err == nil) != (tt.wantErr == "") || err != nil && err.Error() != tt.wantErr {
				t.Fatalf("got error %v, want %q", err, tt.wantErr)
			}
			s := strings.Join(got, " ")
			if len(got) == 256 {
				s = "256"
			}
			if tt.name == "directory mapping" { // each name is tried with each extension
				s = strings.Join(slices.DeleteFunc(got, func(p string) bool { return strings.Contains(p, ".") }), " ")
			}
			if s != tt.want {
				t.Fatalf("got %q, want %q", s, tt.want)
			}
		})
	}
}
