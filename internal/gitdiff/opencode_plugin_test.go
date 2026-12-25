package gitdiff

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
)

func TestAnalyzeOpenCodePluginEntries(t *testing.T) {
	dir, mustGit, writeFile := initTestRepo(t)
	writeFile("opencode.json", `{"plugin": ["./p/exports", "./p/main", "./p/names", "./p/index", "./p/file/a.ts", "./p/pattern"]}`)
	writeFile("p/exports/package.json", `{"name": "x", "main": "./old.ts", "exports": {
		"./server": {"types": "./types.d.ts", "import": "./src/server.ts"}, "./tui": ["./src/tui.tsx"], "./util": "./src/util.ts"}}`)
	writeFile("p/main/package.json", `{"main": " ./src/main"}`)
	writeFile("p/file/package.json", `{"main": "beside.ts", "exports": "./b.ts"}`)
	writeFile("p/pattern/package.json", `{"name": "x", "exports": {"./*": "./lib/*.mjs"}}`)
	loaded := []string{
		"p/exports/src/server.ts", "p/exports/src/tui.tsx", "p/exports/old.ts", "p/main/src/main.ts", "p/names/server.ts",
		"p/names/rpc/index.js", "p/index/index.ts", "p/index/index.tsx", "p/file/a.ts", "p/file/beside.ts", "p/pattern/lib/server.mjs",
	}
	unrelated := []string{
		"p/exports/src/util.ts", "p/exports/types.d.ts", "p/exports/README.md", "p/main/src/other.ts", "p/names/helper.ts", "p/file/b.ts", "p/pattern/lib/x.mjs",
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

	writeFile("p/pattern/package.json", `{"name": "x", "exports": {"./server": "../../../x.mjs"}}`)
	if got := analyze("entry outside"); !slices.Contains(got, "VLT014 p/pattern/package.json") {
		t.Fatalf("an entry outside the repository must give VLT014, got %v", got)
	}
}

func TestOpenCodePackageEntries(t *testing.T) {
	const outside = "an entry path cannot be resolved inside the repository"
	var many []string
	for i := range 70 {
		many = append(many, fmt.Sprintf(`"./%d.js"`, i))
	}
	for _, tt := range []struct {
		name, main, exports string
		besideFile, windows bool
		want                string
		wantErr             string
	}{
		{name: "nothing"},
		{name: "null", exports: `null`},
		{name: "main", main: "src/x.ts", want: "p/src/x.ts"},
		{name: "one string", exports: `"./x.js"`, want: "p/x.js"},
		{name: "conditions", exports: `{"types": "./x.d.ts", "import": "./x.mjs", "default": {"bun": "./x.ts"}, "node": null}`, want: "p/x.ts p/x.mjs"},
		{name: "subpaths", exports: `{".": "./a.js", "./rpc": "./b.js", "./util": "./c.js", "./package.json": "./package.json"}`, want: "p/a.js p/b.js"},
		{name: "beside a plugin file", main: "a.js", exports: `{".": "./b.js", "./*": "./c/*.js"}`, besideFile: true, want: "p/a.js"},
		{name: "server beside a plugin file", exports: `{".": "./b.js", "./server": "./c.js"}`, besideFile: true, want: "p/c.js"},
		{name: "directory mapping", exports: `{"./": "./lib/"}`, want: "p/lib/server p/lib/tui p/lib/rpc p/lib/gui-experimental"},
		{name: "pattern with a suffix", exports: `{"./s*r": "./lib/*.js", "./*.css": "./css/*"}`, want: "p/lib/erve.js"},
		{name: "backslash on Windows", main: `src\x.ts`, windows: true, want: "p/src/x.ts"},
		{name: "path back into the repository", main: "../x.ts", want: "x.ts"},
		{name: "path out of the repository", exports: `{"./server": "../../x.ts", ".": "./a.js"}`, want: "p/a.js", wantErr: outside},
		{name: "absolute path", exports: `"/x.ts"`, wantErr: outside},
		{name: "file URL", exports: `"file:///x.ts"`, wantErr: outside},
		{name: "encoded path", exports: `"./src/m%61in.ts"`, wantErr: outside},
		{name: "number", exports: `{"./server": 5}`, wantErr: "exports has a value of an unexpected type"},
		{name: "number at an unused path", exports: `{"./util": 5}`},
		{name: "too many", exports: "[" + strings.Join(many, ",") + "]", want: "64", wantErr: "package.json names more than 64 entry points"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			meta := nodeDirPkgMeta{hasMain: tt.main != "", mainRaw: tt.main, exports: []byte(tt.exports)}
			got, err := openCodePackageEntries(meta, "p", tt.besideFile, tt.windows)
			if (err == nil) != (tt.wantErr == "") || err != nil && err.Error() != tt.wantErr {
				t.Fatalf("got error %v, want %q", err, tt.wantErr)
			}
			s := strings.Join(got, " ")
			if len(got) == 64 {
				s = "64"
			}
			if s != tt.want {
				t.Fatalf("got %q, want %q", s, tt.want)
			}
		})
	}
}
