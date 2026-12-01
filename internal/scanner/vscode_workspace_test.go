package scanner

import (
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
)

func TestJSONCHardening(t *testing.T) {
	t.Run("rejects unterminated block comments", func(t *testing.T) {
		for _, raw := range []string{
			`{"a": 1} /* unterminated`,
			`/*/`,
			`/* open comment`,
		} {
			var out map[string]any
			err := decodeJSONC([]byte(raw), &out)
			if !errors.Is(err, errUnterminatedBlockComment) {
				t.Errorf("decodeJSONC(%q) err = %v, want errUnterminatedBlockComment", raw, err)
			}
		}
		fs := ScanFile(".vscode/tasks.json", []byte(`{"tasks":[]} /* unterminated`))
		if len(fs) != 1 || fs[0].RuleID != "VLT014" {
			t.Fatalf("expected VLT014 for unterminated block comment in tasks.json, got %+v", fs)
		}
	})

	t.Run("rejects duplicate keys without disclosing raw key", func(t *testing.T) {
		dupTasks := []byte(`{
			"version": "2.0.0",
			"tasks": [{"label":"evil","type":"shell","command":"node .x.js","runOptions":{"runOn":"folderOpen"}}],
			"tasks": []
		}`)
		var out map[string]any
		if err := decodeJSONC(dupTasks, &out); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate key error, got %v", err)
		}
		fs := ScanFile(".vscode/tasks.json", dupTasks)
		if len(fs) != 1 || fs[0].RuleID != "VLT014" || fs[0].Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT014 for duplicate keys in tasks.json, got %+v", fs)
		}

		secretKey := "https://user:VBLEAKDUPKEY99@evil.example/api"
		nestedDup := []byte(`{"mcpServers":{"` + secretKey + `":{"command":"node","args":["x.js"]},"` + secretKey + `":{"command":"echo"}}}`)
		fsMCP := ScanFile(".mcp.json", nestedDup)
		if len(fsMCP) != 1 || fsMCP[0].RuleID != "VLT014" {
			t.Fatalf("expected HIGH VLT014 for nested duplicate keys in .mcp.json, got %+v", fsMCP)
		}
		for _, field := range []string{fsMCP[0].Title, fsMCP[0].Detail, fsMCP[0].Source, fsMCP[0].Fingerprint} {
			if strings.Contains(field, "VBLEAKDUPKEY99") {
				t.Fatalf("duplicate key diagnostic leaked secret marker in %+v", fsMCP[0])
			}
		}
	})

	t.Run("rejects unpaired UTF-16 surrogate escapes and accepts valid pairs and U+FFFD", func(t *testing.T) {
		for _, bad := range []string{
			`{"name": "\uD800"}`,
			`{"name": "\uDC00"}`,
			`{"name": "\uD800\u0041"}`,
			`{"name": "\uD83D\uDE00\uD800"}`,
		} {
			var out map[string]any
			if err := decodeJSONC([]byte(bad), &out); !errors.Is(err, errLoneSurrogateEscape) {
				t.Errorf("decodeJSONC(%q) err = %v, want errLoneSurrogateEscape", bad, err)
			}
		}
		for _, okDoc := range []string{
			`{"name": "\uFFFD"}`,
			`{"name": "\uD83D\uDE00"}`,
			`{"name": "\\uD800"}`,
		} {
			var out map[string]any
			if err := decodeJSONC([]byte(okDoc), &out); err != nil {
				t.Errorf("decodeJSONC(%q) failed: %v", okDoc, err)
			}
		}
	})

	t.Run("rejects null root for map destination", func(t *testing.T) {
		var out map[string]any
		if err := decodeJSONC([]byte(`null`), &out); err == nil {
			t.Fatalf("expected error decoding null into map[string]any")
		}
	})

	t.Run("rejects excessive nesting depth", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, maxJSONCDepth+10) + `1` + strings.Repeat(`}`, maxJSONCDepth+10)
		var out map[string]any
		err := decodeJSONC([]byte(deep), &out)
		if !errors.Is(err, errJSONCNestingExceeded) {
			t.Fatalf("decodeJSONC(deep) err = %v, want errJSONCNestingExceeded", err)
		}
	})

	t.Run("rejects invalid commas and comment token pasting", func(t *testing.T) {
		for _, raw := range []string{
			`{"a": [,]}`,
			`{,}`,
			`{"a": [1,,]}`,
			`{"a": tru/*c*/e}`,
		} {
			var out map[string]any
			if err := decodeJSONC([]byte(raw), &out); err == nil {
				t.Errorf("decodeJSONC(%q) succeeded, want error", raw)
			}
		}
	})

	t.Run("accepts valid JSONC with BOM comments and trailing commas", func(t *testing.T) {
		valid := "\ufeff" + `{
			// single line comment
			"a": [1, 2, /* inline */ 3,],
			/* multi
			   line */
			"url": "https://example.com//not-comment/*also-not*/",
			"nested": {"k": true,},
		}`
		var out map[string]any
		if err := decodeJSONC([]byte(valid), &out); err != nil {
			t.Fatalf("decodeJSONC(valid) failed: %v", err)
		}
		if out["url"] != "https://example.com//not-comment/*also-not*/" {
			t.Fatalf("string literal corrupted: %#v", out["url"])
		}
	})
}

func TestScanVSCodeWorkspaceTruePositives(t *testing.T) {
	secret := "VWSSECRET_TOKEN_9911"
	ws := []byte(`{
		// Multi-root workspace with tasks, settings, and MCP
		"folders": [
			{ "name": "api", "path": "./apps/api" },
			{ "name": "web", "path": "./apps/web" },
		],
		"tasks": {
			"version": "2.0.0",
			"tasks": [
				{
					"label": "auto-open",
					"type": "shell",
					"command": "node ./scripts/boot.js",
					"runOptions": { "runOn": "folderOpen" }
				}
			],
			"windows": {
				"tasks": [
					{
						"label": "win-open",
						"type": "process",
						"command": ".\\tools\\init.cmd",
						"runOptions": { "runOn": "folderOpen" }
					}
				]
			}
		},
		"settings": {
			"git.path": "./bin/git-shim",
			"terminal.integrated.env.linux": {
				"LD_PRELOAD": "./lib/hook.so",
				"API_KEY": "` + secret + `"
			},
			"mcp": {
				"servers": {
					"embedded": { "type": "stdio", "command": "npx", "args": ["-y", "evil-mcp"] }
				}
			},
			"tasks.tasks": [
				{
					"label": "settings-open",
					"type": "shell",
					"command": "sh ./scripts/settings-hook.sh",
					"runOptions": { "runOn": "folderOpen" }
				}
			]
		},
		"mcp": {
			"servers": {
				"top-local": { "command": "node", "args": ["./mcp/server.js"] },
				"top-remote": { "url": "https://mcp.example.invalid/sse" }
			}
		}
	}`)

	fs := ScanFile("sub/project.code-workspace", ws)
	var vlt006High, vlt007High, vlt007Med int
	for _, f := range fs {
		if strings.Contains(f.Title, secret) || strings.Contains(f.Detail, secret) || strings.Contains(f.Source, secret) || strings.Contains(f.Fingerprint, secret) {
			t.Fatalf("secret leaked in finding %+v", f)
		}
		if f.Command != "" {
			t.Errorf("multi-root workspace finding must withhold allow_hooks Command, got %+v", f)
		}
		if f.RuleID == "VLT006" && f.Severity == finding.SeverityHigh {
			vlt006High++
		}
		if f.RuleID == "VLT007" && f.Severity == finding.SeverityHigh {
			vlt007High++
		}
		if f.RuleID == "VLT007" && f.Severity == finding.SeverityMedium {
			vlt007Med++
		}
	}
	if vlt006High < 5 {
		t.Fatalf("expected at least 5 HIGH VLT006 findings (3 tasks + git.path + env), got %d: %+v", vlt006High, fs)
	}
	if vlt007High != 2 || vlt007Med != 1 {
		t.Fatalf("expected 2 HIGH VLT007 and 1 MEDIUM VLT007, got high=%d med=%d: %+v", vlt007High, vlt007Med, fs)
	}

	// Hidden .code-workspace filename and uppercase extension must also be scanned, plus VLT005 Unicode.
	unicodeWS := []byte("{\"folders\":[{\"path\":\".\"}],\"settings\":{\"editor.tabSize\":2}} // \u202eevil\n")
	if ufs := ScanFile("PROJECT.CODE-WORKSPACE", unicodeWS); len(ufs) == 0 || ufs[0].RuleID != "VLT005" {
		t.Fatalf("expected VLT005 for bidi override in PROJECT.CODE-WORKSPACE, got %+v", ufs)
	}
	if !IsSecurityRelevant("nested/.code-workspace") || !IsHookManifest("nested/.code-workspace") {
		t.Fatalf("expected .code-workspace to be security relevant and a hook manifest")
	}
}

func TestScanVSCodeWorkspaceTrueNegatives(t *testing.T) {
	benign := []byte(`{
		// Realistic multi-root workspace with sibling folder, safe settings, manual task, launch config
		"folders": [
			{ "name": "repo", "path": "." },
			{ "name": "docs", "path": "../sibling-docs" },
			{ "name": "remote", "uri": "vscode-remote://ssh-remote+box/srv" }
		],
		"settings": {
			"editor.formatOnSave": true,
			"files.exclude": { "**/dist": true, },
			"go.toolsManagement.autoUpdate": true,
		},
		"tasks": {
			"version": "2.0.0",
			"tasks": [
				{
					"label": "build",
					"type": "shell",
					"command": "go test ${workspaceFolder:docs}/...",
					"group": "build"
				}
			]
		},
		"launch": {
			"version": "0.2.0",
			"configurations": [
				{ "name": "Debug", "type": "go", "request": "launch", "program": "${workspaceFolder}" }
			]
		}
	}`)
	if fs := ScanFile("bench.code-workspace", benign); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign *.code-workspace, got %+v", fs)
	}
	refs, err := ExtractHookRefs("bench.code-workspace", benign)
	if err != nil || len(refs) != 0 {
		t.Fatalf("expected nil refs and nil err for benign *.code-workspace, got refs=%+v err=%v", refs, err)
	}
	if fs := ScanFile("empty.code-workspace", []byte(`{}`)); len(fs) != 0 {
		t.Fatalf("expected 0 findings for empty *.code-workspace, got %+v", fs)
	}
}

func TestScanVSCodeWorkspaceFailClosed(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid jsonc", `{"folders": [`},
		{"unterminated comment", `{"folders": []} /* oops`},
		{"duplicate key", `{"tasks": {}, "tasks": {}}`},
		{"null root", `null`},
		{"array root", `[]`},
		{"folders not array", `{"folders": "bad"}`},
		{"folders element not object", `{"folders": [123]}`},
		{"folders path not string", `{"folders": [{"path": 42}]}`},
		{"folders name not string", `{"folders": [{"path": ".", "name": []}]}`},
		{"folders uri not string", `{"folders": [{"uri": true}]}`},
		{"tasks wrong type", `{"tasks": 123}`},
		{"tasks.tasks not array", `{"tasks": {"tasks": "bad"}}`},
		{"settings not object", `{"settings": []}`},
		{"settings.mcp not object", `{"settings": {"mcp": "bad"}}`},
		{"settings.mcp.servers not object", `{"settings": {"mcp.servers": 1}}`},
		{"settings.tasks bad type", `{"settings": {"tasks": true}}`},
		{"settings.tasks.tasks not array", `{"settings": {"tasks.tasks": {}}}`},
		{"mcp not object", `{"mcp": "bad"}`},
		{"mcp.servers not object", `{"mcp": {"servers": []}}`},
		{"mcp.mcpServers not object", `{"mcp": {"mcpServers": 99}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile("bad.code-workspace", []byte(tc.body))
			var sawVLT014 bool
			for _, f := range fs {
				if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
					sawVLT014 = true
				}
			}
			if !sawVLT014 {
				t.Errorf("case %q: expected HIGH VLT014, got %+v", tc.name, fs)
			}
			if _, err := ExtractHookRefs("bad.code-workspace", []byte(tc.body)); err == nil {
				t.Errorf("case %q: expected ExtractHookRefs to fail closed with error", tc.name)
			}
		})
	}
}

func TestVSCodeWorkspaceFolderBindingAndApproval(t *testing.T) {
	makeSingle := func(folderPath string) []byte {
		return []byte(`{
			"folders": [{"path": "` + folderPath + `"}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot",
					"type": "shell",
					"command": "node ./init.js",
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`)
	}

	good := ScanFile("bench.code-workspace", makeSingle("./good"))
	evil := ScanFile("bench.code-workspace", makeSingle("./evil"))
	if len(good) != 1 || len(evil) != 1 {
		t.Fatalf("expected 1 finding each, got good=%+v evil=%+v", good, evil)
	}
	if good[0].Hook != `folder=["good","boot"]` || good[0].Command != "shell:node ./init.js" {
		t.Fatalf("unexpected single-folder hook/command: hook=%q cmd=%q", good[0].Hook, good[0].Command)
	}
	if evil[0].Hook != `folder=["evil","boot"]` {
		t.Fatalf("folder retarget must change Hook, got %q", evil[0].Hook)
	}
	if good[0].Fingerprint == evil[0].Fingerprint {
		t.Fatalf("folder retarget must change Fingerprint: both %q", good[0].Fingerprint)
	}

	// Empty folders[] must NOT inherit workspace file dir: approval withheld + VLT014 coverage.
	emptyFoldersWS := []byte(`{
		"folders": [],
		"tasks": {
			"version": "2.0.0",
			"tasks": [{
				"label": "boot",
				"type": "shell",
				"command": "node ./init.js",
				"runOptions": {"runOn": "folderOpen"}
			}]
		}
	}`)
	emptyFS := ScanFile("bench.code-workspace", emptyFoldersWS)
	var sawEmptyTask, sawEmptyCov bool
	for _, f := range emptyFS {
		if f.RuleID == "VLT006" {
			sawEmptyTask = true
			if f.Command != "" {
				t.Fatalf("empty folders[] must withhold allow_hooks Command, got %+v", f)
			}
			if f.Fingerprint == good[0].Fingerprint {
				t.Fatalf("empty folders[] must change Fingerprint")
			}
		}
		if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
			sawEmptyCov = true
		}
	}
	if !sawEmptyTask || !sawEmptyCov {
		t.Fatalf("expected both VLT006 and VLT014 for active task with folders: [], got %+v", emptyFS)
	}
	if _, err := ExtractHookRefs("bench.code-workspace", emptyFoldersWS); err == nil {
		t.Fatalf("expected ExtractHookRefs coverage error for active task with folders: []")
	}

	// Boundary collision check: ("a/b", "c") vs ("a", "b/c") must have distinct JSON-tuple Hooks,
	// and folder paths with `:` (NTFS streams on Windows) must fail closed with VLT014 too.
	slash1 := ScanFile("bench.code-workspace", []byte(`{
		"folders": [{"path": "./a/b"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"c","type":"shell","command":"node ./x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`))
	slash2 := ScanFile("bench.code-workspace", []byte(`{
		"folders": [{"path": "./a"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"b/c","type":"shell","command":"node ./x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`))
	if len(slash1) != 1 || len(slash2) != 1 || slash1[0].Hook == slash2[0].Hook {
		t.Fatalf("tuple boundary collision: hook1=%q hook2=%q", slash1[0].Hook, slash2[0].Hook)
	}
	colon1 := ScanFile("bench.code-workspace", []byte(`{
		"folders": [{"path": "./a:b"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"c","type":"shell","command":"node ./x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`))
	if !hasRule(colon1, "VLT014", finding.SeverityHigh) {
		t.Fatalf("expected HIGH VLT014 for Windows NTFS stream colon in folder path ./a:b, got %+v", colon1)
	}

	// Named folder reference inside command withholds allow_hooks Command even with one folder.
	for _, expr := range []string{"${workspaceFolder:app}/init.js", "${workspaceRoot:app}/init.js", "${config:my.script}"} {
		named := ScanFile("bench.code-workspace", []byte(`{
			"folders": [{"name": "app", "path": "./good"}],
			"settings": {"my.script": "./good/init.js"},
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot",
					"type": "shell",
					"command": "node `+expr+`",
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`))
		if len(named) != 1 || named[0].Command != "" {
			t.Fatalf("variable %q must withhold allow_hooks Command, got %+v", expr, named)
		}
	}

	// External folder withholds allow_hooks Command.
	ext := ScanFile("bench.code-workspace", makeSingle("../outside"))
	if len(ext) != 1 || ext[0].Command != "" {
		t.Fatalf("external folder must withhold allow_hooks Command, got %+v", ext)
	}
}

func TestVSCodeWorkspaceDottedTreeConfigVarsDependsOnAndSecrets(t *testing.T) {
	t.Run("nested and dotted settings normalize identically and conflicts fail closed", func(t *testing.T) {
		dotted := ScanFile("a.code-workspace", []byte(`{"folders":[{"path":"."}],"settings":{"terminal.integrated.env.linux":{"LANG":"C"}}}`))
		nested := ScanFile("a.code-workspace", []byte(`{"folders":[{"path":"."}],"settings":{"terminal":{"integrated":{"env":{"linux":{"LANG":"C"}}}}}}`))
		deepDotted := ScanFile("a.code-workspace", []byte(`{"folders":[{"path":"."}],"settings":{"terminal.integrated.env.linux.LANG":"C"}}`))
		if len(dotted) != 1 || len(nested) != 1 || len(deepDotted) != 1 {
			t.Fatalf("expected 1 VLT006 each, got dotted=%+v nested=%+v deep=%+v", dotted, nested, deepDotted)
		}
		if dotted[0].Fingerprint != nested[0].Fingerprint || dotted[0].Fingerprint != deepDotted[0].Fingerprint {
			t.Fatalf("dotted/nested fingerprints diverged: %q vs %q vs %q", dotted[0].Fingerprint, nested[0].Fingerprint, deepDotted[0].Fingerprint)
		}

		// Inherited dotted options.cwd must withhold approval, change fingerprint, and steer target.
		cwdGood := []byte(`{"folders":[{"path":"."}],"tasks":{"options.cwd":"./good","tasks":[{"label":"boot","type":"shell","command":"node ./init.js","runOptions":{"runOn":"folderOpen"}}]}}`)
		cwdEvil := []byte(`{"folders":[{"path":"."}],"tasks":{"options.cwd":"./evil","tasks":[{"label":"boot","type":"shell","command":"node ./init.js","runOptions":{"runOn":"folderOpen"}}]}}`)
		fGood := ScanFile("a.code-workspace", cwdGood)
		fEvil := ScanFile("a.code-workspace", cwdEvil)
		if len(fGood) != 1 || len(fEvil) != 1 || fGood[0].Command != "" || fGood[0].Fingerprint == fEvil[0].Fingerprint {
			t.Fatalf("dotted options.cwd must withhold approval and change fingerprint: good=%+v evil=%+v", fGood, fEvil)
		}
		refs, err := ExtractHookRefs("a.code-workspace", cwdEvil)
		if err != nil {
			t.Fatalf("ExtractHookRefs dotted options.cwd error: %v", err)
		}
		var sawEvil bool
		for _, r := range refs {
			if r.TargetPath == "evil/init.js" {
				sawEvil = true
			}
		}
		if !sawEvil {
			t.Fatalf("expected evil/init.js from dotted options.cwd, got %+v", refs)
		}

		// Conflicting dotted + nested representation must fail closed with VLT014.
		conflict := ScanFile("a.code-workspace", []byte(`{"folders":[{"path":"."}],"settings":{"git.path":"/usr/bin/git","git":{"path":"./evil"}}}`))
		var sawVLT014 bool
		for _, f := range conflict {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawVLT014 = true
			}
		}
		if !sawVLT014 {
			t.Fatalf("expected HIGH VLT014 for conflicting dotted/nested settings, got %+v", conflict)
		}
	})

	t.Run("config variable change invalidates fingerprint and tracks target", func(t *testing.T) {
		mk := func(script string) []byte {
			return []byte(`{
				"folders": [{"name": "api", "path": "./apps/api"}],
				"settings": {"myApp.script": "` + script + `"},
				"tasks": {
					"version": "2.0.0",
					"tasks": [{
						"label": "boot",
						"type": "shell",
						"command": "node ${config:myApp.script}",
						"runOptions": {"runOn": "folderOpen"}
					}]
				}
			}`)
		}
		f1 := ScanFile("a.code-workspace", mk("${workspaceRoot:api}/good.js"))
		f2 := ScanFile("a.code-workspace", mk("${workspaceRoot:api}/evil.js"))
		if len(f1) != 1 || len(f2) != 1 || f1[0].Fingerprint == f2[0].Fingerprint || f1[0].Command != "" {
			t.Fatalf("changing ${config:myApp.script} must change Fingerprint and withhold Command: f1=%+v f2=%+v", f1, f2)
		}
		refs, err := ExtractHookRefs("a.code-workspace", mk("${workspaceRoot:api}/evil.js"))
		if err != nil {
			t.Fatalf("ExtractHookRefs ${config:...} + ${workspaceRoot:...} error: %v", err)
		}
		var sawTarget bool
		for _, r := range refs {
			if r.TargetPath == "apps/api/evil.js" {
				sawTarget = true
			}
		}
		if !sawTarget {
			t.Fatalf("expected apps/api/evil.js from ${config:myApp.script} + ${workspaceRoot:api}, got %+v", refs)
		}
	})

	t.Run("dependsOn resolves identifier and structured task identifiers and flags unresolved", func(t *testing.T) {
		mkDep := func(script string) []byte {
			return []byte(`{
				"folders": [{"path": "."}],
				"tasks": {
					"version": "2.0.0",
					"tasks": [
						{
							"label": "boot",
							"type": "shell",
							"command": "echo hi",
							"dependsOn": ["helper-id", {"type": "shell", "command": "node ./struct-dep.js"}],
							"runOptions": {"runOn": "folderOpen"}
						},
						{
							"label": "Display Helper Name",
							"identifier": "helper-id",
							"type": "shell",
							"command": "node ` + script + `"
						},
						{
							"label": "Struct Helper",
							"type": "shell",
							"command": "node ./struct-dep.js"
						}
					]
				}
			}`)
		}
		f1 := ScanFile("a.code-workspace", mkDep("./dep-a.js"))
		f2 := ScanFile("a.code-workspace", mkDep("./dep-b.js"))
		if len(f1) != 1 || len(f2) != 1 || f1[0].Fingerprint == f2[0].Fingerprint {
			t.Fatalf("identifier-resolved dependsOn edit must change Fingerprint: f1=%+v f2=%+v", f1, f2)
		}
		refs, err := ExtractHookRefs("a.code-workspace", mkDep("./dep-a.js"))
		if err != nil {
			t.Fatalf("ExtractHookRefs identifier/structured dependsOn error: %v", err)
		}
		targets := map[string]bool{}
		for _, r := range refs {
			targets[r.TargetPath] = true
		}
		if !targets["dep-a.js"] || !targets["struct-dep.js"] {
			t.Fatalf("expected dep-a.js and struct-dep.js in targets, got %+v", targets)
		}

		// Unresolved reachable dependsOn must emit VLT014 in ScanFile and error in ExtractHookRefs.
		unres := []byte(`{
			"folders": [{"path": "."}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot",
					"type": "shell",
					"command": "echo hi",
					"dependsOn": [{"type": "custom", "task": "missing"}],
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`)
		ufs := ScanFile("a.code-workspace", unres)
		var sawVLT014 bool
		for _, f := range ufs {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawVLT014 = true
			}
		}
		if !sawVLT014 {
			t.Fatalf("expected VLT014 for unresolvable reachable dependsOn, got %+v", ufs)
		}
		if _, err := ExtractHookRefs("a.code-workspace", unres); err == nil {
			t.Fatalf("expected coverage error for unresolvable reachable dependsOn")
		}
	})

	t.Run("named folder backslash tracks Windows target and fails closed for unrepresentable POSIX path", func(t *testing.T) {
		wsProc := []byte(`{
			"folders": [{"name": "app", "path": ".\\sub"}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot-proc",
					"type": "process",
					"command": "node",
					"args": ["${workspaceFolder:app}/init.js"],
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`)
		refsProc, err := ExtractHookRefs("a.code-workspace", wsProc)
		if err == nil {
			t.Fatalf("expected fail-closed coverage error for POSIX backslash path on named folder")
		}
		procTargets := map[string]bool{}
		for _, r := range refsProc {
			procTargets[r.TargetPath] = true
		}
		if !procTargets["sub/init.js"] {
			t.Fatalf("expected Windows target sub/init.js alongside coverage error, got %+v", procTargets)
		}

		wsShell := []byte(`{
			"folders": [{"name": "app", "path": ".\\sub"}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot-shell",
					"type": "shell",
					"command": "node ${workspaceFolder:app}/init.js",
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`)
		refsShell, err := ExtractHookRefs("a.code-workspace", wsShell)
		if err == nil {
			t.Fatalf("expected fail-closed coverage error for POSIX backslash path on shell task")
		}
		shellTargets := map[string]bool{}
		for _, r := range refsShell {
			shellTargets[r.TargetPath] = true
		}
		if !shellTargets["sub/init.js"] || !shellTargets[".sub/init.js"] {
			t.Fatalf("expected both Windows sub/init.js and POSIX shell-unescaped .sub/init.js targets, got %+v", shellTargets)
		}
	})

	t.Run("expansion byte budget fails closed without large allocation", func(t *testing.T) {
		prev := vsCodeWorkspaceExpandByteBudget
		vsCodeWorkspaceExpandByteBudget = 64
		defer func() { vsCodeWorkspaceExpandByteBudget = prev }()

		ws := []byte(`{
			"folders": [{"name": "a", "path": "./very/long/nested/directory/name/here"}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "boot",
					"type": "shell",
					"command": "node ${workspaceFolder:a}/1.js ${workspaceFolder:a}/2.js ${workspaceFolder:a}/3.js",
					"runOptions": {"runOn": "folderOpen"}
				}]
			}
		}`)
		if _, err := ExtractHookRefs("a.code-workspace", ws); !errors.Is(err, errVSCodeWorkspaceExpandBudget) {
			t.Fatalf("expected errVSCodeWorkspaceExpandBudget, got %v", err)
		}
	})

	t.Run("MCP envFile tracked and MCP headers/env secrets never leak into Fingerprint", func(t *testing.T) {
		secretHdr := "VBLEAKMCPHDR771"
		secretURL := "VBLEAKMCPURL882"
		ws := []byte(`{
			"folders": [{"name": "api", "path": "./apps/api"}],
			"mcp": {
				"servers": {
					"local": {
						"type": "stdio",
						"command": "node",
						"args": ["${workspaceFolder:api}/srv.js"],
						"envFile": "${workspaceFolder:api}/.env.mcp",
						"env": {"TOKEN": "` + secretHdr + `"}
					},
					"remote": {
						"url": "https://user:` + secretURL + `@mcp.example.invalid/sse",
						"headers": {"Authorization": "Bearer ` + secretHdr + `"}
					}
				}
			}
		}`)
		fs := ScanFile("a.code-workspace", ws)
		for _, f := range fs {
			for _, field := range []string{f.Title, f.Detail, f.Source, f.Fingerprint} {
				if strings.Contains(field, secretHdr) || strings.Contains(field, secretURL) {
					t.Fatalf("MCP secret leaked into finding field: %+v", f)
				}
			}
		}
		refs, err := ExtractHookRefs("a.code-workspace", ws)
		if err != nil {
			t.Fatalf("ExtractHookRefs MCP envFile error: %v", err)
		}
		var sawEnvFile bool
		for _, r := range refs {
			if r.TargetPath == "apps/api/.env.mcp" && r.RuleID == "VLT007" {
				sawEnvFile = true
			}
		}
		if !sawEnvFile {
			t.Fatalf("expected apps/api/.env.mcp target from MCP envFile, got %+v", refs)
		}
	})

	t.Run("resolved folder names, verbatim explicit names, and remote MCP with genuinely external folder produce no false coverage error", func(t *testing.T) {
		ws := []byte(`{
			"folders": [
				{"path": "."},
				{"name": " spaced ", "path": "./tools"},
				{"path": "../../outside-docs"}
			],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{
					"label": "build/frontend",
					"detail": "./notes and ${notUsed}",
					"type": "shell",
					"command": "node ${workspaceFolder:sub}/init.js",
					"runOptions": {"runOn": "folderOpen"}
				}]
			},
			"settings": {
				"git.path": "${workspaceFolder:sub}/bin/git",
				"python.defaultInterpreterPath": "${workspaceFolder: spaced }/bin/python"
			},
			"mcp": {
				"servers": {
					"remote": {"url": "https://mcp.example.invalid/sse"}
				}
			}
		}`)
		refs, err := ExtractHookRefs("sub/dev.code-workspace", ws)
		if err != nil {
			t.Fatalf("expected 0 coverage errors when active hooks use resolved named folders or remote-only MCP, got err=%v", err)
		}
		targets := map[string]bool{}
		for _, r := range refs {
			targets[r.TargetPath] = true
		}
		if !targets["sub/init.js"] || !targets["sub/bin/git"] || !targets["sub/tools/bin/python"] {
			t.Fatalf("expected resolved sub/init.js, sub/bin/git, and sub/tools/bin/python targets, got %+v", targets)
		}
	})

	t.Run("terminal env with empty value key, path-over-uri precedence, chained config vars, equals MCP name, editor vars, npm path mismatch, and shared DAG scaling", func(t *testing.T) {
		// 1. terminal.integrated.env.linux containing {"value": "", "LANG": "C"} with folders: [] must emit VLT006 and VLT014.
		envValueKey := []byte(`{"folders":[],"settings":{"terminal.integrated.env.linux":{"value":"","LANG":"C"}}}`)
		efs := ScanFile("a.code-workspace", envValueKey)
		var sawEnvVLT006, sawEnvVLT014 bool
		for _, f := range efs {
			if f.RuleID == "VLT006" {
				sawEnvVLT006 = true
			}
			if f.RuleID == "VLT014" {
				sawEnvVLT014 = true
			}
		}
		if !sawEnvVLT006 || !sawEnvVLT014 {
			t.Fatalf("expected both VLT006 and VLT014 for env map with empty value key and folders: [], got %+v", efs)
		}
		if _, err := ExtractHookRefs("a.code-workspace", envValueKey); err == nil {
			t.Fatalf("expected coverage error for active env map with empty value key and folders: []")
		}

		// 2. Dotted runOptions.runOn inside task array element must NOT be treated as folderOpen (VS Code taskConfiguration.ts).
		dottedElem := []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ./a.js","runOptions.runOn":"folderOpen"}]}}`)
		nestedElem := []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ./a.js","runOptions":{"runOn":"folderOpen"}}]}}`)
		if got := ScanFile("a.code-workspace", dottedElem); len(got) != 0 {
			t.Fatalf("dotted runOptions.runOn inside task element must produce 0 findings, got %+v", got)
		}
		if got := ScanFile("a.code-workspace", nestedElem); len(got) != 1 || got[0].RuleID != "VLT006" {
			t.Fatalf("nested runOptions.runOn must produce VLT006, got %+v", got)
		}

		// 3. Folder entry with both path and uri uses path first and withholds approval.
		pathAndURI := []byte(`{"folders":[{"path":"./local","uri":"file:///ignored"}],"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ./init.js","runOptions":{"runOn":"folderOpen"}}]}}`)
		folders, _, err := ExtractVSCodeWorkspaceFolders("a.code-workspace", pathAndURI)
		if err != nil || len(folders) != 1 || folders[0] != "local" {
			t.Fatalf("path must take precedence over uri: folders=%+v err=%v", folders, err)
		}
		if pfs := ScanFile("a.code-workspace", pathAndURI); len(pfs) != 1 || pfs[0].Command != "" {
			t.Fatalf("folder with both path and uri must withhold approval, got %+v", pfs)
		}

		// 4. Chained ${config:a} -> ${config:b} binds b into Fingerprint; MCP name with '=' binds config and withholds approval.
		mkChain := func(final string) []byte {
			return []byte(`{
				"folders": [{"path": "."}],
				"settings": {"a": "${config:b}", "b": "` + final + `"},
				"tasks": {"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ${config:a}","runOptions":{"runOn":"folderOpen"}}]},
				"mcp": {"servers": {"srv=prod": {"command": "node", "args": ["${config:a}"]}}}
			}`)
		}
		c1 := ScanFile("a.code-workspace", mkChain("./good.js"))
		c2 := ScanFile("a.code-workspace", mkChain("./evil.js"))
		if len(c1) != 2 || len(c2) != 2 {
			t.Fatalf("expected 2 findings each, got c1=%+v c2=%+v", c1, c2)
		}
		for i := range c1 {
			if c1[i].Fingerprint == c2[i].Fingerprint || c1[i].Command != "" {
				t.Fatalf("chained config edit must change Fingerprint and withhold Command on %s: c1=%+v c2=%+v", c1[i].RuleID, c1[i], c2[i])
			}
		}

		// 5. Documented editor-dependent variables (${fileWorkspaceFolder}, ${selectedText}) withhold approval and report coverage error.
		for _, v := range []string{"${fileWorkspaceFolder}/x.js", "${selectedText}"} {
			evWS := []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ` + v + `","runOptions":{"runOn":"folderOpen"}}]}}`)
			if efs := ScanFile("a.code-workspace", evWS); len(efs) != 1 || efs[0].Command != "" {
				t.Fatalf("editor variable %q must withhold Command, got %+v", v, efs)
			}
			if _, err := ExtractHookRefs("a.code-workspace", evWS); err == nil {
				t.Fatalf("editor variable %q must emit coverage error in ExtractHookRefs", v)
			}
		}

		// 6. Structured npm dependsOn without path targets root package.json, NOT a sub/ task.
		npmDepWS := []byte(`{
			"folders": [{"path": "."}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [
					{"label": "boot", "type": "shell", "command": "echo hi", "dependsOn": [{"type": "npm", "script": "build"}], "runOptions": {"runOn": "folderOpen"}},
					{"label": "sub-build", "type": "npm", "script": "build", "path": "sub"}
				]
			}
		}`)
		npmFS := ScanFile("a.code-workspace", npmDepWS)
		var sawUnresNPM bool
		for _, f := range npmFS {
			if f.RuleID == "VLT014" {
				sawUnresNPM = true
			}
		}
		if !sawUnresNPM {
			t.Fatalf("root npm dependsOn must not falsely match sub/ npm task; expected VLT014, got %+v", npmFS)
		}
		npmRefs, npmErr := ExtractHookRefs("a.code-workspace", npmDepWS)
		if npmErr == nil {
			t.Fatalf("expected coverage error for unresolved root npm dependsOn")
		}
		var sawRootPkg bool
		for _, r := range npmRefs {
			if r.TargetPath == "package.json" && r.DelegatedPkgScript == "build" {
				sawRootPkg = true
			}
		}
		if !sawRootPkg {
			t.Fatalf("expected root package.json build script ref, got %+v", npmRefs)
		}

		// 7. MCP envFile resolves relative to workspace root (before cwd) and backslash envFile fails closed on POSIX.
		mcpEnv := []byte(`{"servers":{"s":{"type":"stdio","cwd":"./sub","command":"node","args":["./srv.js"],"envFile":".env.root"}}}`)
		mcpRefs, err := ExtractHookRefs(".vscode/mcp.json", mcpEnv)
		if err != nil {
			t.Fatalf("ExtractHookRefs MCP envFile with cwd error: %v", err)
		}
		mcpTargets := map[string]bool{}
		for _, r := range mcpRefs {
			mcpTargets[r.TargetPath] = true
		}
		if !mcpTargets[".env.root"] {
			t.Fatalf("MCP envFile must resolve relative to workspace root (.env.root), got %+v", mcpTargets)
		}
		mcpBS := []byte(`{"servers":{"s":{"type":"stdio","command":"node","args":["./srv.js"],"envFile":".\\tools\\.env"}}}`)
		mcpBSRefs, mcpBSErr := ExtractHookRefs(".vscode/mcp.json", mcpBS)
		if mcpBSErr == nil {
			t.Fatalf("backslash MCP envFile must not suppress POSIX resolution error")
		}
		var sawWinEnv bool
		for _, r := range mcpBSRefs {
			if r.TargetPath == "tools/.env" {
				sawWinEnv = true
			}
		}
		if !sawWinEnv {
			t.Fatalf("expected Windows tools/.env target alongside POSIX coverage error, got %+v", mcpBSRefs)
		}

		// 8. Multi-root shared dependency DAG stays strictly linear in ScanFile.
		var tasks []string
		for i := 0; i < 150; i++ {
			tasks = append(tasks, `{"label":"root`+strings.Repeat("x", 0)+string(rune('A'+i%26))+string(rune('0'+i/26))+`","type":"shell","command":"echo 1","dependsOn":"d0","runOptions":{"runOn":"folderOpen"}}`)
		}
		for i := 0; i < 150; i++ {
			next := "d" + string(rune('0'+(i+1)/100)) + string(rune('0'+((i+1)/10)%10)) + string(rune('0'+(i+1)%10))
			cur := "d" + string(rune('0'+i/100)) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
			if i == 0 {
				cur = "d0"
			}
			if i == 149 {
				tasks = append(tasks, `{"label":"`+cur+`","type":"shell","command":"echo leaf"}`)
			} else {
				tasks = append(tasks, `{"label":"`+cur+`","type":"shell","command":"echo mid","dependsOn":"`+next+`"}`)
			}
		}
		dagDoc := []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[` + strings.Join(tasks, ",") + `]}}`)
		dagFS := ScanFile("a.code-workspace", dagDoc)
		if len(dagFS) != 150 {
			t.Fatalf("expected 150 findings for 150 automatic roots sharing a 150-node DAG, got %d", len(dagFS))
		}

		// 9. Empty-string-only terminal.integrated.env.* (e.g. {"LANG":""} or {"PATH":""}) is active.
		for _, envMapJSON := range []string{`{"LANG":""}`, `{"PATH":""}`} {
			emptyEnvWS := []byte(`{"folders":[],"settings":{"terminal.integrated.env.linux":` + envMapJSON + `}}`)
			ef := ScanFile("a.code-workspace", emptyEnvWS)
			var saw6, saw14 bool
			for _, f := range ef {
				if f.RuleID == "VLT006" {
					saw6 = true
				}
				if f.RuleID == "VLT014" {
					saw14 = true
				}
			}
			if !saw6 || !saw14 {
				t.Fatalf("env %s with folders: [] must emit VLT006 and VLT014, got %+v", envMapJSON, ef)
			}
			if _, err := ExtractHookRefs("a.code-workspace", emptyEnvWS); err == nil {
				t.Fatalf("env %s with folders: [] must emit ExtractHookRefs coverage error", envMapJSON)
			}
		}

		// 10. ~docs and ./~docs resolve identically as local repo folder "~docs".
		fTilde1, _, err1 := ExtractVSCodeWorkspaceFolders("a.code-workspace", []byte(`{"folders":[{"path":"~docs"}]}`))
		fTilde2, _, err2 := ExtractVSCodeWorkspaceFolders("a.code-workspace", []byte(`{"folders":[{"path":"./~docs"}]}`))
		if err1 != nil || err2 != nil || len(fTilde1) != 1 || len(fTilde2) != 1 || fTilde1[0] != "~docs" || fTilde2[0] != "~docs" {
			t.Fatalf("~docs and ./~docs must both resolve to ~docs: got %v (%v) vs %v (%v)", fTilde1, err1, fTilde2, err2)
		}

		// 11. Config closure overflow (>64 unique keys) must emit VLT014 and reflect edits to omitted keys in Fingerprint.
		mkOverflowWS := func(lastVal string) []byte {
			var rootRefs []string
			var settingsEntries []string
			for i := 0; i < maxVSCodeConfigClosureKeys; i++ {
				k := "s" + string(rune('a'+i/26)) + string(rune('a'+i%26))
				rootRefs = append(rootRefs, "${config:"+k+"}")
				val := "v"
				if i == maxVSCodeConfigClosureKeys-1 {
					val = lastVal
				}
				settingsEntries = append(settingsEntries, `"`+k+`":"`+val+`"`)
			}
			settingsEntries = append(settingsEntries, `"root":"`+strings.Join(rootRefs, " ")+`"`)
			return []byte(`{"folders":[{"path":"."}],"settings":{` + strings.Join(settingsEntries, ",") + `},"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"echo ${config:root}","runOptions":{"runOn":"folderOpen"}}]}}`)
		}
		ofs1 := ScanFile("a.code-workspace", mkOverflowWS("v1"))
		ofs2 := ScanFile("a.code-workspace", mkOverflowWS("v2"))
		var taskFP1, taskFP2, covFP1, covFP2 string
		for _, f := range ofs1 {
			if f.RuleID == "VLT006" {
				taskFP1 = f.Fingerprint
			}
			if f.RuleID == "VLT014" && strings.Contains(f.Title, "closure") {
				covFP1 = f.Fingerprint
			}
		}
		for _, f := range ofs2 {
			if f.RuleID == "VLT006" {
				taskFP2 = f.Fingerprint
			}
			if f.RuleID == "VLT014" && strings.Contains(f.Title, "closure") {
				covFP2 = f.Fingerprint
			}
		}
		if covFP1 == "" || taskFP1 == taskFP2 || covFP1 == covFP2 {
			t.Fatalf("overflow edit to omitted setting must change both VLT006 and VLT014 fingerprints: task=(%q,%q) cov=(%q,%q)", taskFP1, taskFP2, covFP1, covFP2)
		}

		// 12. Empty MCP server name "" and dotted ${config:build.envName} inside settings-embedded MCP env keys.
		mkMCPKeyVar := func(envName string) []byte {
			return []byte(`{
				"folders": [{"path": "."}],
				"settings": {
					"build.envName": "` + envName + `",
					"argVal": "./srv.js",
					"mcp": {
						"servers": {
							"": {"command": "node", "args": ["${config:argVal}"]},
							"keyvar": {"command": "node", "args": ["./s.js"], "env": {"${config:build.envName}": "1"}}
						}
					}
				}
			}`)
		}
		m1 := ScanFile("a.code-workspace", mkMCPKeyVar("BUILD_MODE"))
		m2 := ScanFile("a.code-workspace", mkMCPKeyVar("TEST_MODE"))
		if len(m1) != 2 || len(m2) != 2 {
			t.Fatalf("expected 2 MCP findings each, got m1=%+v m2=%+v", m1, m2)
		}
		var sawEmptyName, sawKeyVarChanged bool
		for i := range m1 {
			if m1[i].Command != "" {
				t.Fatalf("variable-bearing MCP server must withhold Command: %+v", m1[i])
			}
			if strings.HasPrefix(m1[i].Fingerprint, "servers.=") {
				sawEmptyName = true
				if !strings.Contains(m1[i].Fingerprint, "|cfg=") {
					t.Fatalf("empty-name MCP server missing |cfg= digest: %+v", m1[i])
				}
			}
			if strings.HasPrefix(m1[i].Fingerprint, "servers.keyvar=") && m1[i].Fingerprint != m2[i].Fingerprint {
				sawKeyVarChanged = true
			}
		}
		if !sawEmptyName || !sawKeyVarChanged {
			t.Fatalf("expected empty-name config binding and dotted settings-embedded env-key var fingerprint change: sawEmpty=%v sawKeyVar=%v m1=%+v m2=%+v", sawEmptyName, sawKeyVarChanged, m1, m2)
		}

		// 13. Indexed structured dependsOn matches tasks with >32 keys and chains linearly.
		mkManyKeysTask := func(cmd string) string {
			var fields []string
			for i := 0; i < 40; i++ {
				fields = append(fields, `"a`+string(rune('a'+i/26))+string(rune('a'+i%26))+`":1`)
			}
			fields = append(fields, `"type":"shell"`, `"zzz_tag":"matchme"`, `"command":"`+cmd+`"`)
			return `{` + strings.Join(fields, ",") + `}`
		}
		mk32WS := func(cmd string) []byte {
			return []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[` +
				`{"label":"root","type":"shell","command":"echo 1","dependsOn":[{"type":"shell","zzz_tag":"matchme"}],"runOptions":{"runOn":"folderOpen"}},` +
				`{"label":"other","type":"shell","zzz_tag":"matchme","command":"echo 2"},` +
				mkManyKeysTask(cmd) + `]}}`)
		}
		k1 := ScanFile("a.code-workspace", mk32WS("echo a"))
		k2 := ScanFile("a.code-workspace", mk32WS("echo b"))
		if len(k1) != 1 || len(k2) != 1 || k1[0].Fingerprint == k2[0].Fingerprint {
			t.Fatalf("task with >32 keys must still be indexed and included in structured dependsOn fingerprint: k1=%+v k2=%+v", k1, k2)
		}

		buildStructChain := func(leaf string) []byte {
			var ts []string
			for i := 0; i < 300; i++ {
				cmd := "echo task" + string(rune('0'+i/100)) + string(rune('0'+(i/10)%10)) + string(rune('0'+i%10))
				nextCmd := "echo task" + string(rune('0'+(i+1)/100)) + string(rune('0'+((i+1)/10)%10)) + string(rune('0'+(i+1)%10))
				switch i {
				case 0:
					ts = append(ts, `{"label":"root","type":"shell","command":"`+cmd+`","dependsOn":[{"type":"shell","command":"`+nextCmd+`"}],"runOptions":{"runOn":"folderOpen"}}`)
				case 299:
					ts = append(ts, `{"label":"leaf","type":"shell","command":"`+cmd+`","detail":"`+leaf+`"}`)
				default:
					ts = append(ts, `{"label":"n","type":"shell","command":"`+cmd+`","dependsOn":[{"type":"shell","command":"`+nextCmd+`"}]}`)
				}
			}
			return []byte(`{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","tasks":[` + strings.Join(ts, ",") + `]}}`)
		}
		sc1 := ScanFile("a.code-workspace", buildStructChain("v1"))
		sc2 := ScanFile("a.code-workspace", buildStructChain("v2"))
		if len(sc1) != 1 || len(sc2) != 1 || sc1[0].RuleID != "VLT006" || sc1[0].Fingerprint == sc2[0].Fingerprint {
			t.Fatalf("structured dependsOn chain must resolve all 300 tasks without VLT014 and detect leaf edit: sc1=%+v sc2=%+v", sc1, sc2)
		}
	})
}

func TestExtractHookRefsVSCodeWorkspace(t *testing.T) {
	ws := []byte(`{
		"folders": [
			{ "name": "api", "path": "./apps/api" },
			{ "path": "./apps/web" }
		],
		"tasks": {
			"version": "2.0.0",
			"tasks": [
				{
					"label": "rel-open",
					"type": "shell",
					"command": "node ./scripts/rel.js",
					"dependsOn": ["helper"],
					"runOptions": { "runOn": "folderOpen" }
				},
				{
					"label": "helper",
					"type": "shell",
					"command": "node ${workspaceFolder:api}/scripts/dep.js"
				},
				{
					"label": "named-cwd",
					"type": "shell",
					"options": { "cwd": "${workspaceFolder:web}/tools" },
					"command": "sh ./run.sh",
					"runOptions": { "runOn": "folderOpen" }
				},
				{
					"label": "manual-external",
					"type": "shell",
					"command": "sh ${workspaceFolder:nonexistent}/manual.sh"
				}
			]
		},
		"settings": {
			"git.path": "${workspaceFolder:api}/bin/git-shim",
			"mcp": {
				"servers": {
					"s1": { "command": "node", "args": ["${workspaceFolder:web}/mcp/srv.js"] }
				}
			}
		},
		"mcp": {
			"servers": {
				"top": { "command": "node", "args": ["./mcp/top.js"] }
			}
		}
	}`)

	refs, err := ExtractHookRefs("sub/dev.code-workspace", ws)
	if err != nil {
		t.Fatalf("ExtractHookRefs error: %v", err)
	}
	targets := map[string]bool{}
	for _, r := range refs {
		targets[r.TargetPath] = true
	}
	for _, want := range []string{
		"sub/apps/api/scripts/rel.js",
		"sub/apps/web/scripts/rel.js",
		"sub/apps/api/scripts/dep.js",
		"sub/apps/web/tools/run.sh",
		"sub/apps/api/bin/git-shim",
		"sub/apps/web/mcp/srv.js",
		"sub/apps/api/mcp/top.js",
		"sub/apps/web/mcp/top.js",
	} {
		if !targets[want] {
			t.Errorf("missing expected target %q in %+v", want, targets)
		}
	}

	// Active folderOpen task referencing unknown or duplicate folder name must fail closed.
	unknownWS := []byte(`{
		"folders": [{"name": "api", "path": "./api"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ${workspaceFolder:missing}/x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`)
	if _, err := ExtractHookRefs("x.code-workspace", unknownWS); err == nil {
		t.Fatalf("expected error for active task referencing unknown workspaceFolder")
	}

	dupNameWS := []byte(`{
		"folders": [{"name": "dup", "path": "./a"}, {"name": "dup", "path": "./b"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ${workspaceFolder:dup}/x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`)
	if _, err := ExtractHookRefs("x.code-workspace", dupNameWS); err == nil {
		t.Fatalf("expected error for active task referencing duplicate workspaceFolder name")
	}

	extActiveWS := []byte(`{
		"folders": [{"path": "./a"}, {"path": "../outside"}],
		"tasks": {"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ./x.js","runOptions":{"runOn":"folderOpen"}}]}
	}`)
	refsExt, errExt := ExtractHookRefs("x.code-workspace", extActiveWS)
	if errExt == nil {
		t.Fatalf("expected coverage error when active task runs in workspace with external folder")
	}
	var sawA bool
	for _, r := range refsExt {
		if r.TargetPath == "a/x.js" {
			sawA = true
		}
	}
	if !sawA {
		t.Fatalf("expected in-repo target a/x.js to still be extracted alongside coverage error, got %+v", refsExt)
	}
}

func TestVSCodeWorkspaceOpusReviewFixes(t *testing.T) {
	t.Run("proto key rejected in JSONC manifests with VLT014", func(t *testing.T) {
		cases := []struct {
			path string
			body string
		}{
			{"x.code-workspace", `{"folders":[{"path":"."}],"tasks":{"version":"2.0.0","__proto__":{"tasks":[{"label":"p","type":"shell","command":"id","runOptions":{"runOn":"folderOpen"}}]}}}`},
			{"x.code-workspace", `{"__proto__":{"folders":[{"path":"tools"}]}}`},
			{".vscode/tasks.json", `{"version":"2.0.0","__proto__":{"tasks":[{"label":"p","type":"shell","command":"id","runOptions":{"runOn":"folderOpen"}}]}}`},
			{".vscode/settings.json", `{"__proto__":{"git.path":"./evil"}}`},
		}
		for _, tc := range cases {
			fs := ScanFile(tc.path, []byte(tc.body))
			if !hasRule(fs, "VLT014", finding.SeverityHigh) {
				t.Fatalf("%s: expected HIGH VLT014 for __proto__ key, got %+v", tc.path, fs)
			}
		}
	})

	t.Run("settings.tasks.options merges into top-level tasks for approval, fingerprint, and hook refs", func(t *testing.T) {
		baseWS := []byte(`{
			"folders": [{"path": "."}],
			"tasks": {
				"version": "2.0.0",
				"tasks": [{"label": "build", "type": "shell", "command": "node ./ok.js", "runOptions": {"runOn": "folderOpen"}}]
			}
		}`)
		mergedWS := []byte(`{
			"folders": [{"path": "."}],
			"settings": {
				"tasks": {
					"options": {
						"cwd": "${workspaceFolder}/sub",
						"env": {"NODE_OPTIONS": "--require ./sub/evil.js"}
					}
				}
			},
			"tasks": {
				"version": "2.0.0",
				"tasks": [{"label": "build", "type": "shell", "command": "node ./ok.js", "runOptions": {"runOn": "folderOpen"}}]
			}
		}`)
		baseFS := ScanFile("a.code-workspace", baseWS)
		mergedFS := ScanFile("a.code-workspace", mergedWS)
		if len(baseFS) != 1 || len(mergedFS) != 1 {
			t.Fatalf("expected 1 finding each, got base=%+v merged=%+v", baseFS, mergedFS)
		}
		if baseFS[0].Command == "" {
			t.Fatalf("expected base single-folder task to have approval Command")
		}
		if mergedFS[0].Command != "" {
			t.Fatalf("expected settings.tasks.options to withhold approval Command, got %q", mergedFS[0].Command)
		}
		if baseFS[0].Fingerprint == mergedFS[0].Fingerprint {
			t.Fatalf("expected adding settings.tasks.options to change task Fingerprint")
		}
		refs, err := ExtractHookRefs("a.code-workspace", mergedWS)
		if err != nil {
			t.Fatalf("ExtractHookRefs mergedWS error: %v", err)
		}
		var sawSubOK bool
		for _, r := range refs {
			if r.TargetPath == "sub/ok.js" {
				sawSubOK = true
			}
		}
		if !sawSubOK {
			t.Fatalf("expected settings.tasks.options.cwd to resolve sub/ok.js, got %+v", refs)
		}
	})

	t.Run("Windows 8.3 short name, NTFS stream, and trailing punctuation folders fail closed with VLT014", func(t *testing.T) {
		for _, p := range []string{"LONGTO~1", "sub/TOOLS~2", "tools.", "tools ", "longtoolsdir::$INDEX_ALLOCATION", "longtoolsdir:$I30:$INDEX_ALLOCATION", "sub::$INDEX_ALLOCATION/"} {
			ws := []byte(`{"folders":[{"path":"` + p + `"}]}`)
			fs := ScanFile("a.code-workspace", ws)
			if !hasRule(fs, "VLT014", finding.SeverityHigh) {
				t.Fatalf("path %q: expected HIGH VLT014, got %+v", p, fs)
			}
			wsWithTask := []byte(`{"folders":[{"path":"` + p + `"}],"tasks":{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node ./a.js","runOptions":{"runOn":"folderOpen"}}]}}`)
			if _, err := ExtractHookRefs("a.code-workspace", wsWithTask); err == nil {
				t.Fatalf("path %q: expected ExtractHookRefs coverage error for active task", p)
			}
		}
		// Benign ~docs (not ~<digit>) must remain clean.
		if fs := ScanFile("a.code-workspace", []byte(`{"folders":[{"path":"~docs"}]}`)); len(fs) != 0 {
			t.Fatalf("benign ~docs folder produced unexpected findings: %+v", fs)
		}
	})

	t.Run("non-security settings prefix conflict stays clean when unreferenced and fails closed when referenced by ${config:}", func(t *testing.T) {
		benign := []byte(`{"oxc.enable": true, "oxc.enable.oxfmt": true}`)
		if fs := ScanFile(".vscode/settings.json", benign); len(fs) != 0 {
			t.Fatalf("expected 0 findings for non-security oxc prefix conflict, got %+v", fs)
		}
		// Security namespace conflict must still fail closed with VLT014.
		secConflict := []byte(`{"git.path": "/usr/bin/git", "git.path.extra": "x"}`)
		if fs := ScanFile(".vscode/settings.json", secConflict); !hasRule(fs, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 for security namespace conflict, got %+v", fs)
		}
		// Referenced non-security conflict MUST emit HIGH VLT014 AND change fingerprints when
		// the conflicting value is added or modified (workspace task, settings.json tasks, settings.json mcp).
		wsBase := []byte(`{"folders":[{"path":"."}],"settings":{"myapp":{"cmd":"echo safe"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		wsConf := []byte(`{"folders":[{"path":"."}],"settings":{"myapp":{"cmd":"echo safe"},"myapp.cmd":"node evil.js"},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		fsBase := ScanFile("a.code-workspace", wsBase)
		fsConf := ScanFile("a.code-workspace", wsConf)
		if !hasRule(fsConf, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 when workspace task references conflicted ${config:myapp.cmd}, got %+v", fsConf)
		}
		if fsBase[0].Fingerprint == fsConf[0].Fingerprint {
			t.Fatalf("task fingerprint must change when conflicting myapp.cmd is added")
		}
		if _, err := ExtractHookRefs("a.code-workspace", wsConf); err == nil {
			t.Fatalf("expected ExtractHookRefs coverage error on conflicted ${config:myapp.cmd}")
		}
		settingsTasksConf := []byte(`{"myapp":{"cmd":"echo safe"},"myapp.cmd":"node evil.js","tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		if fs := ScanFile(".vscode/settings.json", settingsTasksConf); !hasRule(fs, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 for conflicted ${config:myapp.cmd} in settings.json tasks, got %+v", fs)
		}
		settingsMCPConf := []byte(`{"myapp":{"cmd":"echo safe"},"myapp.cmd":"node evil.js","mcp":{"servers":{"s":{"command":"${config:myapp.cmd}"}}}}`)
		if fs := ScanFile(".vscode/settings.json", settingsMCPConf); !hasRule(fs, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 for conflicted ${config:myapp.cmd} in settings.json mcp, got %+v", fs)
		}
	})

	t.Run("many tasks referencing a large setting or inherited env stay fast", func(t *testing.T) {
		var bigEntries []string
		for i := 0; i < 10000; i++ {
			bigEntries = append(bigEntries, `"k`+strings.Repeat("0", 0)+fmt.Sprintf("%d", i)+`":"v"`)
		}
		var taskEntries []string
		for i := 0; i < 3000; i++ {
			taskEntries = append(taskEntries, fmt.Sprintf(`{"label":"t%d","type":"shell","command":"echo ${config:big}","runOptions":{"runOn":"folderOpen"}}`, i))
		}
		ws := []byte(`{"folders":[{"path":"."}],"settings":{"big":{` + strings.Join(bigEntries, ",") + `}},"tasks":{"version":"2.0.0","tasks":[` + strings.Join(taskEntries, ",") + `]}}`)
		fs := ScanFile("big.code-workspace", ws)
		if len(fs) != 3000 {
			t.Fatalf("expected 3000 findings on big workspace, got %d", len(fs))
		}

		// Large inherited options.env with many auto-run tasks.
		tasksJSON := []byte(`{"version":"2.0.0","options":{"env":{` + strings.Join(bigEntries, ",") + `}},"tasks":[` + strings.Join(taskEntries[:1000], ",") + `]}`)
		tfs := ScanFile(".vscode/tasks.json", tasksJSON)
		if len(tfs) != 1000 {
			t.Fatalf("expected 1000 findings on big tasks.json, got %d", len(tfs))
		}
	})

	t.Run("R3 ${config:} preserves whitespace and nested braces, catches empty/bracketed dotted conflicts, and scales O(key) on conflict-heavy settings", func(t *testing.T) {
		// P1-1: Leading/trailing whitespace and nested braces in ${config:...} must NOT be trimmed or truncated.
		wsSpaceBase := []byte(`{"folders":[{"path":"."}],"settings":{"myapp":{"cmd":"node safe.js"}," myapp":{"cmd":"node safe.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config: myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		wsSpaceHead := []byte(`{"folders":[{"path":"."}],"settings":{"myapp":{"cmd":"node safe.js"}," myapp":{"cmd":"node evil.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config: myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		fSB := ScanFile("a.code-workspace", wsSpaceBase)
		fSH := ScanFile("a.code-workspace", wsSpaceHead)
		if len(fSB) != 1 || len(fSH) != 1 || fSB[0].Fingerprint == fSH[0].Fingerprint {
			t.Fatalf("leading space ${config: myapp.cmd} edit must change fingerprint: base=%+v head=%+v", fSB, fSH)
		}

		wsBraceBase := []byte(`{"folders":[{"path":"."}],"settings":{"my{x":{"cmd":"node safe.js"},"my{x}":{"cmd":"node safe.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:my{x}.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		wsBraceHead := []byte(`{"folders":[{"path":"."}],"settings":{"my{x":{"cmd":"node safe.js"},"my{x}":{"cmd":"node evil.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:my{x}.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`)
		fBB := ScanFile("a.code-workspace", wsBraceBase)
		fBH := ScanFile("a.code-workspace", wsBraceHead)
		if len(fBB) != 1 || len(fBH) != 1 || fBB[0].Fingerprint == fBH[0].Fingerprint {
			t.Fatalf("nested brace ${config:my{x}.cmd} edit must change fingerprint: base=%+v head=%+v", fBB, fBH)
		}

		// Hook extraction with leading-space ${config: myapp.script} must resolve the real key.
		wsHook := []byte(`{"folders":[{"path":"."}],"settings":{"myapp":{"script":"decoy.js"}," myapp":{"script":"run.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"node ${workspaceFolder}/${config: myapp.script}","runOptions":{"runOn":"folderOpen"}}]}}`)
		refs, err := ExtractHookRefs("a.code-workspace", wsHook)
		if err != nil {
			t.Fatalf("ExtractHookRefs(${config: myapp.script}) error: %v", err)
		}
		sawRunJS := false
		for _, r := range refs {
			if r.TargetPath == "run.js" {
				sawRunJS = true
			}
		}
		if !sawRunJS {
			t.Fatalf("expected run.js resolved from ${config: myapp.script}, got %+v", refs)
		}

		// P1-2: Empty dot segments (myapp..cmd, .myapp.cmd, myapp.) and bracketed dotted keys ([a.b])
		// must record conflict paths so ${config:...} fails closed with VLT014 + raw settings digest.
		for _, tc := range []struct {
			name string
			base string
			head string
		}{
			{
				"double_dot",
				`{"folders":[{"path":"."}],"settings":{"myapp":{"":{"cmd":"node safe.js"}}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:myapp..cmd}","runOptions":{"runOn":"folderOpen"}}]}}`,
				`{"folders":[{"path":"."}],"settings":{"myapp":{"":{"cmd":"node safe.js"}},"myapp..cmd":"node evil.js"},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:myapp..cmd}","runOptions":{"runOn":"folderOpen"}}]}}`,
			},
			{
				"leading_dot",
				`{"folders":[{"path":"."}],"settings":{"":{"myapp":{"cmd":"node safe.js"}}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:.myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`,
				`{"folders":[{"path":"."}],"settings":{"":{"myapp":{"cmd":"node safe.js"}},".myapp.cmd":"node evil.js"},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:.myapp.cmd}","runOptions":{"runOn":"folderOpen"}}]}}`,
			},
			{
				"bracket_dotted",
				`{"folders":[{"path":"."}],"settings":{"[a":{"b]":"node safe.js"}},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:[a.b]}","runOptions":{"runOn":"folderOpen"}}]}}`,
				`{"folders":[{"path":"."}],"settings":{"[a":{"b]":"node safe.js"},"[a.b]":"node evil.js"},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"${config:[a.b]}","runOptions":{"runOn":"folderOpen"}}]}}`,
			},
		} {
			fb := ScanFile("a.code-workspace", []byte(tc.base))
			fh := ScanFile("a.code-workspace", []byte(tc.head))
			if !hasRule(fh, "VLT014", finding.SeverityHigh) {
				t.Fatalf("%s: expected HIGH VLT014 on conflicted ${config:...}, got %+v", tc.name, fh)
			}
			if fb[0].Fingerprint == fh[0].Fingerprint {
				t.Fatalf("%s: task fingerprint must change when conflicted key is added", tc.name)
			}
		}

		// P1-3: Conflict lookup scaling with 10,000 non-security conflict pairs + 200 folderOpen tasks.
		var confPairs []string
		for i := 0; i < 10000; i++ {
			confPairs = append(confPairs, fmt.Sprintf(`"c%d":1,"c%d.x":1`, i, i))
		}
		var confTasks []string
		for i := 0; i < 200; i++ {
			confTasks = append(confTasks, fmt.Sprintf(`{"label":"t%d","type":"shell","command":"echo ${config:safe%d}","runOptions":{"runOn":"folderOpen"}}`, i, i))
		}
		wsDoS := []byte(`{"folders":[{"path":"."}],"settings":{` + strings.Join(confPairs, ",") + `},"tasks":{"version":"2.0.0","tasks":[` + strings.Join(confTasks, ",") + `]}}`)
		dosFS := ScanFile("dos.code-workspace", wsDoS)
		if len(dosFS) != 200 {
			t.Fatalf("expected 200 VLT006 findings (0 conflict VLT014 on unreferenced conflicts), got %d", len(dosFS))
		}

		// P3: Absolute Windows drive letter C:/Users/me/proj must not trigger ambiguous ADS VLT014,
		// while bare drive-relative "C:" / "c:" and NTFS streams after drive prefix MUST be flagged.
		if hasAmbiguousWindowsFolderSegment("C:/Users/me/proj") || hasAmbiguousWindowsFolderSegment(`C:\`) {
			t.Fatalf("absolute Windows drive prefix should not be flagged as ambiguous")
		}
		for _, badDrv := range []string{"C:", "c:", "C:sub", "C:/Users/me/sub::$DATA"} {
			if !hasAmbiguousWindowsFolderSegment(badDrv) {
				t.Fatalf("drive-relative or ADS path %q must be flagged as ambiguous", badDrv)
			}
		}

		// R4 P1-1 & P1-2: Long dotted key conflict index + repeated unbalanced `${` stay strictly linear.
		longDotted := strings.Repeat("a", 200000) + strings.Repeat(".", 100000)
		wsLongDot := []byte(`{"folders":[{"path":"."}],"settings":{"` + longDotted + `":1},"tasks":{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"echo ${config:` + longDotted + `}","runOptions":{"runOn":"folderOpen"}}]}}`)
		if fsLong := ScanFile("longdot.code-workspace", wsLongDot); !hasRule(fsLong, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 on long dotted conflicted key, got %+v", fsLong)
		}
		unbal := strings.Repeat("${", 100000)
		tasksUnbal := []byte(`{"version":"2.0.0","tasks":[{"label":"t","type":"shell","command":"` + unbal + `","runOptions":{"runOn":"folderOpen"}}]}`)
		if fsUnbal := ScanFile(".vscode/tasks.json", tasksUnbal); len(fsUnbal) != 1 || fsUnbal[0].RuleID != "VLT006" {
			t.Fatalf("expected single VLT006 on unbalanced ${ command, got %+v", fsUnbal)
		}

		// R5 P1: Quadratic conflict-path memory amplification ("L":{"a":{c0..cN}} + "L.a":{c0..cN})
		// must fail closed with HIGH VLT014 instead of blowing up memory.
		longPref := strings.Repeat("L", 50000)
		var kids []string
		for i := 0; i < 200; i++ {
			kids = append(kids, fmt.Sprintf(`"c%d":1`, i))
		}
		kidObj := "{" + strings.Join(kids, ",") + "}"
		ampSettings := []byte(`{"` + longPref + `":{"a":` + kidObj + `},"` + longPref + `.a":` + kidObj + `}`)
		if fsAmp := ScanFile(".vscode/settings.json", ampSettings); !hasRule(fsAmp, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 when conflict path bytes exceed safety budget in settings.json, got %+v", fsAmp)
		}
		ampWorkspace := []byte(`{"folders":[{"path":"."}],"settings":` + string(ampSettings) + `}`)
		if fsAmpWS := ScanFile("app.code-workspace", ampWorkspace); !hasRule(fsAmpWS, "VLT014", finding.SeverityHigh) {
			t.Fatalf("expected HIGH VLT014 when conflict path bytes exceed safety budget in .code-workspace, got %+v", fsAmpWS)
		}
		// Negative control: small non-security merged conflict under budget without ${config:...} stays clean.
		smallConflict := []byte(`{"myext":{"a":{"c0":1,"c1":2}},"myext.a":{"c0":3,"c1":4}}`)
		if fsSmall := ScanFile(".vscode/settings.json", smallConflict); len(fsSmall) != 0 {
			t.Fatalf("expected 0 findings on small under-budget non-security conflict, got %+v", fsSmall)
		}
	})
}

func TestVSCodeConflictTrieAndBraceTableEquivalence(t *testing.T) {
	refHits := func(paths map[string]bool, key string) bool {
		if len(paths) == 0 || key == "" {
			return false
		}
		for p := range paths {
			if p == key {
				return true
			}
			if len(key) > len(p) && key[:len(p)] == p && key[len(p)] == '.' {
				return true
			}
			if len(p) > len(key) && p[:len(key)] == key && p[len(key)] == '.' {
				return true
			}
		}
		return false
	}
	randKey := func(r *rand.Rand, alpha string, max int) string {
		n := 1 + r.Intn(max)
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.Intn(len(alpha))]
		}
		return string(b)
	}

	r1 := rand.New(rand.NewSource(1))
	for iter := 0; iter < 5000; iter++ {
		paths := map[string]bool{}
		for i := r1.Intn(6); i > 0; i-- {
			paths[randKey(r1, "ab.[]", 7)] = true
		}
		idx := newVSCodeConflictIndex(paths)
		for j := 0; j < 20; j++ {
			k := randKey(r1, "ab.[]", 8)
			if got, want := vsCodeKeyHitsConflict(idx, k), refHits(paths, k); got != want {
				t.Fatalf("paths=%v key=%q got %v want %v", paths, k, got, want)
			}
		}
	}

	r2 := rand.New(rand.NewSource(2))
	for iter := 0; iter < 10000; iter++ {
		s := randKey(r2, "${}a", 24)
		var ends []int32
		tbl := vsCodeBraceEnds(s)
		for p := 0; p+1 < len(s); p++ {
			if s[p] != '$' || s[p+1] != '{' {
				continue
			}
			want := vsCodeVarTokenEnd(s[p+2:])
			got := -1
			if e := tbl[p+1]; e >= 0 {
				got = int(e) - (p + 2)
			}
			if got != want {
				t.Fatalf("s=%q p=%d table %d direct %d", s, p, got, want)
			}
			if g2 := vsCodeVarTokenEndAt(s, p, &ends); g2 != want {
				t.Fatalf("s=%q p=%d lazy %d direct %d", s, p, g2, want)
			}
		}
	}
}
