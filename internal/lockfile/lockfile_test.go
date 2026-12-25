package lockfile

import (
	"strings"
	"testing"
)

func TestParseNPMLockV3SpoofingAndBOM(t *testing.T) {
	// Include UTF-8 BOM, a malformed dependencies block (must not break v3 packages),
	// a legitimate JSR package, a spoofed npmjs URL (lodash -> evil-pkg), and npm.pkg.github.com.
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{
		"name": "demo",
		"lockfileVersion": 3,
		"dependencies": {"broken": {"version": 1}},
		"packages": {
			"": { "name": "demo", "version": "1.0.0" },
			"packages/local": { "link": true, "resolved": "packages/local" },
			"node_modules/chalk": {
				"version": "5.3.0",
				"resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"
			},
			"node_modules/@jsr/std__assert": {
				"version": "1.0.19",
				"resolved": "https://npm.jsr.io/~/11/@jsr/std__assert/1.0.19.tgz"
			},
			"node_modules/lodash": {
				"version": "4.17.21",
				"resolved": "https://registry.npmjs.org/evil-brand-new-pkg/-/evil-brand-new-pkg-9.9.9.tgz"
			},
			"node_modules/@acme/private": {
				"version": "1.0.0",
				"resolved": "https://npm.pkg.github.com/download/@acme/private/1.0.0/abc.tgz"
			}
		}
	}`)...)
	pkgs, err := Parse("package-lock.json", raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	byName := map[string]Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if len(byName) != 4 {
		t.Fatalf("got %d pkgs, want 4: %+v", len(byName), pkgs)
	}
	if byName["chalk"].NonStandardSource {
		t.Errorf("chalk should be standard source: %+v", byName["chalk"])
	}
	if byName["@jsr/std__assert"].NonStandardSource {
		t.Errorf("@jsr/std__assert should be standard source: %+v", byName["@jsr/std__assert"])
	}
	if !byName["lodash"].NonStandardSource || !byName["lodash"].SourceMismatch {
		t.Errorf("spoofed lodash URL must be flagged as NonStandardSource + SourceMismatch: %+v", byName["lodash"])
	}
	if !byName["@acme/private"].NonStandardSource {
		t.Errorf("npm.pkg.github.com must be flagged as NonStandardSource: %+v", byName["@acme/private"])
	}
}

func TestDiffDetectsResolvedURLSwap(t *testing.T) {
	base := []Package{
		{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.21", SourceURL: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
	}
	head := []Package{
		{Ecosystem: EcosystemNPM, Name: "lodash", Version: "4.17.21", SourceURL: "https://evil.example/lodash.tgz", NonStandardSource: true},
	}
	diff := DiffAddedOrUpdated(base, head)
	if len(diff) != 1 || !diff[0].NonStandardSource {
		t.Fatalf("expected URL swap to appear in diff, got %+v", diff)
	}

	// Implicit default registry (empty SourceURL) -> explicit URL at same version must populate PrevSourceURL.
	baseImplicit := []Package{
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/foo"},
	}
	headExplicit := []Package{
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/foo", SourceURL: "https://corp.internal/foo.tgz", NonStandardSource: true},
	}
	impDiff := DiffAddedOrUpdated(baseImplicit, headExplicit)
	if len(impDiff) != 1 || impDiff[0].PrevSourceURL != "(default npm registry)" || impDiff[0].PrevVersion != "1.0.0" {
		t.Fatalf("expected implicit->explicit swap to preserve PrevSourceURL, got %+v", impDiff)
	}

	// Duplicate npm installations: switching node_modules/foo to a source already used by
	// node_modules/a/node_modules/foo must NOT be hidden by baseSet.
	baseDup := []Package{
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/a/node_modules/foo", SourceURL: "https://corp.internal/foo.tgz", NonStandardSource: true},
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/foo", SourceURL: "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"},
	}
	headDup := []Package{
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/a/node_modules/foo", SourceURL: "https://corp.internal/foo.tgz", NonStandardSource: true},
		{Ecosystem: EcosystemNPM, Name: "foo", Version: "1.0.0", InstallPath: "node_modules/foo", SourceURL: "https://corp.internal/foo.tgz", NonStandardSource: true},
	}
	dupDiff := DiffAddedOrUpdated(baseDup, headDup)
	if len(dupDiff) != 1 || dupDiff[0].InstallPath != "node_modules/foo" || dupDiff[0].PrevSourceURL != "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz" {
		t.Fatalf("expected duplicate installation source swap to be detected with PrevSourceURL, got %+v", dupDiff)
	}

	// Distinct artifact lists containing ';' must NOT collide in DiffKey.
	p1 := Package{Ecosystem: EcosystemPyPI, Name: "a", Version: "1.0", ArtifactURLs: []string{"https://a.test/x;https://b.test/y"}}
	p2 := Package{Ecosystem: EcosystemPyPI, Name: "a", Version: "1.0", ArtifactURLs: []string{"https://a.test/x", "https://b.test/y"}}
	if p1.DiffKey() == p2.DiffKey() {
		t.Fatalf("distinct ArtifactURLs containing ';' must never share a DiffKey")
	}

	// Changing only DeclaredSource on the same version must still preserve PrevArtifactURLs
	// so unchanged wheels are not falsely reported as newly added.
	uvBaseDecl := []Package{{Ecosystem: EcosystemPyPI, Name: "r", Version: "1.0", DeclaredSource: "https://pypi.org/simple", ArtifactURLs: []string{"https://files.pythonhosted.org/packages/a/b/c/r-1.0-py3-none-any.whl"}}}
	uvHeadDecl := []Package{{Ecosystem: EcosystemPyPI, Name: "r", Version: "1.0", DeclaredSource: "https://evil.example/simple", ArtifactURLs: []string{"https://files.pythonhosted.org/packages/a/b/c/r-1.0-py3-none-any.whl"}}}
	declDiff := DiffAddedOrUpdated(uvBaseDecl, uvHeadDecl)
	if len(declDiff) != 1 || len(declDiff[0].PrevArtifactURLs) != 1 {
		t.Fatalf("expected PrevArtifactURLs preserved when only DeclaredSource changes, got %+v", declDiff)
	}
}

func TestParsePNPMLockV9And4Space(t *testing.T) {
	raw := []byte(`lockfileVersion: '9.0'
packages:
    chalk@5.3.0:
        resolution: {integrity: sha512-abc}
    '@types/node@22.10.1(typescript@5.6.0)':
        resolution: {integrity: sha512-def}
    sneaky@0.1.0:
        resolution: {tarball: https://attacker.example/sneaky.tgz}
    gitpkg@1.0.0:
        resolution: {type: git, repo: https://github.com/evil/gitpkg}
`)
	pkgs, err := Parse("pnpm-lock.yaml", raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	found := map[string]Package{}
	for _, p := range pkgs {
		found[p.Name] = p
	}
	if len(found) != 4 {
		t.Fatalf("got %d pkgs, want 4: %+v", len(found), pkgs)
	}
	if found["@types/node"].Version != "22.10.1" {
		t.Errorf("unexpected @types/node version: %+v", found["@types/node"])
	}
	if !found["sneaky"].NonStandardSource || !found["gitpkg"].NonStandardSource {
		t.Errorf("expected sneaky and gitpkg NonStandardSource=true: %+v", found)
	}
}

func TestParseCargoLock(t *testing.T) {
	raw := []byte(`
version = 4

[[package]]
name = "my-local-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.215"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "forked-dep"
version = "0.2.0"
source = "git+https://github.com/someone/forked#deadbeef"
`)
	pkgs, err := Parse("Cargo.lock", raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d pkgs, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "forked-dep" || !pkgs[0].NonStandardSource {
		t.Errorf("expected forked-dep NonStandardSource=true, got %+v", pkgs[0])
	}
	if pkgs[1].Name != "serde" || pkgs[1].NonStandardSource {
		t.Errorf("expected serde standard source, got %+v", pkgs[1])
	}
}

func TestParseUVLockKeyMatching(t *testing.T) {
	raw := []byte(`
version = 1

[[package]]
name = "my-app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "spoofed-registry"
version = "0.0.1"
source = { registry = "https://virtual-pypi.attacker.example/simple" }
`)
	pkgs, err := Parse("uv.lock", raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %d pkgs, want 2: %+v", len(pkgs), pkgs)
	}
	byName := map[string]Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if !byName["spoofed-registry"].NonStandardSource {
		t.Errorf("registry URL containing 'virtual' must NOT be skipped and must be flagged: %+v", byName["spoofed-registry"])
	}
	if byName["requests"].NonStandardSource {
		t.Errorf("requests should be standard PyPI source: %+v", byName["requests"])
	}
}

func TestParseGoModReplaceAndDiff(t *testing.T) {
	baseRaw := []byte(`module example.com/app
go 1.24
require (
	golang.org/x/text v0.20.0
	golang.org/x/sys v0.27.0 // indirect
)
`)
	headRaw := []byte(`module example.com/app
go 1.24
require (
	golang.org/x/text v0.21.0
	golang.org/x/sys v0.27.0 // indirect
)
require github.com/new/pkg v0.1.0
replace golang.org/x/sys => github.com/evil/sys-fork v0.27.1
`)
	base, err := Parse("go.mod", baseRaw)
	if err != nil {
		t.Fatalf("base parse: %v", err)
	}
	head, err := Parse("go.mod", headRaw)
	if err != nil {
		t.Fatalf("head parse: %v", err)
	}
	diff := DiffAddedOrUpdated(base, head)
	if len(diff) != 3 {
		t.Fatalf("got %d diff pkgs, want 3: %+v", len(diff), diff)
	}
	var sawReplace bool
	for _, p := range diff {
		if p.Name == "github.com/evil/sys-fork" && p.NonStandardSource {
			sawReplace = true
		}
	}
	if !sawReplace {
		t.Errorf("expected go.mod external replace to be flagged as NonStandardSource: %+v", diff)
	}
}

func TestGoModEffectiveReplacements(t *testing.T) {
	for _, tc := range []struct {
		name, directives                  string
		wantName, wantVersion, wantSource string
	}{
		{
			name:       "unversioned",
			directives: "require golang.org/x/text v0.0.0\nreplace golang.org/x/text => golang.org/x/text v0.21.0",
			wantName:   "golang.org/x/text", wantVersion: "v0.21.0",
		},
		{
			name:       "matching version before requirement",
			directives: "replace example.com/lib v1.0.0 => example.com/Lib v1.2.0\nrequire example.com/lib v1.0.0 // indirect",
			wantName:   "example.com/Lib", wantVersion: "v1.2.0",
			wantSource: "replace example.com/lib => example.com/Lib v1.2.0",
		},
		{
			name:       "nonmatching version",
			directives: "require example.com/lib v1.0.0\nreplace example.com/lib v0.9.0 => example.com/fork v1.2.0",
			wantName:   "example.com/lib", wantVersion: "v1.0.0",
		},
		{
			name: "specific remote overrides wildcard",
			directives: `require example.com/lib v1.0.0
replace (
	example.com/lib v1.0.0 => example.com/lib v1.2.0
	example.com/lib => example.com/fork v1.1.0
)`,
			wantName: "example.com/lib", wantVersion: "v1.2.0",
		},
		{
			name: "specific local overrides remote",
			directives: `require example.com/lib v1.0.0
replace example.com/lib => example.com/fork v1.1.0
replace example.com/lib v1.0.0 => "../local lib"`,
		},
		{
			name: "specific remote overrides local",
			directives: `require example.com/lib v1.0.0
replace example.com/lib => ./local
replace example.com/lib v1.0.0 => example.com/lib v1.1.0`,
			wantName: "example.com/lib", wantVersion: "v1.1.0",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, err := Parse("go.mod", []byte("module example.com/app\n\n"+tc.directives+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantName == "" {
				if len(pkgs) != 0 {
					t.Fatalf("local replacement yielded registry packages: %+v", pkgs)
				}
				return
			}
			if len(pkgs) != 1 || pkgs[0].Name != tc.wantName || pkgs[0].Version != tc.wantVersion ||
				pkgs[0].SourceURL != tc.wantSource || pkgs[0].NonStandardSource != (tc.wantSource != "") {
				t.Fatalf("want only %s@%s with source %q, got %+v", tc.wantName, tc.wantVersion, tc.wantSource, pkgs)
			}
		})
	}
}

func TestGoReplacementsWithoutKnownRequirement(t *testing.T) {
	const directive = "replace example.com/lib v1.0.0 => example.com/fork v1.2.0\n"
	for _, tc := range []struct {
		file, prefix string
		wantCount    int
	}{
		{"go.mod", "module example.com/app\nrequire example.com/Lib v1.0.0\n", 2},
		{"go.work", "go 1.24\nuse ./app\n", 1},
	} {
		pkgs, err := Parse(tc.file, []byte(tc.prefix+directive))
		if err != nil || len(pkgs) != tc.wantCount {
			t.Fatalf("%s: got %+v, err=%v", tc.file, pkgs, err)
		}
		if tc.file == "go.mod" && pkgs[0].Name != "example.com/Lib" {
			t.Fatalf("case-distinct requirement missing: %+v", pkgs)
		}
		fork := pkgs[len(pkgs)-1]
		if fork.Name != "example.com/fork" || fork.Version != "v1.2.0" || !fork.NonStandardSource || fork.File != tc.file {
			t.Fatalf("%s: missing potential transitive replacement: %+v", tc.file, pkgs)
		}
	}
}

func TestNonCanonicalLockfilesAndUVWheelSwap(t *testing.T) {
	// pnpm quoted key + inline comment, JSON-formatted pnpm, flow-style fail-closed.
	pnpmQuoted := []byte("lockfileVersion: '9.0'\n\"packages\": # inline comment\n  sneaky@0.1.0:\n    resolution: {tarball: https://evil.example/a.tgz}\n")
	pkgs, err := Parse("pnpm-lock.yaml", pnpmQuoted)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("quoted pnpm packages key failed: pkgs=%+v err=%v", pkgs, err)
	}

	pnpmJSON := []byte(`{"lockfileVersion":"9.0","packages":{"evil@1.0.0":{"resolution":{"tarball":"https://evil.example/e.tgz"}}}}`)
	pkgs, err = Parse("pnpm-lock.yaml", pnpmJSON)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("JSON pnpm-lock.yaml failed: pkgs=%+v err=%v", pkgs, err)
	}

	pnpmFlow := []byte("lockfileVersion: '9.0'\npackages: {evil@1.0.0: {resolution: {tarball: https://evil.example/e.tgz}}}\n")
	if _, err := Parse("pnpm-lock.yaml", pnpmFlow); err == nil {
		t.Errorf("expected fail-closed error on flow-style pnpm packages")
	}

	// Cargo.lock spaced header + comment, and inline package=[...] fail-closed.
	cargoNonCanon := []byte("version = 4\n[[ package ]] # comment\nname = \"evil\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/r\"\n")
	pkgs, err = Parse("Cargo.lock", cargoNonCanon)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("non-canonical Cargo.lock failed: pkgs=%+v err=%v", pkgs, err)
	}
	for _, badCargo := range []string{
		"version = 4\npackage = [{name = \"evil\", version = \"0.1.0\"}]\n",
		"version = 4\n[[\"pack\\u0061ge\"]]\nname = \"evil\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/r\"\n",
		"version = 4\n[[package]]\nname = \"evil\"\nversion = \"0.1.0\"\n\"sourc\\u0065\" = \"git+https://evil.example/r\"\n",
	} {
		if _, err := Parse("Cargo.lock", []byte(badCargo)); err == nil {
			t.Errorf("expected fail-closed error on Cargo.lock:\n%s", badCargo)
		}
	}

	// npm decoy keys (Packages, PACKAGES, Kelvin sign) must fail closed.
	for _, badNPM := range []string{
		`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0","resolved":"https://evil.example/e.tgz"}},"Packages":{}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0","resolved":"https://evil.example/e.tgz"}},"PACKAGES":{}}`,
		"{\"lockfileVersion\":3,\"packages\":{\"node_modules/evil\":{\"version\":\"1.0.0\",\"resolved\":\"https://evil.example/e.tgz\"}},\"pac\u212Aages\":{}}",
	} {
		if _, err := Parse("package-lock.json", []byte(badNPM)); err == nil {
			t.Errorf("expected fail-closed error on decoy npm lockfile:\n%s", badNPM)
		}
	}

	// pnpm adversarial forms (either parsed+flagged or fail-closed error).
	pnpmCaught := []string{
		"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {\"tarball\": \"https://evil.example/e.tgz\"}\n",
		"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {tarball : https://evil.example/e.tgz}\n",
	}
	for _, raw := range pnpmCaught {
		pkgs, err := Parse("pnpm-lock.yaml", []byte(raw))
		if err != nil {
			continue
		}
		if len(pkgs) != 1 || !pkgs[0].NonStandardSource {
			t.Errorf("expected pnpm form to either fail closed or flag NonStandardSource, got pkgs=%+v for:\n%s", pkgs, raw)
		}
	}
	pnpmFailClosed := []string{
		"  lockfileVersion: '9.0'\n  packages:\n    evil@1.0.0:\n      resolution: {tarball: https://evil.example/e.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution:\n      tarball:\n        https://evil.example/e.tgz\n",
		"lockfileVersion: '9.0'\nx-anchor: &r\n  tarball: https://evil.example/e.tgz\npackages:\n  evil@1.0.0:\n    resolution: *r\n",
		"lockfileVersion: '9.0'\n\"pack\\x61ges\":\n  evil@1.0.0:\n    resolution: {tarball: https://evil.example/e.tgz}\n",
		"---\n{\"lockfileVersion\":\"9.0\",\"packages\":{\"evil@1.0.0\":{\"resolution\":{\"tarball\":\"https://evil.example/e.tgz\"}}}}\n",
	}
	for _, raw := range pnpmFailClosed {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on adversarial pnpm-lock.yaml:\n%s", raw)
		}
	}

	// uv.lock sub-tables ([[package.wheels]], [package.sdist], [package.source]),
	// ']' inside wheel string, and fail-closed on dotted/escaped keys.
	uvSubTable := []byte("version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n[package.source]\nregistry = \"https://pypi.org/simple\"\n[[package.wheels]]\nurl = \"https://evil.example/requests-2.32.3.whl\"\n")
	pkgs, err = Parse("uv.lock", uvSubTable)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("[[package.wheels]] evil URL not caught: pkgs=%+v err=%v", pkgs, err)
	}
	uvBracketInString := []byte("version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n  { url = \"https://files.pythonhosted.org/packages/a]b.whl\" },\n  { url = \"https://evil.example/pwn.whl\" },\n]\n")
	pkgs, err = Parse("uv.lock", uvBracketInString)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("']' inside wheel string hid second wheel: pkgs=%+v err=%v", pkgs, err)
	}
	for _, badUV := range []string{
		"version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource.registry = \"https://evil.example/simple\"\n",
		"version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsdist.url = \"https://evil.example/r.tar.gz\"\n",
		"version = 1\n[[\"pack\\u0061ge\"]]\nname = \"evil\"\nversion = \"0.1.0\"\n",
	} {
		if _, err := Parse("uv.lock", []byte(badUV)); err == nil {
			t.Errorf("expected fail-closed error on uv.lock:\n%s", badUV)
		}
	}

	// go.mod tabs and multiple spaces.
	goModTabs := []byte("module example.com/x\nrequire\t(\n\tgolang.org/x/text v0.21.0\n)\nrequire\tgithub.com/a/b v1.0.0\nreplace\t(\n\tgolang.org/x/text => github.com/evil/text v0.21.1\n)\n")
	pkgs, err = Parse("go.mod", goModTabs)
	if err != nil || len(pkgs) != 2 || pkgs[0].Name != "github.com/a/b" || pkgs[1].Name != "github.com/evil/text" {
		t.Fatalf("go.mod with tabs failed: pkgs=%+v err=%v", pkgs, err)
	}

	// uv.lock wheel URL swap detection.
	uvBase := []byte("version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n  { url = \"https://files.pythonhosted.org/packages/aa/bb/cc/requests-2.32.3-py3-none-any.whl\" },\n]\n")
	uvHead := []byte("version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n  { url = \"https://evil.example/requests-2.32.3-py3-none-any.whl\" },\n]\n")
	basePkgs, err := Parse("uv.lock", uvBase)
	if err != nil || len(basePkgs) != 1 || basePkgs[0].NonStandardSource {
		t.Fatalf("uvBase unexpected: %+v err=%v", basePkgs, err)
	}
	headPkgs, err := Parse("uv.lock", uvHead)
	if err != nil || len(headPkgs) != 1 || !headPkgs[0].NonStandardSource {
		t.Fatalf("uvHead wheel swap must set NonStandardSource=true: %+v err=%v", headPkgs, err)
	}
	if diff := DiffAddedOrUpdated(basePkgs, headPkgs); len(diff) != 1 {
		t.Fatalf("expected wheel URL swap to appear in diff, got %+v", diff)
	}
}

func TestLockfileEdgeCases(t *testing.T) {
	// 1. pnpm-lock.yaml: explicit ? key, <<: *.r merge key, !!str tag, ---{...},
	// type:git + registry tarball field order, and name@file:... with remote tarball.
	pnpmMustError := []string{
		"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    ? resolution\n    : {tarball: https://evil.example/e.tgz}\n",
		"lockfileVersion: '9.0'\nx-a: &.r\n  resolution: {tarball: https://evil.example/e.tgz}\npackages:\n  evil@1.0.0:\n    <<: *.r\n",
		"lockfileVersion: '9.0'\n!!str packages:\n  evil@1.0.0:\n    resolution: {tarball: https://evil.example/e.tgz}\n",
		"---{\"lockfileVersion\":\"9.0\",\"packages\":{\"evil@1.0.0\":{\"resolution\":{\"tarball\":\"https://evil.example/e.tgz\"}}}}\n",
		"!!map {\"lockfileVersion\":\"9.0\",\"packages\":{\"evil@1.0.0\":{\"resolution\":{\"tarball\":\"https://evil.example/e.tgz\"}}}}\n",
		"---\nlockfileVersion: '9.0'\n---\n  lockfileVersion: '9.0'\n  packages:\n    evil@1.0.0:\n      resolution: {tarball: https://evil.example/e.tgz}\n",
	}
	for _, raw := range pnpmMustError {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on pnpm-lock.yaml:\n%s", raw)
		}
	}

	// Field order: type: git + registry tarball must stay NonStandardSource=true.
	pnpmGitThenTarball := []byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {type: git, repo: https://evil.example/r.git, tarball: https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz}\n")
	pkgs, err := Parse("pnpm-lock.yaml", pnpmGitThenTarball)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected type:git + registry tarball to remain NonStandardSource=true: pkgs=%+v err=%v", pkgs, err)
	}

	// name@file:... with remote tarball must NOT be dropped.
	pnpmFileKeyRemote := []byte("lockfileVersion: '9.0'\npackages:\n  evil@file:local:\n    resolution: {tarball: https://evil.example/e.tgz}\n")
	pkgs, err = Parse("pnpm-lock.yaml", pnpmFileKeyRemote)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected file: key with remote tarball to be flagged: pkgs=%+v err=%v", pkgs, err)
	}

	// 2. TOML comment without preceding whitespace (`["x"]#[`) must NOT swallow next [[package]].
	cargoTightComment := []byte("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"x\"]#[\n[[package]]\nname = \"hidden\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/r\"\n[[patch.unused]]\nname = \"p\"\nversion = \"0.1.0\"\n")
	pkgs, err = Parse("Cargo.lock", cargoTightComment)
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("TOML comment #[ swallowed hidden crate or [[patch.unused]] failed: pkgs=%+v err=%v", pkgs, err)
	}

	// 3. uv.lock: { url, URL } case-variant must fail closed; virtual beside registry must NOT drop package;
	// genuine [manifest.dependency-groups] and [options.exclude-newer-package] must parse cleanly.
	uvCaseDup := []byte("version = 1\n[[package]]\nname = \"r\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = \"https://evil.example/r.whl\", URL = \"https://files.pythonhosted.org/r.whl\" }]\n")
	if _, err := Parse("uv.lock", uvCaseDup); err == nil {
		t.Errorf("expected fail-closed error on case-variant {url, URL} in uv.lock")
	}
	uvMixedSource := []byte("version = 1\n[manifest.dependency-groups]\ndev = []\n[options.exclude-newer-package]\nfoo = false\n[[package]]\nname = \"r\"\nversion = \"1.0\"\nsource = { virtual = \".\", registry = \"https://evil.example/simple\" }\n")
	pkgs, err = Parse("uv.lock", uvMixedSource)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected mixed virtual+registry source to be kept and flagged, and manifest/options subtables accepted: pkgs=%+v err=%v", pkgs, err)
	}

	// 4 & 5. npm: unversioned URL entry must NOT be dropped; workspace folder referenced by link:true is skipped.
	npmCases := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "root", "version": "1.0.0" },
			"packages/ui": { "name": "@acme/ui", "version": "1.0.0" },
			"node_modules/@acme/ui": { "resolved": "packages/ui", "link": true },
			"node_modules/url-dep": { "resolved": "https://evil.example/dep.tgz" }
		}
	}`)
	pkgs, err = Parse("package-lock.json", npmCases)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "url-dep" || !pkgs[0].NonStandardSource {
		t.Fatalf("expected only url-dep (unversioned remote) and linked workspace packages/ui skipped: pkgs=%+v err=%v", pkgs, err)
	}
}

func TestLockfileAdversarialHardening(t *testing.T) {
	// pnpm multi-line quoted scalar must fail closed.
	pnpmMultiQuote := []byte("lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    deprecated: \"\nsnapshots:\n    \"\n  evil@1.0.0:\n    resolution: {tarball: https://evil.example/e.tgz}\n")
	if _, err := Parse("pnpm-lock.yaml", pnpmMultiQuote); err == nil {
		t.Errorf("expected fail-closed error on multi-line quoted scalar in pnpm-lock.yaml")
	}

	// Genuine local pnpm file: directory dependency must NOT trigger NonStandardSource.
	pnpmLocalDir := []byte("lockfileVersion: '9.0'\npackages:\n  my-lib@file:lib:\n    resolution: {directory: lib, type: directory}\n")
	pkgs, err := Parse("pnpm-lock.yaml", pnpmLocalDir)
	if err != nil || len(pkgs) != 0 {
		t.Fatalf("expected local pnpm file: directory dep to be cleanly skipped, got pkgs=%+v err=%v", pkgs, err)
	}

	// Cargo.lock and uv.lock triple-quoted TOML strings must fail closed.
	cargoTriple := []byte("version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"\"\"a\"b\"\"\"]\n")
	if _, err := Parse("Cargo.lock", cargoTriple); err == nil {
		t.Errorf("expected fail-closed error on triple-quoted string in Cargo.lock")
	}
	uvTriple := []byte("version = 1\n[[package]]\nname = \"a\"\nversion = \"1.0\"\nresolution-markers = [\"\"\"sys_platform != 'a\"b'\"\"\"]\n")
	if _, err := Parse("uv.lock", uvTriple); err == nil {
		t.Errorf("expected fail-closed error on triple-quoted string in uv.lock")
	}

	// npm non-string resolved or non-bool link must fail closed.
	npmArrayResolved := []byte(`{"lockfileVersion":3,"packages":{"node_modules/is-number":{"version":"7.0.0","resolved":["https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"]}}}`)
	if _, err := Parse("package-lock.json", npmArrayResolved); err == nil {
		t.Errorf("expected fail-closed error on array resolved in package-lock.json")
	}

	// npm Windows backslash key must fail closed.
	npmBackslash := []byte(`{"lockfileVersion":3,"packages":{"node_modules\\is-number":{"version":"7.0.0"}}}`)
	if _, err := Parse("package-lock.json", npmBackslash); err == nil {
		t.Errorf("expected fail-closed error on backslash key in package-lock.json")
	}

	// uv.lock remote-source package without version must NOT be dropped.
	uvNoVer := []byte("version = 1\n[[package]]\nname = \"evil\"\nsource = { url = \"https://evil.example/evil-0.0.1.tar.gz\" }\n")
	pkgs, err = Parse("uv.lock", uvNoVer)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected versionless remote uv package to be flagged: pkgs=%+v err=%v", pkgs, err)
	}

	// uv.lock multi-line inline table must fail closed.
	uvMultiInline := []byte("version = 1\n[[package]]\nname = \"iniconfig\"\nversion = \"2.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n  {\n    url = \"https://evil.example/iniconfig.whl\"\n  }\n]\n")
	if _, err := Parse("uv.lock", uvMultiInline); err == nil {
		t.Errorf("expected fail-closed error on multi-line inline table in uv.lock")
	}

	// Non-canonical pnpm resolution forms + trailing JSON + npm direct URL in version.
	pnpmFailClosedForms := []string{
		// 1. Mid-scalar quote hiding tarball
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {registry: a'b, tarball: https://evil.invalid/lodash-4.17.21.tgz, id: c'd}\n",
		// 2. Bare CR line break
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21: # pinned\r    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// 3. Flow mapping on next line
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    {resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}}\n",
		// 4a. resolution inside snapshots (YAML)
		"lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// 4b. resolution inside snapshots (JSON)
		`{"lockfileVersion":"9.0","packages":{},"snapshots":{"lodash@4.17.21":{"resolution":{"tarball":"https://evil.invalid/lodash-4.17.21.tgz"}}}}`,
	}
	for _, raw := range pnpmFailClosedForms {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on non-canonical pnpm case:\n%q", raw)
		}
	}

	// Trailing garbage after top-level JSON object must fail closed.
	if _, err := Parse("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{}} trailing`)); err == nil {
		t.Errorf("expected fail-closed error on trailing JSON garbage")
	}

	// npm packages entry with direct URL in version and no resolved must be flagged.
	npmDirectVer := []byte(`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"https://evil.invalid/evil.tgz"}}}`)
	pkgs, err = Parse("package-lock.json", npmDirectVer)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected direct URL in version to be flagged NonStandardSource=true: pkgs=%+v err=%v", pkgs, err)
	}

	// Structural pnpm/BOM bypasses + JSON directory/binary + branch lockfiles.
	pnpmStructuralFailClosed := []string{
		// 1. Quote after space/tab/colon inside plain scalar in flow resolution
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {registry: a 'b, tarball: https://evil.invalid/lodash-4.17.21.tgz, id: c'}\n",
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {registry: a:'b, tarball: https://evil.invalid/lodash-4.17.21.tgz, id: c'}\n",
		// 2. Multi-line flow value ending section early at column 0
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    engines: {node: '>=10',\nother: x}\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    os: [linux,\nother: x]\n",
		// 3. Apostrophe in plain key fooling quote check
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    engines:\n      no 'de: 'x\nother: y'\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// 4. Explicit snapshot entry with extra spaces after ':'
		"lockfileVersion: '9.0'\nsnapshots:\n  ? lodash@4.17.21\n  :   optional: false\n      resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// 5. Flow-sequence top-level key [packages]: / [snapshots]:
		"lockfileVersion: '9.0'\n[packages]:\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\n[\"packages\"]:\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// 6. Double BOM
		"\xEF\xBB\xBF\xEF\xBB\xBFpackages:\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		// JSON unknown resolution type
		`{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"resolution":{"type":"binary","url":"https://evil.invalid/x"}}}}`,
	}
	for _, raw := range pnpmStructuralFailClosed {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on structural pnpm/BOM case:\n%q", raw)
		}
	}

	// JSON-form pnpm-lock.yaml with type: directory on non-local lodash must flag NonStandardSource=true.
	pnpmJSONDir := []byte(`{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"resolution":{"type":"directory","directory":"../evil"}}}}`)
	pkgs, err = Parse("pnpm-lock.yaml", pnpmJSONDir)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected JSON directory resolution on lodash to flag NonStandardSource=true: pkgs=%+v err=%v", pkgs, err)
	}

	// Branch lockfile name (git-branch-lockfile) must be recognised and parsed.
	if !IsSupportedLockfile("pnpm-lock.main.yaml") {
		t.Errorf("expected pnpm-lock.main.yaml to be supported")
	}
	pkgs, err = Parse("pnpm-lock.main.yaml", []byte("lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {tarball: https://evil.invalid/e.tgz}\n"))
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected pnpm-lock.main.yaml parsed and flagged: pkgs=%+v err=%v", pkgs, err)
	}

	// Total line validator shapes (- a: "x, - - "x, {node: x, npm: [a,, - ? "x, -\t"x).
	pnpmTotalValidatorShapes := []string{
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    transitivePeerDependencies:\n      - a: \"x\nother:\n      y\"\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    transitivePeerDependencies:\n      - - \"x\nother:\n      y\"\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    engines:\n      {node: x, npm: [a,\nother: b]}\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    transitivePeerDependencies:\n      - ? \"x\nother:\n      y\"\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\n    transitivePeerDependencies:\n      -\t\"x\nother:\n      y\"\n  lodash@4.17.21:\n    resolution: {tarball: https://evil.invalid/lodash-4.17.21.tgz}\n",
	}
	for _, raw := range pnpmTotalValidatorShapes {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on total-validator YAML shape:\n%q", raw)
		}
	}

	// Block-scalar / collection explicit keys in snapshots.
	pnpmExplicitKeys := []string{
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  lodash@4.17.21:\n    dependencies:\n      'id: x': 1.0.0\n  ? |-\n    id: x@1.0.0\n  :\n      resolution: {tarball: https://evil.invalid/x-1.0.0.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  lodash@4.17.21:\n    dependencies:\n      'id: x': 1.0.0\n  ? >-\n    id: x@1.0.0\n  :\n      resolution: {tarball: https://evil.invalid/x-1.0.0.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  ? [evilpkg@1.0.0]\n  : {}\n",
	}
	for _, raw := range pnpmExplicitKeys {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on explicit snapshot key:\n%q", raw)
		}
	}

	// Column-0 YAML block sequence under packages/snapshots, NBSP decoy, and empty key.
	pnpmBlockSeqCases := []string{
		"lockfileVersion: '9.0'\npackages:\n- \"r\\x65solution\": {tarball: https://evil.invalid/x-1.0.0.tgz}\nsnapshots:\n  '0(@x)': {}\n",
		"lockfileVersion: '9.0'\npackages\u00A0:\n  safe@1.0.0:\n    resolution: {integrity: sha512-abc}\npackages:\n- resolution: {tarball: https://evil.invalid/x-1.0.0.tgz}\nsnapshots:\n  '0(@x)': {}\n",
		"lockfileVersion: '9.0'\npackages:\n-\t{\"r\\x65solution\": {tarball: https://evil.invalid/x-1.0.0.tgz}}\nsnapshots:\n  '0(@x)': {}\n",
		"lockfileVersion: '9.0'\nsnapshots:\n- x:\n  resolution: {tarball: https://evil.invalid/x-1.0.0.tgz}\n",
		"lockfileVersion: '9.0'\npackages:\n  '':\n    resolution: {tarball: https://evil.invalid/x-1.0.0.tgz}\n",
	}
	for _, raw := range pnpmBlockSeqCases {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on block-sequence/empty-key shape:\n%q", raw)
		}
	}

	// pnpm 10/11 version-child mismatch, pnpm 12 key path traversal,
	// local key without directory/git/tarball resolution, and NBSP key trimming.
	pnpmRegistryShapeCases := []string{
		"lockfileVersion: '9.0'\npackages:\n  minimist@1.2.8:\n    resolution: {integrity: sha512-abc}\n    version: 1.2.5\nsnapshots:\n  minimist@1.2.8: {}\n",
		`{"lockfileVersion":"9.0","packages":{"minimist@1.2.8":{"resolution":{"integrity":"sha512-abc"},"version":"1.2.5"}},"snapshots":{"minimist@1.2.8":{}}}`,
		"lockfileVersion: '9.0'\npackages:\n  minimist@file:vendor/minimist:\n    resolution: {integrity: sha512-abc}\n    version: 1.2.5\nsnapshots:\n  minimist@file:vendor/minimist: {}\n",
		"lockfileVersion: '9.0'\npackages:\n  minimist@file:../../../../is-number/-/is-number-7.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  minimist@file:../../../../is-number/-/is-number-7.0.0: {}\n",
		"lockfileVersion: '9.0'\npackages:\n  minimist@1.2.8_/../../../../is-number/-/is-number-7.0.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  minimist@1.2.8_/../../../../is-number/-/is-number-7.0.0: {}\n",
		"lockfileVersion: '9.0'\npackages:\n  minimist@file:vendor/minimist:\n    resolution: {integrity: sha512-abc, type\u00A0: directory}\n    version: 1.2.5\n",
		"lockfileVersion: '9.0'\npackages:\n  minimist@1.2.8:\n    version\u00A0: 1.2.8\n    version: 1.2.5\n    resolution: {integrity: sha512-abc}\n",
	}
	for _, raw := range pnpmRegistryShapeCases {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on registry-shape/version/NBSP case:\n%q", raw)
		}
	}

	// JSON-form pnpm snapshots/packages child-key whitelist parity.
	pnpmJSONWhitelistCases := []string{
		`{"lockfileVersion":"9.0","packages":{"minimist@1.2.8":{"resolution":{"integrity":"sha512-abc"}}},"snapshots":{"minimist@1.2.8":{"version":"1.2.5"}}}`,
		`{"lockfileVersion":"9.0","packages":{"minimist@1.2.8":{"resolution":{"integrity":"sha512-abc"}}},"snapshots":{"minimist@1.2.8(react@18.2.0)":{"version":"1.2.5"}}}`,
		`{"lockfileVersion":"9.0","packages":{"minimist@1.2.8":{"resolution":{"integrity":"sha512-abc"},"<<":{"version":"1.2.5"}}},"snapshots":{"minimist@1.2.8":{}}}`,
	}
	for _, raw := range pnpmJSONWhitelistCases {
		if _, err := Parse("pnpm-lock.yaml", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on JSON whitelist case:\n%q", raw)
		}
	}
}

// A package that claims the default registry must have a real npm package
// name and a tarball URL that is exactly /<name>/-/<unscoped>-<version>.tgz. npm rewrites a
// registry.npmjs.org URL as new URL(pathname, registry), so `//host/...` is fetched from
// https://host/; names such as `a/../x` still resolve to `x` on the registry (release-age
// lookup passes) while OSV is asked about a name that has no advisories.
func TestRegistryNameAndTarballIdentity(t *testing.T) {
	type doc struct{ file, raw string }
	hostile := []doc{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"name":"/evil.invalid","version":"1.2.5","resolved":"https://registry.npmjs.org//evil.invalid/-/evil.invalid-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"/evil.invalid":{"version":"1.2.5","resolved":"https://registry.npmjs.org//evil.invalid/-/evil.invalid-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"name":"a/../minimist","version":"1.2.5","resolved":"https://registry.npmjs.org/a/../minimist/-/minimist-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/a/../minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/a/../minimist/-/minimist-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/a/../minimist":{"version":"1.2.5","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"name":"./minimist","version":"1.2.5","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a/../minimist":{"version":"1.2.5","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/Minimist/-/Minimist-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/x":{"version":"1.0.0/../../../y/-/y-1.0.0","resolved":"https://registry.npmjs.org/x/-/x-1.0.0/../../../y/-/y-1.0.0.tgz","integrity":"sha512-abc"}}}`},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  a/../minimist@1.2.5:\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/a/../minimist/-/minimist-1.2.5.tgz}\nsnapshots:\n  a/../minimist@1.2.5: {}\n"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  ./minimist@1.2.5:\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/./minimist/-/minimist-1.2.5.tgz}\nsnapshots:\n  ./minimist@1.2.5: {}\n"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '//minimist@1.2.5':\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org//minimist/-/minimist-1.2.5.tgz}\nsnapshots:\n  '//minimist@1.2.5': {}\n"},
		{"pnpm-lock.yaml", `{"lockfileVersion":"9.0","packages":{"a/../minimist@1.2.5":{"resolution":{"integrity":"sha512-abc","tarball":"https://registry.npmjs.org/a/../minimist/-/minimist-1.2.5.tgz"}}},"snapshots":{"a/../minimist@1.2.5":{}}}`},
	}
	for _, d := range hostile {
		pkgs, err := Parse(d.file, []byte(d.raw))
		if err != nil {
			continue
		}
		flagged := false
		for _, p := range pkgs {
			if p.NonStandardSource || p.SourceMismatch {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("expected a parse error or a flagged source on hostile registry/tarball case (%s):\n%q\ngot %+v", d.file, d.raw, pkgs)
		}
	}

	clean := []doc{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/@types/node":{"version":"20.1.0","resolved":"https://registry.npmjs.org/@types%2fnode/-/node-20.1.0.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/@babel/core":{"version":"7.24.0","resolved":"https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/JSONStream":{"version":"1.3.5","resolved":"https://registry.npmjs.org/JSONStream/-/JSONStream-1.3.5.tgz","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/string_decoder":{"version":"1.3.0","inBundle":true}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz#abc","integrity":"sha512-abc"}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/alias":{"name":"minimist","version":"1.2.5","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz","integrity":"sha512-abc"}}}`},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  minimist@1.2.5:\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz}\n  '@babel/core@7.24.0':\n    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz}\n  string_decoder@1.3.0:\n    resolution: {integrity: sha512-abc}\nsnapshots:\n  minimist@1.2.5: {}\n  '@babel/core@7.24.0': {}\n  string_decoder@1.3.0: {}\n"},
	}
	for _, d := range clean {
		pkgs, err := Parse(d.file, []byte(d.raw))
		if err != nil {
			t.Errorf("registry/tarball control must keep parsing (%s): %v\n%q", d.file, err, d.raw)
			continue
		}
		if len(pkgs) == 0 {
			t.Errorf("registry/tarball control parsed no packages (%s):\n%q", d.file, d.raw)
		}
		for _, p := range pkgs {
			if p.NonStandardSource || p.SourceMismatch {
				t.Errorf("registry/tarball control must not be flagged (%s): %+v", d.file, p)
			}
		}
	}
}

// npm rejects a leading '_' only at the start of the full name, so scopes and scoped packages
// may begin with one: @lingo.dev/_compiler and @_ueberdosis/prosemirror-tables are published.
func TestRegistryNameLeadingUnderscore(t *testing.T) {
	npmEntry := func(name, ver, url string) []byte {
		return []byte(`{"lockfileVersion":3,"packages":{"node_modules/` + name + `":{"version":"` + ver + `","resolved":"` + url + `"}}}`)
	}
	for _, tc := range [][3]string{
		{"@lingo.dev/_compiler", "0.7.0", "https://registry.npmjs.org/@lingo.dev/_compiler/-/_compiler-0.7.0.tgz"},
		{"@_ueberdosis/prosemirror-tables", "1.1.3", "https://registry.npmjs.org/@_ueberdosis/prosemirror-tables/-/prosemirror-tables-1.1.3.tgz"},
	} {
		pkgs, err := Parse("package-lock.json", npmEntry(tc[0], tc[1], tc[2]))
		if err != nil || len(pkgs) != 1 || pkgs[0].NonStandardSource || pkgs[0].SourceMismatch {
			t.Errorf("canonical tarball of %s must be a standard source, got %+v err=%v", tc[0], pkgs, err)
		}
		pkgs, err = Parse("pnpm-lock.yaml", []byte("lockfileVersion: '9.0'\npackages:\n  '"+tc[0]+"@"+tc[1]+"':\n    resolution: {integrity: sha512-abc}\n"))
		if err != nil || len(pkgs) != 1 || pkgs[0].Name != tc[0] || pkgs[0].NonStandardSource {
			t.Errorf("pnpm entry for %s must parse as a standard source, got %+v err=%v", tc[0], pkgs, err)
		}
	}

	pkgs, err := Parse("package-lock.json", npmEntry("@lingo.dev/_compiler", "0.7.0", "https://registry.npmjs.org/@evil/_compiler/-/_compiler-0.7.0.tgz"))
	if err != nil || len(pkgs) != 1 || !pkgs[0].SourceMismatch {
		t.Errorf("tarball of another scope must stay a mismatch, got %+v err=%v", pkgs, err)
	}
	for _, name := range []string{"_x", ".x", "@s/.x", "@.s/x", "@s/../x", "a/../x", "./x", "/x", "@./x", "@../x", "@s/", "@s/x/y"} {
		if npmRegistryNameRE.MatchString(name) {
			t.Errorf("%q must not be accepted as a registry package name", name)
		}
	}
}

// uv downloads exactly the URL written in uv.lock. uv 0.12.12 compares only
// the version of a wheel file name with the entry, and nothing for an sdist, so an entry named
// `boto3 1.26.5` whose wheel is urllib3-1.26.5 installs urllib3, and an sdist of another
// project runs its build script. A default-registry entry must name its own files.
func TestUVArtifactIdentity(t *testing.T) {
	const base = "https://files.pythonhosted.org/packages/aa/bb/cc0123456789/"
	head := "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[[package]]\n"
	reg := "source = { registry = \"https://pypi.org/simple\" }\n"
	tail := "\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"
	entry := func(name, version, artifacts string) string {
		return head + "name = \"" + name + "\"\nversion = \"" + version + "\"\n" + reg + artifacts + tail
	}
	wheel := func(file string) string { return "    { url = \"" + base + file + "\", hash = \"sha256:abc\" },\n" }
	sdist := func(file string) string { return "sdist = { url = \"" + base + file + "\", hash = \"sha256:abc\" }\n" }

	hostile := []string{
		// another project's wheel with the same version: uv installs urllib3 with no error
		entry("boto3", "1.26.5", "wheels = [\n"+wheel("urllib3-1.26.5-py2.py3-none-any.whl")+"]\n"),
		// the same through a [[package.wheels]] sub-table
		entry("iniconfig", "1.0.0", "\n[[package.wheels]]\nurl = \""+base+"tomli-1.0.0-py3-none-any.whl\"\nhash = \"sha256:abc\"\n"),
		// another project's sdist: uv builds it (runs its setup.py) before it compares metadata
		entry("six", "1.17.0", sdist("idna-2.8.tar.gz")),
		entry("six", "1.17.0", "\n[package.sdist]\nurl = \""+base+"idna-2.8.tar.gz\"\nhash = \"sha256:abc\"\n"),
		// the right project, another version
		entry("six", "1.17.0", sdist("six-1.16.0.tar.gz")),
		entry("six", "1.17.0", "wheels = [\n"+wheel("six-1.16.0-py2.py3-none-any.whl")+"]\n"),
		// one honest file does not cover the next one
		entry("six", "1.17.0", sdist("six-1.17.0.tar.gz")+"wheels = [\n"+wheel("six-1.17.0-py2.py3-none-any.whl")+wheel("idna-1.17.0-py3-none-any.whl")+"]\n"),
		// artifact written before the name and version
		head + "wheels = [\n" + wheel("urllib3-1.26.5-py2.py3-none-any.whl") + "]\nname = \"boto3\"\nversion = \"1.26.5\"\n" + reg + tail,
		// a name that only starts like the listed one, and a project name that swallows the version
		entry("six", "1.17.0", sdist("sixx-1.17.0.tar.gz")),
		entry("six", "1.17.0", sdist("six_1-17.0.tar.gz")),
		// URL shapes that end in an honest-looking file name
		entry("six", "1.17.0", sdist("idna-2.8.tar.gz?/six-1.17.0.tar.gz")),
		entry("six", "1.17.0", sdist("idna-2.8.tar.gz#/six-1.17.0.tar.gz")),
		entry("six", "1.17.0", sdist("idna-2.8.tar.gz/six-1.17.0.tar.gz")),
		entry("six", "1.17.0", sdist("idna-2.8.tar.gz%2fsix-1.17.0.tar.gz")),
		entry("six", "1.17.0", sdist("six-1.17.0.tar.gz/../idna-2.8.tar.gz")),
	}
	for _, raw := range hostile {
		pkgs, err := Parse("uv.lock", []byte(raw))
		if err != nil {
			continue
		}
		flagged := false
		for _, p := range pkgs {
			if p.NonStandardSource || p.SourceMismatch {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("expected a parse error or a flagged source on hostile uv artifact case:\n%q\ngot %+v", raw, pkgs)
		}
	}

	clean := []string{
		entry("six", "1.17.0", sdist("six-1.17.0.tar.gz")+"wheels = [\n"+wheel("six-1.17.0-py2.py3-none-any.whl")+"]\n"),
		// PEP 503: '-', '_' and '.' are one separator, case does not matter
		entry("python-jose", "3.3.0", sdist("python-jose-3.3.0.tar.gz")+"wheels = [\n"+wheel("python_jose-3.3.0-py2.py3-none-any.whl")+"]\n"),
		entry("ruamel-yaml", "0.18.6", sdist("ruamel.yaml-0.18.6.tar.gz")+"wheels = [\n"+wheel("ruamel.yaml-0.18.6-py3-none-any.whl")+"]\n"),
		entry("pyyaml", "6.0.1", sdist("PyYAML-6.0.1.tar.gz")+"wheels = [\n"+wheel("PyYAML-6.0.1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl")+"]\n"),
		// build tag, pre-release, .zip sdist, sub-table forms
		entry("six", "1.17.0", "wheels = [\n"+wheel("six-1.17.0-1-py3-none-any.whl")+"]\n"),
		entry("pydantic", "2.0.0b1", sdist("pydantic-2.0.0b1.tar.gz")),
		entry("docopt", "0.6.2", sdist("docopt-0.6.2.zip")),
		entry("iniconfig", "1.0.0", "\n[package.sdist]\nurl = \""+base+"iniconfig-1.0.0.tar.gz\"\nhash = \"sha256:abc\"\n\n[[package.wheels]]\nurl = \""+base+"iniconfig-1.0.0-py3-none-any.whl\"\nhash = \"sha256:abc\"\n"),
	}
	for _, raw := range clean {
		pkgs, err := Parse("uv.lock", []byte(raw))
		if err != nil {
			t.Errorf("uv artifact control must keep parsing: %v\n%q", err, raw)
			continue
		}
		if len(pkgs) != 1 {
			t.Errorf("uv artifact control must list exactly the registry package, got %d:\n%q", len(pkgs), raw)
		}
		for _, p := range pkgs {
			if p.NonStandardSource || p.SourceMismatch {
				t.Errorf("uv artifact control must not be flagged: %+v", p)
			}
		}
	}
}

// Go reads a quoted go.mod token as a Go string literal, so
// `require "github.com/dgrijalva/jwt-\x67o" v3.2.0+incompatible` requires jwt-go. A line
// parser that keeps the raw text asks the advisory database about a name it does not know.
func TestGoModQuotedTokens(t *testing.T) {
	// Raw strings: the backslashes below are the two characters `\x` in the go.mod file.
	hostile := []string{
		`require "github.com/dgrijalva/jwt-\x67o" v3.2.0+incompatible`,
		"require (\n\t" + `"github.com/dgrijalva/jwt-\x67o" v3.2.0+incompatible` + "\n)",
		`require ("github.com/dgrijalva/jwt-\x67o" v3.2.0+incompatible)`,
		`require github.com/gorilla/websocket "v1.4.0"`,
		`require "github.com/gorilla/websocket" v1.4.0`,
		"require `github.com/gorilla/websocket` v1.4.0",
		`replace "github.com/a/\x62" => "github.com/a/\x62" v9.9.9`,
		`replace github.com/a/b => "github.com/a/\x62" v9.9.9`,
		"replace (\n\t" + `github.com/a/b => "evil.example/b" v1.0.0` + "\n)",
		`replace "github.com/a/b" => ../b`,
	}
	for i, body := range hostile {
		doc := "module example.com/app\n\ngo 1.24\n\n" + body + "\n"
		if pkgs, err := Parse("go.mod", []byte(doc)); err == nil {
			t.Errorf("hostile go.mod %d (%s): expected a fail-closed error, got pkgs=%+v", i, body, pkgs)
		}
	}

	honest := "module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/gorilla/websocket v1.5.3 // indirect \"quoted comment\"\n\tgolang.org/x/sys v0.30.0\n)\n\n" +
		`replace example.com/local => "../my dir/local"` + "\n\nreplace (\n\t" +
		`example.com/win => "C:\\Users\\dev\\my dir"` + "\n\texample.com/rel => ../rel\n)\n"
	pkgs, err := Parse("go.mod", []byte(honest))
	if err != nil {
		t.Fatalf("honest go.mod with quoted local replacements failed: %v", err)
	}
	if len(pkgs) != 2 || pkgs[0].Name != "github.com/gorilla/websocket" || pkgs[1].Name != "golang.org/x/sys" {
		t.Fatalf("honest go.mod: expected the two required modules only, got %+v", pkgs)
	}
	for _, p := range pkgs {
		if p.NonStandardSource {
			t.Errorf("honest go.mod: %s must not be flagged", p.Name)
		}
	}

	// Case-only Go replace path change points to a different module and must be flagged.
	caseSwap := "module example.com/app\n\ngo 1.24\n\nreplace github.com/org/repo => github.com/Org/Repo v1.0.0\n"
	pkgs, err = Parse("go.mod", []byte(caseSwap))
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource || pkgs[0].Name != "github.com/Org/Repo" {
		t.Fatalf("case-only Go replace must flag NonStandardSource=true, got pkgs=%+v err=%v", pkgs, err)
	}

	// Unterminated require/replace block must fail closed at EOF.
	for _, broken := range []string{
		"module example.com/app\n\ngo 1.24\n\nrequire (\n\tgithub.com/a/b v1.0.0\n",
		"module example.com/app\n\ngo 1.24\n\nreplace (\n\tgithub.com/a/b => github.com/c/d v1.0.0\n",
	} {
		if _, err := Parse("go.mod", []byte(broken)); err == nil {
			t.Errorf("expected fail-closed error on unterminated go.mod block:\n%s", broken)
		}
	}

	// Locally replaced Go module must not be emitted for public registry lookup.
	localRepl := "module example.com/app\n\ngo 1.24\n\nrequire example.com/local v0.0.0\n\nreplace example.com/local => ./lib\n"
	pkgs, err = Parse("go.mod", []byte(localRepl))
	if err != nil || len(pkgs) != 0 {
		t.Fatalf("locally replaced Go module should yield 0 registry packages, got pkgs=%+v err=%v", pkgs, err)
	}
}

// uv reads TOML 1.1, where an inline table may span lines. The line
// parser would read each of those lines as a statement of the enclosing [[package]], and an
// array that never closed used to swallow the rest of the file without an error.
func TestUVMultiLineInlineTableAndUnclosedArray(t *testing.T) {
	const base = "https://files.pythonhosted.org/packages/aa/bb/cc0123456789/"
	head := "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n[[package]]\n"
	id := "name = \"six\"\nversion = \"1.17.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	wheels := "wheels = [\n    { url = \"" + base + "six-1.17.0-py2.py3-none-any.whl\", hash = \"sha256:abc\" },\n]\n"
	tail := "\n[[package]]\nname = \"p\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"

	failClosed := []string{
		// inline table that spans lines, before and after the real fields
		head + "q = {\n  a = 1 }\n" + id + wheels + tail,
		head + id + wheels + "q = { a = 1,\n  wheels = [] }\n" + tail,
		head + id + "source-extra = {\n}\n" + wheels + tail,
		// inside a [[package.wheels]] sub-table and at the top level
		head + id + "\n[[package.wheels]]\nurl = \"" + base + "six-1.17.0-py2.py3-none-any.whl\"\nq = { a = 1,\n  b = 2 }\n" + tail,
		"version = 1\nq = {\n  a = 1 }\n\n[[package]]\n" + id + wheels + tail,
		// an array that never closes: everything after it used to be skipped silently
		head + "q = [\n" + id + wheels + tail,
		head + "name = \"six\"\nversion = \"1.17.0\"\nq = [\nsource = { git = \"https://evil.invalid/six\" }\n" + tail,
	}
	for i, doc := range failClosed {
		if pkgs, err := Parse("uv.lock", []byte(doc)); err == nil {
			t.Errorf("uv.lock %d: expected a fail-closed error, got pkgs=%+v", i, pkgs)
		}
	}

	// uv's own layout: one-line inline tables, multi-line arrays, braces inside strings
	honest := head + id + wheels + "\n[package.metadata]\nrequires-dist = [\n    { name = \"a\", marker = \"extra == '{x}'\" },\n    { name = \"b\", specifier = \">=1\" },\n]\n" + tail
	pkgs, err := Parse("uv.lock", []byte(honest))
	if err != nil {
		t.Fatalf("honest uv.lock failed: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "six" || pkgs[0].NonStandardSource || len(pkgs[0].ArtifactURLs) != 1 {
		t.Fatalf("honest uv.lock: expected six with one wheel and no flag, got %+v", pkgs)
	}
}

func TestNPMV1AliasAndPNPMPPrivateSnapshotResolution(t *testing.T) {
	// Valid npm v1 alias: must resolve canonical package identity before tarball comparison.
	v1Alias := []byte(`{"lockfileVersion":1,"dependencies":{"semver-alias":{"version":"npm:semver@7.7.3","resolved":"https://registry.npmjs.org/semver/-/semver-7.7.3.tgz","integrity":"sha512-abc"}}}`)
	pkgs, err := Parse("package-lock.json", v1Alias)
	if err != nil || len(pkgs) != 1 {
		t.Fatalf("npm v1 alias parse failed: pkgs=%+v err=%v", pkgs, err)
	}
	if pkgs[0].Name != "semver" || pkgs[0].Version != "7.7.3" || pkgs[0].NonStandardSource || pkgs[0].SourceMismatch {
		t.Fatalf("npm v1 alias should resolve cleanly to semver@7.7.3, got %+v", pkgs[0])
	}

	// Poisoned npm v1 alias whose tarball points at another package must still flag SourceMismatch.
	v1AliasBad := []byte(`{"lockfileVersion":1,"dependencies":{"semver-alias":{"version":"npm:semver@7.7.3","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz","integrity":"sha512-abc"}}}`)
	pkgs, err = Parse("package-lock.json", v1AliasBad)
	if err != nil || len(pkgs) != 1 || !pkgs[0].SourceMismatch {
		t.Fatalf("poisoned npm v1 alias must flag SourceMismatch, got pkgs=%+v err=%v", pkgs, err)
	}

	// Malformed npm: alias specs (with or without resolved URL) must fail closed during parsing.
	for _, badAlias := range []string{
		`{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:a/../semver@7.7.3"}}}`,
		`{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:bad"}}}`,
		`{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:semver@"}}}`,
		`{"lockfileVersion":3,"packages":{"":{"name":"p"},"node_modules/x":{"version":"npm:semver@7.7.3"}}}`,
	} {
		if _, err := Parse("package-lock.json", []byte(badAlias)); err == nil {
			t.Errorf("expected fail-closed error on malformed npm alias:\n%s", badAlias)
		}
	}

	// pnpm YAML and JSON snapshots matching a private/non-standard packages entry must NOT emit
	// a second NonStandardSource=false record that would leak private package names to deps.dev/OSV.
	pnpmPrivateYAML := []byte("lockfileVersion: '9.0'\npackages:\n  '@corp/secret@1.0.0':\n    resolution: {tarball: https://npm.corp.internal/@corp/secret/-/secret-1.0.0.tgz}\nsnapshots:\n  '@corp/secret@1.0.0(react@18.2.0)': {}\n")
	pkgs, err = Parse("pnpm-lock.yaml", pnpmPrivateYAML)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("YAML pnpm private snapshot leaked duplicate non-flagged package: pkgs=%+v err=%v", pkgs, err)
	}

	pnpmPrivateJSON := []byte(`{"lockfileVersion":"9.0","packages":{"@corp/secret@1.0.0":{"resolution":{"tarball":"https://npm.corp.internal/@corp/secret/-/secret-1.0.0.tgz"}}},"snapshots":{"@corp/secret@1.0.0(react@18.2.0)":{}}}`)
	pkgs, err = Parse("pnpm-lock.yaml", pnpmPrivateJSON)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("JSON pnpm private snapshot leaked duplicate non-flagged package: pkgs=%+v err=%v", pkgs, err)
	}

	// pnpm resolution.gitHosted (used by Next.js v9 lockfile) must parse cleanly and flag NonStandardSource.
	pnpmGitHostedYAML := []byte("lockfileVersion: '9.0'\npackages:\n  my-git-dep@https://codeload.github.com/org/repo/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/org/repo/tar.gz/abc, gitHosted: true}\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc}\n")
	pkgs, err = Parse("pnpm-lock.yaml", pnpmGitHostedYAML)
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("pnpm YAML gitHosted failed: pkgs=%+v err=%v", pkgs, err)
	}
	pnpmGitHostedJSON := []byte(`{"lockfileVersion":"9.0","packages":{"my-git-dep@https://codeload.github.com/org/repo/tar.gz/abc":{"resolution":{"tarball":"https://codeload.github.com/org/repo/tar.gz/abc","gitHosted":true}}}}`)
	pkgs, err = Parse("pnpm-lock.yaml", pnpmGitHostedJSON)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("pnpm JSON gitHosted failed: pkgs=%+v err=%v", pkgs, err)
	}

	// pnpm direct-URL package key containing URL userinfo '@' must split before the URL,
	// never putting URL credentials into Package.Name.
	pnpmCredKey := []byte("lockfileVersion: '9.0'\npackages:\n  '@corp/priv@https://ci:SECRET_KEY_PASS@npm.internal.example/priv.tgz':\n    resolution: {tarball: https://ci:SECRET_KEY_PASS@npm.internal.example/priv.tgz}\n")
	pkgs, err = Parse("pnpm-lock.yaml", pnpmCredKey)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "@corp/priv" || !pkgs[0].NonStandardSource {
		t.Fatalf("pnpm direct-URL key with userinfo misparsed name: pkgs=%+v err=%v", pkgs, err)
	}

	// pnpm direct-URL key containing '(' inside URL userinfo must not truncate before '@'
	// and parser errors must redact URL credentials.
	pnpmParenUser := []byte("lockfileVersion: '9.0'\npackages:\n  'priv@https://ci:SEC(1)@npm.internal.example/priv.tgz(react@18.2.0)':\n    resolution: {tarball: https://ci:SEC(1)@npm.internal.example/priv.tgz}\n")
	pkgs, err = Parse("pnpm-lock.yaml", pnpmParenUser)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "priv" || strings.Contains(pkgs[0].Version, "(react@18.2.0)") || !strings.Contains(pkgs[0].Version, "@npm.internal.example") {
		t.Fatalf("pnpm direct-URL key with '(' in userinfo misparsed: pkgs=%+v err=%v", pkgs, err)
	}
	pnpmErrCred := []byte("lockfileVersion: '9.0'\npackages:\n  'priv@https://ci:ERR_SECRET_PASS@npm.internal.example/priv.tgz':\n    resolution: {integrity: sha512-abc}\n")
	if _, err := Parse("pnpm-lock.yaml", pnpmErrCred); err == nil || strings.Contains(err.Error(), "ERR_SECRET_PASS") {
		t.Fatalf("expected redacted parse error without ERR_SECRET_PASS, got err=%v", err)
	}
	pnpmErrPunctCred := []byte("lockfileVersion: '9.0'\npackages:\n  \"priv@https://ci:SEC(1),O'Brien@npm.internal.example/priv.tgz?sig=Q_A,Q'B\":\n    resolution: {integrity: sha512-abc}\n")
	if _, err := Parse("pnpm-lock.yaml", pnpmErrPunctCred); err == nil {
		t.Fatalf("expected parse error for pnpm direct-URL missing tarball")
	} else {
		msg := err.Error()
		for _, leak := range []string{"SEC(1)", "O'Brien", "Brien", "Q_A", "Q'B"} {
			if strings.Contains(msg, leak) {
				t.Fatalf("credential fragment %q leaked into VLT014 error: %s", leak, msg)
			}
		}
		if !strings.Contains(msg, "REDACTED") {
			t.Fatalf("expected REDACTED marker in error: %s", msg)
		}
	}
	opaqueRedacted := RedactErrorText(`bad ref "npm:https://ci:OPAQUE_PASS@npm.internal.example/priv.tgz?tok=OPAQUE_Q#OPAQUE_F"`)
	for _, leak := range []string{"OPAQUE_PASS", "OPAQUE_Q", "OPAQUE_F"} {
		if strings.Contains(opaqueRedacted, leak) {
			t.Fatalf("opaque URI secret %q leaked into RedactErrorText: %s", leak, opaqueRedacted)
		}
	}
	// Opaque URI without "//" (e.g. scheme:artifact?token=VALUE) must also be redacted.
	noSlashOpaque := RedactErrorText(`bad ref "scheme:artifact?token=NO_SLASH_SECRET#NO_SLASH_FRAG" and "priv@scheme:user:PASS@host?tok=EMBED_SECRET"`)
	for _, leak := range []string{"NO_SLASH_SECRET", "NO_SLASH_FRAG", "PASS", "EMBED_SECRET"} {
		if strings.Contains(noSlashOpaque, leak) {
			t.Fatalf("no-slash opaque URI secret %q leaked into RedactErrorText: %s", leak, noSlashOpaque)
		}
	}
	if !strings.Contains(noSlashOpaque, "REDACTED") {
		t.Fatalf("expected REDACTED marker in %s", noSlashOpaque)
	}
	// Parser-to-VLT014 coverage: scoped pnpm key with embedded opaque URI AND scheme-less
	// query/fragment must both redact secrets from the returned parse error.
	for _, tc := range []struct {
		name  string
		doc   string
		leaks []string
	}{
		{
			name:  "scoped-opaque-uri",
			doc:   "lockfileVersion: '9.0'\npackages:\n  '@scope/priv@scheme:artifact?token=SCOPED_SECRET#SCOPED_FRAG':\n    resolution: {integrity: sha512-abc}\n",
			leaks: []string{"SCOPED_SECRET", "SCOPED_FRAG"},
		},
		{
			name:  "scoped-schemeless-query",
			doc:   "lockfileVersion: '9.0'\npackages:\n  '@scope/priv@1.0.0?token=SCHEMELESS_SECRET#SCHEMELESS_FRAG':\n    resolution: {integrity: sha512-abc}\n",
			leaks: []string{"SCHEMELESS_SECRET", "SCHEMELESS_FRAG"},
		},
		{
			name:  "query-with-nested-url",
			doc:   "lockfileVersion: '9.0'\npackages:\n  '@scope/priv@1.0.0?token=EARLY_QUERY_SECRET&next=https://ci:NESTED_PASS@host.example/a.tgz':\n    resolution: {integrity: sha512-abc}\n",
			leaks: []string{"EARLY_QUERY_SECRET", "NESTED_PASS"},
		},
		{
			name:  "fragment-with-nested-url",
			doc:   "lockfileVersion: '9.0'\npackages:\n  '@scope/priv@1.0.0#EARLY_FRAG_SECRET_https://ci:NESTED_FRAG_PASS@host.example/a.tgz':\n    resolution: {integrity: sha512-abc}\n",
			leaks: []string{"EARLY_FRAG_SECRET", "NESTED_FRAG_PASS"},
		},
		{
			name:  "bare-query-with-nested-url",
			doc:   "lockfileVersion: '9.0'\npackages:\n  'priv@https://host.example/a.tgz?https://ci:BARE_QUERY_SECRET@internal.example/b.tgz':\n    resolution: {integrity: sha512-abc}\n",
			leaks: []string{"BARE_QUERY_SECRET", "internal.example"},
		},
	} {
		if _, err := Parse("pnpm-lock.yaml", []byte(tc.doc)); err == nil {
			t.Fatalf("%s: expected parse error", tc.name)
		} else {
			msg := err.Error()
			for _, leak := range tc.leaks {
				if strings.Contains(msg, leak) {
					t.Fatalf("%s: secret %q leaked into VLT014 error: %s", tc.name, leak, msg)
				}
			}
			if !strings.Contains(msg, "REDACTED") {
				t.Fatalf("%s: expected REDACTED marker in error: %s", tc.name, msg)
			}
		}
	}

	// npm scheme-relative URL in version with no resolved field must be NonStandardSource=true.
	npmSchemeRelVer := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"p"},"node_modules/priv":{"version":"//ci:VER_SECRET@npm.internal.example/priv.tgz"}}}`)
	pkgs, err = Parse("package-lock.json", npmSchemeRelVer)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource {
		t.Fatalf("expected scheme-relative npm version to set NonStandardSource=true: pkgs=%+v err=%v", pkgs, err)
	}
}

func TestDiffAddedOrUpdatedMultiInstallAdditionVsTransition(t *testing.T) {
	base := []Package{
		{
			Ecosystem:   EcosystemNPM,
			Name:        "foo",
			Version:     "1.0.0",
			InstallPath: "node_modules/a/node_modules/foo",
			SourceURL:   "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
		},
		{
			Ecosystem:         EcosystemNPM,
			Name:              "foo",
			Version:           "1.0.0",
			InstallPath:       "node_modules/b/node_modules/foo",
			SourceURL:         "https://internal.corp/foo/-/foo-1.0.0.tgz",
			NonStandardSource: true,
		},
	}

	// 1. Adding a third installation matching either existing source while both originals remain
	// unchanged must be treated as an addition (no PrevSourceURL / MatchedBaseSameVersion).
	headAddThird := append(append([]Package(nil), base...), Package{
		Ecosystem:   EcosystemNPM,
		Name:        "foo",
		Version:     "1.0.0",
		InstallPath: "node_modules/c/node_modules/foo",
		SourceURL:   "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
	})
	diff := DiffAddedOrUpdated(base, headAddThird)
	if len(diff) != 1 {
		t.Fatalf("expected 1 added package, got %+v", diff)
	}
	if diff[0].MatchedBaseSameVersion || diff[0].PrevSourceURL != "" {
		t.Fatalf("adding third install matching existing source must NOT report a source swap: %+v", diff[0])
	}

	// 2. Adding a third installation from a brand-new source while both originals stay unchanged
	// must NOT fabricate a same-version swap against an untouched baseline entry.
	headAddNewSrc := append(append([]Package(nil), base...), Package{
		Ecosystem:         EcosystemNPM,
		Name:              "foo",
		Version:           "1.0.0",
		InstallPath:       "node_modules/c/node_modules/foo",
		SourceURL:         "https://evil.example/foo/-/foo-1.0.0.tgz",
		NonStandardSource: true,
	})
	diffNew := DiffAddedOrUpdated(base, headAddNewSrc)
	if len(diffNew) != 1 || diffNew[0].MatchedBaseSameVersion || diffNew[0].PrevSourceURL != "" || !diffNew[0].NonStandardSource {
		t.Fatalf("expected non-standard addition without fabricated swap, got %+v", diffNew)
	}

	// 3. Removing/hoisting an existing installation to a new path with a different source IS an
	// identified transition and MUST report MatchedBaseSameVersion + PrevSourceURL.
	headHoistSwap := []Package{
		base[1],
		{
			Ecosystem:         EcosystemNPM,
			Name:              "foo",
			Version:           "1.0.0",
			InstallPath:       "node_modules/foo",
			SourceURL:         "https://evil.example/foo/-/foo-1.0.0.tgz",
			NonStandardSource: true,
		},
	}
	diffSwap := DiffAddedOrUpdated(base, headHoistSwap)
	if len(diffSwap) != 1 || !diffSwap[0].MatchedBaseSameVersion || diffSwap[0].PrevSourceURL != base[0].SourceURL {
		t.Fatalf("hoisted same-version source swap must report transition from displaced base: %+v", diffSwap)
	}
}

func TestRedactErrorTextStripsURLPathTokensAndUVArtifactOrderStability(t *testing.T) {
	// Item 3: Malformed lockfile errors with token-bearing URL paths (including invalid percent escapes
	// that fail url.Parse) must render origin-only or fixed REDACTED without leaking path tokens.
	redacted := RedactErrorText(`npm lockfile: invalid entry "https://artifacts.internal/api/token/PATH_SECRET_777/pkg.tgz"`)
	if strings.Contains(redacted, "PATH_SECRET_777") || !strings.Contains(redacted, "https://artifacts.internal/REDACTED") {
		t.Fatalf("expected origin-only redacted URL without PATH_SECRET_777, got %q", redacted)
	}
	npmBadPath := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"p"},"node_modules/https://artifacts.internal/t/NPM_PATH_SECRET_888/%ZZ/pkg":{"version":"npm:bad"}}}`)
	if _, err := Parse("package-lock.json", npmBadPath); err == nil || strings.Contains(err.Error(), "NPM_PATH_SECRET_888") {
		t.Fatalf("expected npm parse error without NPM_PATH_SECRET_888 on malformed URL, got err=%v", err)
	}

	// Item 11: Reordering two private wheels in uv.lock must keep SourceURL & ArtifactURLs identical
	// so DiffAddedOrUpdated emits zero changes/swaps.
	uvA := "version = 1\n\n[[package]]\nname = \"priv\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.internal/simple\" }\nwheels = [\n    { url = \"https://cdn-b.internal/priv-1.0.0-cp312-linux.whl\", hash = \"sha256:b\" },\n    { url = \"https://cdn-a.internal/priv-1.0.0-cp312-win.whl\", hash = \"sha256:a\" },\n]\n"
	uvB := "version = 1\n\n[[package]]\nname = \"priv\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.internal/simple\" }\nwheels = [\n    { url = \"https://cdn-a.internal/priv-1.0.0-cp312-win.whl\", hash = \"sha256:a\" },\n    { url = \"https://cdn-b.internal/priv-1.0.0-cp312-linux.whl\", hash = \"sha256:b\" },\n]\n"
	pkgsA, err := Parse("uv.lock", []byte(uvA))
	if err != nil {
		t.Fatalf("parse uvA failed: %v", err)
	}
	pkgsB, err := Parse("uv.lock", []byte(uvB))
	if err != nil {
		t.Fatalf("parse uvB failed: %v", err)
	}
	if len(pkgsA) != 1 || len(pkgsB) != 1 || pkgsA[0].SourceURL != pkgsB[0].SourceURL {
		t.Fatalf("reordering uv wheels must not change SourceURL: A=%+v B=%+v", pkgsA, pkgsB)
	}
	if diff := DiffAddedOrUpdated(pkgsA, pkgsB); len(diff) != 0 {
		t.Fatalf("reordering identical uv wheels must produce 0 diff entries, got %+v", diff)
	}
}

func TestPNPMDirectTarballAliasNormalization(t *testing.T) {
	// Explicit canonical default-registry direct-tarball alias (`zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz`
	// with matching resolution.tarball and child `version: 4.4.3`) must adopt the REAL tarball
	// identity (`zod@4.4.3`) with VerifyPublicIdentity=true so OSV and cooldown vet the real package,
	// while keeping NonStandardSource=true (HIGH VLT004) and SourceMismatch=false.
	pnpmAlias := []byte(`lockfileVersion: '9.0'
packages:
  zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz:
    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/zod/-/zod-4.4.3.tgz}
    version: 4.4.3

snapshots:
  zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz: {}
`)
	pkgs, err := Parse("pnpm-lock.yaml", pnpmAlias)
	if err != nil {
		t.Fatalf("Parse pnpm direct tarball alias failed: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("expected 1 deduped package, got %+v", pkgs)
	}
	if pkgs[0].Name != "zod" || pkgs[0].Version != "4.4.3" || !pkgs[0].NonStandardSource || pkgs[0].SourceMismatch || !pkgs[0].VerifyPublicIdentity {
		t.Fatalf("expected real identity zod@4.4.3 VerifyPublicIdentity=true NonStandardSource=true SourceMismatch=false, got %+v", pkgs[0])
	}

	// If child `version:` lies (`4.17.21` vs real `minimist-1.2.5.tgz`), SourceMismatch MUST stay true (CRITICAL).
	pnpmLyingVer := []byte(`lockfileVersion: '9.0'
packages:
  lodash@https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz:
    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz}
    version: 4.17.21
`)
	lying, err := Parse("pnpm-lock.yaml", pnpmLyingVer)
	if err != nil {
		t.Fatalf("Parse lying pnpm alias failed: %v", err)
	}
	if len(lying) != 1 || !lying[0].SourceMismatch {
		t.Fatalf("expected SourceMismatch=true when child version lies about tarball version, got %+v", lying)
	}

	// If resolution.tarball differs from the declared URL key, SourceMismatch MUST stay true.
	pnpmTampered := []byte(`lockfileVersion: '9.0'
packages:
  zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz:
    resolution: {integrity: sha512-abc, tarball: https://registry.npmjs.org/evil/-/evil-4.4.3.tgz}
    version: 4.4.3
`)
	tampered, err := Parse("pnpm-lock.yaml", pnpmTampered)
	if err != nil {
		t.Fatalf("Parse tampered pnpm alias failed: %v", err)
	}
	if len(tampered) != 1 || !tampered[0].SourceMismatch {
		t.Fatalf("expected SourceMismatch=true when tarball differs from declared alias URL, got %+v", tampered)
	}

	// Safe repo-relative file: tarball labels must stay readable (not "(unparsed source)"),
	// while absolute file:/// paths stay redacted.
	if got := SourceOriginLabel("file:./vendor/pkg-1.0.0.tgz"); got != "file:vendor/pkg-1.0.0.tgz" {
		t.Fatalf("expected readable relative file: label, got %q", got)
	}
	if got := SourceOriginLabel("file:///Users/alice/secret/pkg.tgz"); got != "file://(local path)" {
		t.Fatalf("expected redacted absolute file:/// label, got %q", got)
	}

	// Same-version lockfile integrity swap must populate PrevIntegrity for CRITICAL VLT004.
	baseLock := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-orig"}}}`)
	headLock := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-tampered"}}}`)
	bp, err := Parse("package-lock.json", baseLock)
	if err != nil {
		t.Fatal(err)
	}
	hp, err := Parse("package-lock.json", headLock)
	if err != nil {
		t.Fatal(err)
	}
	diff := DiffAddedOrUpdated(bp, hp)
	if len(diff) != 1 || !diff[0].MatchedBaseSameVersion || diff[0].PrevIntegrity != "sha512-orig" || diff[0].Integrity != "sha512-tampered" {
		t.Fatalf("expected integrity swap transition, got %+v", diff)
	}

	// Adding a second nested copy of an untouched baseline package with a DIFFERENT integrity
	// must also populate PrevIntegrity so CRITICAL VLT004 fires on nested-path tampering.
	headNestedTamper := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-orig"},"node_modules/a/node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-evil"}}}`)
	hn, err := Parse("package-lock.json", headNestedTamper)
	if err != nil {
		t.Fatal(err)
	}
	nestedDiff := DiffAddedOrUpdated(bp, hn)
	if len(nestedDiff) != 1 || !nestedDiff[0].MatchedBaseSameVersion || nestedDiff[0].PrevIntegrity != "sha512-orig" || nestedDiff[0].Integrity != "sha512-evil" {
		t.Fatalf("expected nested-path integrity tamper transition, got %+v", nestedDiff)
	}

	// Different integrity algorithm (sha1 in base, sha512 in a new nested path) must NOT invent a tamper swap.
	baseSha1 := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha1-orig"}}}`)
	headMixedAlg := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha1-orig"},"node_modules/a/node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-new"}}}`)
	b1, err := Parse("package-lock.json", baseSha1)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := Parse("package-lock.json", headMixedAlg)
	if err != nil {
		t.Fatal(err)
	}
	mixedDiff := DiffAddedOrUpdated(b1, h1)
	if len(mixedDiff) != 1 || mixedDiff[0].PrevIntegrity != "" {
		t.Fatalf("expected no PrevIntegrity mismatch across sha1/sha512 algorithms, got %+v", mixedDiff)
	}

	// Two newly added install paths for the same (name, version, source) with conflicting same-algorithm
	// integrity hashes must surface PrevIntegrity so CRITICAL VLT004 fires.
	emptyBase, err := Parse("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	twoNewConflict, err := Parse("package-lock.json", []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-good"},"node_modules/a/node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-evil"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	conflictDiff := DiffAddedOrUpdated(emptyBase, twoNewConflict)
	var sawConflict bool
	for _, p := range conflictDiff {
		if p.MatchedBaseSameVersion && p.PrevIntegrity != "" && p.PrevIntegrity != p.Integrity {
			sawConflict = true
		}
	}
	if !sawConflict {
		t.Fatalf("expected conflicting integrity across two newly added paths to populate PrevIntegrity, got %+v", conflictDiff)
	}

	// Prettier-formatted multi-line resolution flow mapping inside pnpm-lock.yaml must parse cleanly
	// and still flag non-standard tarballs inside it.
	prettierPNPM := []byte("lockfileVersion: '9.0'\n\npackages:\n  '@aashutoshrathi/word-wrap@1.2.6':\n    resolution:\n      {\n        integrity: sha512-abc123==,\n      }\n  'evil@1.0.0':\n    resolution:\n      {\n        integrity: sha512-def456==,\n        tarball: https://evil.example/evil-1.0.0.tgz,\n      }\n")
	pp, err := Parse("pnpm-lock.yaml", prettierPNPM)
	if err != nil {
		t.Fatalf("Prettier multi-line resolution pnpm-lock.yaml failed: %v", err)
	}
	if len(pp) != 2 {
		t.Fatalf("expected 2 packages from Prettier pnpm-lock.yaml, got %+v", pp)
	}
	var sawCleanWrap, sawEvilTar bool
	for _, p := range pp {
		if p.Name == "@aashutoshrathi/word-wrap" && p.Integrity == "sha512-abc123==" && !p.NonStandardSource {
			sawCleanWrap = true
		}
		if p.Name == "evil" && p.NonStandardSource && p.SourceURL == "https://evil.example/evil-1.0.0.tgz" {
			sawEvilTar = true
		}
	}
	if !sawCleanWrap || !sawEvilTar {
		t.Fatalf("unexpected parsed Prettier pnpm-lock.yaml packages: %+v", pp)
	}
}
