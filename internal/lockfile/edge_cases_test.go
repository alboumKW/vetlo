package lockfile

import (
	"strings"
	"testing"
)

func TestPNPMNameChildOverride(t *testing.T) {
	// True positives: YAML and JSON name: mismatches, duplicates, empties, escapes must fail closed.
	failCases := []struct {
		label string
		raw   string
	}{
		{
			label: "yaml-mismatch",
			raw:   "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name: evil-pkg\n    resolution: {integrity: sha512-abc}\n",
		},
		{
			label: "yaml-duplicate-name",
			raw:   "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name: lodash\n    name: lodash\n    resolution: {integrity: sha512-abc}\n",
		},
		{
			label: "yaml-empty-name",
			raw:   "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name:\n    resolution: {integrity: sha512-abc}\n",
		},
		{
			label: "yaml-empty-quoted-name",
			raw:   "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name: \"\"\n    resolution: {integrity: sha512-abc}\n",
		},
		{
			label: "yaml-escaped-name",
			raw:   "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name: \"\\x6codash\"\n    resolution: {integrity: sha512-abc}\n",
		},
		{
			label: "json-mismatch",
			raw:   `{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"name":"evil-pkg","resolution":{"integrity":"sha512-abc"}}}}`,
		},
		{
			label: "json-case-variant-name",
			raw:   `{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"Name":"lodash","resolution":{"integrity":"sha512-abc"}}}}`,
		},
		{
			label: "json-empty-name",
			raw:   `{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"name":"","resolution":{"integrity":"sha512-abc"}}}}`,
		},
		{
			label: "json-escaped-name",
			raw:   `{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"name":"\u006codash","resolution":{"integrity":"sha512-abc"}}}}`,
		},
	}
	for _, tc := range failCases {
		if pkgs, err := Parse("pnpm-lock.yaml", []byte(tc.raw)); err == nil {
			t.Errorf("%s: expected fail-closed error, got pkgs=%+v", tc.label, pkgs)
		}
	}

	// Benign false positives: matching name: child in YAML and JSON must parse cleanly.
	benignCases := []string{
		"lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    name: lodash\n    resolution: {integrity: sha512-abc}\n",
		`{"lockfileVersion":"9.0","packages":{"lodash@4.17.21":{"name":"lodash","resolution":{"integrity":"sha512-abc"}}}}`,
	}
	for _, raw := range benignCases {
		pkgs, err := Parse("pnpm-lock.yaml", []byte(raw))
		if err != nil || len(pkgs) != 1 || pkgs[0].Name != "lodash" || pkgs[0].NonStandardSource {
			t.Errorf("expected benign pnpm lockfile with matching name: to parse cleanly, got pkgs=%+v err=%v", pkgs, err)
		}
	}
}

func TestJSRTarballPathTraversal(t *testing.T) {
	// True positives: path traversal, encodings, query/fragment, non-numeric revision, non-@jsr scope.
	badCases := []struct {
		name string
		ver  string
		url  string
	}{
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert/../../@jsr/evil/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert/%2e%2e/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr%2fstd__assert/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11//@jsr/std__assert/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert%5cevil/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert/1.0.19.tgz?foo=bar"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert/1.0.19.tgz#frag"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/abc/@jsr/std__assert/1.0.19.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/extra/@jsr/std__assert/1.0.19.tgz"},
		{"@other/pkg", "1.0.0", "https://npm.jsr.io/~/11/@other/pkg/1.0.0.tgz"},
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/STD__assert/1.0.19.tgz"},
	}
	for _, tc := range badCases {
		nonStd, mismatch := inspectNPMSource(tc.name, tc.ver, tc.url)
		if !nonStd || !mismatch {
			t.Errorf("expected nonStd=true, mismatch=true for (%s, %s, %s); got nonStd=%v mismatch=%v", tc.name, tc.ver, tc.url, nonStd, mismatch)
		}
	}

	// Benign false positives: canonical JSR tarball URLs must pass as standard.
	goodCases := []struct {
		name string
		ver  string
		url  string
	}{
		{"@jsr/std__assert", "1.0.19", "https://npm.jsr.io/~/11/@jsr/std__assert/1.0.19.tgz"},
		{"@jsr/hono__hono", "4.5.0-rc.1", "https://npm.jsr.io/~/123/@jsr/hono__hono/4.5.0-rc.1.tgz"},
	}
	for _, tc := range goodCases {
		nonStd, mismatch := inspectNPMSource(tc.name, tc.ver, tc.url)
		if nonStd || mismatch {
			t.Errorf("expected canonical JSR URL to pass for (%s, %s, %s); got nonStd=%v mismatch=%v", tc.name, tc.ver, tc.url, nonStd, mismatch)
		}
	}
}

func TestPackageLockV1DependenciesAndFileSpec(t *testing.T) {
	// True positive: lockfileVersion 1 with decoy packages must fail closed.
	v1WithPackages := []byte(`{
		"name": "app",
		"lockfileVersion": 1,
		"packages": {"": {"name": "app"}, "node_modules/safe": {"version": "1.0.0"}},
		"dependencies": {"evil": {"version": "1.0.0", "resolved": "https://evil.example/evil.tgz"}}
	}`)
	if pkgs, err := Parse("package-lock.json", v1WithPackages); err == nil {
		t.Fatalf("expected fail-closed error for lockfileVersion 1 with packages, got %+v", pkgs)
	}

	// True positive: packages with 0 non-root entries must fall back to dependencies.
	emptyPackagesWithDeps := []byte(`{
		"name": "app",
		"lockfileVersion": 2,
		"packages": {"": {"name": "app"}},
		"dependencies": {
			"evil": {"version": "1.0.0", "resolved": "https://evil.example/evil.tgz"}
		}
	}`)
	pkgs, err := Parse("package-lock.json", emptyPackagesWithDeps)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "evil" || !pkgs[0].NonStandardSource {
		t.Fatalf("expected dependencies fallback when packages has 0 non-root entries, got pkgs=%+v err=%v", pkgs, err)
	}

	// True positives: v1 file: entries with .tgz/.tar.gz or explicit resolved URL must NOT be dropped.
	v1FileTarballs := []byte(`{
		"name": "app",
		"lockfileVersion": 1,
		"dependencies": {
			"local-dir": {"version": "file:packages/local-dir"},
			"vendored-tgz": {"version": "file:vendor/evil-1.0.0.tgz"},
			"vendored-targz": {"version": "file:vendor/evil-1.0.0.tar.gz"},
			"file-with-resolved": {"version": "file:packages/a", "resolved": "https://evil.example/a.tgz"}
		}
	}`)
	pkgs, err = Parse("package-lock.json", v1FileTarballs)
	if err != nil {
		t.Fatalf("Parse v1 file tarballs failed: %v", err)
	}
	byName := map[string]Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	if _, dropped := byName["local-dir"]; dropped {
		t.Errorf("benign v1 local file: directory without resolved should be skipped: %+v", byName["local-dir"])
	}
	for _, want := range []string{"vendored-tgz", "vendored-targz", "file-with-resolved"} {
		p, ok := byName[want]
		if !ok || !p.NonStandardSource {
			t.Errorf("expected %s to be preserved with NonStandardSource=true, got ok=%v pkg=%+v", want, ok, p)
		}
	}

	// Benign false positive: v3 lockfile with non-root packages still ignores malformed dependencies.
	v3NonEmpty := []byte(`{
		"name": "app",
		"lockfileVersion": 3,
		"dependencies": {"broken": {"version": 123}},
		"packages": {
			"": {"name": "app"},
			"node_modules/chalk": {"version": "5.3.0", "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz"}
		}
	}`)
	pkgs, err = Parse("package-lock.json", v3NonEmpty)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "chalk" || pkgs[0].NonStandardSource {
		t.Fatalf("expected v3 lockfile with non-root packages to succeed, got pkgs=%+v err=%v", pkgs, err)
	}
}

func TestPNPMResolutionRegistry(t *testing.T) {
	// True positives: non-standard resolution.registry sets NonStandardSource, DeclaredSource, SourceURL, and hasRemote.
	evilReg := []byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc, registry: https://evil.example/}\n  localpkg@file:../local:\n    resolution: {integrity: sha512-def, registry: https://evil.example/}\n")
	// Note: localpkg has non-canonical registry key with no tarball, so checkPNPMRegistryShape fails closed on localpkg.
	// Test non-local package first:
	evilRegPkg := []byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc, registry: https://evil.example/}\n")
	pkgs, err := Parse("pnpm-lock.yaml", evilRegPkg)
	if err != nil {
		t.Fatalf("Parse pnpm resolution.registry failed: %v", err)
	}
	if len(pkgs) != 1 || !pkgs[0].NonStandardSource || pkgs[0].DeclaredSource != "https://evil.example/" || pkgs[0].SourceURL != "https://evil.example/" {
		t.Fatalf("expected non-standard resolution.registry to be flagged, got %+v", pkgs)
	}

	// Also verify local key with non-standard registry does not get silently dropped (fails closed).
	if _, err := Parse("pnpm-lock.yaml", evilReg); err == nil {
		t.Errorf("expected local key with registry-only resolution to fail closed")
	}

	// Standard tarball combined with non-standard resolution.registry must still flag NonStandardSource.
	mixedReg := []byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {tarball: https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz, registry: https://evil.example/}\n")
	pkgs, err = Parse("pnpm-lock.yaml", mixedReg)
	if err != nil || len(pkgs) != 1 || !pkgs[0].NonStandardSource || pkgs[0].SourceURL != "https://evil.example/" {
		t.Fatalf("expected mixed standard tarball + evil registry to flag NonStandardSource, got pkgs=%+v err=%v", pkgs, err)
	}

	// Benign false positives: canonical registry.npmjs.org and registry.yarnpkg.com stay standard.
	benignReg := []byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc, registry: https://registry.npmjs.org/}\n  ms@2.1.3:\n    resolution: {integrity: sha512-def, registry: https://registry.yarnpkg.com/}\n")
	pkgs, err = Parse("pnpm-lock.yaml", benignReg)
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("expected canonical default resolution.registry to parse cleanly, got pkgs=%+v err=%v", pkgs, err)
	}
	for _, p := range pkgs {
		if p.NonStandardSource {
			t.Errorf("canonical registry %s should not be NonStandardSource: %+v", p.DeclaredSource, p)
		}
	}
}

func TestPNPMYAMLNodeIndicatorsInDeprecated(t *testing.T) {
	// Benign false positive: unquoted deprecated scalar with &&, **bold**, !=, and apostrophe.
	benign := []byte("lockfileVersion: '9.0'\npackages:\n  oldpkg@1.0.0:\n    resolution: {integrity: sha512-abc}\n    deprecated: Don't use this; check a && b, **bold** text, and x != y\n")
	pkgs, err := Parse("pnpm-lock.yaml", benign)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "oldpkg" {
		t.Fatalf("expected unquoted deprecated scalar with &&/**bold**/!= to parse cleanly, got pkgs=%+v err=%v", pkgs, err)
	}

	// True positives: real tags, anchors, aliases at node-start positions must still fail closed.
	badDocs := []string{
		"lockfileVersion: '9.0'\n!!str packages:\n  a@1.0.0:\n    resolution: {integrity: sha512-abc}\n",
		"lockfileVersion: '9.0'\nx-ref: &r\n  tarball: https://evil.example/a.tgz\npackages:\n  a@1.0.0:\n    resolution: *r\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {tarball: *r}\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {\"tarball\":*r}\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    deprecated: !custom tag\n    resolution: {integrity: sha512-abc}\n",
		"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    deprecated: *alias\n    resolution: {integrity: sha512-abc}\n",
	}
	for _, doc := range badDocs {
		if _, err := Parse("pnpm-lock.yaml", []byte(doc)); err == nil {
			t.Errorf("expected fail-closed error on YAML tag/anchor/alias:\n%s", doc)
		}
	}
}

func TestPackageLockEmptyResolvedVersionValidation(t *testing.T) {
	// True positives: file:, ssh://, gist: marked NonStandardSource in packages and dependencies.
	directSpecs := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app"},
			"node_modules/a": {"version": "file:./vendor/a.tgz"},
			"node_modules/b": {"version": "ssh://git@evil.example/repo.git"},
			"node_modules/c": {"version": "gist:0123456789abcdef"}
		}
	}`)
	pkgs, err := Parse("package-lock.json", directSpecs)
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("expected 3 direct-spec packages, got pkgs=%+v err=%v", pkgs, err)
	}
	for _, p := range pkgs {
		if !p.NonStandardSource || p.SourceURL == "" {
			t.Errorf("expected NonStandardSource=true and non-empty SourceURL for %+v", p)
		}
	}

	// True positives: empty resolved + non-registry version text (e.g. GitHub shorthand user/repo) fails closed.
	for _, raw := range []string{
		`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/evil":{"version":"attacker/repo"}}}`,
		`{"lockfileVersion":1,"dependencies":{"evil":{"version":"attacker/repo"}}}`,
	} {
		if pkgs, err := Parse("package-lock.json", []byte(raw)); err == nil {
			t.Errorf("expected fail-closed error on empty-resolved invalid version %s, got %+v", raw, pkgs)
		}
	}

	// Benign false positive: empty resolved with valid semver parses cleanly.
	benign := []byte(`{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/chalk":{"version":"5.3.0-rc.1+build.2"}}}`)
	pkgs, err = Parse("package-lock.json", benign)
	if err != nil || len(pkgs) != 1 || pkgs[0].NonStandardSource {
		t.Fatalf("expected valid empty-resolved semver to parse cleanly, got pkgs=%+v err=%v", pkgs, err)
	}
}

func TestUVLockHashIntegrityTracking(t *testing.T) {
	baseUV := []byte(`version = 1

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3.tar.gz", hash = "sha256:1111" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3-py3-none-any.whl", hash = "sha256:2222" },
]

[[package]]
name = "subtbl"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[package.sdist]
url = "https://files.pythonhosted.org/packages/a/b/c/subtbl-1.0.0.tar.gz"
hash = "sha256:aaaa"

[[package.wheels]]
hash = "sha256:bbbb"
`)
	// Reordered wheels/sdist with same hashes must produce identical Integrity and 0 diff (benign false-positive check).
	reorderedUV := []byte(`version = 1

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { hash = "sha256:2222", url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3-py3-none-any.whl" },
]
sdist = { hash = "sha256:1111", url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3.tar.gz" }

[[package]]
name = "subtbl"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }

[[package.wheels]]
hash = "sha256:bbbb"

[package.sdist]
hash = "sha256:aaaa"
url = "https://files.pythonhosted.org/packages/a/b/c/subtbl-1.0.0.tar.gz"
`)
	// Tampered hash on same version + same URL must surface PrevIntegrity in DiffAddedOrUpdated.
	tamperedUV := []byte(strings.ReplaceAll(string(baseUV), "sha256:2222", "sha256:9999"))

	bp, err := Parse("uv.lock", baseUV)
	if err != nil || len(bp) != 2 {
		t.Fatalf("Parse base uv.lock failed: pkgs=%+v err=%v", bp, err)
	}
	for _, p := range bp {
		if p.Integrity == "" {
			t.Fatalf("expected non-empty Integrity for %s, got %+v", p.Name, p)
		}
		if p.Name == "subtbl" && !strings.Contains(p.Integrity, "sha256:bbbb") {
			t.Errorf("expected hash-only wheel in Integrity for subtbl, got %q", p.Integrity)
		}
	}

	rp, err := Parse("uv.lock", reorderedUV)
	if err != nil {
		t.Fatalf("Parse reordered uv.lock failed: %v", err)
	}
	if d := DiffAddedOrUpdated(bp, rp); len(d) != 0 {
		t.Fatalf("expected 0 diff when uv.lock hashes/urls are merely reordered, got %+v", d)
	}

	tp, err := Parse("uv.lock", tamperedUV)
	if err != nil {
		t.Fatalf("Parse tampered uv.lock failed: %v", err)
	}
	diff := DiffAddedOrUpdated(bp, tp)
	if len(diff) != 1 || diff[0].Name != "requests" || !diff[0].MatchedBaseSameVersion || diff[0].PrevIntegrity == "" || diff[0].PrevIntegrity == diff[0].Integrity {
		t.Fatalf("expected same-version integrity swap for requests, got %+v", diff)
	}
}

func TestGoModReplaceSourceLabels(t *testing.T) {
	raw := "replace golang.org/x/sys => github.com/evil/sys-fork v0.27.1"
	if got := SourceOriginLabel(raw); got != "replace github.com/evil/sys-fork" {
		t.Errorf("SourceOriginLabel(%q) = %q, want %q", raw, got, "replace github.com/evil/sys-fork")
	}
	if got := SourceHostLabel(raw); got != "github.com" {
		t.Errorf("SourceHostLabel(%q) = %q, want %q", raw, got, "github.com")
	}

	// Secret-bearing or malformed replace strings must never leak secrets.
	secretRaw := "replace foo => https://user:SUPERSECRET@evil.example/mod?token=SECRET v1.0.0"
	if got := SourceOriginLabel(secretRaw); got != "(unparsed source)" || strings.Contains(got, "SECRET") {
		t.Errorf("expected redacted (unparsed source) for secret-bearing replace, got %q", got)
	}
	if got := SourceHostLabel(secretRaw); got != "(unparsed source)" || strings.Contains(got, "SECRET") {
		t.Errorf("expected redacted (unparsed source) host for secret-bearing replace, got %q", got)
	}

	// Benign same-module version-only replace stays standard.
	benignMod := []byte("module example.com/app\n\ngo 1.24\n\nreplace example.com/a => example.com/a v1.2.0\n")
	pkgs, err := Parse("go.mod", benignMod)
	if err != nil || len(pkgs) != 1 || pkgs[0].NonStandardSource || pkgs[0].SourceURL != "" {
		t.Fatalf("expected same-module go.mod replace to remain standard, got pkgs=%+v err=%v", pkgs, err)
	}
}

func TestDeduplicatePackagesVerifyPublicIdentityRealloc(t *testing.T) {
	// Fill out to capacity so the internal append on distinct PrevSourceURL reallocates out's backing array.
	in := []Package{
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "zod",
			Version:                "4.4.3",
			SourceURL:              "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz",
			MatchedBaseSameVersion: true,
			PrevSourceURL:          "https://a.example/zod.tgz",
			VerifyPublicIdentity:   false,
		},
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "zod",
			Version:                "4.4.3",
			SourceURL:              "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz",
			MatchedBaseSameVersion: true,
			PrevSourceURL:          "https://b.example/zod.tgz",
			VerifyPublicIdentity:   true,
		},
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "zod",
			Version:                "4.4.3",
			SourceURL:              "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz",
			MatchedBaseSameVersion: true,
			PrevSourceURL:          "https://c.example/zod.tgz",
			VerifyPublicIdentity:   true,
		},
	}
	out := Deduplicate(in)
	if len(out) != 3 {
		t.Fatalf("expected 3 deduplicated entries for distinct same-version swaps, got %d: %+v", len(out), out)
	}
	for i, p := range out {
		if !p.VerifyPublicIdentity {
			t.Errorf("entry %d lost VerifyPublicIdentity after slice reallocation: %+v", i, p)
		}
	}

	// Benign: entries without VerifyPublicIdentity stay false.
	benign := Deduplicate([]Package{{Ecosystem: EcosystemNPM, Name: "chalk", Version: "5.3.0"}})
	if len(benign) != 1 || benign[0].VerifyPublicIdentity {
		t.Fatalf("expected VerifyPublicIdentity=false on benign package, got %+v", benign)
	}
}

func TestUVLockFinalHashRemoval(t *testing.T) {
	baseUV := []byte(`version = 1

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3.tar.gz", hash = "sha256:1111" }
`)
	// Removing the ONLY hash from an unchanged package version must still surface PrevIntegrity.
	headUV := []byte(`version = 1

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.3.tar.gz" }
`)
	bp, err := Parse("uv.lock", baseUV)
	if err != nil || len(bp) != 1 || bp[0].Integrity == "" {
		t.Fatalf("Parse base uv.lock failed: pkgs=%+v err=%v", bp, err)
	}
	hp, err := Parse("uv.lock", headUV)
	if err != nil || len(hp) != 1 || hp[0].Integrity != "" {
		t.Fatalf("Parse head uv.lock failed: pkgs=%+v err=%v", hp, err)
	}
	diff := DiffAddedOrUpdated(bp, hp)
	if len(diff) != 1 {
		t.Fatalf("expected 1 package in diff after removing final uv.lock hash, got %+v", diff)
	}
	got := diff[0]
	if !got.MatchedBaseSameVersion || got.PrevIntegrity == "" || got.Integrity != "" {
		t.Fatalf("expected MatchedBaseSameVersion=true, PrevIntegrity!=empty, Integrity==empty; got %+v", got)
	}

	// Benign: version upgrade without hash must not mark MatchedBaseSameVersion or same-version integrity tamper.
	upgradeUV := []byte(`version = 1

[[package]]
name = "requests"
version = "2.32.4"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/a/b/c/requests-2.32.4.tar.gz" }
`)
	up, err := Parse("uv.lock", upgradeUV)
	if err != nil || len(up) != 1 {
		t.Fatalf("Parse upgrade uv.lock failed: pkgs=%+v err=%v", up, err)
	}
	upDiff := DiffAddedOrUpdated(bp, up)
	if len(upDiff) != 1 || upDiff[0].MatchedBaseSameVersion || upDiff[0].PrevIntegrity != "" {
		t.Fatalf("expected version upgrade without hash to keep MatchedBaseSameVersion=false and PrevIntegrity empty, got %+v", upDiff)
	}
}

func TestDeduplicatePackagesPreservesVerifyPublicIdentity(t *testing.T) {
	// Branch 1: incoming preferred replacement (MatchedBaseSameVersion=true) has VerifyPublicIdentity=false
	// replacing an entry with VerifyPublicIdentity=true.
	inSameVer := []Package{
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "lodash",
			Version:                "4.17.21",
			SourceURL:              "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
			MatchedBaseSameVersion: false,
			PrevIntegrity:          "sha512-orig",
			VerifyPublicIdentity:   true,
		},
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "lodash",
			Version:                "4.17.21",
			SourceURL:              "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
			MatchedBaseSameVersion: true,
			PrevSourceURL:          "https://old.example/lodash.tgz",
			VerifyPublicIdentity:   false,
		},
	}
	out1 := Deduplicate(inSameVer)
	if len(out1) != 1 || !out1[0].MatchedBaseSameVersion || !out1[0].VerifyPublicIdentity || out1[0].PrevIntegrity != "sha512-orig" {
		t.Fatalf("expected MatchedBaseSameVersion replacement to preserve VerifyPublicIdentity=true and PrevIntegrity, got %+v", out1)
	}

	// Branch 2: incoming preferred replacement (PrevSourceURL != "") has VerifyPublicIdentity=false
	// replacing an entry with VerifyPublicIdentity=true.
	inPrevSrc := []Package{
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "chalk",
			Version:                "5.3.0",
			SourceURL:              "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz",
			MatchedBaseSameVersion: false,
			PrevSourceURL:          "",
			VerifyPublicIdentity:   true,
		},
		{
			Ecosystem:              EcosystemNPM,
			Name:                   "chalk",
			Version:                "5.3.0",
			SourceURL:              "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz",
			MatchedBaseSameVersion: false,
			PrevSourceURL:          "https://old.example/chalk.tgz",
			VerifyPublicIdentity:   false,
		},
	}
	out2 := Deduplicate(inPrevSrc)
	if len(out2) != 1 || out2[0].PrevSourceURL != "https://old.example/chalk.tgz" || !out2[0].VerifyPublicIdentity {
		t.Fatalf("expected PrevSourceURL replacement to preserve VerifyPublicIdentity=true, got %+v", out2)
	}
}
