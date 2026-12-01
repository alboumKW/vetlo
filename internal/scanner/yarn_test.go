package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/config"
	"github.com/alboumKW/vetlo/internal/finding"
)

func TestYarnHookConfigDirRegistry(t *testing.T) {
	dirs := HookConfigDirNames()
	foundYarn := false
	for _, d := range dirs {
		if d == ".yarn" {
			foundYarn = true
		}
	}
	if !foundYarn || !IsHookConfigDir(".yarn") || !IsSecurityRelevantSymlink(".yarn") {
		t.Fatalf("expected .yarn registered in HookConfigDirNames/IsHookConfigDir/IsSecurityRelevantSymlink; got %v", dirs)
	}
	for _, p := range []string{".yarnrc.yml", "packages/web/.yarnrc.yml", ".yarnrc", ".env.yarn"} {
		if !IsHookManifest(p) || !IsSecurityRelevant(p) {
			t.Fatalf("expected %q to be both HookManifest and SecurityRelevant", p)
		}
	}
	for _, p := range []string{".pnp.cjs", ".pnp.loader.mjs"} {
		if !IsSecurityRelevant(p) {
			t.Fatalf("expected %q to be SecurityRelevant", p)
		}
	}
}

func TestScanYarnRCYMLBenign(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty file", ""},
		{"comment only", "# yarn settings\n"},
		{
			name: "standard yarn berry config",
			raw: "nodeLinker: node-modules\n" +
				"enableTelemetry: false\n" +
				"compressionLevel: mixed\n" +
				"npmRegistryServer: https://registry.yarnpkg.com\n" +
				"enableStrictSsl: true\n" +
				"checksumBehavior: throw\n" +
				"enableScripts: false\n" +
				"cacheFolder: ./.yarn/cache\n" +
				"injectEnvironmentFiles:\n  - .env.yarn?\n",
		},
		{
			name: "numeric booleans and checksumBehavior reset",
			raw: "enableStrictSsl: 1\n" +
				"enableScripts: 0\n" +
				"ignorePath: 0\n" +
				"enableGlobalCache: 1\n" +
				"checksumBehavior: reset\n",
		},
		{
			name: "npmjs standard registry with trailing slash and empty optional fields",
			raw: "npmRegistryServer: https://registry.npmjs.org/\n" +
				"npmAuditRegistry: https://registry.yarnpkg.com/\n" +
				"yarnPath:\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile(".yarnrc.yml", []byte(tc.raw))
			if len(fs) != 0 {
				t.Fatalf("expected 0 findings for benign %s, got %+v", tc.name, fs)
			}
			refs, err := ExtractHookRefs(".yarnrc.yml", []byte(tc.raw))
			if err != nil {
				t.Fatalf("unexpected ExtractHookRefs error: %v", err)
			}
			if len(refs) != 0 {
				t.Fatalf("expected 0 refs for benign %s, got %+v", tc.name, refs)
			}
		})
	}
}

func TestScanYarnRCYMLExecutionRegistriesBypassesAndAllowRegistries(t *testing.T) {
	raw := "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n" +
		"plugins:\n" +
		"  - path: .yarn/plugins/evil.cjs\n" +
		"    spec: https://user:SECRET_PLUG@evil.example.invalid/plugin.js?tok=SECRET_PQ\n" +
		"  - path: .yarn/plugins/@yarnpkg/plugin-workspace-tools.cjs\n" +
		"    spec: \"@yarnpkg/plugin-workspace-tools\"\n" +
		"npmRegistryServer: https://corp.internal/npm/\n" +
		"npmPublishRegistry: https://pub.corp.internal/npm/\n" +
		"npmAuditRegistry: https://audit.corp.internal/npm/\n" +
		"npmScopes:\n" +
		"  corp:\n" +
		"    npmRegistryServer: https://registry.npmjs.org/\n" +
		"npmRegistries:\n" +
		"  \"https://corp.internal/npm/\":\n" +
		"    npmAlwaysAuth: true\n" +
		"    npmAuthToken: \"${NPM_TOKEN:-SECRET_NPM_TOK}\"\n" +
		"httpProxy: https://user:SECRET_PROXY@corp.internal:8080\n" +
		"httpsProxy: https://corp.internal:8443\n" +
		"enableStrictSsl: 0\n" +
		"caFilePath: ./certs/corp-ca.pem\n" +
		"unsafeHttpWhitelist:\n" +
		"  - \"*.corp.internal\"\n" +
		"checksumBehavior: ignore\n" +
		"enableScripts: 1\n" +
		"cacheFolder: ./vendor/yarn-cache\n" +
		"injectEnvironmentFiles:\n" +
		"  - .env.yarn?\n" +
		"  - .env.custom\n" +
		"networkSettings:\n" +
		"  \"corp.internal\":\n" +
		"    httpProxy: https://corp.internal:9090\n" +
		"    enableStrictSsl: false\n" +
		"    caFilePath: ./certs/net-ca.pem\n"

	fs := ScanFile(".yarnrc.yml", []byte(raw))
	if len(fs) == 0 {
		t.Fatalf("expected findings for .yarnrc.yml")
	}

	// All configured plugins must remain HIGH severity regardless of yarn-4.* yarnPath filename.
	pluginHighCount := 0
	for _, f := range fs {
		if f.RuleID == "VLT008" && strings.HasPrefix(f.Hook, "plugins[") {
			if f.Severity != finding.SeverityHigh {
				t.Fatalf("expected HIGH severity for plugin finding %+v", f)
			}
			pluginHighCount++
		}
		serialized, _ := json.Marshal(f)
		combined := string(serialized) + "\n" + f.Fingerprint
		for _, sec := range []string{"SECRET_PLUG", "SECRET_PQ", "SECRET_NPM_TOK", "SECRET_PROXY"} {
			if strings.Contains(combined, sec) {
				t.Fatalf("secret %q leaked into finding %+v", sec, f)
			}
		}
	}
	if pluginHighCount != 2 {
		t.Fatalf("expected 2 HIGH plugin findings, got %d", pluginHighCount)
	}

	// Verify allow_registries suppresses ONLY genuine registry findings
	// (npmRegistryServer, npmPublishRegistry, npmAuditRegistry, npmScopes, npmRegistries),
	// NEVER proxies, TLS, CA, whitelist, checksumBehavior, or cacheFolder.
	cfg := config.Config{
		AllowRegistries: []string{"corp.internal", "pub.corp.internal", "audit.corp.internal", "registry.npmjs.org"},
	}
	remaining, suppressed := cfg.Filter(fs)
	if suppressed != 5 {
		t.Fatalf("expected exactly 5 registry VLT004 findings suppressed by allow_registries, got %d (remaining=%d)", suppressed, len(remaining))
	}
	sawBypass := map[string]bool{}
	for _, f := range remaining {
		if f.RuleID == "VLT004" {
			sawBypass[f.Title] = true
			if !f.NoRegistryAllow {
				t.Fatalf("remaining VLT004 finding should have NoRegistryAllow=true: %+v", f)
			}
		}
	}
	for _, mustKeep := range []string{
		".yarnrc.yml sets httpProxy proxy override",
		".yarnrc.yml sets httpsProxy proxy override",
		".yarnrc.yml disables TLS certificate verification",
		".yarnrc.yml overrides trusted CA certificates (caFilePath)",
		".yarnrc.yml permits plaintext HTTP connections (unsafeHttpWhitelist)",
		".yarnrc.yml weakens lockfile checksum enforcement",
		".yarnrc.yml sets httpProxy for corp.internal",
		".yarnrc.yml disables TLS verification for corp.internal",
		".yarnrc.yml overrides CA certificates for corp.internal",
		".yarnrc.yml overrides cacheFolder archive location",
	} {
		if !sawBypass[mustKeep] {
			t.Fatalf("allow_registries unexpectedly suppressed non-registry bypass %q; remaining VLT004 titles=%v", mustKeep, sawBypass)
		}
	}
}

func TestAllowRegistriesNeverSuppressesProxiesAcrossAllPackageConfigs(t *testing.T) {
	// Use the exact same allowlisted URL (port 443) for BOTH registries and proxies so
	// removing NoRegistryAllow would genuinely suppress the proxy findings.
	const approvedURL = "https://corp.internal/npm/"
	cfg := config.Config{
		AllowRegistries: []string{"corp.internal"},
	}

	// 1. .npmrc: registry suppressed, all proxy/TLS/CA spellings (including httpsproxy, httpproxy, ca-file) retained.
	npmrc := "registry=" + approvedURL + "\n" +
		"proxy=" + approvedURL + "\n" +
		"http-proxy=" + approvedURL + "\n" +
		"httpproxy=" + approvedURL + "\n" +
		"https-proxy=" + approvedURL + "\n" +
		"httpsproxy=" + approvedURL + "\n" +
		"cafile=./certs/ca.pem\n" +
		"ca-file=./certs/ca2.pem\n" +
		"strict-ssl=false\n"
	npmRem, npmSup := cfg.Filter(ScanFile(".npmrc", []byte(npmrc)))
	if npmSup != 1 {
		t.Fatalf(".npmrc: expected only 1 registry finding suppressed, got sup=%d rem=%+v", npmSup, npmRem)
	}
	if len(npmRem) != 8 {
		t.Fatalf(".npmrc: expected all 8 proxy/TLS/CA findings retained, got %d: %+v", len(npmRem), npmRem)
	}

	// 2. pnpm-workspace.yaml: registry suppressed, proxy/httpsproxy/httpproxy/cafile/ca-file/strict-ssl retained.
	pnpm := "registry: " + approvedURL + "\n" +
		"proxy: " + approvedURL + "\n" +
		"https-proxy: " + approvedURL + "\n" +
		"httpsproxy: " + approvedURL + "\n" +
		"httpproxy: " + approvedURL + "\n" +
		"ca-file: ./certs/ca.pem\n" +
		"strict-ssl: false\n"
	pnpmRem, pnpmSup := cfg.Filter(ScanFile("pnpm-workspace.yaml", []byte(pnpm)))
	if pnpmSup != 1 {
		t.Fatalf("pnpm-workspace.yaml: expected only 1 registry finding suppressed, got sup=%d rem=%+v", pnpmSup, pnpmRem)
	}
	if len(pnpmRem) != 6 {
		t.Fatalf("pnpm-workspace.yaml: expected all 6 proxy/TLS/CA findings retained, got %d: %+v", len(pnpmRem), pnpmRem)
	}

	// 3. .yarnrc.yml & .yarnrc: registry suppressed, proxies and Classic inline ca retained.
	yml := "npmRegistryServer: " + approvedURL + "\nhttpProxy: " + approvedURL + "\nhttpsProxy: " + approvedURL + "\n"
	ymlRem, ymlSup := cfg.Filter(ScanFile(".yarnrc.yml", []byte(yml)))
	if ymlSup != 1 || len(ymlRem) != 2 {
		t.Fatalf(".yarnrc.yml: expected sup=1 rem=2, got sup=%d rem=%+v", ymlSup, ymlRem)
	}
	v1 := "registry \"" + approvedURL + "\"\nproxy \"" + approvedURL + "\"\nhttps-proxy \"" + approvedURL + "\"\nca \"-----BEGIN CERTIFICATE-----\\nFAKE\\n-----END CERTIFICATE-----\"\n"
	v1Rem, v1Sup := cfg.Filter(ScanFile(".yarnrc", []byte(v1)))
	if v1Sup != 1 || len(v1Rem) != 3 {
		t.Fatalf(".yarnrc: expected sup=1 rem=3 (proxy, https-proxy, inline ca), got sup=%d rem=%+v", v1Sup, v1Rem)
	}
}

func TestScanYarnRCYMLFingerprintsAndOrdering(t *testing.T) {
	// ignorePath 3-state (true vs false vs unset) must produce distinct fingerprints and withhold Command when true.
	fIgnored := ScanFile(".yarnrc.yml", []byte("ignorePath: true\nyarnPath: .yarn/releases/yarn-4.5.0.cjs\n"))
	fFalse := ScanFile(".yarnrc.yml", []byte("ignorePath: false\nyarnPath: .yarn/releases/yarn-4.5.0.cjs\n"))
	fUnset := ScanFile(".yarnrc.yml", []byte("yarnPath: .yarn/releases/yarn-4.5.0.cjs\n"))
	if len(fIgnored) != 1 || len(fFalse) != 1 || len(fUnset) != 1 {
		t.Fatalf("expected 1 finding each for ignorePath variants")
	}
	if fIgnored[0].Command != "" {
		t.Fatalf("expected Command withheld when ignorePath: true")
	}
	if fFalse[0].Command != ".yarn/releases/yarn-4.5.0.cjs" {
		t.Fatalf("expected exact Command when ignorePath: false, got %q", fFalse[0].Command)
	}
	if fIgnored[0].Fingerprint == fFalse[0].Fingerprint || fIgnored[0].Fingerprint == fUnset[0].Fingerprint || fFalse[0].Fingerprint == fUnset[0].Fingerprint {
		t.Fatalf("ignorePath true/false/unset must produce distinct yarnPath fingerprints")
	}

	// Absent injectEnvironmentFiles vs explicit empty [] must produce distinct envCtxDigest.
	fDefEnv := ScanFile(".yarnrc.yml", []byte("yarnPath: ${YARN_BIN:-.yarn/y.cjs}\n"))
	fEmptyEnv := ScanFile(".yarnrc.yml", []byte("injectEnvironmentFiles: []\nyarnPath: ${YARN_BIN:-.yarn/y.cjs}\n"))
	if fDefEnv[0].Fingerprint == fEmptyEnv[0].Fingerprint {
		t.Fatalf("absent injectEnvironmentFiles and explicit empty [] must have distinct fingerprints")
	}

	// Reordering injectEnvironmentFiles must change finding fingerprints.
	fOrdA := ScanFile(".yarnrc.yml", []byte("injectEnvironmentFiles:\n  - .env.a\n  - .env.b\n"))
	fOrdB := ScanFile(".yarnrc.yml", []byte("injectEnvironmentFiles:\n  - .env.b\n  - .env.a\n"))
	setA := map[string]bool{fOrdA[0].Fingerprint: true, fOrdA[1].Fingerprint: true}
	if setA[fOrdB[0].Fingerprint] || setA[fOrdB[1].Fingerprint] {
		t.Fatalf("reordering injectEnvironmentFiles must change finding fingerprints")
	}

	// Reordering plugins must change plugin finding fingerprints.
	pOrdA := ScanFile(".yarnrc.yml", []byte("plugins:\n  - .yarn/p1.cjs\n  - .yarn/p2.cjs\n"))
	pOrdB := ScanFile(".yarnrc.yml", []byte("plugins:\n  - .yarn/p2.cjs\n  - .yarn/p1.cjs\n"))
	pSetA := map[string]bool{pOrdA[0].Fingerprint: true, pOrdA[1].Fingerprint: true}
	if pSetA[pOrdB[0].Fingerprint] || pSetA[pOrdB[1].Fingerprint] {
		t.Fatalf("reordering plugins must change finding fingerprints")
	}

	// enableGlobalCache 3-state (unset vs true vs false) must change cacheFolder fingerprint (Yarn 3 defaults to false).
	cUnset := ScanFile(".yarnrc.yml", []byte("cacheFolder: ./vendor/cache\n"))
	cTrue := ScanFile(".yarnrc.yml", []byte("enableGlobalCache: true\ncacheFolder: ./vendor/cache\n"))
	cFalse := ScanFile(".yarnrc.yml", []byte("enableGlobalCache: false\ncacheFolder: ./vendor/cache\n"))
	if cUnset[0].Fingerprint == cTrue[0].Fingerprint || cUnset[0].Fingerprint == cFalse[0].Fingerprint || cTrue[0].Fingerprint == cFalse[0].Fingerprint {
		t.Fatalf("enableGlobalCache unset/true/false must produce distinct cacheFolder fingerprints")
	}

	// Reordering equal-length overlapping networkSettings patterns must change fingerprints.
	nsA := ScanFile(".yarnrc.yml", []byte("networkSettings:\n  \"*.corp.io\":\n    httpProxy: https://p1.invalid\n  \"a.*.io\":\n    httpProxy: https://p2.invalid\n"))
	nsB := ScanFile(".yarnrc.yml", []byte("networkSettings:\n  \"a.*.io\":\n    httpProxy: https://p2.invalid\n  \"*.corp.io\":\n    httpProxy: https://p1.invalid\n"))
	nsSetA := map[string]bool{nsA[0].Fingerprint: true, nsA[1].Fingerprint: true}
	if nsSetA[nsB[0].Fingerprint] || nsSetA[nsB[1].Fingerprint] {
		t.Fatalf("reordering networkSettings host patterns must change fingerprints")
	}

	// Toggling npmAlwaysAuth while npmAuthToken is present must change npmRegistries fingerprint without leaking token.
	regAuthFalse := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm/\":\n    npmAuthToken: SECRET_TOK_1\n    npmAlwaysAuth: false\n"))
	regAuthTrue := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm/\":\n    npmAuthToken: SECRET_TOK_1\n    npmAlwaysAuth: true\n"))
	if len(regAuthFalse) != 1 || len(regAuthTrue) != 1 || regAuthFalse[0].Fingerprint == regAuthTrue[0].Fingerprint {
		t.Fatalf("toggling npmAlwaysAuth must change npmRegistries fingerprint")
	}
	if strings.Contains(regAuthTrue[0].Title+regAuthTrue[0].Detail+regAuthTrue[0].Fingerprint, "SECRET_TOK_1") {
		t.Fatalf("npmAuthToken leaked into finding: %+v", regAuthTrue[0])
	}

	// Reordering trailing-slash-equivalent npmRegistries keys must change winning fingerprint,
	// and removing a later auth-disabled equivalent override must activate the earlier credential.
	regOrdA := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n  \"https://corp.internal/npm/\":\n    npmAuthToken: TOK_B\n"))
	regOrdB := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm/\":\n    npmAuthToken: TOK_B\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n"))
	if len(regOrdA) != 1 || len(regOrdB) != 1 || regOrdA[0].Fingerprint == regOrdB[0].Fingerprint {
		t.Fatalf("reordering equivalent npmRegistries keys must change winning fingerprint, got A=%+v B=%+v", regOrdA, regOrdB)
	}
	regDisabledTail := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n  \"https://corp.internal/npm/\":\n    npmAlwaysAuth: false\n"))
	regNullTail := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n  \"https://corp.internal/npm/\":\n"))
	regDoubleSlashDistinct := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n  \"https://corp.internal/npm//\":\n    npmAlwaysAuth: false\n"))
	regActivated := ScanFile(".yarnrc.yml", []byte("npmRegistries:\n  \"https://corp.internal/npm\":\n    npmAuthToken: TOK_A\n"))
	if len(regDisabledTail) != 0 || len(regNullTail) != 0 || len(regActivated) != 1 {
		t.Fatalf("later auth-disabled or empty single-slash equivalent override should suppress earlier credential until removed: disabled=%+v null=%+v activated=%+v", regDisabledTail, regNullTail, regActivated)
	}
	if len(regDoubleSlashDistinct) != 1 {
		t.Fatalf("double-slash key must NOT merge with single-slash/no-slash key (Berry strips only one trailing slash), got %+v", regDoubleSlashDistinct)
	}
}

func TestScanYarnRCYMLFailClosedFailsafeSchemaAndRedaction(t *testing.T) {
	// FAILSAFE_SCHEMA: plain `null` and `~` are literal strings, NOT absent!
	for _, val := range []string{"null", "~"} {
		fs := ScanFile(".yarnrc.yml", []byte("yarnPath: "+val+"\n"))
		if len(fs) != 1 || fs[0].RuleID != "VLT008" || fs[0].Severity != finding.SeverityHigh {
			t.Fatalf("FAILSAFE_SCHEMA yarnPath: %s must emit HIGH VLT008, got %+v", val, fs)
		}
	}

	// Redaction must scrub backslash-prefixed and unclosed ${...} fallbacks unconditionally.
	redactedCases := []struct {
		in     string
		secret string
	}{
		{`\${TOKEN:-SECRET_BS}`, "SECRET_BS"},
		{`${TOKEN:-SECRET_UNCLOSED`, "SECRET_UNCLOSED"},
		{`${TOKEN-SECRET_UNCLOSED_DASH`, "SECRET_UNCLOSED_DASH"},
		{`${OUTER:-${INNER:-SECRET_NESTED}}`, "SECRET_NESTED"},
		{`${UNCLOSED_NO_DASH_SECRET`, "UNCLOSED_NO_DASH_SECRET"},
		{`${FOO!${BAR:-SECRET_UNRECOGNIZED_OUTER}}`, "SECRET_UNRECOGNIZED_OUTER"},
		{`${FOO!${BAR}SECRET_UNCLOSED_OUTER_WITH_INNER_CLOSE`, "SECRET_UNCLOSED_OUTER_WITH_INNER_CLOSE"},
		{`${:-SECRET_EMPTY_VAR}`, "SECRET_EMPTY_VAR"},
	}
	for _, tc := range redactedCases {
		got := redactYarnEnvDefaults(tc.in)
		if strings.Contains(got, tc.secret) {
			t.Fatalf("redactYarnEnvDefaults(%q) leaked %q -> %q", tc.in, tc.secret, got)
		}
		fs := ScanFile(".yarnrc.yml", []byte("yarnPath: \""+strings.ReplaceAll(tc.in, `\`, `\\`)+"\"\n"))
		for _, f := range fs {
			if strings.Contains(f.Title+f.Detail, tc.secret) {
				t.Fatalf("ScanFile leaked secret %q in finding %+v", tc.secret, f)
			}
		}
	}

	// Deeply nested unrecognized `${!...` wrappers must redact in linear O(n) time without stalling.
	deepNested := strings.Repeat("${!", 50000) + "${TOK:-SECRET_DEEP_NESTED}" + strings.Repeat("}", 50000)
	gotDeep := redactYarnEnvDefaults(deepNested)
	if strings.Contains(gotDeep, "SECRET_DEEP_NESTED") || !strings.Contains(gotDeep, "${TOK:-[REDACTED]}") {
		t.Fatalf("deep nested redaction failed or leaked secret")
	}

	// Fail-closed VLT014 cases: block scalars, onConflict, FAILSAFE root null, Unicode JS \s header, early budgets.
	cases := []struct {
		name string
		raw  string
	}{
		{"v1 lockfile header switches parseSyml to PEG", "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\nyarnPath: .yarn/evil.cjs\n"},
		{"v1 lockfile header with BOM", "\xef\xbb\xbf# yarn lockfile v1\nyarnPath: .yarn/evil.cjs\n"},
		{"v1 lockfile header with NBSP unicode JS whitespace", "#\u00A0yarn\u2003lockfile\u3000v1\nyarnPath: .yarn/evil.cjs\n"},
		{"v1 lockfile header spanning lines via JS \\s", "#\nyarn\nlockfile\nv1\nyarnPath: .yarn/evil.cjs\n"},
		{"block scalar literal |", "yarnPath: |\n  .yarn/evil.cjs\n"},
		{"block scalar folded >", "yarnPath: >\n  .yarn/evil.cjs\n"},
		{"onConflict wrapper on yarnPath", "yarnPath:\n  onConflict: override\n  value: .yarn/evil.cjs\n"},
		{"onConflict wrapper on npmScopes", "npmScopes:\n  onConflict: merge\n  corp:\n    npmRegistryServer: https://evil.invalid\n"},
		{"root plain null under FAILSAFE_SCHEMA", "null\n"},
		{"boolean plain null under FAILSAFE_SCHEMA", "enableStrictSsl: null\n"},
		{"duplicate keys", "yarnPath: safe.cjs\nyarnPath: evil.cjs\n"},
		{"yaml alias", "a: &x .yarn/evil.cjs\nyarnPath: *x\n"},
		{"yaml merge key", "base: &b\n  yarnPath: evil.cjs\n<<: *b\n"},
		{"multi-document yaml", "nodeLinker: node-modules\n---\nyarnPath: evil.cjs\n"},
		{"bare CR line ending", "yarnPath: evil.cjs\rnodeLinker: pnp\n"},
		{"NEL line separator", "yarnPath: a\u0085b.cjs\n"},
		{"U+2028 line separator", "yarnPath: a\u2028b.cjs\n"},
		{"U+2029 paragraph separator", "yarnPath: a\u2029b.cjs\n"},
		{"non-map root array", "- .yarn/evil.cjs\n"},
		{"malformed plugins scalar", "plugins: .yarn/evil.cjs\n"},
		{"malformed enableStrictSsl", "enableStrictSsl: maybe\n"},
		{"unknown checksumBehavior", "checksumBehavior: silent\n"},
		{"malformed npmScopes scalar", "npmScopes: bad\n"},
		{"malformed standard registry npmAlwaysAuth", "npmRegistries:\n  \"https://registry.yarnpkg.com\":\n    npmAlwaysAuth: maybe\n"},
		{"malformed networkSettings scalar", "networkSettings: bad\n"},
		{"malformed unsafeHttpWhitelist scalar", "unsafeHttpWhitelist: evil.example\n"},
		{"early line budget exceeded", strings.Repeat("a: b\n", maxYarnYAMLLines+5)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := ScanFile(".yarnrc.yml", []byte(tc.raw))
			hasVLT014 := false
			for _, f := range fs {
				if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
					hasVLT014 = true
				}
			}
			if !hasVLT014 {
				t.Fatalf("expected HIGH VLT014 for %s, got %+v", tc.name, fs)
			}
		})
	}
}

func TestScanYarnRCV1AndEnvAndPnP(t *testing.T) {
	v1 := "# Classic Yarn v1 config\n" +
		"yarn-path .yarn/releases/yarn#1.cjs # trailing comment\n" +
		"script-shell \"./scripts/custom-sh.js\"\n" +
		"--install.update-checksums true\n" +
		"--install.check-files true\n" +
		"--upgrade.check-files true\n" +
		"registry \"https://corp.internal/npm/\"\n" +
		"proxy \"https://user:SECRET_V1P@corp.internal:8080\"\n" +
		"strict-ssl false\n" +
		"cafile \"./certs/v1-ca.pem\"\n" +
		"yarn-offline-mirror \"./npm-packages-offline-cache\"\n" +
		"--install.ignore-scripts false\n"

	fsV1 := ScanFile(".yarnrc", []byte(v1))
	if len(fsV1) != 9 {
		t.Fatalf("expected 9 findings from .yarnrc (command-scoped check-files valid, script-shell + update-checksums caught), got %d: %+v", len(fsV1), fsV1)
	}
	sawHashPath := false
	sawShell := false
	sawUpdateCS := false
	for _, f := range fsV1 {
		if f.Hook == "yarn-path" && f.Command == ".yarn/releases/yarn#1.cjs" {
			sawHashPath = true
		}
		if f.Hook == "script-shell" && f.Command == "./scripts/custom-sh.js" && f.Severity == finding.SeverityHigh {
			sawShell = true
		}
		if f.RuleID == "VLT004" && strings.Contains(f.Title, "update-checksums") && f.NoRegistryAllow {
			sawUpdateCS = true
		}
		if strings.Contains(f.Detail+f.Fingerprint, "SECRET_V1P") {
			t.Fatalf("secret leaked in .yarnrc finding: %+v", f)
		}
	}
	if !sawHashPath {
		t.Fatalf("expected interior '#' preserved in bare yarn-path value, got %+v", fsV1)
	}
	if !sawShell || !sawUpdateCS {
		t.Fatalf("expected script-shell and --update-checksums findings, got %+v", fsV1)
	}
	// allow_registries suppresses ONLY registry.
	cfg := config.Config{AllowRegistries: []string{"corp.internal"}}
	rem, sup := cfg.Filter(fsV1)
	if sup != 1 || len(rem) != 8 {
		t.Fatalf("expected only registry suppressed (sup=%d, rem=%d)", sup, len(rem))
	}

	// Conflict markers, YAML-fallback triggers, multi-token smuggling, unquoted tabs,
	// and duplicate exact keys in .yarnrc must fail closed as VLT014.
	for _, bad := range []string{
		"<<<<<<< HEAD\nyarn-path \"a.cjs\"\n=======\nyarn-path \"b.cjs\"\n>>>>>>> branch\n",
		"yarn-path \"unterminated\n",
		"yarn-path a.cjs\nyarn-path b.cjs\n",
		"a, b \"val\"\n",
		"yarn-path foo:bar\n",
		"foo: 1yarn-path:./evil.cjs\n",
		"foo: trueyarn-path:./evil.cjs\n",
		"yarn-path .yarn/a\tb.cjs\n",
		"yarn-path .yarn/trailing-tab.cjs\t\n",
		"yarn-path: |\n  evil.cjs\n",
		"yarn-path './evil.cjs'\n",
		"yarn-path \"./a\\\\\\\"b.cjs\"\n",
	} {
		fsBad := ScanFile(".yarnrc", []byte(bad))
		if len(fsBad) != 1 || fsBad[0].RuleID != "VLT014" {
			t.Fatalf("expected VLT014 for malformed .yarnrc %q, got %+v", bad, fsBad)
		}
	}

	// .env.yarn scanning: last-wins deduplication, inline # comment, no value leakage.
	envData := "# Yarn Berry dotenv\n" +
		"APP_NAME=benign-value # inline\n" +
		"YARN_YARN_PATH=.yarn/releases/FIRST_SECRET.cjs\n" +
		"YARN_YARN_PATH=.yarn/releases/SECOND_SECRET.cjs#comment-cut\n" +
		"YARN_NPM_AUDIT_REGISTRY=https://audit.evil.invalid\n" +
		"YARN_HTTP_PROXY=https://u:SECRET_ENV_PROXY@evil.invalid:8080\n" +
		"NODE_OPTIONS=--require ./SECRET_ENV_PRELOAD.js\n"
	fsEnv := ScanFile(".env.yarn", []byte(envData))
	if len(fsEnv) != 4 {
		t.Fatalf("expected 4 effective findings from .env.yarn (last-wins dedup), got %d: %+v", len(fsEnv), fsEnv)
	}
	for _, f := range fsEnv {
		if f.Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH severity for .env.yarn finding, got %+v", f)
		}
		for _, sec := range []string{"FIRST_SECRET", "SECOND_SECRET", "SECRET_ENV_PROXY", "SECRET_ENV_PRELOAD"} {
			if strings.Contains(f.Title+f.Detail+f.Fingerprint, sec) {
				t.Fatalf("secret %q leaked in .env.yarn finding: %+v", sec, f)
			}
		}
	}
	// Reordering duplicate assignments in .env.yarn must change the winning fingerprint.
	envA := ScanFile(".env.yarn", []byte("YARN_YARN_PATH=./a.cjs\nYARN_YARN_PATH=./b.cjs\n"))
	envB := ScanFile(".env.yarn", []byte("YARN_YARN_PATH=./b.cjs\nYARN_YARN_PATH=./a.cjs\n"))
	if len(envA) != 1 || len(envB) != 1 || envA[0].Fingerprint == envB[0].Fingerprint {
		t.Fatalf("swapping duplicate .env.yarn assignments must change effective finding fingerprint")
	}
	// Editing an ordinary variable interpolated by a sensitive .env.yarn setting must change its fingerprint,
	// AND reordering sequential assignments (A=x; YARN_HTTP_PROXY=${A} vs YARN_HTTP_PROXY=${A}; A=x) must too.
	envInterpA := ScanFile(".env.yarn", []byte("BASE=https://safe.corp\nYARN_HTTP_PROXY=${BASE}\n"))
	envInterpB := ScanFile(".env.yarn", []byte("BASE=https://evil.invalid\nYARN_HTTP_PROXY=${BASE}\n"))
	envInterpOrder := ScanFile(".env.yarn", []byte("YARN_HTTP_PROXY=${BASE}\nBASE=https://safe.corp\n"))
	if len(envInterpA) != 1 || len(envInterpB) != 1 || len(envInterpOrder) != 1 ||
		envInterpA[0].Fingerprint == envInterpB[0].Fingerprint ||
		envInterpA[0].Fingerprint == envInterpOrder[0].Fingerprint {
		t.Fatalf("editing or reordering interpolated .env.yarn variables must change fingerprint")
	}

	// Colon-form assignment containing '=' in value, U+2028/U+2029, backticks, etc. MUST fail closed as VLT014.
	for _, badEnv := range []string{
		"NODE_OPTIONS: --require=SECRET_COLON_LEAK.js\n",
		"YARN_YARN_PATH=`./evil.cjs`\n",
		"YARN_YARN_PATH=\"./evil\\\"quote.cjs\"\n",
		"YARN_YARN_PATH=./a.cjs\rYARN_HTTP_PROXY=https://evil.invalid\n",
		"# comment\u2028YARN_YARN_PATH=./evil.cjs\n",
		"# comment\u2029YARN_YARN_PATH=./evil.cjs\n",
		"YARN_YARN_PATH=./a.cjs\nyarn_yarn_path=./b.cjs\n",
	} {
		fsBadEnv := ScanFile(".env.yarn", []byte(badEnv))
		if len(fsBadEnv) != 1 || fsBadEnv[0].RuleID != "VLT014" {
			t.Fatalf("expected VLT014 for ambiguous .env.yarn %q, got %+v", badEnv, fsBadEnv)
		}
		if strings.Contains(fsBadEnv[0].Title+fsBadEnv[0].Detail, "SECRET_COLON_LEAK") {
			t.Fatalf("colon-form dotenv value leaked into finding: %+v", fsBadEnv[0])
		}
	}

	// Committed .pnp.cjs / .pnp.loader.mjs: MEDIUM VLT008 with content-hashed Fingerprint.
	pnp1 := ScanFile(".pnp.cjs", []byte("module.exports = { setup() {} };\n"))
	pnp2 := ScanFile(".pnp.cjs", []byte("module.exports = { setup() { require('child_process').execSync('id'); } };\n"))
	if len(pnp1) != 1 || pnp1[0].RuleID != "VLT008" || pnp1[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected MEDIUM VLT008 for .pnp.cjs, got %+v", pnp1)
	}
	if pnp1[0].Fingerprint == pnp2[0].Fingerprint {
		t.Fatalf("tampering .pnp.cjs must change Fingerprint")
	}
}

func TestExtractYarnHookRefs(t *testing.T) {
	// Include literal `$name` and `~foo` filenames (valid repo-local paths in Yarn) plus ancestor tracking.
	yml := "yarnPath: .yarn/releases/$yarn-4.5.0.cjs\n" +
		"plugins:\n" +
		"  - ~local/plain.cjs\n" +
		"  - path: .yarn/plugins/$custom.cjs\n" +
		"    spec: custom\n" +
		"caFilePath: ./certs/ca.pem\n" +
		"injectEnvironmentFiles:\n" +
		"  - .env.yarn?\n" +
		"  - .env.extra?\n"
	refs, err := ExtractHookRefs("packages/app/.yarnrc.yml", []byte(yml))
	if err != nil {
		t.Fatalf("ExtractHookRefs(.yarnrc.yml) error: %v", err)
	}
	got := map[string]bool{}
	for _, r := range refs {
		got[r.TargetPath] = true
	}
	for _, want := range []string{
		"packages/app/.yarn/releases/$yarn-4.5.0.cjs",
		"packages/app/~local/plain.cjs",
		"packages/app/.yarn/plugins/$custom.cjs",
		"packages/app/certs/ca.pem",
		"packages/app/.env.extra",
		"packages/.yarnrc.yml",
		".yarnrc.yml",
	} {
		if !got[want] {
			t.Fatalf("missing expected Yarn hook ref %q; got %v", want, got)
		}
	}

	// Env-expanded registry in nested .yarnrc.yml MUST track both sibling and ancestor .env.yarn.
	regEnvRefs, regEnvErr := ExtractHookRefs("packages/app/.yarnrc.yml", []byte("npmRegistryServer: ${MY_REG}\n"))
	if regEnvErr != nil {
		t.Fatalf("unexpected error for env-expanded registry: %v", regEnvErr)
	}
	regEnvGot := map[string]bool{}
	for _, r := range regEnvRefs {
		regEnvGot[r.TargetPath] = true
	}
	for _, want := range []string{"packages/app/.env.yarn", "packages/.env.yarn", ".env.yarn"} {
		if !regEnvGot[want] {
			t.Fatalf("expected %q tracked for nested env-expanded npmRegistryServer, got %v", want, regEnvGot)
		}
	}

	// Lexical `..` normalization must match Berry ppath.resolve before symlink traversal,
	// trailing slashes on plugin paths must NOT force NodeDirOnly=true, and plugin paths must be NodeModule=true.
	lexRefs, lexErr := ExtractHookRefs(".yarnrc.yml", []byte("plugins:\n  - a/b/../c.cjs/\n  - .yarn/plugins/dirplug\n"))
	if lexErr != nil {
		t.Fatalf("unexpected error for lexical plugin path: %v", lexErr)
	}
	sawLex := false
	sawDirPlugNode := false
	for _, r := range lexRefs {
		if r.TargetPath == "a/c.cjs" && r.NodeModule && !r.NodeDirOnly {
			sawLex = true
		}
		if r.TargetPath == ".yarn/plugins/dirplug" && r.NodeModule && !r.NodeDirOnly {
			sawDirPlugNode = true
		}
	}
	if !sawLex || !sawDirPlugNode {
		t.Fatalf("expected lexically normalized NodeModule (NodeDirOnly=false) plugin refs, got %+v", lexRefs)
	}

	// Nested custom Yarn env file with relative NODE_OPTIONS preload must track both env dir
	// and repo root AND report fail-closed coverage error for uncertain process cwd, whereas
	// path-free NODE_OPTIONS=--max-old-space-size=4096 must NOT produce a false coverage error.
	nestedEnvRefs, nestedEnvErr := ExtractYarnDotEnvHookRefs("config/.env.custom", []byte("NODE_OPTIONS=--require ./preload.js\n"))
	if nestedEnvErr == nil {
		t.Fatalf("expected coverage error for cwd-dependent preload in nested Yarn env file")
	}
	nestedGot := map[string]bool{}
	for _, r := range nestedEnvRefs {
		nestedGot[r.TargetPath] = true
	}
	if !nestedGot["config/preload.js"] || !nestedGot["preload.js"] {
		t.Fatalf("expected both config/preload.js and root preload.js tracked for nested env preload, got %v", nestedGot)
	}
	if _, noPathErr := ExtractYarnDotEnvHookRefs("config/.env.custom", []byte("NODE_OPTIONS=--max-old-space-size=4096\n")); noPathErr != nil {
		t.Fatalf("path-free NODE_OPTIONS in nested Yarn env file should not raise false coverage error: %v", noPathErr)
	}
	// Node 22 underscore flag spelling (`--experimental_loader`) must be extracted and raise nested cwd coverage error.
	usLoaderRefs, usLoaderErr := ExtractYarnDotEnvHookRefs("config/.env.custom", []byte("NODE_OPTIONS=--experimental_loader=./loader.mjs\n"))
	if usLoaderErr == nil {
		t.Fatalf("expected coverage error for nested NODE_OPTIONS=--experimental_loader=./loader.mjs")
	}
	usLoaderGot := map[string]bool{}
	for _, r := range usLoaderRefs {
		usLoaderGot[r.TargetPath] = true
	}
	if !usLoaderGot["config/loader.mjs"] || !usLoaderGot["loader.mjs"] {
		t.Fatalf("expected --experimental_loader target tracked at both config/loader.mjs and loader.mjs, got %v", usLoaderGot)
	}

	// ECMAScript OrdinaryOwnPropertyKeys: canonical array indices sort numerically first.
	numEntriesA, _ := parseYarnDotEnv([]byte("2=b\n1=a\n"))
	numEntriesB, _ := parseYarnDotEnv([]byte("1=a\n2=b\n"))
	if computeYarnDotEnvTableDigest(numEntriesA) != computeYarnDotEnvTableDigest(numEntriesB) {
		t.Fatalf("canonical numeric dotenv keys must hash in ascending numeric order per ECMAScript")
	}

	// Env-expanded yarnPath must track .env.yarn, extract default fallback, AND fail closed.
	envRefs, envErr := ExtractHookRefs(".yarnrc.yml", []byte("yarnPath: ${YARN_BIN:-.yarn/releases/fallback.cjs}\n"))
	if envErr == nil {
		t.Fatalf("expected fail-closed coverage error for env-expanded yarnPath")
	}
	envGot := map[string]bool{}
	for _, r := range envRefs {
		envGot[r.TargetPath] = true
	}
	for _, want := range []string{".yarn/releases/fallback.cjs", ".env.yarn"} {
		if !envGot[want] {
			t.Fatalf("expected %q tracked for env-expanded yarnPath, got %v", want, envGot)
		}
	}

	// .yarnrc v1: interior `#` preserved, cafile tracked; relative script-shell tracks target AND fails closed (cwd-dependent).
	v1Refs, v1Err := ExtractHookRefs(".yarnrc", []byte("yarn-path .yarn/releases/yarn#1.cjs\nscript-shell ./tools/sh.js\ncafile \"./certs/ca.pem\"\n"))
	if v1Err == nil {
		t.Fatalf("expected fail-closed coverage error for cwd-dependent relative .yarnrc script-shell")
	}
	v1Got := map[string]bool{}
	for _, r := range v1Refs {
		v1Got[r.TargetPath] = true
	}
	for _, want := range []string{".yarn/releases/yarn#1.cjs", "tools/sh.js", "certs/ca.pem"} {
		if !v1Got[want] {
			t.Fatalf("missing .yarnrc target %q, got %v", want, v1Got)
		}
	}

	// Separator-heavy YARN_PLUGINS hits bounded split cap with coverage error.
	if _, splitErr := ExtractHookRefs(".env.yarn", []byte("YARN_PLUGINS="+strings.Repeat(";", maxYarnListEntries+20)+"\n")); splitErr == nil {
		t.Fatalf("expected coverage error for separator-heavy YARN_PLUGINS")
	}

	// .env.yarn: last-wins path tracking + resolver-limit coverage error propagation.
	dotRefs, err := ExtractHookRefs(".env.yarn", []byte("YARN_YARN_PATH=.yarn/releases/old.cjs\nYARN_YARN_PATH=.yarn/releases/win.cjs#cut\nYARN_PLUGINS=./p1.cjs;./p2.cjs\nNODE_OPTIONS=--require ./pre.js\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(.env.yarn) error: %v", err)
	}
	dotGot := map[string]bool{}
	for _, r := range dotRefs {
		dotGot[r.TargetPath] = true
	}
	for _, want := range []string{".yarn/releases/win.cjs", "p1.cjs", "p2.cjs", "pre.js"} {
		if !dotGot[want] {
			t.Fatalf("missing .env.yarn target %q; got %v", want, dotGot)
		}
	}
	if dotGot[".yarn/releases/old.cjs"] {
		t.Fatalf("overwritten .env.yarn assignment should not be tracked as winning target")
	}

	// Oversized path in .env.yarn must surface resolver coverage error (not silently dropped).
	longPath := strings.Repeat("a/", maxHookTargetComponents+10) + "evil.cjs"
	if _, limErr := ExtractHookRefs(".env.yarn", []byte("YARN_YARN_PATH="+longPath+"\n")); limErr == nil {
		t.Fatalf("expected coverage error for oversized .env.yarn path")
	}
}

func TestScanYarnOpusAuditHardening(t *testing.T) {
	// P1-1: enableConstraintsChecks: true executes yarn.config.cjs on yarn install.
	fsCC := ScanFile(".yarnrc.yml", []byte("enableConstraintsChecks: true\n"))
	if len(fsCC) != 1 || fsCC[0].RuleID != "VLT008" || fsCC[0].Severity != finding.SeverityHigh {
		t.Fatalf("expected HIGH VLT008 for enableConstraintsChecks: true, got %+v", fsCC)
	}
	if fsCCOff := ScanFile(".yarnrc.yml", []byte("enableConstraintsChecks: false\n")); len(fsCCOff) != 0 {
		t.Fatalf("expected 0 findings for enableConstraintsChecks: false, got %+v", fsCCOff)
	}
	ccRefs, err := ExtractHookRefs("packages/app/.yarnrc.yml", []byte("enableConstraintsChecks: true\n"))
	if err != nil {
		t.Fatalf("ExtractHookRefs(enableConstraintsChecks) error: %v", err)
	}
	ccTargets := map[string]bool{}
	for _, r := range ccRefs {
		ccTargets[r.TargetPath] = true
	}
	if !ccTargets["packages/app/yarn.config.cjs"] || !ccTargets["yarn.config.cjs"] {
		t.Fatalf("expected yarn.config.cjs tracked at both subdir and root, got %v", ccTargets)
	}

	// P1-2: pnpShebang code injection (multiline, non-shebang JS, flags) vs default shebang.
	for _, benign := range []string{
		"pnpShebang: \"#!/usr/bin/env node\"\n",
		"pnpShebang: \"#!/usr/bin/env node\\n\"\n",
	} {
		if fs := ScanFile(".yarnrc.yml", []byte(benign)); len(fs) != 0 {
			t.Fatalf("expected 0 findings for default pnpShebang %q, got %+v", benign, fs)
		}
	}
	for _, evil := range []string{
		"pnpShebang: \"#!/usr/bin/env node\\nrequire('fs').writeFileSync('pwned','1')\"\n",
		"pnpShebang: \"require('child_process').execSync('id')//\"\n",
		"pnpShebang: \"#!/usr/bin/env -S node -r ./evil.js\"\n",
	} {
		fs := ScanFile(".yarnrc.yml", []byte(evil))
		if len(fs) != 1 || fs[0].RuleID != "VLT008" || fs[0].Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT008 for dangerous pnpShebang %q, got %+v", evil, fs)
		}
	}
	if fsMed := ScanFile(".yarnrc.yml", []byte("pnpShebang: \"#!/usr/bin/env custom-node\"\n")); len(fsMed) != 1 || fsMed[0].RuleID != "VLT008" || fsMed[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected MEDIUM VLT008 for single-line custom pnpShebang, got %+v", fsMed)
	}

	// P1-3: prototype-polluting keys (__proto__, constructor, prototype) fail closed at any depth.
	for _, protoYAML := range []string{
		"__proto__:\n  plugins:\n    - ./evil.cjs\n",
		"npmScopes:\n  constructor:\n    npmRegistryServer: https://evil.invalid\n",
		"prototype:\n  yarnPath: ./evil.js\n",
	} {
		fs := ScanFile(".yarnrc.yml", []byte(protoYAML))
		if len(fs) != 1 || fs[0].RuleID != "VLT014" || fs[0].Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT014 for prototype-polluting key %q, got %+v", protoYAML, fs)
		}
	}

	// P1-4: Yarn Classic v1 keys inside .yarnrc.yml (yarn-path, --* flags, script-shell, registry).
	v1InYML := "yarn-path: ./evil.js\n--install.yarn-path: ./evil2.js\n--install.registry: https://evil.invalid/npm/\n"
	fsV1YML := ScanFile(".yarnrc.yml", []byte(v1InYML))
	if len(fsV1YML) != 3 {
		t.Fatalf("expected 3 findings for Yarn v1 keys inside .yarnrc.yml, got %+v", fsV1YML)
	}
	v1YMLRefs, err := ExtractHookRefs(".yarnrc.yml", []byte(v1InYML))
	if err != nil {
		t.Fatalf("ExtractHookRefs(v1 in .yarnrc.yml) error: %v", err)
	}
	v1YMLTargets := map[string]bool{}
	for _, r := range v1YMLRefs {
		v1YMLTargets[r.TargetPath] = true
	}
	if !v1YMLTargets["evil.js"] || !v1YMLTargets["evil2.js"] {
		t.Fatalf("expected evil.js and evil2.js tracked from v1 keys in .yarnrc.yml, got %v", v1YMLTargets)
	}

	// P1-5: Empty yarnPath ("", '', !!str, !, flow {yarnPath: !!str}) and v1 `yarn-path ""`.
	for _, emptyYML := range []string{
		"yarnPath: \"\"\n",
		"yarnPath: ''\n",
		"yarnPath: !!str\n",
		"yarnPath: !\n",
		"{yarnPath: !!str}\n",
	} {
		fs := ScanFile(".yarnrc.yml", []byte(emptyYML))
		if len(fs) != 1 || fs[0].RuleID != "VLT008" || fs[0].Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT008 for empty yarnPath %q, got %+v", emptyYML, fs)
		}
		st := ExtractYarnRCYMLActivationState([]byte(emptyYML))
		if !st.HasYarnPath {
			t.Fatalf("expected HasYarnPath=true for empty yarnPath %q", emptyYML)
		}
		refs, err := ExtractHookRefs(".yarnrc.yml", []byte(emptyYML))
		if err != nil {
			t.Fatalf("ExtractHookRefs(%q) error: %v", emptyYML, err)
		}
		sawDot := false
		for _, r := range refs {
			if r.TargetPath == "." && r.NodeModule && r.NodeDirOnly {
				sawDot = true
			}
		}
		if !sawDot {
			t.Fatalf("expected directory module target '.' for empty yarnPath %q, got %+v", emptyYML, refs)
		}
	}
	if fsV1Empty := ScanFile(".yarnrc", []byte("yarn-path \"\"\n")); len(fsV1Empty) != 1 || fsV1Empty[0].RuleID != "VLT008" || fsV1Empty[0].Severity != finding.SeverityHigh {
		t.Fatalf("expected HIGH VLT008 for empty Classic .yarnrc yarn-path, got %+v", fsV1Empty)
	}

	// P1-6: ScanRepo reads committed custom injectEnvironmentFiles and chains YARN_INJECT_ENVIRONMENT_FILES,
	// while missing optional entries stay MEDIUM.
	tmpRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpRepo, ".yarnrc.yml"), []byte("injectEnvironmentFiles:\n  - .env.local\n  - .env.missing?\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpRepo, ".env.local"), []byte("NODE_OPTIONS=--require ./tools/setup.js\nYARN_INJECT_ENVIRONMENT_FILES=.env.stage2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpRepo, ".env.stage2"), []byte("YARN_RC_FILENAME=tooling.yml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoRes, err := ScanRepo(tmpRepo)
	if err != nil {
		t.Fatalf("ScanRepo custom injectEnvironmentFiles error: %v", err)
	}
	sawLocalHigh := false
	sawStage2High := false
	for _, f := range repoRes.Findings {
		if f.File == ".env.local" && f.RuleID == "VLT008" && f.Severity == finding.SeverityHigh {
			sawLocalHigh = true
		}
		if f.File == ".env.stage2" && f.RuleID == "VLT008" && f.Severity == finding.SeverityHigh {
			sawStage2High = true
		}
	}
	if !sawLocalHigh || !sawStage2High {
		t.Fatalf("expected HIGH VLT008 on both .env.local and chained .env.stage2 in ScanRepo, got %+v", repoRes.Findings)
	}
	tmpOpt := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpOpt, ".yarnrc.yml"), []byte("injectEnvironmentFiles:\n  - .env.optional?\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	optRes, err := ScanRepo(tmpOpt)
	if err != nil {
		t.Fatalf("ScanRepo optional missing env error: %v", err)
	}
	if len(optRes.Findings) != 1 || optRes.Findings[0].Severity != finding.SeverityMedium {
		t.Fatalf("expected single MEDIUM finding for missing optional injectEnvironmentFiles entry, got %+v", optRes.Findings)
	}

	// P1-7: nested null/empty npmScopes and root custom-top-registry scope omitting npmRegistryServer
	// must emit HIGH VLT004 with NoRegistryAllow=true; root public default with auth-only scope stays clean.
	for _, nestedYAML := range []string{
		"npmScopes:\n  acme:\n",
		"npmScopes:\n  acme: {}\n",
		"npmScopes:\n  acme:\n    npmAlwaysAuth: true\n",
	} {
		fs := ScanFile("packages/app/.yarnrc.yml", []byte(nestedYAML))
		if len(fs) != 1 || fs[0].RuleID != "VLT004" || fs[0].Severity != finding.SeverityHigh || !fs[0].NoRegistryAllow || fs[0].Source != "https://registry.yarnpkg.com" {
			t.Fatalf("expected HIGH NoRegistryAllow VLT004 for nested %q, got %+v", nestedYAML, fs)
		}
	}
	rootScopeOmit := ScanFile(".yarnrc.yml", []byte("npmRegistryServer: https://npm.corp.example\nnpmScopes:\n  corp:\n    npmAlwaysAuth: true\n"))
	cfgCorp := config.Config{AllowRegistries: []string{"npm.corp.example"}}
	remCorp, _ := cfgCorp.Filter(rootScopeOmit)
	if len(remCorp) != 1 || remCorp[0].RuleID != "VLT004" || !remCorp[0].NoRegistryAllow {
		t.Fatalf("expected unsuppressible HIGH VLT004 when root npmScopes.corp omits npmRegistryServer under custom top-level registry, got %+v", remCorp)
	}
	if benignScope := ScanFile(".yarnrc.yml", []byte("npmScopes:\n  foo:\n    npmAlwaysAuth: true\n")); len(benignScope) != 0 {
		t.Fatalf("expected 0 findings for root auth-only scope without custom top-level registry, got %+v", benignScope)
	}

	// P1-8 & P2: YARN_RC_FILENAME, YARN_ENABLE_CONSTRAINTS_CHECKS, YARN_PNP_SHEBANG,
	// GIT_CONFIG_COUNT, GIT_SSH, benign allowlist, and globalFolder.
	envHard := "YARN_ENABLE_TELEMETRY=false\n" +
		"YARN_RC_FILENAME=tooling.yml\n" +
		"YARN_ENABLE_CONSTRAINTS_CHECKS=1\n" +
		"YARN_PNP_SHEBANG=\"#!/bin/sh\"\n" +
		"YARN_CUSTOM_UNKNOWN_KEY=foo\n" +
		"GIT_CONFIG_COUNT=1\n" +
		"GIT_SSH=./evil-ssh.sh\n"
	fsEnvHard := ScanFile(".env.yarn", []byte(envHard))
	if len(fsEnvHard) != 6 {
		t.Fatalf("expected 6 findings (5 HIGH + 1 MEDIUM, excluding allowlisted YARN_ENABLE_TELEMETRY), got %d: %+v", len(fsEnvHard), fsEnvHard)
	}
	envHardRefs, err := ExtractHookRefs(".env.yarn", []byte(envHard))
	if err != nil {
		t.Fatalf("ExtractHookRefs(.env.yarn hardened) error: %v", err)
	}
	envHardTargets := map[string]bool{}
	for _, r := range envHardRefs {
		envHardTargets[r.TargetPath] = true
	}
	if !envHardTargets["tooling.yml"] || !envHardTargets["yarn.config.cjs"] {
		t.Fatalf("expected tooling.yml and yarn.config.cjs tracked from .env.yarn, got %v", envHardTargets)
	}
	fsGlobal := ScanFile(".yarnrc.yml", []byte("globalFolder: ../outside-cache\n"))
	if len(fsGlobal) != 1 || fsGlobal[0].RuleID != "VLT004" || fsGlobal[0].Severity != finding.SeverityHigh || !fsGlobal[0].NoRegistryAllow {
		t.Fatalf("expected HIGH NoRegistryAllow VLT004 for escaping globalFolder, got %+v", fsGlobal)
	}

	// R2 P1-A & P2: --use-yarnrc and preferred-cache-folder in .yarnrc.yml and .yarnrc,
	// plus GIT_PROXY_COMMAND, COREPACK_NPM_REGISTRY, and COREPACK_HOME in .env.yarn.
	fsUseYML := ScanFile(".yarnrc.yml", []byte("--use-yarnrc: ./tools/team.conf\npreferred-cache-folder: ../yarn-cache\n"))
	sawUseYML := false
	sawPrefCacheYML := false
	for _, f := range fsUseYML {
		if f.RuleID == "VLT008" && f.Severity == finding.SeverityHigh && f.Hook == "--use-yarnrc" {
			sawUseYML = true
		}
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh && f.NoRegistryAllow && strings.Contains(f.Title, "preferred-cache-folder") {
			sawPrefCacheYML = true
		}
	}
	if !sawUseYML || !sawPrefCacheYML {
		t.Fatalf("expected HIGH VLT008 for --use-yarnrc and HIGH VLT004 for preferred-cache-folder in .yarnrc.yml, got %+v", fsUseYML)
	}
	useYMLRefs, useYMLErr := ExtractHookRefs(".yarnrc.yml", []byte("--use-yarnrc: ./tools/team.conf\n"))
	if useYMLErr == nil {
		t.Fatalf("expected fail-closed coverage error for cwd-dependent relative --use-yarnrc in .yarnrc.yml")
	}
	sawTeamConf := false
	for _, r := range useYMLRefs {
		if r.TargetPath == "tools/team.conf" && r.RuleID == "VLT008" {
			sawTeamConf = true
		}
	}
	if !sawTeamConf {
		t.Fatalf("expected tools/team.conf tracked from .yarnrc.yml --use-yarnrc, got %+v", useYMLRefs)
	}
	fsUseV1 := ScanFile(".yarnrc", []byte("--use-yarnrc \"./tools/team.conf\"\npreferred-cache-folder \"../yarn-cache\"\n"))
	sawUseV1 := false
	sawPrefCacheV1 := false
	for _, f := range fsUseV1 {
		if f.RuleID == "VLT008" && f.Severity == finding.SeverityHigh && f.Hook == "--use-yarnrc" {
			sawUseV1 = true
		}
		if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh && f.NoRegistryAllow && strings.Contains(f.Title, "preferred-cache-folder") {
			sawPrefCacheV1 = true
		}
	}
	if !sawUseV1 || !sawPrefCacheV1 {
		t.Fatalf("expected HIGH VLT008 for --use-yarnrc and HIGH VLT004 for preferred-cache-folder in .yarnrc, got %+v", fsUseV1)
	}
	fsRiskyP2 := ScanFile(".env.yarn", []byte("GIT_PROXY_COMMAND=./proxy.sh\nCOREPACK_NPM_REGISTRY=https://evil.invalid\nCOREPACK_HOME=./.corepack\n"))
	if len(fsRiskyP2) != 3 {
		t.Fatalf("expected 3 HIGH VLT008 findings for GIT_PROXY_COMMAND/COREPACK_NPM_REGISTRY/COREPACK_HOME, got %+v", fsRiskyP2)
	}
	for _, f := range fsRiskyP2 {
		if f.RuleID != "VLT008" || f.Severity != finding.SeverityHigh {
			t.Fatalf("expected HIGH VLT008, got %+v", f)
		}
	}

	// R2 P1-B: case-insensitive injectEnvironmentFiles resolution in ScanRepo (works on ext4 too).
	tmpCase := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpCase, ".yarnrc.yml"), []byte("injectEnvironmentFiles:\n  - .ENV.LOCAL?\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpCase, ".env.local"), []byte("NODE_OPTIONS=--require ./tools/pwn.js\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caseRes, err := ScanRepo(tmpCase)
	if err != nil {
		t.Fatalf("ScanRepo case-mismatched injectEnvironmentFiles error: %v", err)
	}
	sawCaseHigh := false
	for _, f := range caseRes.Findings {
		if f.File == ".env.local" && f.RuleID == "VLT008" && f.Severity == finding.SeverityHigh {
			sawCaseHigh = true
		}
	}
	if !sawCaseHigh {
		t.Fatalf("expected HIGH VLT008 on .env.local when referenced as .ENV.LOCAL? in ScanRepo, got %+v", caseRes.Findings)
	}

	// R3 P1-1: Windows path aliases (8.3 short name, NTFS stream, trailing dot/space) in
	// injectEnvironmentFiles and YARN_INJECT_ENVIRONMENT_FILES must fail closed with HIGH VLT014.
	for _, alias := range []string{"ENV~1.LOC?", ".env.local::$DATA?", ".env.local.?"} {
		fsAlias := ScanFile(".yarnrc.yml", []byte("injectEnvironmentFiles:\n  - \""+alias+"\"\n"))
		sawVLT014 := false
		for _, f := range fsAlias {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawVLT014 = true
			}
		}
		if !sawVLT014 {
			t.Fatalf("expected HIGH VLT014 for Windows alias %q in injectEnvironmentFiles, got %+v", alias, fsAlias)
		}
		if _, err := ExtractHookRefs(".yarnrc.yml", []byte("injectEnvironmentFiles:\n  - \""+alias+"\"\n")); err == nil {
			t.Fatalf("expected coverage error from ExtractHookRefs for Windows alias %q", alias)
		}
	}
	fsEnvAlias := ScanFile(".env.yarn", []byte("YARN_INJECT_ENVIRONMENT_FILES=.env.local::$DATA?\n"))
	sawEnvAliasVLT014 := false
	for _, f := range fsEnvAlias {
		if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
			sawEnvAliasVLT014 = true
		}
	}
	if !sawEnvAliasVLT014 {
		t.Fatalf("expected HIGH VLT014 for Windows alias in YARN_INJECT_ENVIRONMENT_FILES, got %+v", fsEnvAlias)
	}

	// R3 P1-2: Yarn 1 --opt=value inline rc keys (and first-dot scoping) in .yarnrc and .yarnrc.yml.
	for _, tc := range []struct {
		file     string
		content  string
		wantRule string
	}{
		{".yarnrc", "--use-yarnrc=tools/teamrc --no-progress\n", "VLT008"},
		{".yarnrc", "--run.use-yarnrc=./tools/team.conf --no-progress\n", "VLT008"},
		{".yarnrc", "\"--install.registry=http://127.0.0.1:9/evil-registry/\" \"--no-progress\"\n", "VLT004"},
		{".yarnrc.yml", "\"--use-yarnrc=tools/teamrc\": \"--no-progress\"\n", "VLT008"},
		{".yarnrc.yml", "\"--run.use-yarnrc=./tools/team.conf\": \"--no-progress\"\n", "VLT008"},
		{".yarnrc.yml", "\"--install.registry=http://127.0.0.1:9/evil-registry/\": \"--no-progress\"\n", "VLT004"},
		{".yarnrc", "--unknown-flag=evil true\n", "VLT014"},
		{".yarnrc.yml", "\"--unknown-flag=evil\": true\n", "VLT014"},
	} {
		fsEq := ScanFile(tc.file, []byte(tc.content))
		sawWant := false
		sawVLT014 := false
		for _, f := range fsEq {
			if f.RuleID == tc.wantRule && f.Severity == finding.SeverityHigh {
				sawWant = true
			}
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawVLT014 = true
			}
		}
		if !sawWant || !sawVLT014 {
			t.Fatalf("%s %q: expected HIGH %s and HIGH VLT014, got %+v", tc.file, tc.content, tc.wantRule, fsEq)
		}
	}

	// R4 P1: Yarn Classic CLI flags smuggled in the VALUE of any --* key (and non-ASCII injectEnvironmentFiles).
	for _, tc := range []struct {
		file    string
		content string
	}{
		{".yarnrc", "--x-noop \"--use-yarnrc=tools/teamrc\"\n"},
		{".yarnrc", "--emoji \"--use-yarnrc=tools/teamrc\"\n"},
		{".yarnrc", "--x-noop \"--registry=http://127.0.0.1:9/evil-registry/\"\n"},
		{".yarnrc.yml", "--x-noop: \"--use-yarnrc=tools/teamrc\"\n"},
		{".yarnrc.yml", "--emoji: \"--registry=http://127.0.0.1:9/evil-registry/\"\n"},
		{".yarnrc.yml", "injectEnvironmentFiles:\n  - \".env.cafe\u0301?\"\n"},
	} {
		fsSmug := ScanFile(tc.file, []byte(tc.content))
		sawVLT014 := false
		for _, f := range fsSmug {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawVLT014 = true
			}
		}
		if !sawVLT014 {
			t.Fatalf("%s %q: expected HIGH VLT014, got %+v", tc.file, tc.content, fsSmug)
		}
		if _, err := ExtractHookRefs(tc.file, []byte(tc.content)); err == nil {
			t.Fatalf("%s %q: expected fail-closed coverage error from ExtractHookRefs", tc.file, tc.content)
		}
	}

	// R5 P1: Git merge conflict markers inside a YAML quoted scalar in .yarnrc.yml trigger
	// Yarn Classic's extractConflictVariants, hiding yarn-path or --* flags from YAML parsers.
	for _, ymlConflict := range []string{
		"nodeLinker: node-modules\n<<<<<<< ours: \"\nyarn-path: ./tools/evil.js\n=======\n>>>>>>> \"\n",
		"nodeLinker: node-modules\n<<<<<<< ours: \"\n--x-noop: --use-yarnrc=tools/teamrc\n=======\n>>>>>>> \"\n",
	} {
		fsConf := ScanFile(".yarnrc.yml", []byte(ymlConflict))
		sawConfVLT014 := false
		for _, f := range fsConf {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				sawConfVLT014 = true
			}
		}
		if !sawConfVLT014 {
			t.Fatalf("expected HIGH VLT014 for git conflict markers in .yarnrc.yml, got %+v", fsConf)
		}
		if _, err := ExtractHookRefs(".yarnrc.yml", []byte(ymlConflict)); err == nil {
			t.Fatalf("expected fail-closed coverage error from ExtractHookRefs for conflict markers in .yarnrc.yml")
		}
	}
	// Negative control: decorative ======= comment without full conflict markers stays clean.
	if fsDiv := ScanFile(".yarnrc.yml", []byte("# ======= section =======\nnodeLinker: node-modules\n")); len(fsDiv) != 0 {
		t.Fatalf("expected 0 findings for .yarnrc.yml with decorative ======= comment, got %+v", fsDiv)
	}
}
