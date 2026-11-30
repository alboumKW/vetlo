package config

import (
	"testing"
)

func FuzzParseConfig(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"min_age":"7d","fail_on":"high","fail_on_unverified":true,"private_packages":["@myorg/*","npm:internal-*"],"allow_registries":["npm.corp.internal"],"allow_rules":["VLT010"],"ignore_paths":["tests/fixtures/"]}`),
		[]byte(`{"unknown_key": true}`),
		[]byte(`{"allow_hooks":[{"file":"package.json","hook":"postinstall","command":"node setup.js"}]}`),
		[]byte(`{"min_age":"-5d"}`),
		[]byte(`{"allow_registries":["https://user:pass@evil.example/path"]}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			return
		}
		_ = cfg.IsPrivatePackage("npm", "@myorg/pkg")
		_ = cfg.IsPackageAllowed("npm", "chalk")
		_ = cfg.IsRegistryAllowed("https://npm.corp.internal/pkg.tgz")
		_ = cfg.ShouldIgnorePath("tests/fixtures/a.js")
	})
}

func FuzzParseDuration(f *testing.F) {
	seeds := []string{"0", "7d", "24h", "30m", "2w", "1d12h", "-1d", "999999999999999d", "1.5d", ""}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		d, err := ParseDuration(raw)
		if err == nil && d < 0 {
			t.Fatalf("ParseDuration(%q) returned negative duration %v", raw, d)
		}
	})
}
