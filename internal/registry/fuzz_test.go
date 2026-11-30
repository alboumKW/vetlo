package registry

import (
	"math"
	"testing"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

func FuzzCVSSScoring(f *testing.F) {
	seeds := []string{
		"AV:N/AC:L/Au:N/C:C/I:C/A:C",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:L",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
		"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/E:U/MAV:A",
		"",
		"CVSS:3.1/",
		"CVSS:4.0/AV:N/AV:L",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, vec string) {
		check := func(name string, score float64, ok bool) {
			if !ok {
				return
			}
			if math.IsNaN(score) || math.IsInf(score, 0) || score < 0.0 || score > 10.0 {
				t.Fatalf("%s(%q) produced out-of-range score %v", name, vec, score)
			}
		}
		s2, ok2 := computeCVSS2BaseScore(vec)
		check("CVSS2", s2, ok2)
		s3, ok3 := computeCVSS3BaseScore(vec)
		check("CVSS3", s3, ok3)
		s4, ok4 := computeCVSS4BaseScore(vec)
		check("CVSS4", s4, ok4)
	})
}

func FuzzOSVRangesAndVersions(f *testing.F) {
	seeds := []struct{ a, b string }{
		{"1.0.0", "1.0.1"},
		{"v1.2.3-alpha.1", "v1.2.3-alpha.beta"},
		{"1.0.0+build.1", "1.0.0+build.2"},
		{"2!1.0.0a1.post2.dev3+local.1", "2!1.0.0a1.post2+local.2"},
		{"1.0.0.0", "1.0"},
		{"0.0.0-20260101000000-abcdef123456", "0.0.0-20260102000000-abcdef123456"},
		{"", "0"},
		{"999999999999999999999999999999.0.0", "1.0.0"},
	}
	for _, s := range seeds {
		f.Add(s.a, s.b)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		// Semver reflexivity & antisymmetry
		if cAA, okAA := compareSemver(a, a); okAA && cAA != 0 {
			t.Fatalf("compareSemver(%q, %q) = %d, want 0", a, a, cAA)
		}
		cAB, okAB := compareSemver(a, b)
		cBA, okBA := compareSemver(b, a)
		if okAB != okBA {
			t.Fatalf("compareSemver parse asymmetry on (%q, %q): %v vs %v", a, b, okAB, okBA)
		}
		if okAB && cAB != -cBA {
			t.Fatalf("compareSemver antisymmetry violation on (%q, %q): %d vs %d", a, b, cAB, cBA)
		}

		// PEP 440 reflexivity & antisymmetry
		if pAA, okAA := comparePEP440(a, a); okAA && pAA != 0 {
			t.Fatalf("comparePEP440(%q, %q) = %d, want 0", a, a, pAA)
		}
		pAB, okPAB := comparePEP440(a, b)
		pBA, okPBA := comparePEP440(b, a)
		if okPAB != okPBA {
			t.Fatalf("comparePEP440 parse asymmetry on (%q, %q): %v vs %v", a, b, okPAB, okPBA)
		}
		if okPAB && pAB != -pBA {
			t.Fatalf("comparePEP440 antisymmetry violation on (%q, %q): %d vs %d", a, b, pAB, pBA)
		}

		// Evaluate OSV ranges across ecosystems
		rngs := []osvRange{
			{Type: "SEMVER", Events: []osvRangeEvent{{Introduced: a}, {Fixed: b}}},
			{Type: "ECOSYSTEM", Events: []osvRangeEvent{{Introduced: a}, {LastAffected: b}}},
		}
		for _, eco := range []lockfile.Ecosystem{lockfile.EcosystemNPM, lockfile.EcosystemCargo, lockfile.EcosystemGo, lockfile.EcosystemPyPI} {
			for _, r := range rngs {
				_ = evaluateOSVRange(eco, a, r)
				_ = evaluateOSVRange(eco, b, r)
			}
		}
	})
}

func FuzzGoSumDB(f *testing.F) {
	v, ok := parseGoSumDBVerifierKey(defaultGoSumDBKey)
	if !ok {
		f.Fatal("failed to parse default Go sumdb verifier key")
	}
	seeds := []struct {
		raw, mod, ver string
	}{
		{"12345\nexample.com/mod v1.0.0 h1:abc=\nexample.com/mod v1.0.0/go.mod h1:def=\n\ngo.sum database tree\n72491706\nabcd\n\n\u2014 sum.golang.org Az3grg==\n", "example.com/mod", "v1.0.0"},
		{defaultGoSumDBKey, "github.com/User/Repo", "v1.2.3-rc.1"},
		{"", "", ""},
		{"0\n\n\n", "a/b", "v0.0.0"},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.mod, s.ver)
	}
	f.Fuzz(func(t *testing.T, raw, mod, ver string) {
		_, _ = parseGoSumDBVerifierKey(raw)
		_, _ = parseGoSumLookupResponse(raw, mod, ver, v)
		_ = verifyGoSumNoteSignature(v, []byte(mod), raw)
		_ = escapeGoModulePath(mod)
		_ = escapeGoProxyModulePath(mod)
		_ = parseGoSemver(ver)

		// Strict weak ordering irreflexivity & asymmetry for compareGoVersionLess
		if compareGoVersionLess(ver, ver) {
			t.Fatalf("compareGoVersionLess(%q, %q) = true, want false", ver, ver)
		}
		if compareGoVersionLess(mod, ver) && compareGoVersionLess(ver, mod) {
			t.Fatalf("compareGoVersionLess asymmetry violation on (%q, %q)", mod, ver)
		}
	})
}

func FuzzRegistryURLHelpers(f *testing.F) {
	seeds := []string{
		"https://files.pythonhosted.org/packages/aa/bb/pkg-1.0.0.tar.gz",
		"https://static.crates.io/crates/serde/serde-1.0.0.crate",
		"https://user:pass@evil.example/pkg.tgz?token=secret",
		"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"url=https://files.pythonhosted.org/a.whl;sha256:abcd",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _ = normalizePyPIArtifactURL(raw)
		_, _ = parsePyPIArtifactSHA256Map(raw)
		_ = isLiveCratesHost(raw)
		_ = isConfirmedRegistryURL(lockfile.EcosystemNPM, raw)
		_ = isConfirmedRegistryURL(lockfile.EcosystemPyPI, raw)
		_ = isConfirmedRegistryURL(lockfile.EcosystemCargo, raw)
		_ = isConfirmedRegistryURL(lockfile.EcosystemGo, raw)
		_ = redactVersionOrURL(raw)
	})
}
