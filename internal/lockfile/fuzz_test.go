package lockfile

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func FuzzParseNPMLock(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"name":"a","lockfileVersion":3,"packages":{"":{"name":"a"},"node_modules/chalk":{"version":"5.3.0","resolved":"https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz","integrity":"sha512-abc"}}}`),
		[]byte(`{"name":"a","lockfileVersion":1,"dependencies":{"foo":{"version":"1.0.0","resolved":"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz","dependencies":{"bar":{"version":"file:../bar"}}}}}`),
		[]byte(`{"packages":{"node_modules/@scope/pkg":{"version":"1.0.0","resolved":"https://npm.jsr.io/~/11/@jsr/scope__pkg/1.0.0.tgz"}}}`),
		[]byte(`{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/a":{"version":"2.0.0"}}}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseNPMLock("package-lock.json", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemNPM {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
		}
	})
}

func FuzzParsePNPMLock(f *testing.F) {
	seeds := [][]byte{
		[]byte("lockfileVersion: '9.0'\npackages:\n  chalk@5.3.0:\n    resolution: {integrity: sha512-abc}\n"),
		[]byte("lockfileVersion: '6.0'\npackages:\n  /@scope/pkg@1.2.3(react@18.0.0):\n    resolution:\n      integrity: sha512-xyz\n      tarball: https://evil.example/pkg.tgz\n"),
		[]byte(`{"lockfileVersion":"9.0","packages":{"chalk@5.3.0":{"resolution":{"integrity":"sha512-abc"}}}}`),
		[]byte("lockfileVersion: '9.0'\npackages:\n  foo@https://evil.example/a.tgz:\n    resolution: {tarball: https://evil.example/a.tgz, registry: https://evil.example}\n"),
		[]byte("lockfileVersion: '9.0'\npackages:\n  &a foo@1.0.0:\n    resolution: *a\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parsePNPMLock("pnpm-lock.yaml", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemNPM {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
		}
	})
}

func FuzzParseYarnLock(f *testing.F) {
	sum := strings.Repeat("a", 128)
	for _, s := range []string{
		"# yarn lockfile v1\n\n\nchalk@^5.0.0, \"c@npm:chalk@^5.0.0\":\n  version \"5.3.0\"\n  resolved \"https://registry.yarnpkg.com/chalk/-/chalk-5.3.0.tgz#71a831146ee02732b4a61d2d3c11204564753454\"\n  integrity sha512-abc==\n  dependencies:\n    ms \"^2.1.3\"\n",
		"\"x@git+ssh://git@github.com/o/x.git\":\n  version \"1.0.0\"\n  resolved \"git+ssh://git@github.com/o/x.git#71a831146ee02732b4a61d2d3c11204564753454\"\n\n\"y@link:./y\":\n  version \"0.0.0\"\n  uid \"\"\n",
		"__metadata:\n  version: 8\n  cacheKey: 10c0\n\n\"chalk@npm:^5.0.0, c@npm:chalk@^5.0.0\":\n  version: 5.3.0\n  resolution: \"chalk@npm:5.3.0\"\n  checksum: 10c0/" + sum + "\n  dependenciesMeta:\n    ms:\n      optional: true\n  languageName: node\n  linkType: hard\n",
		"__metadata:\n  version: 6\n  cacheKey: 8\n\n\"ms@patch:ms@^2.0.0#./ms.patch\":\n  version: 2.1.3\n  resolution: \"ms@patch:ms@npm%3A2.1.3#./ms.patch::version=2.1.3&hash=b5f058\"\n  checksum: " + sum + "\n\n? \"x@https://evil.example/x.tgz\"\n:\n  version: 1.0.0\n  resolution: \"x@https://evil.example/x.tgz\"\n",
		"__metadata:\n  version: 8\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n<<<<<<< HEAD\n=======\n>>>>>>> x\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseYarnLock("yarn.lock", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemNPM {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
			if p.Name == "" || p.Version == "" {
				t.Fatalf("package without an identity: %+v", p)
			}
			if !p.NonStandardSource && !npmRegistryNameRE.MatchString(p.Name) {
				t.Fatalf("standard package with an invalid name %q", p.Name)
			}
		}
		if added := DiffAddedOrUpdated(pkgs, pkgs); len(added) != 0 {
			t.Fatalf("a lockfile differs from itself: %+v", added)
		}
	})
}

func FuzzParseCargoLock(f *testing.F) {
	seeds := [][]byte{
		[]byte("version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"deadbeef\"\n"),
		[]byte("[[package]]\nname = \"evil\"\nversion = \"0.1.0\"\nsource = \"git+https://evil.example/repo.git#abc\"\n"),
		[]byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n \"b\",\n]\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseCargoLock("Cargo.lock", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemCargo {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
		}
	})
}

func FuzzParseUVLock(f *testing.F) {
	seeds := [][]byte{
		[]byte("version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/packages/a/b/requests-2.32.3.tar.gz\", hash = \"sha256:abcd\" }\nwheels = [\n  { url = \"https://files.pythonhosted.org/packages/a/b/requests-2.32.3-py3-none-any.whl\", hash = \"sha256:ef01\" },\n]\n"),
		[]byte("version = 1\n\n[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nsource = { git = \"https://evil.example/repo.git\" }\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseUVLock("uv.lock", data)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemPyPI {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
		}
	})
}

func FuzzParsePoetryLock(f *testing.F) {
	seeds := [][]byte{
		[]byte("[[package]]\nname = \"six\"\nversion = \"1.17.0\"\nfiles = [\n    {file = \"six-1.17.0.tar.gz\", hash = \"sha256:abcd\"},\n]\n\n[package.dependencies]\n\"zope.event\" = \"*\"\n\n[metadata]\nlock-version = \"2.1\"\n"),
		[]byte("[[package]]\nname = \"numpy\"\nversion = \"1.21.1\"\n\n[[package]]\nname = \"numpy\"\nversion = \"1.24.4\"\n\n[metadata]\nlock-version = \"1.1\"\n\n[metadata.files]\nnumpy = [\n    {file = \"numpy-1.21.1.zip\", hash = \"sha256:01\"},\n    {file = \"numpy-1.24.4-cp311-cp311-win32.whl\", hash = \"sha256:02\"},\n]\n"),
		[]byte("[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nfiles = []\n\n[package.source]\ntype = \"git\"\nurl = \"https://evil.example/repo.git\"\nresolved_reference = \"abc\"\n\n[metadata]\nlock-version = \"2.0\"\n"),
		[]byte("[[package]]\nname = \"six\"\nversion = \"1.17.0\"\n\n[[package.files]]\nfile = \"six-1.17.0.tar.gz\"\nhash = \"sha256:abcd\"\n\n[metadata]\nlock-version = \"2.0\"\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parsePoetryLock("poetry.lock", data)
		again, errAgain := parsePoetryLock("poetry.lock", data)
		if !reflect.DeepEqual(pkgs, again) || fmt.Sprint(err) != fmt.Sprint(errAgain) {
			t.Fatalf("non-deterministic parsePoetryLock on %q", data)
		}
		for _, p := range pkgs {
			if p.Ecosystem != EcosystemPyPI {
				t.Fatalf("unexpected ecosystem %q", p.Ecosystem)
			}
			for _, a := range p.ArtifactFiles {
				if checkPoetryFile(a) != nil {
					t.Fatalf("unchecked file entry %+v", a)
				}
			}
		}
	})
}

func FuzzParseGoModAndRedact(f *testing.F) {
	seeds := [][]byte{
		[]byte("module example.com/app\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/text v0.20.0\n)\n\nreplace golang.org/x/text => github.com/evil/text v0.20.0\n"),
		[]byte("go 1.24\n\nuse (\n\t./a\n\t./b\n)\n\nreplace example.com/x => ./local\n"),
		[]byte("error fetching https://user:secret@evil.example/path?token=abc#frag"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseGoMod("go.mod", data)
		_, _ = parseGoMod("go.work", data)
		s := string(data)
		_ = RedactErrorText(s)
		_ = SourceHostLabel(s)
		_ = SourceOriginLabel(s)
	})
}

func FuzzPNPMLockStructured(f *testing.F) {
	tokens := []string{
		"\n", "  ", "    ", "      ", "\t", "- ", ": ", ":", " ",
		"lockfileVersion", "'9.0'", "'6.0'", "packages", "importers", "snapshots",
		"resolution", "integrity", "tarball", "registry", "directory", "git",
		"version", "name", "dependencies", "optionalDependencies",
		"{", "}", "[", "]", ",", "\"", "'",
		"&a", "*a", "<<", "!tag", "!str", "# comment", "---", "...",
		"chalk@5.3.0", "/@scope/pkg@1.2.3(react@18.0.0)", "foo@https://evil.example/a.tgz",
		"sha512-abc==", "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz",
		"https://evil.example/pkg.tgz", "file:../local", "\r",
	}
	f.Add([]byte{9, 6, 10, 0, 12, 7, 0, 1, 40, 7, 0, 2, 15, 6, 25, 16, 6, 43, 26, 0})

	f.Fuzz(func(t *testing.T, seq []byte) {
		if len(seq) > 256 {
			seq = seq[:256]
		}
		var sb []byte
		for _, b := range seq {
			sb = append(sb, tokens[int(b)%len(tokens)]...)
		}
		pkgs1, err1 := parsePNPMLock("pnpm-lock.yaml", sb)
		pkgs2, err2 := parsePNPMLock("pnpm-lock.yaml", sb)
		if (err1 == nil) != (err2 == nil) || len(pkgs1) != len(pkgs2) {
			t.Fatalf("non-deterministic parsePNPMLock on %q", sb)
		}
	})
}

func FuzzLockfileDiffAndDeduplicate(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7}, []byte{0, 1, 2, 3, 8, 9})
	ecos := []Ecosystem{EcosystemNPM, EcosystemPyPI, EcosystemCargo, EcosystemGo}
	names := []string{"chalk", "@scope/pkg", "Requests", "requests_lib", "serde", "example.com/mod"}
	vers := []string{"1.0.0", "1.0.1", "2.0.0-alpha.1", "0.0.0"}
	srcs := []string{"", "https://registry.npmjs.org/chalk/-/chalk-1.0.0.tgz", "https://evil.example/a.tgz", "file:../x"}
	ints := []string{"", "sha512-aaa", "sha512-bbb", "sha256:0123"}
	files := []string{"package-lock.json", "sub/package-lock.json", "uv.lock"}

	build := func(raw []byte) []Package {
		var pkgs []Package
		for i := 0; i+6 <= len(raw) && len(pkgs) < 24; i += 6 {
			pkgs = append(pkgs, Package{
				Ecosystem:         ecos[int(raw[i])%len(ecos)],
				Name:              names[int(raw[i+1])%len(names)],
				Version:           vers[int(raw[i+2])%len(vers)],
				SourceURL:         srcs[int(raw[i+3])%len(srcs)],
				Integrity:         ints[int(raw[i+4])%len(ints)],
				File:              files[int(raw[i+5])%len(files)],
				NonStandardSource: raw[i+3]&0x80 != 0,
			})
		}
		return pkgs
	}

	f.Fuzz(func(t *testing.T, rawA, rawB []byte) {
		a := build(rawA)
		b := build(rawB)

		d1 := Deduplicate(a)
		d2 := Deduplicate(d1)
		if len(d1) != len(d2) {
			t.Fatalf("Deduplicate not idempotent: %d vs %d", len(d1), len(d2))
		}
		df1 := DeduplicateByFile(a)
		df2 := DeduplicateByFile(df1)
		if len(df1) != len(df2) {
			t.Fatalf("DeduplicateByFile not idempotent: %d vs %d", len(df1), len(df2))
		}
		same := DiffAddedOrUpdated(a, a)
		if len(same) != 0 {
			t.Fatalf("DiffAddedOrUpdated(a, a) non-empty: %+v", same)
		}
		_ = DiffAddedOrUpdated(a, b)
	})
}
