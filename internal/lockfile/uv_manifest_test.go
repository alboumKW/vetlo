package lockfile

import "testing"

func TestUVManifestDependencyMetadata(t *testing.T) {
	const data = `version = 1
revision = 3
requires-python = ">=3.10"

[manifest]

[[manifest.dependency-metadata]]
name = "chumpy"
version = "0.70"
requires-dist = [
    "numpy>=1.8.1",
]

[[manifest.dependency-metadata]]
name = "numpy"
version = "1.26.4"

[[package]]
name = "six"
version = "1.17.0"
source = { registry = "https://pypi.org/simple" }
`
	pkgs, err := Parse("uv.lock", []byte(data))
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "six" || pkgs[0].Version != "1.17.0" {
		t.Fatalf("expected only the locked package, got %+v, %v", pkgs, err)
	}

	for _, header := range []string{
		"[[manifest.unknown]]",
		"[[manifest.dependency-metadata.extra]]",
		`[[manifest."dependency-metadata"]]`,
		"[[options.dependency-metadata]]",
		"[[package.dependency-metadata]]",
	} {
		if _, err := Parse("uv.lock", []byte(data+header+"\n")); err == nil {
			t.Errorf("unexpectedly accepted %s", header)
		}
	}
}
