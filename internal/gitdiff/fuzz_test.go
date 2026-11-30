package gitdiff

import (
	"testing"
)

func FuzzGitDiffParsers(f *testing.F) {
	f.Add("origin/main...HEAD", "https://registry.npmjs.org/foo", "..\\..\\etc\\passwd")
	f.Add("main..feature", "https://user:pass@evil.example:443/npm/", "a/b/../c")
	f.Add("--upload-pack=id", "", "//?/C:/Windows/System32")
	f.Add("HEAD~1", "npm.corp.internal", "./scripts/init.sh")

	f.Fuzz(func(t *testing.T, rngRaw, regURL, pathSpec string) {
		_, _ = ParseRange(rngRaw)
		_ = parseCanonicalRegistryKey(regURL)
		_, _ = normalizeWindowsSymlinkTarget(pathSpec)
		_, _ = lexicalCleanRepoSpec(pathSpec)
	})
}
