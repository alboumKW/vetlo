package registry

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

func TestUVArtifactMembershipAndIntegrity(t *testing.T) {
	const (
		pkg = `version = 1
[[package]]
name = "pyyaml"
version = "6.0.2"
source = { registry = "https://pypi.org/simple" }
`
		wheel   = `{ url = "https://files.pythonhosted.org/packages/a/b/c/PyYAML-6.0.2-cp310-cp310-win_amd64.whl", hash = "sha256:2222" }`
		older   = `{ url = "https://files.pythonhosted.org/packages/d/e/f/PyYAML-6.0.2-cp39-cp39-win_amd64.whl", hash = "sha256:1111" }`
		sdist   = `sdist = { url = "https://files.pythonhosted.org/packages/g/h/i/PyYAML-6.0.2.tar.gz", hash = "sha256:3333" }` + "\n"
		unbound = `{ hash = "sha256:4444" }`

		add    = "Package artifact changed"
		drop   = "Package artifact removed"
		change = "Package integrity hash changed"
		loss   = "Package integrity hash removed"
	)
	parse := func(t *testing.T, artifacts string) []lockfile.Package {
		t.Helper()
		pkgs, err := lockfile.Parse("uv.lock", []byte(pkg+artifacts))
		if err != nil || len(pkgs) != 1 {
			t.Fatalf("unexpected parse result for %s: %+v, %v", artifacts, pkgs, err)
		}
		return pkgs
	}
	wheels := func(entries ...string) string { return "wheels = [" + strings.Join(entries, ", ") + "]\n" }
	changed := strings.Replace(wheel, "sha256:2222", "sha256:5555", 1)
	swapped := wheels(strings.Replace(wheel, "2222", "1111", 1), strings.Replace(older, "1111", "2222", 1))
	noHash := strings.Replace(wheel, `, hash = "sha256:2222"`, "", 1)
	changedSdist := strings.Replace(sdist, "3333", "6666", 1)
	withDelimiters := strings.Replace(wheel, "/a/b/c/", "/a/b/c;v=1/", 1)
	for _, tc := range []struct {
		name, before, after string
		want                []string
	}{
		{"drop older wheel", wheels(wheel, older), wheels(wheel), []string{drop}},
		{"add older wheel", wheels(wheel), wheels(older, wheel), []string{add}},
		{"remove only wheel", wheels(wheel), wheels(), []string{drop}},
		{"replace all wheels", wheels(wheel), wheels(older), []string{add, drop}},
		{"change retained wheel", wheels(wheel), wheels(changed), []string{change}},
		{"swap hashes across URLs", wheels(wheel, older), swapped, []string{change}},
		{"change and drop", wheels(wheel, older), wheels(changed), []string{drop, change}},
		{"lose hash and add", wheels(wheel), wheels(noHash, older), []string{add, loss}},
		{"lose hash with sdist", sdist + wheels(wheel), sdist + wheels(noHash), []string{loss}},
		{"change sdist and drop", sdist + wheels(wheel), changedSdist, []string{drop, change}},
		{"change, lose and drop", sdist + wheels(wheel, older), changedSdist + wheels(noHash), []string{drop, change, loss}},
		{"delimiters in URL", wheels(withDelimiters, older), wheels(withDelimiters), []string{drop}},
		{"duplicate URL reordered", wheels(wheel, changed), wheels(changed, wheel, older), []string{add}},
		{"duplicate URL changed", wheels(wheel, changed), wheels(wheel, older), []string{add, change}},
		{"hash without URL", wheels(unbound, wheel), wheels(unbound), []string{drop}},
		{"remove hash without URL", wheels(unbound, wheel), wheels(wheel), []string{loss}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diff := lockfile.DiffAddedOrUpdated(parse(t, tc.before), parse(t, tc.after))
			findings := NewClient(nil).CheckPackages(context.Background(), diff, CheckOptions{Offline: true})
			var got []string
			for _, f := range findings {
				if f.RuleID != "VLT004" || f.Severity != finding.SeverityCritical {
					t.Errorf("unexpected finding: %+v", f)
				}
				title, _, _ := strings.Cut(f.Title, " for ")
				got = append(got, title)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
