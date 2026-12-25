package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alboumKW/vetlo/internal/config"
	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
	"github.com/alboumKW/vetlo/internal/report"
)

func parsePoetry(t *testing.T, entries string) []lockfile.Package {
	t.Helper()
	if entries == "" {
		entries = "package = []\n"
	}
	pkgs, err := lockfile.Parse("poetry.lock", []byte(entries+"\n[metadata]\nlock-version = \"2.1\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	return pkgs
}

func poetryPkg(name, version, source string, files ...string) string {
	if source != "" {
		source = "\n[package.source]\n" + source
	}
	return fmt.Sprintf("[[package]]\nname = %q\nversion = %q\nfiles = [%s]\n%s\n", name, version, strings.Join(files, ", "), source)
}

func poetryFile(name, digit string) string {
	return fmt.Sprintf(`{file = %q, hash = "sha256:%s"}`, name, strings.Repeat(digit, 64))
}

func TestPoetryArtifactMembershipAndIntegrity(t *testing.T) {
	const (
		add    = "Package artifact changed"
		drop   = "Package artifact removed"
		change = "Package integrity hash changed"
		source = "Package source changed"
	)
	wheel := poetryFile("six-1.17.0-py2.py3-none-any.whl", "a")
	sdist := poetryFile("six-1.17.0.tar.gz", "b")
	swapped := poetryFile("six-1.17.0-py2.py3-none-any.whl", "e")
	six := func(source string, files ...string) string { return poetryPkg("six", "1.17.0", source, files...) }
	legacy := func(url string) string { return "type = \"legacy\"\nurl = \"" + url + "\"\nreference = \"corp\"\n" }
	git := func(url, rev string) string {
		return "type = \"git\"\nurl = \"" + url + "\"\nreference = \"HEAD\"\nresolved_reference = \"" + rev + "\"\n"
	}
	for _, tc := range []struct {
		name, before, after string
		want                []string
	}{
		{"drop wheel", six("", wheel, sdist), six("", sdist), []string{drop}},
		{"add wheel", six("", sdist), six("", wheel, sdist), []string{add}},
		{"empty the list", six("", wheel, sdist), six(""), []string{drop}},
		{"replace the wheel", six("", wheel), six("", sdist), []string{add, drop}},
		{"swap a hash", six("", wheel, sdist), six("", swapped, sdist), []string{change}},
		{"swap a hash and drop", six("", wheel, sdist), six("", swapped), []string{drop, change}},
		{"PyPI to another index", six("", wheel), six(legacy("https://evil.example/simple"), wheel), []string{source}},
		{"PyPI to git", six("", wheel, sdist), six(git("git@github.com:evil/six.git", "abc")), []string{source}},
		{"git commit moved", six(git("https://github.com/a/six", "abc")), six(git("https://github.com/a/six", "def")), []string{source}},
		{"PyPI to a local file", six("", wheel), six("type = \"file\"\nurl = \"vendor/six-1.17.0-py2.py3-none-any.whl\"\n", swapped), []string{change, source}},

		{"same files, other spelling", six("", wheel, sdist), poetryPkg("Six", "1.17.0", "", sdist, wheel), nil},
		{"fill an empty list", six(""), six("", wheel, sdist), nil},
		{"second entry with another hash", six("", wheel), six("", wheel) + six("", poetryFile("0a-1.0.zip", "c"), swapped), []string{add, change}},
		{"upgrade", poetryPkg("six", "1.16.0", "", poetryFile("six-1.16.0.tar.gz", "c")), six("", wheel, sdist), nil},
		{"new package", "", six("", wheel, sdist), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diff := lockfile.DiffAddedOrUpdated(parsePoetry(t, tc.before), parsePoetry(t, tc.after))
			var got []string
			for _, f := range NewClient(nil).CheckPackages(context.Background(), diff, CheckOptions{Offline: true}) {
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

	// One finding per direction, however many files moved.
	var many []string
	for i := range 12 {
		many = append(many, poetryFile(fmt.Sprintf("six-1.17.0-cp3%02d-none-any.whl", i), "c"))
	}
	diff := lockfile.DiffAddedOrUpdated(parsePoetry(t, six("", sdist)), parsePoetry(t, six("", append(many, sdist)...)))
	got := NewClient(nil).CheckPackages(context.Background(), diff, CheckOptions{Offline: true})
	if len(got) != 1 || !strings.Contains(got[0].Title, "12 file(s)") || strings.Count(got[0].Detail, ".whl") != 3 || !strings.Contains(got[0].Detail, "+9 more") {
		t.Errorf("unexpected summary: %+v", got)
	}
}

func poetryIndexSource(name, url string) string {
	return fmt.Sprintf("type = \"legacy\"\nurl = %q\nreference = %q\n", url, name)
}

func TestPoetryIndexes(t *testing.T) {
	const (
		pypiURL = "https://pypi.org/simple"
		corpURL = "https://pypi.corp.example/simple"

		pinned      = "medium Package index changed"
		renamed     = "high Package index changed"
		unconfirmed = "high Unconfirmed package index"
		custom      = "high Non-standard package source"
		toDefault   = "high Package source changed to default registry"
	)
	pkg := func(version, source string) string {
		return poetryPkg("six", version, source, poetryFile("six-"+version+".zip", version[:1]))
	}
	noFiles := func(version, source string) string { return poetryPkg("six", version, source) }
	mirror, corp := poetryIndexSource("pypi-public", pypiURL), poetryIndexSource("corp", corpURL)
	for _, tc := range []struct {
		name, before, after string
		want, approved      []string // approved is what remains if policy allows *.corp.example
	}{
		{"private index to PyPI", pkg("1.0", corp), pkg("9.0", ""), []string{toDefault}, []string{toDefault}},
		{"private index to a PyPI url", pkg("1.0", corp), pkg("9.0", mirror), []string{renamed, toDefault}, []string{renamed, toDefault}},
		{"git to PyPI", pkg("1.0", "type = \"git\"\nurl = \"https://git.example/six\"\n"), pkg("2.0", ""), []string{toDefault}, []string{toDefault}},
		{"other index behind a PyPI url", pkg("1.0", ""), pkg("2.0", poetryIndexSource("corp", pypiURL)), []string{renamed}, []string{renamed}},
		{"other index without hashes", pkg("1.0", mirror), noFiles("2.0", poetryIndexSource("corp", pypiURL)), []string{renamed, unconfirmed}, []string{renamed, unconfirmed}},
		{"other index behind an approved url", pkg("1.0", corp), pkg("2.0", poetryIndexSource("other", corpURL)), []string{custom, renamed}, []string{renamed}},
		{"other index behind approved url with trailing slash", pkg("1.0", corp), pkg("2.0", poetryIndexSource("other", corpURL+"/")), []string{custom, renamed}, []string{renamed}},
		{"other index behind different approved url", pkg("1.0", corp), pkg("2.0", poetryIndexSource("other", "https://other.corp.example/simple")), []string{custom, renamed}, []string{renamed}},
		{"same index behind approved url with trailing slash", pkg("1.0", corp), pkg("1.0", poetryIndexSource("corp", corpURL+"/")), nil, nil},
		{"new package without hashes", "", noFiles("1.0", mirror), []string{unconfirmed}, []string{unconfirmed}},
		// The hashes still decide what is installed, but the next update comes from another index.
		{"other index, same hashes", pkg("1.0", mirror), pkg("1.0", poetryIndexSource("corp", pypiURL)), []string{pinned}, []string{pinned}},
		{"other index, no hashes either way", noFiles("1.0", mirror), noFiles("1.0", poetryIndexSource("corp", pypiURL)), []string{renamed, unconfirmed}, []string{renamed, unconfirmed}},
		{"other version of the same files", pkg("1.0", mirror), strings.Replace(pkg("1.0", poetryIndexSource("corp", pypiURL)), `version = "1.0"`, `version = "2.0"`, 1), []string{renamed}, []string{renamed}},
		{"PyPI by another name", pkg("1.0", ""), pkg("1.0", mirror), []string{pinned}, []string{pinned}},

		{"new package from a named mirror", "", pkg("1.0", mirror), nil, nil},
		{"update from PyPI", pkg("1.0", ""), pkg("2.0", ""), nil, nil},
		{"update from a named mirror", pkg("1.0", mirror), pkg("2.0", mirror), nil, nil},
		{"named mirror back to PyPI", pkg("1.0", mirror), pkg("2.0", ""), nil, nil},
		{"PyPI spelled out", pkg("1.0", ""), pkg("1.0", poetryIndexSource("PyPI", pypiURL)), nil, nil},
		{"index name in other case", pkg("1.0", mirror), pkg("1.0", poetryIndexSource("PyPI-Public", pypiURL+"/")), nil, nil},
		{"update from a private index", pkg("1.0", corp), pkg("2.0", corp), []string{custom}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			diff := lockfile.DiffAddedOrUpdated(parsePoetry(t, tc.before), parsePoetry(t, tc.after))
			found := NewClient(nil).CheckPackages(context.Background(), diff, CheckOptions{Offline: true})
			kept, _ := config.Config{AllowRegistries: []string{"*.corp.example"}}.Filter(found)
			for i, want := range [][]string{tc.want, tc.approved} {
				var got []string
				for _, f := range [][]finding.Finding{found, kept}[i] {
					title, _, _ := strings.Cut(f.Title, " for ")
					got = append(got, string(f.Severity)+" "+title)
				}
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Errorf("got %q, want %q", got, want)
				}
			}
		})
	}

	// Approving pypi.org says nothing about an index that only claims its URL,
	// nor may it suppress switching from a private index to PyPI or a PyPI-claiming index.
	found := NewClient(nil).CheckPackages(context.Background(), parsePoetry(t, noFiles("1.0", mirror)), CheckOptions{Offline: true})
	if kept, _ := (config.Config{AllowRegistries: []string{"pypi.org"}}).Filter(found); len(kept) != 1 {
		t.Errorf("got %+v, want one finding", kept)
	}
	for _, tc := range []struct {
		name  string
		after string
		want  int
	}{
		{"private_to_non_pypi_claiming_pypi", pkg("9.0", mirror), 2},
		{"private_to_pypi", pkg("9.0", ""), 1},
	} {
		diff := lockfile.DiffAddedOrUpdated(parsePoetry(t, pkg("1.0", corp)), parsePoetry(t, tc.after))
		fs := NewClient(nil).CheckPackages(context.Background(), diff, CheckOptions{Offline: true})
		kept, _ := config.Config{AllowRegistries: []string{"pypi.org"}}.Filter(fs)
		if len(kept) != tc.want {
			t.Errorf("%s: allow_registries=[pypi.org] suppressed private->PyPI transition: got %+v, want %d", tc.name, kept, tc.want)
		}
	}
}

func TestPoetrySources(t *testing.T) {
	src := func(kind, url string) string { return fmt.Sprintf("type = %q\nurl = %q\n", kind, url) }
	check := func(entries string, cfg config.Config) []finding.Finding {
		t.Helper()
		found := NewClient(nil).CheckPackages(context.Background(), parsePoetry(t, entries), CheckOptions{Offline: true})
		kept, _ := cfg.Filter(found)
		return kept
	}
	custom := poetryPkg("a", "1", poetryIndexSource("corp", "https://pypi.corp.example/simple")) +
		poetryPkg("b", "1", src("git", "https://git.corp.example/b.git")) +
		poetryPkg("c", "1", src("url", "https://dl.corp.example/c-1.zip"))
	local := poetryPkg("d", "1", src("git", "git@git.corp.example:x/d.git")) +
		poetryPkg("e", "1", src("file", "vendor/e-1.zip")) +
		poetryPkg("f", "1", src("file", "../../home/alice/f-1.zip"))
	want := []string{"https://pypi.corp.example", "git+https://git.corp.example", "https://dl.corp.example", "git+ssh://git.corp.example", "file:vendor/e-1.zip", "file:(local path)"}
	var got []string
	for _, f := range check(custom+local, config.Config{}) {
		if f.RuleID != "VLT004" || f.Severity != finding.SeverityHigh {
			t.Errorf("unexpected finding: %+v", f)
		}
		got = append(got, f.Source)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got sources %q, want %q", got, want)
	}
	if got := check(custom, config.Config{AllowRegistries: []string{"*.corp.example"}}); len(got) != 0 {
		t.Errorf("approved hosts still reported: %+v", got)
	}

	// A lock that names a PyPI mirror for every package, and a monorepo of local projects.
	var benign strings.Builder
	for i := range 100 {
		benign.WriteString(poetryPkg(fmt.Sprintf("pypi-%d", i), "1", poetryIndexSource("pypi-public", "https://pypi.org/simple"), poetryFile("x-1.zip", "a")))
		benign.WriteString(poetryPkg(fmt.Sprintf("local-%d", i), "1", src("directory", fmt.Sprintf("../libs/%d", i))))
	}
	if got := check(benign.String(), config.Config{}); len(got) != 0 {
		t.Errorf("unexpected findings: %+v", got)
	}
}

func TestPoetryFilesVerifiedOnPyPI(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-90 * 24 * time.Hour)
	fresh := now.Add(-2 * time.Hour)
	type release struct {
		digit, kind string
		at          time.Time
		yanked      bool
	}
	releases := map[string][]release{
		"clean":        {{"1", "bdist_wheel", old, false}, {"2", "sdist", old, false}, {"3", "bdist_wheel", fresh, false}},
		"missing":      {{"1", "bdist_wheel", old, false}, {"2", "sdist", old, false}},
		"named-index":  {{"1", "bdist_wheel", old, false}},
		"late-wheel":   {{"1", "bdist_wheel", old, false}, {"2", "bdist_wheel", fresh, false}},
		"late-sdist":   {{"1", "bdist_wheel", old, false}, {"2", "sdist", fresh, false}},
		"yanked":       {{"1", "bdist_wheel", old, true}},
		"no-sha256":    {{"1", "bdist_wheel", old, false}},
		"pyyaml":       {{"1", "bdist_wheel", old, false}},
		"no-list":      {{"1", "bdist_wheel", old, false}},
		"listed-twice": {{"1", "bdist_wheel", old, false}},
	}
	var mu sync.Mutex
	asked := map[string][]string{} // names each service received
	ask := func(service, name string) {
		mu.Lock()
		defer mu.Unlock()
		asked[service] = append(asked[service], name)
	}
	pypi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Split(r.URL.Path, "/")[1]
		ask("pypi", name)
		var urls []map[string]any
		for _, rel := range releases[name] {
			urls = append(urls, map[string]any{
				"url":                  "https://files.pythonhosted.org/packages/a/b/c/" + name + "-" + rel.digit,
				"packagetype":          rel.kind,
				"upload_time_iso_8601": rel.at.Format(time.RFC3339),
				"yanked":               rel.yanked,
				"digests":              map[string]string{"sha256": strings.Repeat(rel.digit, 64)},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"info": map[string]any{}, "urls": urls})
	}))
	defer pypi.Close()
	deps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req depsDevBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		var resps []map[string]any
		for _, item := range req.Requests {
			ask("deps.dev", item.VersionKey.Name)
			resps = append(resps, map[string]any{"request": item, "version": map[string]string{"publishedAt": old.Format(time.RFC3339)}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"responses": resps})
	}))
	defer deps.Close()
	osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, q := range req.Queries {
			ask("osv", q.Package.Name)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": make([]struct{}, len(req.Queries))})
	}))
	defer osv.Close()

	client := NewClient(NewMemoryCache())
	client.PyPIURL, client.DepsDevURL, client.OSVURL = pypi.URL, deps.URL, osv.URL
	client.Now = func() time.Time { return now }

	pkgs := parsePoetry(t, poetryPkg("clean", "1", "", poetryFile("clean-1.whl", "1"), poetryFile("clean-1.zip", "2"))+
		poetryPkg("missing", "1", "", poetryFile("missing-1.whl", "1"), poetryFile("missing-1.zip", "f"))+
		poetryPkg("named-index", "1", poetryIndexSource("corp", "https://pypi.org/simple"), poetryFile("named-1.whl", "f"))+
		poetryPkg("late-wheel", "1", "", poetryFile("late-1.whl", "1"), poetryFile("late-2.whl", "2"))+
		poetryPkg("late-sdist", "1", "", poetryFile("late-2.zip", "2"))+
		poetryPkg("yanked", "1", "", poetryFile("yanked-1.whl", "1"))+
		poetryPkg("no-sha256", "1", "", `{file = "no-1.whl", hash = "md5:0123456789abcdef0123456789abcdef"}`)+
		poetryPkg("PyYAML", "1", "", poetryFile("PyYAML-1.whl", "1"))+
		poetryPkg("No_List", "1", "")+
		poetryPkg("listed-twice", "1", "", poetryFile("a.whl", "1"))+
		poetryPkg("listed-twice", "1", "", poetryFile("b.whl", "f")))
	got := map[string]string{}
	for _, f := range client.CheckPackages(context.Background(), pkgs, CheckOptions{MinAge: 7 * 24 * time.Hour}) {
		got[f.Package] += f.RuleID + " " + string(f.Severity) + " " + f.Detail + "\n"
	}
	for name, want := range map[string]string{
		"missing":      "VLT015 high locked PyPI artifact(s) not found on PyPI: missing-1.zip (",
		"named-index":  "VLT015 high locked PyPI artifact(s) not found on PyPI: named-1.whl (",
		"late-wheel":   "VLT002 medium published 2h ago",
		"late-sdist":   "VLT002 high published 2h ago",
		"yanked":       "VLT002 high locked PyPI artifact(s) yanked on PyPI: yanked-1.whl",
		"no-sha256":    "VLT015 high locked PyPI artifact has no valid sha256 digest",
		"listed-twice": "VLT015 high locked PyPI artifact(s) not found on PyPI: b.whl (",
	} {
		if !strings.HasPrefix(got[name], want) || strings.Count(got[name], "\n") != 1 {
			t.Errorf("%s: got %q, want %q", name, got[name], want)
		}
		delete(got, name)
	}
	if len(got) != 0 {
		t.Errorf("unexpected findings: %q", got)
	}

	// Only a package without a file list falls back to the release date of the version.
	if !slices.Equal(asked["deps.dev"], []string{"no-list"}) {
		t.Errorf("deps.dev was asked about %q", asked["deps.dev"])
	}
	for _, service := range []string{"pypi", "osv"} {
		if !slices.Contains(asked[service], "pyyaml") || slices.Contains(asked[service], "PyYAML") {
			t.Errorf("%s was asked about %q", service, asked[service])
		}
	}
}

// The parser rejects such file names. Reports still must not repeat them for a package that
// reaches the checks another way.
func TestPoetrySecretsStayOutOfReports(t *testing.T) {
	const src = "https://user:SECRET1@dl.example/six.whl?token=SECRET2"
	pypi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"info": {}, "urls": [{"url": "https://files.pythonhosted.org/packages/a/b/c/x"}]}`)
	}))
	defer pypi.Close()
	client := NewClient(NewMemoryCache())
	client.PyPIURL, client.DepsDevURL = pypi.URL, pypi.URL

	var pkgs []lockfile.Package
	for _, name := range []string{src, "SECRET1@dl.example", "six.whl?token=SECRET2"} {
		files := []lockfile.ArtifactFile{{Name: name, Hash: "sha256:" + strings.Repeat("a", 64)}}
		kept := []lockfile.ArtifactFile{{Name: "six.zip", Hash: "sha256:" + strings.Repeat("b", 64)}}
		p := lockfile.Package{Ecosystem: lockfile.EcosystemPyPI, Name: "six", Version: "1", File: "poetry.lock", MatchedBaseSameVersion: true}
		p.ArtifactFiles, p.PrevArtifactFiles = files, kept
		pkgs = append(pkgs, p)
		p.ArtifactFiles, p.PrevArtifactFiles = kept, files
		pkgs = append(pkgs, p)
	}
	for _, kind := range []string{"legacy", "git", "url"} {
		pkgs = append(pkgs, parsePoetry(t, poetryPkg("a", "1", fmt.Sprintf("type = %q\nurl = %q\nreference = %q\n", kind, src, src)))...)
	}
	renamed := parsePoetry(t, poetryPkg("a", "1", poetryIndexSource(src, "https://pypi.org/simple")))
	renamed[0].PrevIndex = "SECRET1@dl.example"
	pkgs = append(pkgs, renamed...)
	for _, offline := range []bool{true, false} {
		found := client.CheckPackages(context.Background(), pkgs, CheckOptions{Offline: offline, SkipOSV: true, MinAge: time.Hour})
		if len(found) < len(pkgs) {
			t.Fatalf("offline=%t: got %d findings for %d packages", offline, len(found), len(pkgs))
		}
		sum := report.NewSummary(report.Summary{}, found, found)
		for format, render := range map[string]func(io.Writer) error{
			"text":     func(w io.Writer) error { return report.RenderText(w, sum, false) },
			"json":     func(w io.Writer) error { return report.RenderJSON(w, sum) },
			"markdown": func(w io.Writer) error { return report.RenderMarkdown(w, sum) },
			"sarif":    func(w io.Writer) error { return report.RenderSARIF(w, sum) },
		} {
			var out bytes.Buffer
			if err := render(&out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "SECRET") {
				t.Errorf("offline=%t %s: secret in report:\n%s", offline, format, out.String())
			}
		}
	}
}

func TestPoetryReviewFindingsEndToEnd(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-90 * 24 * time.Hour)

	t.Run("finding1_and_finding5_online_check_and_diff", func(t *testing.T) {
		releases := map[string][]string{
			"requests@2.32.3": {strings.Repeat("1", 64)},
			"foo@1.0.0":       {strings.Repeat("2", 64)},
			"foo@1.0.0a1":     {strings.Repeat("3", 64)},
			"my-pkg@1.0.0a1":  {strings.Repeat("4", 64)},
			"my-pkg@2.0.0":    {strings.Repeat("5", 64)},
		}
		pypi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			key := parts[0] + "@" + parts[1]
			var urls []map[string]any
			for i, digest := range releases[key] {
				urls = append(urls, map[string]any{
					"url":                  fmt.Sprintf("https://files.pythonhosted.org/packages/a/b/c/%s-%d", parts[0], i),
					"packagetype":          "bdist_wheel",
					"upload_time_iso_8601": old.Format(time.RFC3339),
					"digests":              map[string]string{"sha256": digest},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"info": map[string]any{}, "urls": urls})
		}))
		defer pypi.Close()
		deps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"responses": []any{}})
		}))
		defer deps.Close()
		osv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req osvBatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(map[string]any{"results": make([]struct{}, len(req.Queries))})
		}))
		defer osv.Close()

		client := NewClient(NewMemoryCache())
		client.PyPIURL, client.DepsDevURL, client.OSVURL = pypi.URL, deps.URL, osv.URL
		client.Now = func() time.Time { return now }

		const meta11 = "\n[metadata]\nlock-version = \"1.1\"\npython-versions = \"*\"\ncontent-hash = \"00\"\n\n[metadata.files]\n"

		// Finding 1 true positive: dummy directory entry with PEP 440-equivalent or other version
		// cannot hide a poisoned hash from online check or diff.
		for _, dummyVer := range []string{"02.32.3", "2.32.4"} {
			base11 := "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n" + meta11 +
				"requests = [\n    " + poetryFile("requests-2.32.3-py3-none-any.whl", "1") + ",\n]\n"
			poison11 := "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n\n" +
				"[[package]]\nname = \"requests\"\nversion = \"" + dummyVer + "\"\n[package.source]\ntype = \"directory\"\nurl = \"../dummy\"\n" +
				meta11 +
				"requests = [\n    " + poetryFile("requests-2.32.3-py3-none-any.whl", "1") + ",\n" +
				"    " + poetryFile("requests-"+dummyVer+"-py3-none-any.whl", "f") + ",\n]\n"
			basePkgs, err := lockfile.Parse("poetry.lock", []byte(base11))
			if err != nil {
				t.Fatal(err)
			}
			poisonPkgs, err := lockfile.Parse("poetry.lock", []byte(poison11))
			if err != nil {
				t.Fatal(err)
			}
			online := client.CheckPackages(context.Background(), poisonPkgs, CheckOptions{MinAge: 7 * 24 * time.Hour})
			if len(online) != 1 || online[0].RuleID != "VLT015" || !strings.Contains(online[0].Detail, "requests-"+dummyVer+"-py3-none-any.whl") {
				t.Errorf("dummy %s online check: expected VLT015 for poisoned wheel, got %+v", dummyVer, online)
			}
			diff := lockfile.DiffAddedOrUpdated(basePkgs, poisonPkgs)
			diffFindings := client.CheckPackages(context.Background(), diff, CheckOptions{Offline: true})
			if len(diffFindings) != 1 || diffFindings[0].RuleID != "VLT004" || diffFindings[0].Severity != finding.SeverityCritical {
				t.Errorf("dummy %s diff check: expected CRITICAL VLT004, got %+v", dummyVer, diffFindings)
			}
		}

		// Finding 5 benign control: valid Poetry 1.1 multi-version lock with PEP 440 wheel
		// spelling (foo-1.0-...) and hyphenated sdist pre-release names must emit 0 VLT015.
		validMulti11 := "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n\n" +
			"[[package]]\nname = \"foo\"\nversion = \"1.0.0a1\"\n\n" +
			"[[package]]\nname = \"my-pkg\"\nversion = \"1.0.0a1\"\n\n" +
			"[[package]]\nname = \"my-pkg\"\nversion = \"2.0.0\"\n" +
			meta11 +
			"foo = [\n" +
			"    " + poetryFile("foo-1.0-py3-none-any.whl", "2") + ",\n" +
			"    " + poetryFile("foo-1.0.0-alpha.1.tar.gz", "3") + ",\n" +
			"]\n" +
			"my-pkg = [\n" +
			"    " + poetryFile("my-pkg-1.0.0-alpha.1.tar.gz", "4") + ",\n" +
			"    " + poetryFile("my_pkg-2.0-py3-none-any.whl", "5") + ",\n" +
			"]\n"
		validPkgs, err := lockfile.Parse("poetry.lock", []byte(validMulti11))
		if err != nil {
			t.Fatal(err)
		}
		if fs := client.CheckPackages(context.Background(), validPkgs, CheckOptions{MinAge: 7 * 24 * time.Hour}); len(fs) != 0 {
			t.Errorf("valid multi-version 1.1 lock produced unexpected findings: %+v", fs)
		}
	})

	t.Run("finding3_retained_baseline_attacks_and_finding4_pep440_swaps", func(t *testing.T) {
		wheel := poetryFile("six-1.17.0-py2.py3-none-any.whl", "a")
		swapped := poetryFile("six-1.17.0-py2.py3-none-any.whl", "e")
		corp := poetryIndexSource("corp", "https://pypi.corp.example/simple")
		evilPyPI := poetryIndexSource("evil", "https://pypi.org/simple")
		allowCorp := config.Config{AllowRegistries: []string{"*.corp.example"}}

		// Retained PyPI baseline + hash stripped (files = []).
		basePyPI := parsePoetry(t, poetryPkg("six", "1.17.0", "", wheel))
		headStrip := parsePoetry(t, poetryPkg("six", "1.17.0", "", wheel)+poetryPkg("six", "1.17.0", ""))
		fsStrip := NewClient(nil).CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(basePyPI, headStrip), CheckOptions{Offline: true})
		if len(fsStrip) != 1 || fsStrip[0].Severity != finding.SeverityCritical || !strings.Contains(fsStrip[0].Title, "artifact removed") {
			t.Fatalf("retained baseline hash strip: got %+v", fsStrip)
		}

		// Retained PyPI baseline + same-version index switch.
		headIdx := parsePoetry(t, poetryPkg("six", "1.17.0", "", wheel)+poetryPkg("six", "1.17.0", evilPyPI, wheel))
		fsIdx := NewClient(nil).CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(basePyPI, headIdx), CheckOptions{Offline: true})
		if len(fsIdx) != 1 || fsIdx[0].Severity != finding.SeverityMedium || !fsIdx[0].NoRegistryAllow || !strings.Contains(fsIdx[0].Title, "Package index changed") {
			t.Fatalf("retained baseline index switch: got %+v", fsIdx)
		}

		// Retained private-registry baseline + swapped hash on same allowlisted private registry.
		baseCorp := parsePoetry(t, poetryPkg("six", "1.17.0", corp, wheel))
		headCorpSwap := parsePoetry(t, poetryPkg("six", "1.17.0", corp, wheel)+poetryPkg("six", "1.17.0", corp, swapped))
		fsCorp := NewClient(nil).CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(baseCorp, headCorpSwap), CheckOptions{Offline: true})
		keptCorp, _ := allowCorp.Filter(fsCorp)
		if len(keptCorp) != 1 || keptCorp[0].Severity != finding.SeverityCritical || !strings.Contains(keptCorp[0].Title, "integrity hash changed") {
			t.Fatalf("retained private-registry hash swap must emit non-suppressible CRITICAL: got %+v", keptCorp)
		}

		// Retained PyPI baseline + added private-registry entry with swapped hash.
		headPyPICorpSwap := parsePoetry(t, poetryPkg("six", "1.17.0", "", wheel)+poetryPkg("six", "1.17.0", corp, swapped))
		fsPyPICorp := NewClient(nil).CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(basePyPI, headPyPICorpSwap), CheckOptions{Offline: true})
		keptPyPICorp, _ := allowCorp.Filter(fsPyPICorp)
		if len(keptPyPICorp) != 2 || keptPyPICorp[0].Severity != finding.SeverityCritical || keptPyPICorp[1].Severity != finding.SeverityCritical {
			t.Fatalf("retained baseline PyPI->corp hash swap must emit 2 CRITICAL findings: got %+v", keptPyPICorp)
		}

		// Finding 4: non-canonical PEP 440 version spellings cannot bypass CRITICAL hash swap.
		for _, pair := range [][2]string{
			{"2.32.3", "02.32.3"},
			{"1.0.0", "v1.0.0"},
			{"1.0.0", "0!1.0.0"},
			{"1.0rc1", "1.0RC1"},
			{"1.0", "1.0.0"},
		} {
			bp := parsePoetry(t, poetryPkg("requests", pair[0], "", wheel))
			hp := parsePoetry(t, poetryPkg("requests", pair[1], "", swapped))
			fs := NewClient(nil).CheckPackages(context.Background(), lockfile.DiffAddedOrUpdated(bp, hp), CheckOptions{Offline: true})
			if len(fs) != 1 || fs[0].Severity != finding.SeverityCritical || !strings.Contains(fs[0].Title, "integrity hash changed") {
				t.Errorf("%s -> %s: expected CRITICAL hash swap, got %+v", pair[0], pair[1], fs)
			}
		}
	})
}
