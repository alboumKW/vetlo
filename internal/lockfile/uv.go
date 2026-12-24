package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// parseUVLock strictly parses canonical uv.lock files, including inline tables and
// sub-tables ([[package.wheels]], [package.sdist], [package.source], [manifest.*], [options.*]).
// Quoted/escaped headers or keys, dotted keys, duplicate keys, and unknown headers fail closed.
func parseUVLock(relPath string, data []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 8*1024*1024)

	var pkgs []Package
	var cur Package
	inPackage := false
	subSection := "" // "", "wheels", "sdist", "source", "other", "top-section"
	inWheelsArray := false
	arrayDepth := 0
	hasLocalSource := false
	hasRemoteSource := false
	var curArtifacts []uvArtifact
	var curHashes []string
	inArtifactSub := false
	pendingArtWheel := false
	pendingArtURL := ""
	pendingArtHash := ""
	hasPendingArtURL := false
	hasPendingArtHash := false

	recordArtifact := func(u, h string, wheel bool) {
		u = strings.TrimSpace(u)
		h = strings.TrimSpace(h)
		if u != "" {
			cur.ArtifactURLs = append(cur.ArtifactURLs, u)
			curArtifacts = append(curArtifacts, uvArtifact{url: u, wheel: wheel})
			if isNonStandardPyPISource(u) {
				cur.NonStandardSource = true
			}
		}
		// Retain the original pairs for diffs. URLs can contain both delimiters
		// used by Integrity, and a URL with no hash still identifies a file.
		hashes := cur.uvHashes[u]
		if h != "" {
			hashes = append(hashes, h)
			if u != "" {
				curHashes = append(curHashes, u+"="+h)
			} else {
				curHashes = append(curHashes, h)
			}
		}
		cur.uvHashes[u] = hashes
	}

	flushArtifactSub := func() {
		if !inArtifactSub {
			return
		}
		recordArtifact(pendingArtURL, pendingArtHash, pendingArtWheel)
		inArtifactSub = false
		pendingArtWheel = false
		pendingArtURL = ""
		pendingArtHash = ""
		hasPendingArtURL = false
		hasPendingArtHash = false
	}

	applySourceField := func(k, v string) {
		switch k {
		case "virtual", "editable", "directory":
			hasLocalSource = true
		case "registry":
			hasRemoteSource = true
			cur.DeclaredSource = v
			if !cur.NonStandardSource {
				cur.SourceURL = v
			}
		case "git", "url", "path":
			hasRemoteSource = true
			cur.DeclaredSource = v
			cur.SourceURL = v
			cur.NonStandardSource = true
		}
	}

	flush := func() {
		flushArtifactSub()
		// Treat a package as local ONLY when it has a local source marker AND no
		// remote source (registry/git/url) and no artifact URLs.
		isPureLocal := hasLocalSource && !hasRemoteSource && len(cur.ArtifactURLs) == 0
		if inPackage && !isPureLocal && cur.Name != "" {
			if cur.Version == "" {
				if hasRemoteSource || len(cur.ArtifactURLs) > 0 {
					cur.Version = "(unversioned)"
					cur.NonStandardSource = true
				} else {
					cur = Package{}
					curArtifacts = nil
					curHashes = nil
					hasLocalSource = false
					hasRemoteSource = false
					inWheelsArray = false
					arrayDepth = 0
					subSection = ""
					return
				}
			}
			cur.Ecosystem = EcosystemPyPI
			cur.File = relPath
			if len(cur.ArtifactURLs) > 1 {
				sort.Strings(cur.ArtifactURLs)
			}
			if len(curHashes) > 0 {
				sort.Strings(curHashes)
				cur.Integrity = strings.Join(curHashes, ";")
				for _, hashes := range cur.uvHashes {
					sort.Strings(hashes)
				}
			}
			// Keep SourceURL deterministic and independent of wheel/sdist ordering in uv.lock:
			// prefer DeclaredSource, falling back to the lexicographically first artifact URL.
			if cur.SourceURL == "" && cur.DeclaredSource != "" {
				cur.SourceURL = cur.DeclaredSource
			}
			if cur.SourceURL == "" && len(cur.ArtifactURLs) > 0 {
				cur.SourceURL = cur.ArtifactURLs[0]
			}
			if !cur.NonStandardSource {
				cur.NonStandardSource = isNonStandardPyPISource(cur.SourceURL)
			}
			// uv downloads exactly the URL written in the lockfile. Every artifact claiming
			// the default registry must name its own files, even if another artifact on the
			// same package points to a non-standard host.
			sort.Slice(curArtifacts, func(i, j int) bool { return curArtifacts[i].url < curArtifacts[j].url })
			for _, a := range curArtifacts {
				if !isNonStandardPyPISource(a.url) && !matchesPyPIArtifactURL(cur.Name, cur.Version, a.url, a.wheel) {
					cur.SourceURL = a.url
					cur.NonStandardSource = true
					cur.SourceMismatch = true
					break
				}
			}
			pkgs = append(pkgs, cur)
		}
		cur = Package{}
		curArtifacts = nil
		curHashes = nil
		hasLocalSource = false
		hasRemoteSource = false
		inWheelsArray = false
		arrayDepth = 0
		subSection = ""
	}

	for scanner.Scan() {
		rawLine := scanner.Text()
		if hasTOMLTripleQuote(rawLine) {
			return nil, fmt.Errorf("parse %s: multiline TOML triple-quoted strings are not supported (fail-closed)", relPath)
		}
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		// uv reads TOML 1.1, where an inline table may span lines. Every line inside it would
		// then be read here as a statement of the enclosing [[package]]. uv itself writes each
		// inline table on one line, so a table that stays open at the end of a line fails closed.
		if netBraceDeltaOutsideQuotes(line) != 0 {
			return nil, fmt.Errorf("parse %s: multi-line inline table is not supported (fail-closed)", relPath)
		}

		if arrayDepth > 0 {
			if inWheelsArray {
				arts, err := extractArtifactsFromInlineTablesStrict(line)
				if err != nil {
					return nil, fmt.Errorf("parse %s: %w", relPath, err)
				}
				for _, a := range arts {
					recordArtifact(a.url, a.hash, true)
				}
			}
			arrayDepth += netBracketDeltaOutsideQuotes(line)
			if arrayDepth < 0 {
				return nil, fmt.Errorf("parse %s: unbalanced array brackets (fail-closed)", relPath)
			}
			if arrayDepth == 0 {
				inWheelsArray = false
			}
			continue
		}

		if strings.HasPrefix(line, "[") {
			flushArtifactSub()
			if isBareTOMLArrayHeader(line, "package") {
				flush()
				inPackage = true
				cur.uvHashes = make(map[string][]string)
				subSection = ""
				continue
			}
			if inPackage {
				if isBareTOMLArrayHeader(line, "package.wheels") {
					subSection = "wheels"
					inArtifactSub = true
					pendingArtWheel = true
					continue
				}
				if isBareTOMLTableHeader(line, "package.sdist") {
					subSection = "sdist"
					inArtifactSub = true
					pendingArtWheel = false
					continue
				}
				if isBareTOMLTableHeader(line, "package.source") {
					subSection = "source"
					continue
				}
				if isAllowedUVPackageSubHeader(line) {
					subSection = "other"
					continue
				}
			}
			if isAllowedUVTopHeader(line) {
				flush()
				inPackage = false
				subSection = "top-section"
				continue
			}
			return nil, fmt.Errorf("parse %s: non-canonical TOML header %q (fail-closed)", relPath, line)
		}

		rawKey, rawVal, ok := splitTOMLRawKeyVal(line)
		if !ok {
			return nil, fmt.Errorf("parse %s: unparseable line %q (fail-closed)", relPath, line)
		}
		if !isBareTOMLIdent(rawKey) {
			return nil, fmt.Errorf("parse %s: non-canonical/quoted/dotted TOML key %q (fail-closed)", relPath, rawKey)
		}
		val := strings.TrimSpace(rawVal)

		if !inPackage {
			if subSection == "" && rawKey == "package" {
				return nil, fmt.Errorf("parse %s: inline package array syntax is not supported (fail-closed)", relPath)
			}
			if strings.HasPrefix(val, "[") {
				arrayDepth += netBracketDeltaOutsideQuotes(val)
			}
			continue
		}

		switch subSection {
		case "wheels", "sdist":
			if rawKey == "url" {
				if hasQuotedEscape(val) {
					return nil, fmt.Errorf("parse %s: escaped URL string not supported (fail-closed)", relPath)
				}
				if hasPendingArtURL {
					return nil, fmt.Errorf("parse %s: duplicate url key in package.%s (fail-closed)", relPath, subSection)
				}
				hasPendingArtURL = true
				pendingArtURL = unquoteTOMLString(val)
			} else if rawKey == "hash" {
				if hasQuotedEscape(val) {
					return nil, fmt.Errorf("parse %s: escaped hash string not supported (fail-closed)", relPath)
				}
				if hasPendingArtHash {
					return nil, fmt.Errorf("parse %s: duplicate hash key in package.%s (fail-closed)", relPath, subSection)
				}
				hasPendingArtHash = true
				pendingArtHash = unquoteTOMLString(val)
			}
			if strings.HasPrefix(val, "[") {
				arrayDepth += netBracketDeltaOutsideQuotes(val)
			}
			continue
		case "source":
			if hasQuotedEscape(val) {
				return nil, fmt.Errorf("parse %s: escaped source value not supported (fail-closed)", relPath)
			}
			applySourceField(rawKey, unquoteTOMLString(val))
			continue
		case "other":
			if strings.HasPrefix(val, "[") {
				arrayDepth += netBracketDeltaOutsideQuotes(val)
			}
			continue
		}

		// Direct fields of [[package]]
		switch rawKey {
		case "name":
			if hasQuotedEscape(val) {
				return nil, fmt.Errorf("parse %s: escaped package name not supported (fail-closed)", relPath)
			}
			cur.Name = unquoteTOMLString(val)
		case "version":
			if hasQuotedEscape(val) {
				return nil, fmt.Errorf("parse %s: escaped package version not supported (fail-closed)", relPath)
			}
			cur.Version = unquoteTOMLString(val)
		case "source":
			fields, err := parseInlineTOMLTableStrict(val)
			if err != nil {
				return nil, fmt.Errorf("parse %s source: %w", relPath, err)
			}
			for k, v := range fields {
				applySourceField(k, v)
			}
		case "sdist":
			fields, err := parseInlineTOMLTableStrict(val)
			if err != nil {
				return nil, fmt.Errorf("parse %s sdist: %w", relPath, err)
			}
			recordArtifact(fields["url"], fields["hash"], false)
		case "wheels":
			arts, err := extractArtifactsFromInlineTablesStrict(val)
			if err != nil {
				return nil, fmt.Errorf("parse %s wheels: %w", relPath, err)
			}
			for _, a := range arts {
				recordArtifact(a.url, a.hash, true)
			}
			if strings.HasPrefix(val, "[") {
				d := netBracketDeltaOutsideQuotes(val)
				if d > 0 {
					arrayDepth = d
					inWheelsArray = true
				} else if d < 0 {
					return nil, fmt.Errorf("parse %s: unbalanced wheels array (fail-closed)", relPath)
				}
			}
		default:
			if strings.HasPrefix(val, "[") {
				arrayDepth += netBracketDeltaOutsideQuotes(val)
			}
		}
	}
	// Check before flush(): flush resets arrayDepth, which made this check unreachable and let
	// an array that never closes swallow the rest of the file without an error.
	if arrayDepth != 0 {
		return nil, fmt.Errorf("parse %s: unclosed array bracket (fail-closed)", relPath)
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}
	return Deduplicate(pkgs), nil
}

// netBraceDeltaOutsideQuotes counts `{` minus `}` outside TOML strings on one line.
func netBraceDeltaOutsideQuotes(s string) int {
	delta := 0
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
			} else if c == '\\' && quote == '"' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '{' {
			delta++
		} else if c == '}' {
			delta--
		}
	}
	return delta
}

func isAllowedUVTopHeader(line string) bool {
	if isBareTOMLArrayHeader(line, "manifest.dependency-metadata") {
		return true
	}
	if !strings.HasPrefix(line, "[") || strings.HasPrefix(line, "[[") || !strings.HasSuffix(line, "]") {
		return false
	}
	inner := strings.TrimSpace(line[1 : len(line)-1])
	if strings.ContainsAny(inner, `"'\\`) {
		return false
	}
	return inner == "options" || strings.HasPrefix(inner, "options.") ||
		inner == "manifest" || strings.HasPrefix(inner, "manifest.")
}

func isAllowedUVPackageSubHeader(line string) bool {
	var inner string
	if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
		inner = strings.TrimSpace(line[2 : len(line)-2])
	} else if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
		inner = strings.TrimSpace(line[1 : len(line)-1])
	} else {
		return false
	}
	if strings.ContainsAny(inner, `"'\\`) {
		return false
	}
	allowedPrefixes := []string{
		"package.metadata",
		"package.dependencies",
		"package.dev-dependencies",
		"package.optional-dependencies",
		"package.dependency-groups",
		"package.resolution-markers",
		"package.group-requires-python",
	}
	for _, p := range allowedPrefixes {
		if inner == p || strings.HasPrefix(inner, p+".") {
			return true
		}
	}
	return false
}

type uvInlineArtifact struct {
	url  string
	hash string
}

func extractArtifactsFromInlineTablesStrict(s string) ([]uvInlineArtifact, error) {
	var out []uvInlineArtifact
	var quote byte
	escaped := false
	start := -1
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if escaped {
				escaped = false
			} else if c == '\\' && quote == '"' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '{' {
			if depth == 0 {
				start = i
			}
			depth++
		} else if c == '}' {
			if depth == 0 {
				return nil, fmt.Errorf("unbalanced '}' in multi-line inline table (fail-closed)")
			}
			depth--
			if depth == 0 && start >= 0 {
				fields, err := parseInlineTOMLTableStrict(s[start : i+1])
				if err != nil {
					return nil, err
				}
				u := strings.TrimSpace(fields["url"])
				h := strings.TrimSpace(fields["hash"])
				if u != "" || h != "" {
					out = append(out, uvInlineArtifact{url: u, hash: h})
				}
				start = -1
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("unclosed '{' in multi-line inline table (fail-closed)")
	}
	return out, nil
}

// parseInlineTOMLTableStrict keeps keys exact/case-sensitive and rejects duplicates
// or case-variant duplicates of protected fields (e.g. `URL` alongside `url`).
func parseInlineTOMLTableStrict(s string) (map[string]string, error) {
	out := map[string]string{}
	seenLower := map[string]string{}
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, fmt.Errorf("expected inline TOML table, got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return out, nil
	}
	for _, part := range splitOutsideQuotes(inner, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kRaw, vRaw, ok := splitTOMLRawKeyVal(part)
		if !ok {
			return nil, fmt.Errorf("unparseable inline table entry %q", part)
		}
		if !isBareTOMLIdent(kRaw) {
			return nil, fmt.Errorf("non-canonical/quoted inline table key %q (fail-closed)", kRaw)
		}
		if hasQuotedEscape(vRaw) {
			return nil, fmt.Errorf("escaped string in inline table value %q (fail-closed)", kRaw)
		}
		if _, dup := out[kRaw]; dup {
			return nil, fmt.Errorf("duplicate inline table key %q (fail-closed)", kRaw)
		}
		lower := strings.ToLower(kRaw)
		if prev, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("conflicting case-variant inline table keys %q and %q (fail-closed)", prev, kRaw)
		}
		seenLower[lower] = kRaw
		out[kRaw] = unquoteTOMLString(vRaw)
	}
	return out, nil
}

func splitOutsideQuotes(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			cur.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' && quote == '"' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == sep {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

// IsNonStandardPyPISource reports whether src points outside official PyPI / pythonhosted HTTPS origins.
func IsNonStandardPyPISource(src string) bool {
	return isNonStandardPyPISource(src)
}

func isNonStandardPyPISource(src string) bool {
	if src == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(src))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return true
	}
	if port := u.Port(); port != "" && port != "443" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	return host != "pypi.org" && host != "files.pythonhosted.org"
}

// NormalizePyPIName applies PEP 503 normalization (lowercase; runs of '-', '_', '.' become '-').
func NormalizePyPIName(name string) string {
	return pypiNormalizeName(name)
}

type uvArtifact struct {
	url   string
	wheel bool
}

// pypiVersionRE is the normalized PEP 440 text uv writes for a registry package version.
var pypiVersionRE = regexp.MustCompile(`^[0-9a-z]+(?:[.!+][0-9a-z]+)*$`)

// pypiSdistExts are the source distribution archive suffixes uv accepts.
var pypiSdistExts = []string{".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz", ".tar.lzma", ".tgz", ".tbz", ".txz", ".tlz", ".tar"}

// pypiNormalizeName applies PEP 503: lower case, and every run of '-', '_' and '.' is one '-'.
func pypiNormalizeName(name string) string {
	var b strings.Builder
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep {
			b.WriteByte('-')
			sep = false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	if sep {
		b.WriteByte('-')
	}
	return b.String()
}

// matchesPyPIArtifactURL reports whether the file a uv.lock entry points at is named for that
// entry: <name>-<version>-<tags>.whl for a wheel, <name>-<version><ext> for an sdist. uv only
// compares the version of a wheel file name and nothing at all for an sdist, so without this
// check `name = "boto3"` with the wheel of another project installs that other project, and
// an sdist of another project runs its build script.
func matchesPyPIArtifactURL(name, version, raw string, wheel bool) bool {
	if strings.ContainsAny(raw, `%\?#`) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	// The file host serves /packages/<a>/<b>/<c>/<file>; the last segment is the file uv unpacks.
	segs := strings.Split(u.Path, "/")
	if len(segs) != 6 || segs[0] != "" || segs[1] != "packages" {
		return false
	}
	for _, seg := range segs[1:] {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	file := segs[len(segs)-1]
	want := pypiNormalizeName(name)
	if want == "" || !pypiVersionRE.MatchString(version) {
		return false
	}
	if wheel {
		if !strings.HasSuffix(file, ".whl") {
			return false
		}
		parts := strings.Split(strings.TrimSuffix(file, ".whl"), "-")
		if len(parts) != 5 && len(parts) != 6 {
			return false
		}
		return pypiNormalizeName(parts[0]) == want && parts[1] == version
	}
	for _, ext := range pypiSdistExts {
		if !strings.HasSuffix(file, ext) {
			continue
		}
		stem := strings.TrimSuffix(file, ext)
		if !strings.HasSuffix(stem, "-"+version) {
			return false
		}
		dist := strings.TrimSuffix(stem, "-"+version)
		return dist != "" && pypiNormalizeName(dist) == want
	}
	return false
}
