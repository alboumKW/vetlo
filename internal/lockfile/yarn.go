package lockfile

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Yarn reads yarn.lock leniently: the last duplicate key wins, Classic falls back to a YAML
// parser and merges both sides of a conflict, and Berry accepts any YAML. This parser accepts
// only the text the two generators write, so that vetlo and Yarn cannot read a file differently.

const (
	yarnClassicFormat = "Yarn Classic integrity"
	yarnMetadataKey   = "__metadata"
	// Yarn itself nests a builtin patch inside a user patch, which is two levels.
	maxYarnPatchDepth = 4
	maxYarnUnlocked   = 5 // names listed in one finding
)

var (
	// Berry matches this header with JavaScript's \s, which includes Unicode spaces.
	yarnHeaderRE   = regexp.MustCompile(`(?i)^#[\s\p{Z}\x{feff}]*yarn[\s\p{Z}\x{feff}]+lockfile[\s\p{Z}\x{feff}]+v([0-9]+)[\s\p{Z}\x{feff}]*$`)
	yarnKeySplitRE = regexp.MustCompile(` *, *`)
	yarnIntegerRE  = regexp.MustCompile(`^[0-9]+$`)
	yarnCacheKeyRE = regexp.MustCompile(`^[0-9]+(?:c[0-9a-z]+)?$`)
	yarnChecksumRE = regexp.MustCompile(`^(?:[0-9]+(?:c[0-9a-z]+)?/)?[0-9a-f]{128}$`)
	yarnSHA1RE     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	yarnSRITokenRE = regexp.MustCompile(`^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$`)
	// Yarn drops a leading 'v' or '=' before it builds the tarball URL, so only the plain form
	// names the version that is downloaded.
	yarnSemverRE = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// Shapes that Yarn Classic writes for a local package name and a uid.
	yarnClassicNameRE = regexp.MustCompile(`^(?:@[^/\\]+/)?[^./\\][^/\\]*$`)
	yarnClassicUIDRE  = regexp.MustCompile(`^[0-9A-Za-z.+-]*$`)
	// A Berry bin is a relative path inside its package, and Yarn writes it with '/'.
	yarnBadBinPathRE = regexp.MustCompile(`^(?:/|[A-Za-z]:)|\\|(?:^|/)\.\.(?:/|$)`)
	// Paths Yarn Classic resolves on disk and writes without a `resolved` field.
	yarnLocalRangeRE = regexp.MustCompile(`^(?:link:|file:|\.{1,2}/|/|[A-Za-z]:[\\/])`)
)

// yarnSyntax holds what differs between the Classic and Berry line grammars.
type yarnSyntax struct {
	berry     bool
	separator string
	scalars   map[string]bool
	maps      map[string]bool // value lines at indent 4
	metaMaps  map[string]bool // one more level, value lines at indent 6
}

var yarnClassicSyntax = yarnSyntax{
	separator: " ",
	scalars:   map[string]bool{"version": true, "resolved": true, "integrity": true, "name": true, "uid": true, "registry": true},
	maps:      map[string]bool{"dependencies": true, "optionalDependencies": true, "permissions": true, "prebuiltVariants": true},
}

var yarnBerrySyntax = yarnSyntax{
	berry:     true,
	separator: ": ",
	scalars:   map[string]bool{"version": true, "resolution": true, "checksum": true, "languageName": true, "linkType": true, "conditions": true},
	maps:      map[string]bool{"dependencies": true, "peerDependencies": true, "bin": true},
	metaMaps:  map[string]bool{"dependenciesMeta": true, "peerDependenciesMeta": true},
}

var yarnMetadataScalars = map[string]bool{"version": true, "cacheKey": true}

type yarnEntry struct {
	line   int
	keys   []string // Classic patterns or Berry descriptors
	fields map[string]string
	deps   []string // Classic only: the pattern of each dependency
	badBin bool     // Berry only: a malformed name or path in the bin section
}

func (e *yarnEntry) isMetadata() bool {
	return len(e.keys) == 1 && e.keys[0] == yarnMetadataKey
}

func parseYarnLock(relPath string, data []byte) ([]Package, error) {
	text := string(data)
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	berry, err := inspectYarnLockFormat(text, lines)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w (fail-closed)", relPath, err)
	}
	var pkgs []Package
	if berry {
		pkgs, err = parseYarnBerryLock(lines)
	} else {
		pkgs, err = parseYarnClassicLock(lines)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w (fail-closed)", relPath, err)
	}
	for i := range pkgs {
		pkgs[i].Ecosystem = EcosystemNPM
		pkgs[i].File = relPath
	}
	return Deduplicate(pkgs), nil
}

// inspectYarnLockFormat tells a Berry lockfile from a Classic one. A file with both markers is
// refused: Yarn Classic reads it as empty while Berry installs its entries.
func inspectYarnLockFormat(text string, lines []string) (berry bool, err error) {
	conflict := strings.Contains(text, "<<<<<<<")
	header := false
	for _, line := range lines {
		if strings.HasPrefix(line, "|||||||") || strings.HasPrefix(line, "=======") || strings.HasPrefix(line, ">>>>>>>") {
			conflict = true
		}
		if line == yarnMetadataKey+":" {
			berry = true
		}
		if m := yarnHeaderRE.FindStringSubmatch(line); m != nil {
			if m[1] != "1" {
				return false, fmt.Errorf("unsupported Yarn Classic lockfile version %s", m[1])
			}
			header = true
		}
	}
	if conflict {
		return false, fmt.Errorf("yarn.lock contains merge conflict markers")
	}
	if berry && header {
		return false, fmt.Errorf("yarn.lock has both a Yarn Classic header and Yarn Berry metadata")
	}
	return berry, nil
}

// readYarnEntries reads the entries of a lockfile and refuses every line shape that the
// matching generator does not produce.
func readYarnEntries(lines []string, syntax *yarnSyntax) ([]yarnEntry, error) {
	var entries []yarnEntry
	seen := map[string]bool{}
	var cur *yarnEntry // nil once a blank line or a comment ended the entry
	section := ""
	nested := false
	explicitKey := false
	unexpected := func(i int) error { return fmt.Errorf("unexpected syntax on line %d", i+1) }
	for i, line := range lines {
		if explicitKey {
			if line != ":" {
				return nil, unexpected(i)
			}
			explicitKey = false
			continue
		}
		if line == "" || line[0] == '#' {
			cur = nil
			continue
		}
		if strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return nil, unexpected(i)
		}
		indent := countLeadingSpaces(line)
		body := line[indent:]
		if indent == 0 {
			// Berry writes `? key` and a separate `:` for keys over 1024 characters.
			if rest, ok := strings.CutPrefix(body, "? "); ok && syntax.berry {
				body = rest + ":"
				explicitKey = true
			}
			keys, ok := splitYarnKeyLine(body, syntax)
			if !ok {
				return nil, unexpected(i)
			}
			for _, k := range keys {
				if seen[k] {
					return nil, fmt.Errorf("duplicate key on line %d", i+1)
				}
				seen[k] = true
			}
			entries = append(entries, yarnEntry{line: i + 1, keys: keys, fields: map[string]string{}})
			cur = &entries[len(entries)-1]
			section, nested = "", false
			continue
		}
		if cur == nil {
			return nil, unexpected(i)
		}
		key, rest, ok := yarnToken(body, syntax)
		if !ok {
			return nil, unexpected(i)
		}
		value, isScalar := "", false
		if v, ok := strings.CutPrefix(rest, syntax.separator); ok {
			var tail string
			if value, tail, isScalar = yarnToken(v, syntax); !isScalar || tail != "" {
				return nil, unexpected(i)
			}
		} else if rest != ":" {
			return nil, unexpected(i)
		}
		metadata := syntax.berry && cur.isMetadata()
		switch {
		case indent == 2:
			section, nested = "", false
			if _, dup := cur.fields[key]; dup {
				return nil, fmt.Errorf("duplicate field on line %d", i+1)
			}
			switch {
			case isScalar && (metadata && yarnMetadataScalars[key] || !metadata && syntax.scalars[key]):
			case !isScalar && !metadata && (syntax.maps[key] || syntax.metaMaps[key]):
				section = key
			default:
				return nil, unexpected(i)
			}
			cur.fields[key] = value
		case indent == 4 && syntax.metaMaps[section] && !isScalar:
			nested = true
		case indent == 4 && syntax.maps[section] && isScalar:
			if !syntax.berry && (section == "dependencies" || section == "optionalDependencies") {
				cur.deps = append(cur.deps, key+"@"+value)
			}
			if section == "bin" && (strings.Contains(key, `\`) || yarnBadBinPathRE.MatchString(value)) {
				cur.badBin = true
			}
		case indent == 6 && nested && isScalar:
		default:
			return nil, unexpected(i)
		}
	}
	if explicitKey {
		return nil, unexpected(len(lines))
	}
	return entries, nil
}

// splitYarnKeyLine returns the patterns of a Classic key line (`a@^1, "b@^2":`) or the
// descriptors of a Berry one (`"a@npm:^1, b@npm:^2":`).
func splitYarnKeyLine(body string, syntax *yarnSyntax) ([]string, bool) {
	var keys []string
	for {
		key, rest, ok := yarnToken(body, syntax)
		if !ok || key == "" {
			return nil, false
		}
		keys = append(keys, key)
		if rest == ":" {
			break
		}
		if body, ok = strings.CutPrefix(rest, ", "); !ok || syntax.berry {
			return nil, false
		}
	}
	if syntax.berry {
		return yarnKeySplitRE.Split(keys[0], -1), true
	}
	return keys, true
}

// yarnToken reads one bare or double-quoted token and returns the text after it. The only
// escape accepted inside quotes is `\\`, which a Windows path range needs.
func yarnToken(s string, syntax *yarnSyntax) (token, rest string, ok bool) {
	if strings.HasPrefix(s, `"`) {
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				if i++; i == len(s) || s[i] != '\\' {
					return "", "", false
				}
			case '"':
				return strings.ReplaceAll(s[1:i], `\\`, `\`), s[i+1:], true
			}
		}
		return "", "", false
	}
	if syntax.berry {
		// A YAML plain scalar may contain spaces, so it ends only at an indicator.
		end := strings.IndexAny(s, ",][{}:#")
		if end < 0 {
			end = len(s)
		}
		token = s[:end]
		if token == "" || strings.IndexByte("-?&*!|>'%@` ", token[0]) >= 0 || token[end-1] == ' ' {
			return "", "", false
		}
		return token, s[end:], true
	}
	end := strings.IndexAny(s, ": ,")
	if end < 0 {
		end = len(s)
	}
	token = s[:end]
	// Yarn Classic reads a bare true... or false... as a boolean and quotes such strings.
	if token == "" || !(isAlpha(token[0]) || strings.IndexByte("/.-", token[0]) >= 0) ||
		strings.ContainsAny(token, `"\`) || strings.HasPrefix(token, "true") || strings.HasPrefix(token, "false") {
		return "", "", false
	}
	return token, s[end:], true
}

func npmTarballURL(name, version string) string {
	return "https://registry.npmjs.org/" + name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz"
}

// yarnMismatch is a package that Yarn installs under the name wanted although the lockfile
// makes it download realName@realVersion.
func yarnMismatch(wanted, version, realName, realVersion string) Package {
	return Package{Name: wanted, Version: version, SourceURL: npmTarballURL(realName, realVersion), NonStandardSource: true, SourceMismatch: true}
}

func isYarnTarballPath(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz")
}

func parseYarnClassicLock(lines []string) ([]Package, error) {
	entries, err := readYarnEntries(lines, &yarnClassicSyntax)
	if err != nil {
		return nil, err
	}
	locked := map[string]bool{}
	for _, e := range entries {
		for _, pattern := range e.keys {
			locked[pattern] = true
		}
	}
	var pkgs []Package
	var unlocked []string
	for _, e := range entries {
		pkg, ok, err := yarnClassicPackage(e)
		if err != nil {
			return nil, fmt.Errorf("entry on line %d: %w", e.line, err)
		}
		if ok {
			pkg.yarnFormat = yarnClassicFormat
			pkgs = append(pkgs, pkg)
		}
		if e.fields["resolved"] == "" {
			continue // Yarn reads these dependencies from the package.json on disk
		}
		for _, pattern := range e.deps {
			if !locked[pattern] {
				unlocked = append(unlocked, pattern)
			}
		}
	}
	slices.Sort(unlocked)
	unlocked = slices.Compact(unlocked)
	for i := range pkgs {
		pkgs[i].yarnUnlocked = unlocked
	}
	return pkgs, nil
}

// YarnUnlockedDependencies reports dependencies that a Yarn Classic lockfile lists without an
// entry, unless base has the same ones. Yarn picks their version during the install, also with
// --frozen-lockfile, which checks only the dependencies of package.json. The benign case is a
// registry package that depends on a workspace of the repository.
func YarnUnlockedDependencies(base, head []Package) (detail string, found bool) {
	if len(head) == 0 {
		return "", false
	}
	var known, names []string
	if len(base) > 0 {
		known = base[0].yarnUnlocked
	}
	total := 0
	for _, pattern := range head[0].yarnUnlocked {
		if _, ok := slices.BinarySearch(known, pattern); ok {
			continue
		}
		if total++; total <= maxYarnUnlocked {
			name := []rune(RedactErrorText(pattern))
			if len(name) > 80 {
				name = append(name[:80], []rune("...")...)
			}
			names = append(names, string(name))
		}
	}
	if total == 0 {
		return "", false
	}
	if total > maxYarnUnlocked {
		names = append(names, fmt.Sprintf("%d more", total-maxYarnUnlocked))
	}
	return fmt.Sprintf("%d dependency pattern(s) have no entry, so Yarn picks the version during the install and vetlo did not check it: %s", total, strings.Join(names, ", ")), true
}

// yarnClassicPackage maps an entry to the package its `resolved` URL downloads. Yarn Classic
// never compares that URL with the name or the version of the entry.
func yarnClassicPackage(e yarnEntry) (Package, bool, error) {
	version, resolved := e.fields["version"], e.fields["resolved"]
	if slices.Contains(e.keys, yarnMetadataKey) {
		return Package{}, false, fmt.Errorf("%s in a Yarn Classic lockfile", yarnMetadataKey)
	}
	if version == "" {
		return Package{}, false, fmt.Errorf("no version")
	}
	for _, pattern := range e.keys {
		if name, _ := splitYarnClassicPattern(pattern); !yarnClassicNameRE.MatchString(name) {
			return Package{}, false, fmt.Errorf("malformed package name")
		}
	}
	if name, ok := e.fields["name"]; ok && !yarnClassicNameRE.MatchString(name) {
		return Package{}, false, fmt.Errorf("malformed name field")
	}
	if !yarnClassicUIDRE.MatchString(e.fields["uid"]) {
		return Package{}, false, fmt.Errorf("malformed uid field")
	}
	if registry, ok := e.fields["registry"]; ok && registry != "npm" && registry != "yarn" {
		return Package{}, false, fmt.Errorf("unknown registry field")
	}
	if _, ok := e.fields["prebuiltVariants"]; ok {
		return Package{}, false, fmt.Errorf("prebuiltVariants is not supported")
	}
	if resolved == "" {
		var pkg Package
		for _, pattern := range e.keys {
			name, rng := splitYarnClassicPattern(pattern)
			// Yarn looks up an entry without `resolved` again, so nothing pins a registry range.
			if !yarnLocalRangeRE.MatchString(rng) {
				return Package{}, false, fmt.Errorf("registry range without a resolved URL")
			}
			if file, _, _ := strings.Cut(rng, "#"); isYarnTarballPath(file) {
				pkg = Package{Name: name, Version: version, SourceURL: file, NonStandardSource: true}
			}
		}
		return pkg, pkg.Name != "", nil
	}

	source, sha1Hex, hasFragment := strings.Cut(resolved, "#")
	if source == "" {
		return Package{}, false, fmt.Errorf("resolved field without a URL")
	}
	realName, realVersion, plainHTTP, canonical := parseYarnRegistryURL(source)
	if canonical && hasFragment && !yarnSHA1RE.MatchString(sha1Hex) {
		return Package{}, false, fmt.Errorf("registry URL with a malformed sha1 fragment")
	}
	if !yarnSHA1RE.MatchString(sha1Hex) {
		sha1Hex = ""
	}
	integrity, err := yarnClassicIntegrity(e.fields["integrity"], sha1Hex)
	if err != nil {
		return Package{}, false, err
	}

	var pkg Package
	if canonical {
		if pkg, err = yarnClassicRegistryPackage(e, realName, realVersion); err != nil {
			return Package{}, false, err
		}
		if plainHTTP {
			pkg.SourceURL = "http" + strings.TrimPrefix(pkg.SourceURL, "https")
			pkg.NonStandardSource = true
			pkg.VerifyPublicIdentity = !pkg.SourceMismatch
		}
	} else {
		if sha1Hex == "" {
			source = resolved
		}
		pkg = Package{Name: yarnClassicWanted(splitYarnClassicPattern(e.keys[0])), Version: version, SourceURL: resolved}
		if pkg.NonStandardSource, pkg.SourceMismatch = inspectNPMSource(pkg.Name, version, source); !pkg.NonStandardSource {
			pkg.SourceURL = source
			for _, pattern := range e.keys {
				if wanted := yarnClassicWanted(splitYarnClassicPattern(pattern)); wanted != pkg.Name {
					pkg.Name, pkg.NonStandardSource, pkg.SourceMismatch = wanted, true, true
					break
				}
			}
		}
	}
	pkg.Integrity = integrity
	pkg.yarnTarballSHA1 = sha1Hex
	// The fragment stays in SourceURL for other hosts, where it can be a git commit.
	if integrity == "" && sha1Hex != "" && !strings.Contains(pkg.SourceURL, "#") {
		pkg.Integrity = yarnSHA1Integrity(sha1Hex)
	}
	return pkg, true, nil
}

// yarnClassicRegistryPackage compares what the patterns of an entry ask for with the registry
// package it resolves to. package.json `resolutions` can point a plain range at an npm: alias
// or a registry tarball. Yarn then records that pattern next to the plain one, but yarn.lock
// alone cannot show that the override was declared, so it is flagged and still looked up.
func yarnClassicRegistryPackage(e yarnEntry, realName, realVersion string) (Package, error) {
	names := map[string]bool{realName: true}
	declared := map[string]bool{} // local names with a pattern that names the resolved package
	directURL := func(rng string) (name, version string, ok bool) {
		rng, _, _ = strings.Cut(rng, "#")
		name, version, _, ok = parseYarnRegistryURL(rng)
		return name, version, ok
	}
	for _, pattern := range e.keys {
		local, rng := splitYarnClassicPattern(pattern)
		names[local] = true
		if name, version, ok := directURL(rng); ok {
			declared[local] = declared[local] || name == realName && version == realVersion
		} else if strings.HasPrefix(rng, "npm:") && yarnClassicWanted(local, rng) == realName {
			declared[local] = true
		}
	}
	if name, ok := e.fields["name"]; ok && !names[name] {
		return Package{}, fmt.Errorf("name field differs from the package and its patterns")
	}

	pkg := Package{Name: realName, Version: realVersion, SourceURL: npmTarballURL(realName, realVersion)}
	for _, pattern := range e.keys {
		local, rng := splitYarnClassicPattern(pattern)
		wanted := yarnClassicWanted(local, rng)
		_, _, direct := directURL(rng)
		switch {
		case wanted == realName && (!direct || declared[local]):
		case declared[local]:
			pkg.NonStandardSource = true
			pkg.VerifyPublicIdentity = true
		default:
			return yarnMismatch(wanted, e.fields["version"], realName, realVersion), nil
		}
	}
	if e.fields["version"] != realVersion {
		return yarnMismatch(realName, e.fields["version"], realName, realVersion), nil
	}
	return pkg, nil
}

// splitYarnClassicPattern splits a pattern at the first '@' after a leading scope marker, the
// way Yarn Classic does.
func splitYarnClassicPattern(pattern string) (name, rng string) {
	at := strings.IndexByte(strings.TrimPrefix(pattern, "@"), '@')
	if at < 0 {
		return pattern, ""
	}
	at += len(pattern) - len(strings.TrimPrefix(pattern, "@"))
	return pattern[:at], pattern[at+1:]
}

// yarnClassicWanted returns the package a range asks for: the target of an `npm:` alias, or name.
func yarnClassicWanted(name, rng string) string {
	if spec, ok := strings.CutPrefix(rng, "npm:"); ok {
		name, _ = splitYarnClassicPattern(spec)
	}
	return name
}

// yarnBerryWanted is yarnClassicWanted for Berry, where `npm:^1.0.0` is a plain range.
func yarnBerryWanted(name, rng string) string {
	if spec, ok := strings.CutPrefix(rng, "npm:"); ok {
		if target, _, ok := splitYarnBerryIdent(spec); ok {
			return target
		}
	}
	return name
}

// parseYarnRegistryURL reads a canonical default-registry tarball URL without its fragment. Old
// lockfiles hold http:// registry URLs or an encoded scope separator, and mirrors append a
// query string that the registry ignores. None of that changes which package is downloaded.
func parseYarnRegistryURL(raw string) (name, version string, plainHTTP, ok bool) {
	raw, _, _ = strings.Cut(raw, "?")
	raw = strings.NewReplacer("%2f", "/", "%2F", "/").Replace(raw)
	if rest, isHTTP := strings.CutPrefix(raw, "http://"); isHTTP {
		plainHTTP = true
		raw = "https://" + rest
	}
	name, version, ok = parseCanonicalDefaultNPMTarballURL(raw)
	return name, version, plainHTTP, ok
}

func yarnSHA1Integrity(sha1Hex string) string {
	raw, err := hex.DecodeString(sha1Hex)
	if err != nil {
		return ""
	}
	return "sha1-" + base64.StdEncoding.EncodeToString(raw)
}

// yarnClassicIntegrity returns the tokens that Yarn enforces, which are only those of the
// strongest algorithm. The sha1 fragment of the URL is checked separately.
func yarnClassicIntegrity(field, sha1Hex string) (string, error) {
	best := ""
	var kept []string
	for _, token := range strings.Fields(field) {
		m := yarnSRITokenRE.FindStringSubmatch(token)
		if m == nil {
			return "", fmt.Errorf("unsupported integrity value")
		}
		if m[1] == "sha1" && sha1Hex != "" && token != yarnSHA1Integrity(sha1Hex) {
			return "", fmt.Errorf("sha1 integrity differs from the resolved URL fragment")
		}
		// sha1 < sha256 < sha384 < sha512 also holds for the text.
		if m[1] > best {
			best, kept = m[1], nil
		}
		if m[1] == best {
			kept = append(kept, token)
		}
	}
	slices.Sort(kept)
	return strings.Join(kept, " "), nil
}

func parseYarnBerryLock(lines []string) ([]Package, error) {
	entries, err := readYarnEntries(lines, &yarnBerrySyntax)
	if err != nil {
		return nil, err
	}
	cacheKey := ""
	for _, e := range entries {
		if !e.isMetadata() {
			continue
		}
		key, hasKey := e.fields["cacheKey"]
		if !yarnIntegerRE.MatchString(e.fields["version"]) || hasKey && !yarnCacheKeyRE.MatchString(key) {
			return nil, fmt.Errorf("malformed %s", yarnMetadataKey)
		}
		cacheKey = key
	}
	format := "Yarn Berry cache key " + cacheKey
	if cacheKey == "" {
		format = "Yarn Berry without a cache key"
	}

	type patchedPackage struct {
		pkg               Package
		locator, checksum string
	}
	var pkgs []Package
	var patched []patchedPackage
	seen := map[string]bool{}
	for _, e := range entries {
		if e.isMetadata() {
			continue
		}
		locator := e.fields["resolution"]
		if seen[locator] {
			return nil, fmt.Errorf("entry on line %d: duplicate resolution", e.line)
		}
		seen[locator] = true
		checksum, hasChecksum := e.fields["checksum"]
		if hasChecksum && !yarnChecksumRE.MatchString(checksum) {
			return nil, fmt.Errorf("entry on line %d: malformed checksum", e.line)
		}
		// Older versions leave out a prefix that equals the cache key of the file.
		if checksum != "" && cacheKey != "" && !strings.Contains(checksum, "/") {
			checksum = cacheKey + "/" + checksum
		}
		pkg, isPatch, ok, err := yarnBerryEntryPackage(e)
		if err != nil {
			return nil, fmt.Errorf("entry on line %d: %w", e.line, err)
		}
		if !ok {
			continue
		}
		pkg.yarnFormat = format
		if isPatch {
			patched = append(patched, patchedPackage{pkg, locator, checksum})
			continue
		}
		pkg.Integrity = checksum
		pkgs = append(pkgs, pkg)
	}

	// The package under a patch normally has its own entry. The checksum of the patched archive
	// covers another file, so it is kept apart from the integrity of that package.
	index := make(map[string]int, len(pkgs))
	for i, p := range pkgs {
		index[p.Key()+" "+p.SourceURL] = i
	}
	for _, p := range patched {
		key := p.pkg.Key() + " " + p.pkg.SourceURL
		i, ok := index[key]
		if !ok {
			i = len(pkgs)
			index[key] = i
			pkgs = append(pkgs, p.pkg)
		}
		if pkgs[i].yarnPatched == nil {
			pkgs[i].yarnPatched = map[string]string{}
		}
		pkgs[i].yarnPatched[p.locator] = p.checksum
	}
	return pkgs, nil
}

// yarnBerryEntryPackage maps an entry to the package its locator downloads. ok is false for
// code that is part of the repository. Yarn does not check that the locator answers the
// descriptors of the entry unless it runs in hardened mode, so that is done here.
func yarnBerryEntryPackage(e yarnEntry) (pkg Package, isPatch, ok bool, err error) {
	name, ref, valid := splitYarnBerryIdent(e.fields["resolution"])
	protocol := yarnProtocol(ref)
	if !valid {
		return pkg, false, false, fmt.Errorf("missing or malformed resolution")
	}
	// The bin of a workspace may be a file elsewhere in the repository.
	if e.badBin && protocol != "workspace" {
		return pkg, false, false, fmt.Errorf("malformed bin path")
	}
	isPatch = protocol == "patch"
	if name, ref, err = unwrapYarnPatch(name, ref); err != nil {
		return pkg, false, false, err
	}
	pkg, isLocal, err := yarnBerryLocatorPackage(name, ref, e.fields["version"])
	if err != nil {
		return pkg, false, false, err
	}
	isRegistry := yarnProtocol(ref) == "npm"

	for _, descriptor := range e.keys {
		local, rng, valid := splitYarnBerryIdent(descriptor)
		if !valid {
			if isRegistry || isLocal {
				return pkg, false, false, fmt.Errorf("malformed descriptor")
			}
			// A plugin protocol may hold a comma of its own (Babel's condition: ranges).
			continue
		}
		if (isPatch || isLocal && protocol != "workspace") && yarnProtocol(rng) != protocol {
			return pkg, false, false, fmt.Errorf("%s: resolution for a range of another protocol", protocol)
		}
		if isPatch {
			if local, rng, err = unwrapYarnPatch(local, rng); err != nil {
				return pkg, false, false, err
			}
		}
		wanted := yarnBerryWanted(local, rng)
		rangeOnRegistry := yarnProtocol(rng) == "npm" || !strings.ContainsAny(rng, ":/")
		switch {
		case isLocal:
			// `lodash@npm:^4` may be served by the workspace called lodash, not by another one.
			if protocol == "workspace" && yarnProtocol(rng) != "workspace" && (!rangeOnRegistry || wanted != name) {
				return pkg, false, false, fmt.Errorf("workspace resolution for a range of another package")
			}
		case isRegistry:
			if wanted != name {
				return yarnMismatch(wanted, pkg.Version, name, pkg.Version), isPatch, true, nil
			}
		case pkg.VerifyPublicIdentity || !pkg.NonStandardSource: // a tarball URL on the default registry
			if rng != ref && wanted != pkg.Name {
				return yarnMismatch(wanted, pkg.Version, pkg.Name, pkg.Version), isPatch, true, nil
			}
		}
	}
	return pkg, isPatch, !isLocal, nil
}

// yarnBerryLocatorPackage describes the archive that a locator selects.
func yarnBerryLocatorPackage(name, ref, version string) (pkg Package, isLocal bool, err error) {
	switch yarnProtocol(ref) {
	case "npm":
		// The reference, not the version field, selects the tarball.
		selector, params, hasParams := strings.Cut(strings.TrimPrefix(ref, "npm:"), "::")
		if !npmRegistryNameRE.MatchString(name) || !yarnSemverRE.MatchString(selector) {
			return pkg, false, fmt.Errorf("malformed npm: resolution")
		}
		pkg = Package{Name: name, Version: selector}
		if hasParams {
			archive, ok := strings.CutPrefix(params, "__archiveUrl=")
			if archive, err = url.QueryUnescape(archive); err != nil || !ok || archive == "" || strings.Contains(params, "&") {
				return pkg, false, fmt.Errorf("unsupported npm: resolution parameters")
			}
			pkg.SourceURL = archive
			pkg.NonStandardSource, pkg.SourceMismatch = inspectNPMSource(name, selector, archive)
		}
		return pkg, false, nil
	case "workspace", "link", "portal":
		return pkg, true, nil
	case "file":
		ref, _, _ = strings.Cut(ref, "::")
		file, inner, _ := strings.Cut(ref, "#")
		if !isYarnTarballPath(file) && !isYarnTarballPath(inner) {
			return pkg, true, nil
		}
		ref = file
	}
	if version == "" {
		return pkg, false, fmt.Errorf("no version")
	}
	if realName, realVersion, ok := parseCanonicalDefaultNPMTarballURL(ref); ok {
		pkg = Package{Name: realName, Version: realVersion, SourceURL: npmTarballURL(realName, realVersion)}
		if realName != name {
			pkg.NonStandardSource = true
			pkg.VerifyPublicIdentity = true
		}
		return pkg, false, nil
	}
	pkg = Package{Name: name, Version: version, SourceURL: ref}
	pkg.NonStandardSource, pkg.SourceMismatch = inspectNPMSource(name, version, ref)
	return pkg, false, nil
}

// splitYarnBerryIdent splits `[@scope/]name@rest` like Yarn's strict descriptor and locator
// patterns. Those let a scope contain '@' and ':', which could make `@a@workspace:x/c@npm:1`
// look local; no real scope does, so it is refused.
func splitYarnBerryIdent(s string) (name, rest string, ok bool) {
	start := 0
	if strings.HasPrefix(s, "@") {
		slash := strings.IndexByte(s, '/')
		if slash < 2 || strings.ContainsAny(s[1:slash], "@:") {
			return "", "", false
		}
		start = slash + 1
	}
	at := strings.IndexByte(s[start:], '@')
	if at < 1 || start+at+1 == len(s) || strings.Contains(s[start:start+at], "/") {
		return "", "", false
	}
	return s[:start+at], s[start+at+1:], true
}

func yarnProtocol(ref string) string {
	protocol, _, ok := strings.Cut(ref, ":")
	if !ok {
		return ""
	}
	return protocol
}

// unwrapYarnPatch returns the package that a `patch:<source>#<files>` range or reference is
// applied to. Any other range or reference is returned as it is.
func unwrapYarnPatch(name, ref string) (string, string, error) {
	for depth := 0; strings.HasPrefix(ref, "patch:"); depth++ {
		source, _, ok := strings.Cut(strings.TrimPrefix(ref, "patch:"), "#")
		if !ok || depth == maxYarnPatchDepth || strings.Contains(source, "::") {
			return "", "", fmt.Errorf("malformed patch: source")
		}
		decoded, err := url.PathUnescape(source)
		if err != nil {
			return "", "", fmt.Errorf("malformed patch: source")
		}
		if name, ref, ok = splitYarnBerryIdent(decoded); !ok {
			return "", "", fmt.Errorf("malformed patch: source")
		}
	}
	return name, ref, nil
}

// yarnCacheKeyOf returns the cache key prefix of a Berry checksum.
func yarnCacheKeyOf(checksum string) string {
	key, _, ok := strings.Cut(checksum, "/")
	if !ok {
		return ""
	}
	return key
}

func yarnFormats(base, head []Package) (from, to string) {
	if len(base) == 0 || len(head) == 0 {
		return "", ""
	}
	return base[0].yarnFormat, head[0].yarnFormat
}

// YarnChecksumFormatChange reports that two versions of a yarn.lock record checksums that
// cannot be compared. A Berry checksum covers Yarn's own zip archive, whose bytes depend on
// the cache key, and Yarn accepts any archive when only the key of the checksum differs.
func YarnChecksumFormatChange(base, head []Package) (detail string, changed bool) {
	from, to := yarnFormats(base, head)
	if from == "" || to == "" || from == to || !slices.ContainsFunc(base, func(p Package) bool { return p.Integrity != "" }) {
		return "", false
	}
	before := make(map[string]string, len(base))
	for _, p := range base {
		before[p.Key()] = p.Integrity
	}
	crossed := from == yarnClassicFormat || to == yarnClassicFormat
	total, differ := 0, 0
	for _, p := range head {
		prev := before[p.Key()]
		if prev == "" || p.Integrity == "" || !crossed && yarnCacheKeyOf(prev) == yarnCacheKeyOf(p.Integrity) {
			continue
		}
		total++
		if strings.TrimPrefix(prev, yarnCacheKeyOf(prev)+"/") != strings.TrimPrefix(p.Integrity, yarnCacheKeyOf(p.Integrity)+"/") {
			differ++
		}
	}
	if crossed {
		return fmt.Sprintf("lockfile format changed from %s to %s, so the checksums of %d package(s) with an unchanged version could not be compared; verify them with a clean install in a trusted environment", from, to, total), true
	}
	return fmt.Sprintf("Yarn checksums changed from %s to %s, which does not allow a comparison; the hash differs for %d of %d package(s) with an unchanged version; verify them with yarn install --check-cache in a trusted environment", from, to, differ, total), true
}

// comparableYarnChecksums clears the checksums that YarnChecksumFormatChange reports as not
// comparable, so that DiffAddedOrUpdated does not repeat that finding for every package.
func comparableYarnChecksums(base, head []Package) ([]Package, []Package) {
	from, to := yarnFormats(base, head)
	if from == "" || to == "" || from == to {
		return base, head
	}
	if from == yarnClassicFormat || to == yarnClassicFormat {
		reset := func(pkgs []Package) []Package {
			out := slices.Clone(pkgs)
			for i := range out {
				out[i].Integrity = ""
				// Berry does not record the URL of a default-registry tarball.
				if !out[i].NonStandardSource && out[i].SourceURL == npmTarballURL(out[i].Name, out[i].Version) {
					out[i].SourceURL = ""
				}
			}
			return out
		}
		return reset(base), reset(head)
	}
	// An entry that kept its own prefix, or lost its checksum, can still be compared.
	cacheKeys := func(pkgs []Package) map[string]map[string]bool {
		keys := make(map[string]map[string]bool, len(pkgs))
		for _, p := range pkgs {
			if p.Integrity == "" {
				continue
			}
			if keys[p.Key()] == nil {
				keys[p.Key()] = map[string]bool{}
			}
			keys[p.Key()][yarnCacheKeyOf(p.Integrity)] = true
		}
		return keys
	}
	reset := func(pkgs []Package, other map[string]map[string]bool) []Package {
		out := slices.Clone(pkgs)
		for i := range out {
			if keys := other[out[i].Key()]; len(keys) > 0 && !keys[yarnCacheKeyOf(out[i].Integrity)] {
				out[i].Integrity = ""
			}
		}
		return out
	}
	baseKeys, headKeys := cacheKeys(base), cacheKeys(head)
	return reset(base, headKeys), reset(head, baseKeys)
}

// yarnClassicPinRetained reports whether p only tightens an entry of the same version: Yarn
// Classic adds a sha512 next to the sha1 in the URL, and rewrites http:// registry URLs. The
// sha1 must still be in the URL, because inside `integrity` a sha512 disables it.
func yarnClassicPinRetained(prevs []Package, p Package) bool {
	if p.yarnFormat != yarnClassicFormat {
		return false
	}
	for _, b := range prevs {
		if b.yarnFormat != yarnClassicFormat || b.Version != p.Version || b.SourceMismatch != p.SourceMismatch || p.NonStandardSource && !b.NonStandardSource {
			continue
		}
		if b.SourceURL != p.SourceURL && (p.SourceURL != npmTarballURL(p.Name, p.Version) || b.SourceURL != "http"+strings.TrimPrefix(p.SourceURL, "https")) {
			continue
		}
		if b.Integrity == p.Integrity || b.yarnTarballSHA1 != "" && b.yarnTarballSHA1 == p.yarnTarballSHA1 && (b.Integrity == "" || b.Integrity == yarnSHA1Integrity(b.yarnTarballSHA1)) {
			return true
		}
	}
	return false
}

// yarnPatchedChecksumChanges returns the packages with a patched archive whose checksum changed
// or disappeared under the same locator. The locator holds a hash of the patch, so a new patch
// is a new locator.
func yarnPatchedChecksumChanges(base, head []Package) []Package {
	from, to := yarnFormats(base, head)
	before := map[string]string{}
	for _, p := range base {
		for locator, checksum := range p.yarnPatched {
			before[locator] = checksum
		}
	}
	var out []Package
	for _, p := range head {
		for _, locator := range slices.Sorted(maps.Keys(p.yarnPatched)) {
			checksum, prev := p.yarnPatched[locator], before[locator]
			if prev == "" || prev == checksum || from != to && checksum != "" && yarnCacheKeyOf(prev) != yarnCacheKeyOf(checksum) {
				continue
			}
			p.Integrity, p.PrevIntegrity = checksum, prev
			p.MatchedBaseSameVersion = true
			p.PrevVersion = p.Version
			out = append(out, p)
		}
	}
	return out
}
