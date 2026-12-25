package lockfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const maxNPMDepDepth = 64

// decodeStrictJSONObject reads a JSON object with exact case-sensitive keys
// and fails closed if any duplicate key (exact or case-folded for protectedKeys) appears.
func decodeStrictJSONObject(data []byte, protectedKeys map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("expected JSON object")
	}

	out := map[string]json.RawMessage{}
	seenFolded := map[string]string{}

	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if _, exists := out[key]; exists {
			return nil, fmt.Errorf("duplicate JSON key %q (fail-closed)", key)
		}
		lower := strings.ToLower(key)
		if protectedKeys[lower] {
			if prev, dup := seenFolded[lower]; dup {
				return nil, fmt.Errorf("conflicting case-variant JSON keys %q and %q (fail-closed)", prev, key)
			}
			if key != lower {
				return nil, fmt.Errorf("unexpected case-variant JSON key %q (fail-closed)", key)
			}
			seenFolded[lower] = key
		}
		out[key] = raw
	}

	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data after JSON object (fail-closed)")
	}
	return out, nil
}

var npmRootProtected = map[string]bool{
	"packages":     true,
	"dependencies": true,
}

var npmEntryProtected = map[string]bool{
	"name":         true,
	"version":      true,
	"resolved":     true,
	"link":         true,
	"dependencies": true,
}

func parseNPMLock(relPath string, data []byte) ([]Package, error) {
	top, err := decodeStrictJSONObject(data, npmRootProtected)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}

	hasLockfileVersion := false
	var lockfileVersion float64
	for k := range top {
		if strings.EqualFold(k, "lockfileVersion") && k != "lockfileVersion" {
			return nil, fmt.Errorf("parse %s: unexpected case-variant JSON key %q (fail-closed)", relPath, k)
		}
	}
	if rawLV, ok := top["lockfileVersion"]; ok && len(bytes.TrimSpace(rawLV)) > 0 && string(bytes.TrimSpace(rawLV)) != "null" {
		if err := json.Unmarshal(bytes.TrimSpace(rawLV), &lockfileVersion); err != nil {
			return nil, fmt.Errorf("parse %s: field \"lockfileVersion\" must be a JSON number (fail-closed)", relPath)
		}
		hasLockfileVersion = true
	}

	var pkgs []Package
	var parsedPackages bool

	rawPkgs, hasPkgs := top["packages"]
	hasPkgsVal := hasPkgs && len(bytes.TrimSpace(rawPkgs)) > 0 && string(bytes.TrimSpace(rawPkgs)) != "null"
	if hasLockfileVersion && lockfileVersion < 2 && hasPkgsVal {
		return nil, fmt.Errorf("parse %s: lockfileVersion %v must not contain packages section (fail-closed)", relPath, lockfileVersion)
	}

	if hasPkgsVal {
		pkgMap, err := decodeStrictJSONObject(rawPkgs, nil)
		if err != nil {
			return nil, fmt.Errorf("parse %s packages: %w", relPath, err)
		}

		// First pass: validate keys, reject backslashes (Windows path evasion), and collect
		// legitimate workspace target paths referenced by `link: true` entries.
		parsedEntries := make(map[string]map[string]json.RawMessage, len(pkgMap))
		linkTargets := map[string]bool{}
		for key, raw := range pkgMap {
			if key == "" {
				continue
			}
			if strings.ContainsRune(key, '\\') {
				return nil, fmt.Errorf("parse %s: backslash in package key %q is not supported (fail-closed)", relPath, key)
			}
			entryMap, err := decodeStrictJSONObject(raw, npmEntryProtected)
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			parsedEntries[key] = entryMap
			link, err := decodeStrictJSONBool(entryMap["link"], "link")
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			if link {
				target, err := decodeStrictJSONString(entryMap["resolved"], "resolved")
				if err != nil {
					return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
				}
				if target != "" {
					linkTargets[strings.TrimPrefix(target, "./")] = true
				}
			}
		}
		parsedPackages = len(parsedEntries) > 0

		for key, entryMap := range parsedEntries {
			link, _ := decodeStrictJSONBool(entryMap["link"], "link")
			if link {
				continue
			}

			ver, err := decodeStrictJSONString(entryMap["version"], "version")
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			resolved, err := decodeStrictJSONString(entryMap["resolved"], "resolved")
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			name, err := decodeStrictJSONString(entryMap["name"], "name")
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			integrity, err := decodeStrictJSONString(entryMap["integrity"], "integrity")
			if err != nil {
				return nil, fmt.Errorf("parse %s package %q: %w", relPath, key, err)
			}
			inNodeModules := strings.Contains(key, "node_modules/")

			// Skip local workspace member definitions ONLY when they are referenced by a
			// `link: true` workspace link and carry no resolved URL.
			if !inNodeModules && resolved == "" && linkTargets[strings.TrimPrefix(key, "./")] {
				continue
			}
			if name == "" {
				name = npmPackageNameFromPath(key)
				if name == "" {
					name = key
				}
			}

			// Do not drop entries without `version` when `resolved` is present (e.g. URL deps).
			if ver == "" {
				if resolved == "" {
					continue
				}
				pkgs = append(pkgs, Package{
					Ecosystem:         EcosystemNPM,
					Name:              name,
					Version:           "(unversioned)",
					InstallPath:       key,
					SourceURL:         resolved,
					Integrity:         integrity,
					File:              relPath,
					NonStandardSource: true,
				})
				continue
			}

			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ver)), "npm:") {
				return nil, fmt.Errorf("parse %s: unexpected npm: alias spec %q in packages entry %q (fail-closed)", relPath, ver, key)
			}
			src := resolved
			if src == "" && isNPMDirectSpec(ver) {
				src = ver
			}
			// With no URL to compare against, npm fetches <name>@<version> itself.
			if src == "" && (!npmRegistryNameRE.MatchString(name) || !npmRegistryVersionRE.MatchString(ver)) {
				return nil, fmt.Errorf("parse %s: package %q has no resolved URL and %s@%s is not a valid npm package name/version (fail-closed)", relPath, key, name, ver)
			}
			nonStd, mismatch := inspectNPMSource(name, ver, src)
			if isNPMDirectSpec(ver) {
				nonStd = true
			}
			pkgs = append(pkgs, Package{
				Ecosystem:         EcosystemNPM,
				Name:              name,
				Version:           ver,
				InstallPath:       key,
				SourceURL:         src,
				Integrity:         integrity,
				File:              relPath,
				NonStandardSource: nonStd,
				SourceMismatch:    mismatch,
			})
		}
	}

	if !parsedPackages {
		if rawDeps, hasDeps := top["dependencies"]; hasDeps && len(bytes.TrimSpace(rawDeps)) > 0 && string(bytes.TrimSpace(rawDeps)) != "null" {
			var walkDeps func(rawObj json.RawMessage, prefix string, depth int) error
			walkDeps = func(rawObj json.RawMessage, prefix string, depth int) error {
				if depth > maxNPMDepDepth {
					return fmt.Errorf("parse %s: dependency nesting exceeds max depth %d (fail-closed)", relPath, maxNPMDepDepth)
				}
				depMap, err := decodeStrictJSONObject(rawObj, nil)
				if err != nil {
					return fmt.Errorf("parse %s dependencies: %w", relPath, err)
				}
				for name, raw := range depMap {
					installPath := "node_modules/" + name
					if prefix != "" {
						installPath = prefix + "/node_modules/" + name
					}
					entryMap, err := decodeStrictJSONObject(raw, npmEntryProtected)
					if err != nil {
						return fmt.Errorf("parse %s dependency %q: %w", relPath, name, err)
					}
					ver, err := decodeStrictJSONString(entryMap["version"], "version")
					if err != nil {
						return fmt.Errorf("parse %s dependency %q: %w", relPath, name, err)
					}
					resolved, err := decodeStrictJSONString(entryMap["resolved"], "resolved")
					if err != nil {
						return fmt.Errorf("parse %s dependency %q: %w", relPath, name, err)
					}
					depIntegrity, err := decodeStrictJSONString(entryMap["integrity"], "integrity")
					if err != nil {
						return fmt.Errorf("parse %s dependency %q: %w", relPath, name, err)
					}
					lowerVer := strings.ToLower(strings.TrimSpace(ver))
					verBase := lowerVer
					if q := strings.IndexAny(verBase, "?#"); q >= 0 {
						verBase = verBase[:q]
					}
					isLocalFileDir := strings.HasPrefix(lowerVer, "file:") && resolved == "" &&
						!strings.HasSuffix(verBase, ".tgz") && !strings.HasSuffix(verBase, ".tar.gz")
					if ver == "" && resolved != "" {
						pkgs = append(pkgs, Package{
							Ecosystem:         EcosystemNPM,
							Name:              name,
							Version:           "(unversioned)",
							InstallPath:       installPath,
							SourceURL:         resolved,
							Integrity:         depIntegrity,
							File:              relPath,
							NonStandardSource: true,
						})
					} else if ver != "" && !isLocalFileDir {
						pkgName := name
						pkgVer := ver
						if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ver)), "npm:") {
							realName, realVer, ok := parseNPMAliasSpec(ver)
							if !ok {
								return fmt.Errorf("parse %s: malformed npm alias spec %q for %q (fail-closed)", relPath, ver, name)
							}
							pkgName = realName
							pkgVer = realVer
						}
						src := resolved
						if src == "" && isNPMDirectSpec(pkgVer) {
							src = pkgVer
						}
						if src == "" && (!npmRegistryNameRE.MatchString(pkgName) || !npmRegistryVersionRE.MatchString(pkgVer)) {
							return fmt.Errorf("parse %s: dependency %q has no resolved URL and %s@%s is not a valid npm package name/version (fail-closed)", relPath, name, pkgName, pkgVer)
						}
						nonStd, mismatch := inspectNPMSource(pkgName, pkgVer, src)
						if isNPMDirectSpec(pkgVer) {
							nonStd = true
						}
						pkgs = append(pkgs, Package{
							Ecosystem:         EcosystemNPM,
							Name:              pkgName,
							Version:           pkgVer,
							InstallPath:       installPath,
							SourceURL:         src,
							Integrity:         depIntegrity,
							File:              relPath,
							NonStandardSource: nonStd,
							SourceMismatch:    mismatch,
						})
					}
					if sub, ok := entryMap["dependencies"]; ok && len(bytes.TrimSpace(sub)) > 0 && string(bytes.TrimSpace(sub)) != "null" {
						if err := walkDeps(sub, installPath, depth+1); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if err := walkDeps(rawDeps, "", 0); err != nil {
				return nil, err
			}
		}
	}

	return Deduplicate(pkgs), nil
}

func decodeStrictJSONString(raw json.RawMessage, field string) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", fmt.Errorf("field %q must be a JSON string (fail-closed)", field)
	}
	return s, nil
}

func decodeStrictJSONBool(raw json.RawMessage, field string) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err != nil {
		return false, fmt.Errorf("field %q must be a JSON boolean (fail-closed)", field)
	}
	return b, nil
}

func npmPackageNameFromPath(key string) string {
	idx := strings.LastIndex(key, "node_modules/")
	if idx == -1 {
		return ""
	}
	return key[idx+len("node_modules/"):]
}

func isNPMDirectSpec(ver string) bool {
	lower := strings.ToLower(strings.TrimSpace(ver))
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "//") ||
		strings.HasPrefix(lower, "git+") ||
		strings.HasPrefix(lower, "git://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "github:") ||
		strings.HasPrefix(lower, "gitlab:") ||
		strings.HasPrefix(lower, "bitbucket:") ||
		strings.HasPrefix(lower, "gist:") ||
		strings.HasPrefix(lower, "file:")
}

// parseNPMAliasSpec parses npm v1 alias specs such as "npm:semver@7.7.3" or
// "npm:@scope/pkg@1.2.3" into a canonical (name, version) pair.
func parseNPMAliasSpec(spec string) (string, string, bool) {
	if !strings.HasPrefix(spec, "npm:") {
		return "", "", false
	}
	rest := spec[len("npm:"):]
	at := strings.LastIndexByte(rest, '@')
	if at <= 0 || at+1 >= len(rest) {
		return "", "", false
	}
	realName := rest[:at]
	realVer := rest[at+1:]
	if !npmRegistryNameRE.MatchString(realName) || !npmRegistryVersionRE.MatchString(realVer) {
		return "", "", false
	}
	return realName, realVer, true
}

// inspectNPMSource returns (nonStandard, mismatch).
func inspectNPMSource(name, version, resolved string) (bool, bool) {
	if resolved == "" {
		return false, false
	}
	u, err := url.Parse(strings.TrimSpace(resolved))
	if err != nil || strings.ToLower(u.Scheme) != "https" || u.User != nil {
		return true, false
	}
	if port := u.Port(); port != "" && port != "443" {
		return true, false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "registry.npmjs.org", "registry.yarnpkg.com":
		if !matchesNPMTarballPath(u.Path, name, version) {
			return true, true
		}
		return false, false
	case "npm.jsr.io":
		if !matchesJSRTarballPath(u, name, version) {
			return true, true
		}
		return false, false
	default:
		return true, false
	}
}

// npmRegistryNameRE is the only name shape accepted for a package that claims to come from the
// default registry: [@scope/]name with no leading '.', no extra path separators and no dot
// segments. A leading '_' is refused only in an unscoped name, because npm applies that rule
// to the full name (@lingo.dev/_compiler is published). A name such as `a/../x`, `./x` or `/x`
// is not a package, but the registry and the URL normalizers of npm and pnpm still resolve it
// to `x`: the release-age lookup then succeeds while OSV is asked about a name that has no
// advisories.
var npmRegistryNameRE = regexp.MustCompile(`^(?:@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/[A-Za-z0-9_~-]|[A-Za-z0-9~-])[A-Za-z0-9._~-]*$`)

// npmRegistryVersionRE is the version text accepted inside a registry tarball file name.
var npmRegistryVersionRE = regexp.MustCompile(`^[0-9A-Za-z.+-]+$`)

// matchesNPMTarballPath reports whether urlPath (decoded once by url.Parse) is exactly the
// canonical registry tarball path /<name>/-/<unscoped>-<version>.tgz. The comparison is exact
// and case-sensitive on purpose: npm rewrites a registry.npmjs.org URL as
// new URL(pathname, registry), so a path such as //host/-/host-1.0.0.tgz is downloaded from
// https://host/, and dot segments select another package's tarball.
func matchesNPMTarballPath(urlPath, name, version string) bool {
	if !npmRegistryNameRE.MatchString(name) || !npmRegistryVersionRE.MatchString(version) {
		return false
	}
	unscoped := name
	if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
		unscoped = name[slash+1:]
	}
	return urlPath == "/"+name+"/-/"+unscoped+"-"+version+".tgz"
}

func matchesJSRTarballPath(u *url.URL, name, version string) bool {
	if u == nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "//") || strings.Contains(esc, "%2e") || strings.Contains(esc, "%2f") || strings.Contains(esc, `\`) || strings.Contains(esc, "%5c") {
		return false
	}
	if !strings.HasPrefix(name, "@jsr/") || !npmRegistryNameRE.MatchString(name) || !npmRegistryVersionRE.MatchString(version) {
		return false
	}
	segs := strings.Split(u.Path, "/")
	if len(segs) != 6 || segs[0] != "" || segs[1] != "~" || segs[2] == "" || segs[3] != "@jsr" {
		return false
	}
	for i := 0; i < len(segs[2]); i++ {
		if segs[2][i] < '0' || segs[2][i] > '9' {
			return false
		}
	}
	unscoped := strings.TrimPrefix(name, "@jsr/")
	return segs[4] == unscoped && segs[5] == version+".tgz"
}

var allowedPNPMPackageChildKeys = map[string]bool{
	"resolution":                 true,
	"engines":                    true,
	"os":                         true,
	"cpu":                        true,
	"libc":                       true,
	"peerDependencies":           true,
	"peerDependenciesMeta":       true,
	"optionalDependencies":       true,
	"dependencies":               true,
	"bundled":                    true,
	"bundledDependencies":        true,
	"bundleDependencies":         true,
	"hasBin":                     true,
	"deprecated":                 true,
	"patched":                    true,
	"id":                         true,
	"name":                       true,
	"version":                    true,
	"dev":                        true,
	"optional":                   true,
	"requiresBuild":              true,
	"transitivePeerDependencies": true,
	"patchedDependencies":        true,
}

var allowedPNPMSnapshotChildKeys = map[string]bool{
	"dependencies":               true,
	"optionalDependencies":       true,
	"transitivePeerDependencies": true,
	"optional":                   true,
	"id":                         true,
}

// parsePNPMLock strictly parses canonical pnpm-lock.yaml (v6, v9, v10 multi-doc) and
// JSON-formatted pnpm lockfiles. Both `packages:` and `snapshots:` are strictly whitelisted.
func parsePNPMLock(relPath string, data []byte) ([]Package, error) {
	trimmedDoc := bytes.TrimSpace(data)
	if len(trimmedDoc) == 0 {
		return nil, nil
	}
	if trimmedDoc[0] == '{' {
		return parsePNPMLockJSON(relPath, trimmedDoc)
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 8*1024*1024)

	seenDocContent := false
	section := "" // "", "packages", "snapshots"
	inResolutionBlock := false
	inResolutionFlow := false
	resFlowClosed := false
	resFlowIndent := -1
	var resFlowParts []string
	resIndent := -1
	sawPackagesSection := false
	pkgIndent := -1
	var pkgs []Package
	var docPkgs []Package
	var docSnaps []Package
	docPkgKeys := map[string]bool{}
	parsedEntries := 0
	inEntry := false
	currentPkgIdx := -1
	currentIsLocalKey := false
	currentHasRemoteRes := false
	currentIsDirectoryRes := false
	currentHasResolution := false
	currentChildIndent := -1
	expectSnapshotExplicitVal := false
	currentKey := ""
	currentRes := map[string]string{}
	currentVersionChild := ""
	currentHasVersionChild := false
	currentNameChild := ""
	currentHasNameChild := false
	var shapeErr error

	finalizeCurrent := func() {
		if !inEntry {
			return
		}
		if currentPkgIdx >= 0 {
			docPkgKeys[docPkgs[currentPkgIdx].Key()] = true
			if shapeErr == nil {
				if err := checkPNPMRegistryShape(currentKey, docPkgs[currentPkgIdx].Name, docPkgs[currentPkgIdx].Version, currentIsLocalKey, currentRes, currentVersionChild, currentHasVersionChild, currentNameChild, currentHasNameChild); err != nil {
					shapeErr = fmt.Errorf("parse %s: %w", relPath, err)
				}
			}
			if normalizePNPMDirectTarballAlias(&docPkgs[currentPkgIdx], currentRes, currentVersionChild, currentHasVersionChild) {
				docPkgKeys[docPkgs[currentPkgIdx].Key()] = true
			}
			if currentIsLocalKey && !currentHasRemoteRes && (currentIsDirectoryRes || (!docPkgs[currentPkgIdx].NonStandardSource && docPkgs[currentPkgIdx].SourceURL == "")) {
				docPkgs = docPkgs[:currentPkgIdx]
			}
		}
		inEntry = false
		currentPkgIdx = -1
		currentIsLocalKey = false
		currentHasRemoteRes = false
		currentIsDirectoryRes = false
		currentHasResolution = false
		currentChildIndent = -1
		expectSnapshotExplicitVal = false
		currentKey = ""
		currentRes = map[string]string{}
		currentVersionChild = ""
		currentHasVersionChild = false
		currentNameChild = ""
		currentHasNameChild = false
	}

	flushDoc := func() {
		finalizeCurrent()
		pkgs = append(pkgs, docPkgs...)
		for _, sp := range docSnaps {
			// Only keep snapshot entries that have no matching `packages` record so private
			// or non-standard package identities from `packages` are never duplicated without
			// their NonStandardSource flag and leaked to public registries.
			if !docPkgKeys[sp.Key()] {
				pkgs = append(pkgs, sp)
			}
		}
		docPkgs = nil
		docSnaps = nil
		docPkgKeys = map[string]bool{}
	}

	for scanner.Scan() {
		rawLine := scanner.Text()
		line := stripYAMLHashComment(rawLine)
		trimmed := trimYAMLSpace(line)

		// Support Prettier-formatted multi-line `resolution:\n  {\n    integrity: ...,\n  }`
		// strictly inside a `packages:` resolution block while enforcing every strict flow invariant.
		if inResolutionFlow {
			if trimmed == "" {
				continue
			}
			if line[0] == '\t' {
				return nil, fmt.Errorf("parse %s: tab indentation in multi-line resolution is not supported (fail-closed)", relPath)
			}
			indent := countLeadingSpaces(line)
			if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") || hasYAMLTag(trimmed) || hasYAMLAnchorOrAlias(trimmed) {
				return nil, fmt.Errorf("parse %s: unsupported YAML syntax inside multi-line resolution (fail-closed)", relPath)
			}
			if trimmed == "}" {
				if indent != resFlowIndent {
					return nil, fmt.Errorf("parse %s: misaligned closing brace in multi-line resolution (fail-closed)", relPath)
				}
				for i := 0; i < len(resFlowParts)-1; i++ {
					if !strings.HasSuffix(resFlowParts[i], ",") {
						return nil, fmt.Errorf("parse %s: missing comma between multi-line resolution entries (fail-closed)", relPath)
					}
				}
				joined := "{" + strings.Join(resFlowParts, " ") + "}"
				if hasYAMLTag(joined) || hasYAMLAnchorOrAlias(joined) {
					return nil, fmt.Errorf("parse %s: unsupported YAML syntax inside multi-line resolution (fail-closed)", relPath)
				}
				if err := validateYAMLValueNode(joined); err != nil {
					return nil, fmt.Errorf("parse %s: %w", relPath, err)
				}
				isRemote, isDir, err := parsePNPMFlowResolution(&docPkgs[currentPkgIdx], joined, currentRes)
				if err != nil {
					return nil, fmt.Errorf("parse %s (%s): %w", relPath, docPkgs[currentPkgIdx].Name, err)
				}
				currentHasRemoteRes = currentHasRemoteRes || isRemote
				currentIsDirectoryRes = currentIsDirectoryRes || isDir
				inResolutionFlow = false
				resFlowClosed = true
				resFlowIndent = -1
				resFlowParts = nil
				continue
			}
			if indent <= resFlowIndent || len(resFlowParts) >= 32 {
				return nil, fmt.Errorf("parse %s: unclosed or oversized multi-line resolution flow mapping (fail-closed)", relPath)
			}
			if strings.ContainsAny(trimmed, "{}[]") {
				return nil, fmt.Errorf("parse %s: nested or inline braces inside multi-line resolution are not supported (fail-closed)", relPath)
			}
			resFlowParts = append(resFlowParts, trimmed)
			continue
		}
		if inResolutionBlock && !resFlowClosed && len(currentRes) == 0 && trimmed == "{" {
			if line[0] == '\t' {
				return nil, fmt.Errorf("parse %s: tab indentation in multi-line resolution is not supported (fail-closed)", relPath)
			}
			indent := countLeadingSpaces(line)
			if indent <= resIndent {
				return nil, fmt.Errorf("parse %s: misaligned multi-line resolution opening brace (fail-closed)", relPath)
			}
			inResolutionFlow = true
			resFlowIndent = indent
			resFlowParts = nil
			continue
		}

		if err := validateCanonicalPNPMYAMLLine(rawLine); err != nil {
			return nil, fmt.Errorf("parse %s: %w", relPath, err)
		}
		if trimmed == "" {
			continue
		}

		// Bare `---` separates pnpm 10+ multi-document lockfiles; reset per-doc state.
		if trimmed == "---" {
			if inResolutionFlow {
				return nil, fmt.Errorf("parse %s: unclosed multi-line resolution flow mapping (fail-closed)", relPath)
			}
			flushDoc()
			seenDocContent = false
			section = ""
			inResolutionBlock = false
			resFlowClosed = false
			resIndent = -1
			pkgIndent = -1
			continue
		}
		if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") {
			return nil, fmt.Errorf("parse %s: unsupported YAML document marker %q (fail-closed)", relPath, trimmed)
		}
		if hasYAMLTag(trimmed) {
			return nil, fmt.Errorf("parse %s: YAML tags are not supported (fail-closed)", relPath)
		}
		if hasYAMLAnchorOrAlias(trimmed) {
			return nil, fmt.Errorf("parse %s: YAML anchors/aliases are not supported (fail-closed)", relPath)
		}

		if !seenDocContent {
			seenDocContent = true
			if line[0] == ' ' || line[0] == '\t' {
				return nil, fmt.Errorf("parse %s: indented root YAML document is not supported (fail-closed)", relPath)
			}
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				return nil, fmt.Errorf("parse %s: flow/JSON document after YAML header is not supported (fail-closed)", relPath)
			}
		}

		// Top-level key (no leading spaces/tabs)
		if line[0] != ' ' && line[0] != '\t' {
			finalizeCurrent()
			inResolutionBlock = false
			resFlowClosed = false
			resIndent = -1
			if strings.HasPrefix(trimmed, "?") || strings.HasPrefix(trimmed, ":") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
				return nil, fmt.Errorf("parse %s: non-canonical top-level YAML key syntax is not supported (fail-closed)", relPath)
			}
			if trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t") {
				return nil, fmt.Errorf("parse %s: top-level YAML block sequence is not supported (fail-closed)", relPath)
			}
			keyPart, valPart, hasColon := splitYAMLMapping(trimmed)
			if !hasColon {
				return nil, fmt.Errorf("parse %s: unexpected top-level line %q (fail-closed)", relPath, trimmed)
			}
			if hasQuotedEscape(keyPart) {
				return nil, fmt.Errorf("parse %s: escaped top-level YAML key %s is not supported (fail-closed)", relPath, keyPart)
			}
			unqKey := unquoteYAMLKey(keyPart)
			if unqKey == "<<" {
				return nil, fmt.Errorf("parse %s: YAML merge keys are not supported (fail-closed)", relPath)
			}
			if unqKey == "packages" || unqKey == "snapshots" {
				if unqKey == "packages" {
					sawPackagesSection = true
				}
				valPart = trimYAMLSpace(valPart)
				if valPart != "" {
					if valPart == "{}" || valPart == "null" || valPart == "~" {
						section = ""
						continue
					}
					return nil, fmt.Errorf("parse %s: non-canonical inline %s value is not supported (fail-closed)", relPath, unqKey)
				}
				section = unqKey
				pkgIndent = -1
				continue
			}
			if strings.EqualFold(unqKey, "packages") || strings.EqualFold(unqKey, "snapshots") {
				return nil, fmt.Errorf("parse %s: unexpected case-variant key %q (fail-closed)", relPath, unqKey)
			}
			section = ""
			pkgIndent = -1
			continue
		}
		if section == "" {
			continue
		}

		if line[0] == '\t' {
			return nil, fmt.Errorf("parse %s: tab indentation in YAML is not supported (fail-closed)", relPath)
		}
		indent := countLeadingSpaces(line)
		if pkgIndent == -1 && indent > 0 {
			pkgIndent = indent
		}
		if indent < pkgIndent {
			return nil, fmt.Errorf("parse %s: inconsistent indentation in %s section (fail-closed)", relPath, section)
		}
		if indent == pkgIndent {
			// pnpm (js-yaml) emits explicit `? <key>` / `: <firstProp>` for >1024-char
			// snapshot keys with long peer-dependency chains. Handle that canonical form
			// strictly inside `snapshots:` while still rejecting `resolution` or flow bodies.
			if section == "snapshots" && strings.HasPrefix(trimmed, "? ") {
				finalizeCurrent()
				inResolutionBlock = false
				resIndent = -1
				keyPart := trimYAMLSpace(trimmed[2:])
				if hasQuotedEscape(keyPart) {
					return nil, fmt.Errorf("parse %s: escaped explicit snapshot key is not supported (fail-closed)", relPath)
				}
				if keyPart == "" || strings.ContainsRune("|>[{", rune(keyPart[0])) ||
					(strings.ContainsRune("-?:", rune(keyPart[0])) && (len(keyPart) == 1 || keyPart[1] == ' ' || keyPart[1] == '\t')) {
					return nil, fmt.Errorf("parse %s: non-scalar explicit snapshot key is not supported (fail-closed)", relPath)
				}
				key := unquoteYAMLKey(keyPart)
				if key == "" {
					return nil, fmt.Errorf("parse %s: empty explicit snapshot key is not supported (fail-closed)", relPath)
				}
				name, ver, isLocal := parsePNPMPackageKey(key)
				if name == "" {
					name = key
				}
				if ver == "" {
					ver = "(unversioned)"
				}
				if !isLocal {
					docSnaps = append(docSnaps, Package{
						Ecosystem: EcosystemNPM,
						Name:      name,
						Version:   ver,
						File:      relPath,
					})
				}
				inEntry = true
				currentPkgIdx = -1
				currentIsLocalKey = isLocal
				expectSnapshotExplicitVal = true
				continue
			}
			if section == "snapshots" && expectSnapshotExplicitVal && (trimmed == ":" || strings.HasPrefix(trimmed, ": ")) {
				expectSnapshotExplicitVal = false
				if len(trimmed) > 2 && (trimmed[2] == ' ' || trimmed[2] == '\t') {
					return nil, fmt.Errorf("parse %s: extra whitespace after ':' in explicit snapshot entry is not supported (fail-closed)", relPath)
				}
				rest := trimYAMLSpace(strings.TrimPrefix(trimmed, ":"))
				currentChildIndent = -1
				if rest == "" || rest == "{}" {
					continue
				}
				if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
					return nil, fmt.Errorf("parse %s: flow body in explicit snapshot entry is not supported (fail-closed)", relPath)
				}
				kPart, _, hasColon := splitYAMLMapping(rest)
				if !hasColon || hasQuotedEscape(kPart) {
					return nil, fmt.Errorf("parse %s: unparseable explicit snapshot property %q (fail-closed)", relPath, rest)
				}
				k := unquoteYAMLKey(kPart)
				if !allowedPNPMSnapshotChildKeys[k] {
					return nil, fmt.Errorf("parse %s: unexpected key %q in explicit snapshots entry (fail-closed)", relPath, k)
				}
				currentChildIndent = pkgIndent + 2
				continue
			}

			finalizeCurrent()
			inResolutionBlock = false
			resFlowClosed = false
			resIndent = -1
			if strings.HasPrefix(trimmed, "?") || strings.HasPrefix(trimmed, ":") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") ||
				trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t") {
				return nil, fmt.Errorf("parse %s: non-canonical entry in %s section (fail-closed)", relPath, section)
			}
			keyPart, valPart, hasColon := splitYAMLMapping(trimmed)
			if !hasColon {
				return nil, fmt.Errorf("parse %s: unparseable %s entry %q", relPath, section, trimmed)
			}
			if hasQuotedEscape(keyPart) {
				return nil, fmt.Errorf("parse %s: escaped key %s in %s is not supported (fail-closed)", relPath, keyPart, section)
			}
			key := unquoteYAMLKey(keyPart)
			if key == "" {
				return nil, fmt.Errorf("parse %s: empty key in %s section is not supported (fail-closed)", relPath, section)
			}
			if key == "<<" {
				return nil, fmt.Errorf("parse %s: YAML merge keys are not supported (fail-closed)", relPath)
			}
			name, ver, isLocal := parsePNPMPackageKey(key)
			if name == "" {
				name = key
			}
			if ver == "" {
				ver = "(unversioned)"
			}
			pkg := Package{
				Ecosystem: EcosystemNPM,
				Name:      name,
				Version:   ver,
				File:      relPath,
			}
			inEntry = true
			if section == "packages" {
				docPkgs = append(docPkgs, pkg)
				parsedEntries++
				currentPkgIdx = len(docPkgs) - 1
			} else {
				currentPkgIdx = -1
				if !isLocal {
					docSnaps = append(docSnaps, pkg)
				}
			}
			currentIsLocalKey = isLocal
			currentKey = key
			if trimYAMLSpace(valPart) != "" && trimYAMLSpace(valPart) != "{}" {
				return nil, fmt.Errorf("parse %s: non-canonical flow %s entry for %q (fail-closed)", relPath, section, key)
			}
			continue
		}

		// Inside a packages or snapshots entry (indent > pkgIndent)
		if !inEntry {
			continue
		}
		if expectSnapshotExplicitVal {
			return nil, fmt.Errorf("parse %s: multi-line explicit snapshot key is not supported (fail-closed)", relPath)
		}
		if currentChildIndent == -1 {
			currentChildIndent = indent
		}
		if indent < currentChildIndent {
			return nil, fmt.Errorf("parse %s: inconsistent indentation inside %s entry (fail-closed)", relPath, section)
		}
		if inResolutionBlock && indent <= resIndent {
			inResolutionBlock = false
			resFlowClosed = false
			resIndent = -1
		}

		if strings.HasPrefix(trimmed, "?") || strings.HasPrefix(trimmed, ":") {
			return nil, fmt.Errorf("parse %s: explicit YAML key syntax inside %s entry is not supported (fail-closed)", relPath, section)
		}

		// Strict child-key whitelist at direct child indent (blocks flow mappings like `{resolution: ...}`).
		if indent == currentChildIndent {
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				return nil, fmt.Errorf("parse %s: flow mapping/sequence as %s entry body is not supported (fail-closed)", relPath, section)
			}
			keyPart, valPart, hasColon := splitYAMLMapping(trimmed)
			if !hasColon {
				return nil, fmt.Errorf("parse %s: unparseable %s property %q (fail-closed)", relPath, section, trimmed)
			}
			if hasQuotedEscape(keyPart) {
				return nil, fmt.Errorf("parse %s: escaped YAML key %s in %s entry (fail-closed)", relPath, keyPart, section)
			}
			k := unquoteYAMLKey(keyPart)
			if k == "<<" {
				return nil, fmt.Errorf("parse %s: YAML merge key inside %s entry is not supported (fail-closed)", relPath, section)
			}

			if section == "snapshots" {
				if !allowedPNPMSnapshotChildKeys[k] {
					return nil, fmt.Errorf("parse %s: unexpected key %q in snapshots entry (fail-closed)", relPath, k)
				}
				continue
			}

			// section == "packages"
			if !allowedPNPMPackageChildKeys[k] {
				return nil, fmt.Errorf("parse %s: unexpected key %q in packages entry (fail-closed)", relPath, k)
			}
			if k == "version" {
				v := trimYAMLSpace(valPart)
				if currentHasVersionChild || v == "" || hasQuotedEscape(v) {
					return nil, fmt.Errorf("parse %s: duplicate, empty or escaped version for %s (fail-closed)", relPath, docPkgs[currentPkgIdx].Name)
				}
				currentHasVersionChild = true
				currentVersionChild = unquoteYAMLKey(v)
				if currentVersionChild == "" {
					return nil, fmt.Errorf("parse %s: duplicate, empty or escaped version for %s (fail-closed)", relPath, docPkgs[currentPkgIdx].Name)
				}
			}
			if k == "name" {
				v := trimYAMLSpace(valPart)
				if currentHasNameChild || v == "" || hasQuotedEscape(v) {
					return nil, fmt.Errorf("parse %s: duplicate, empty or escaped name for %s (fail-closed)", relPath, docPkgs[currentPkgIdx].Name)
				}
				currentHasNameChild = true
				currentNameChild = unquoteYAMLKey(v)
				if currentNameChild == "" {
					return nil, fmt.Errorf("parse %s: duplicate, empty or escaped name for %s (fail-closed)", relPath, docPkgs[currentPkgIdx].Name)
				}
			}
			if k == "resolution" {
				if currentHasResolution {
					return nil, fmt.Errorf("parse %s: duplicate resolution for %s (fail-closed)", relPath, docPkgs[currentPkgIdx].Name)
				}
				currentHasResolution = true
				valPart = trimYAMLSpace(valPart)
				if valPart == "" {
					inResolutionBlock = true
					resFlowClosed = false
					resIndent = indent
					continue
				}
				if strings.HasPrefix(valPart, "{") && strings.HasSuffix(valPart, "}") {
					isRemote, isDir, err := parsePNPMFlowResolution(&docPkgs[currentPkgIdx], valPart, currentRes)
					if err != nil {
						return nil, fmt.Errorf("parse %s (%s): %w", relPath, docPkgs[currentPkgIdx].Name, err)
					}
					currentHasRemoteRes = currentHasRemoteRes || isRemote
					currentIsDirectoryRes = currentIsDirectoryRes || isDir
					continue
				}
				return nil, fmt.Errorf("parse %s: non-canonical resolution value %q (fail-closed)", relPath, valPart)
			}
			continue
		}

		// Inside block-style resolution:
		if inResolutionBlock {
			if resFlowClosed {
				return nil, fmt.Errorf("parse %s: unexpected content after multi-line resolution flow mapping (fail-closed)", relPath)
			}
			keyPart, valPart, hasColon := splitYAMLMapping(trimmed)
			if !hasColon {
				return nil, fmt.Errorf("parse %s: non-canonical multiline resolution value %q (fail-closed)", relPath, trimmed)
			}
			if hasQuotedEscape(keyPart) {
				return nil, fmt.Errorf("parse %s: escaped resolution key %s (fail-closed)", relPath, keyPart)
			}
			k := unquoteYAMLKey(keyPart)
			if k == "<<" {
				return nil, fmt.Errorf("parse %s: YAML merge key inside resolution (fail-closed)", relPath)
			}
			if _, dup := currentRes[k]; dup {
				return nil, fmt.Errorf("parse %s: duplicate resolution key %q (fail-closed)", relPath, k)
			}
			currentRes[k] = unquoteYAMLKey(trimYAMLSpace(valPart))
			isRemote, isDir, err := applyPNPMResolutionField(&docPkgs[currentPkgIdx], k, valPart)
			if err != nil {
				return nil, fmt.Errorf("parse %s (%s): %w", relPath, docPkgs[currentPkgIdx].Name, err)
			}
			currentHasRemoteRes = currentHasRemoteRes || isRemote
			currentIsDirectoryRes = currentIsDirectoryRes || isDir
		}
	}
	if inResolutionFlow {
		return nil, fmt.Errorf("parse %s: unclosed multi-line resolution flow mapping (fail-closed)", relPath)
	}
	flushDoc()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}
	if shapeErr != nil {
		return nil, shapeErr
	}
	if sawPackagesSection && parsedEntries == 0 && bytes.Contains(trimmedDoc, []byte("resolution")) {
		return nil, fmt.Errorf("parse %s: packages section present with resolutions but parsed 0 entries", relPath)
	}
	return Deduplicate(pkgs), nil
}

func parsePNPMFlowResolution(pkg *Package, flow string, seenKeys map[string]string) (bool, bool, error) {
	inner := trimYAMLSpace(flow[1 : len(flow)-1])
	if inner == "" {
		return false, false, nil
	}
	entries, err := splitYAMLFlowEntries(inner)
	if err != nil {
		return false, false, err
	}
	var hasRemote, isDir bool
	for _, entry := range entries {
		entry = trimYAMLSpace(entry)
		if entry == "" {
			continue
		}
		kRaw, vRaw, ok := splitYAMLMapping(entry)
		if !ok {
			return false, false, fmt.Errorf("unparseable flow resolution entry %q (fail-closed)", entry)
		}
		if hasQuotedEscape(kRaw) {
			return false, false, fmt.Errorf("escaped resolution key %s (fail-closed)", kRaw)
		}
		k := unquoteYAMLKey(kRaw)
		if k == "<<" {
			return false, false, fmt.Errorf("YAML merge key in flow resolution (fail-closed)")
		}
		if _, dup := seenKeys[k]; dup {
			return false, false, fmt.Errorf("duplicate resolution key %q (fail-closed)", k)
		}
		seenKeys[k] = unquoteYAMLKey(trimYAMLSpace(vRaw))
		r, d, err := applyPNPMResolutionField(pkg, k, vRaw)
		if err != nil {
			return false, false, err
		}
		hasRemote = hasRemote || r
		isDir = isDir || d
	}
	return hasRemote, isDir, nil
}

// splitYAMLFlowEntries splits comma-separated YAML flow mapping entries strictly:
// quotes are ONLY allowed as the very first character of a key (after start/comma + spaces)
// or as the very first character of a value (after the entry's first ':' + spaces).
// Any quote appearing mid-scalar (even after a space, tab, or second ':') fails closed.
func splitYAMLFlowEntries(s string) ([]string, error) {
	const (
		stExpectKey = iota
		stPlainKey
		stExpectVal
		stPlainVal
		stAfterQuote
	)
	state := stExpectKey
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			cur.WriteByte(c)
			if quote == '"' {
				if escaped {
					escaped = false
				} else if c == '\\' {
					escaped = true
				} else if c == '"' {
					quote = 0
					state = stAfterQuote
				}
			} else {
				if c == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i++
						cur.WriteByte(s[i])
					} else {
						quote = 0
						state = stAfterQuote
					}
				}
			}
			continue
		}

		if c == '\'' || c == '"' {
			if state == stExpectKey || state == stExpectVal {
				quote = c
				cur.WriteByte(c)
				continue
			}
			return nil, fmt.Errorf("quote inside plain scalar in flow resolution is not supported (fail-closed)")
		}

		if c == ',' {
			parts = append(parts, cur.String())
			cur.Reset()
			state = stExpectKey
			continue
		}

		if c == ':' && (state == stPlainKey || state == stAfterQuote) && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			cur.WriteByte(c)
			state = stExpectVal
			continue
		}

		cur.WriteByte(c)
		if c == ' ' || c == '\t' {
			continue
		}
		if state == stExpectKey {
			state = stPlainKey
		} else if state == stExpectVal {
			state = stPlainVal
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in flow resolution (fail-closed)")
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts, nil
}

func applyPNPMResolutionField(pkg *Package, key, valRaw string) (hasRemote bool, isDir bool, err error) {
	valRaw = trimYAMLSpace(valRaw)
	if valRaw == "" {
		return false, false, fmt.Errorf("empty/multiline value for resolution.%s is not supported (fail-closed)", key)
	}
	if hasQuotedEscape(valRaw) {
		return false, false, fmt.Errorf("escaped string in resolution.%s is not supported (fail-closed)", key)
	}
	val := unquoteYAMLKey(valRaw)
	switch key {
	case "tarball":
		if val == "" {
			return false, false, fmt.Errorf("empty resolution.tarball is not supported (fail-closed)")
		}
		nonStd, mismatch := inspectNPMSource(pkg.Name, pkg.Version, val)
		if pkg.SourceURL == "" || nonStd {
			pkg.SourceURL = val
		}
		pkg.NonStandardSource = pkg.NonStandardSource || nonStd
		pkg.SourceMismatch = pkg.SourceMismatch || mismatch
		return true, false, nil
	case "type":
		if strings.EqualFold(val, "git") {
			pkg.NonStandardSource = true
			if pkg.SourceURL == "" {
				pkg.SourceURL = "git"
			}
			return true, false, nil
		}
		if strings.EqualFold(val, "directory") {
			pkg.NonStandardSource = true
			if pkg.SourceURL == "" {
				pkg.SourceURL = "directory"
			}
			return false, true, nil
		}
		if strings.EqualFold(val, "tarball") || strings.EqualFold(val, "npm") {
			return false, false, nil
		}
		return false, false, fmt.Errorf("unexpected resolution type %q (fail-closed)", val)
	case "repo":
		pkg.SourceURL = val
		pkg.NonStandardSource = true
		return true, false, nil
	case "directory":
		if pkg.SourceURL == "" || pkg.SourceURL == "directory" {
			pkg.SourceURL = val
		}
		pkg.NonStandardSource = true
		return false, true, nil
	case "commit":
		pkg.ArtifactURLs = append(pkg.ArtifactURLs, "commit:"+val)
	case "gitHosted":
		if strings.EqualFold(val, "true") {
			pkg.NonStandardSource = true
			if pkg.SourceURL == "" {
				pkg.SourceURL = "git-hosted"
			}
			return true, false, nil
		}
		if strings.EqualFold(val, "false") {
			return false, false, nil
		}
		return false, false, fmt.Errorf("unexpected resolution.gitHosted value %q (fail-closed)", val)
	case "integrity":
		if val != "" {
			pkg.Integrity = val
		}
		return false, false, nil
	case "registry":
		if val == "" {
			return false, false, fmt.Errorf("empty resolution.registry is not supported (fail-closed)")
		}
		pkg.DeclaredSource = val
		if !isCanonicalDefaultNPMRegistry(val) {
			if pkg.SourceURL == "" || !pkg.NonStandardSource {
				pkg.SourceURL = val
			}
			pkg.NonStandardSource = true
			return true, false, nil
		}
		return false, false, nil
	case "path", "id":
		// Allowed canonical resolution metadata fields.
	default:
		return false, false, fmt.Errorf("unexpected resolution field %q (fail-closed)", key)
	}
	return false, false, nil
}

func isCanonicalDefaultNPMRegistry(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "registry.npmjs.org" && host != "registry.yarnpkg.com" {
		return false
	}
	esc := strings.ToLower(u.EscapedPath())
	return (u.Path == "" || u.Path == "/") && (esc == "" || esc == "/")
}

// validateCanonicalPNPMYAMLLine enforces total line-level structural invariants on
// EVERY line in pnpm-lock.yaml (across all sections):
//   - Strips any chain of `-`, `?`, `:` block indicators (followed by space or tab).
//   - Consumes a leading quoted scalar or flow collection before any colon split and
//     requires it to close cleanly on the same line with matched `{}` / `[]` brackets.
//   - Requires mapping values to be empty, plain, or a quoted scalar / flow collection
//     that closes exactly at end of line.
func validateCanonicalPNPMYAMLLine(rawLine string) error {
	line := stripYAMLHashComment(rawLine)
	body := strings.Trim(line, " \t\r")
	if body == "" || body == "---" {
		return nil
	}
	for {
		if body == "-" || body == "?" || body == ":" {
			return nil
		}
		if len(body) >= 2 && (body[0] == '-' || body[0] == '?' || body[0] == ':') && (body[1] == ' ' || body[1] == '\t') {
			body = strings.Trim(body[2:], " \t")
			if body == "" {
				return nil
			}
			continue
		}
		break
	}

	var rest string
	switch body[0] {
	case '"', '\'':
		end, ok := consumeYAMLQuoted(body, 0)
		if !ok {
			return fmt.Errorf("multi-line or malformed quoted YAML scalar is not supported (fail-closed)")
		}
		rest = body[end+1:]
	case '{', '[':
		end, err := consumeYAMLFlow(body)
		if err != nil {
			return err
		}
		rest = body[end+1:]
	default:
		kPart, vPart, hasColon := splitYAMLMapping(body)
		if !hasColon {
			return nil
		}
		if strings.ContainsAny(kPart, `"'`) {
			return fmt.Errorf("quote inside unquoted YAML key %q is not supported (fail-closed)", kPart)
		}
		return validateYAMLValueNode(vPart)
	}

	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return nil
	}
	if rest[0] == ':' && (len(rest) == 1 || rest[1] == ' ' || rest[1] == '\t') {
		return validateYAMLValueNode(rest[1:])
	}
	return fmt.Errorf("trailing characters after quoted scalar or flow collection (fail-closed)")
}

func validateYAMLValueNode(v string) error {
	v = strings.Trim(v, " \t")
	if v == "" {
		return nil
	}
	switch v[0] {
	case '"', '\'':
		end, ok := consumeYAMLQuoted(v, 0)
		if !ok || end != len(v)-1 {
			return fmt.Errorf("multi-line or malformed quoted YAML scalar is not supported (fail-closed)")
		}
	case '{', '[':
		end, err := consumeYAMLFlow(v)
		if err != nil {
			return err
		}
		if end != len(v)-1 {
			return fmt.Errorf("trailing characters after YAML flow collection (fail-closed)")
		}
	}
	return nil
}

// consumeYAMLFlow returns the index of the bracket closing the flow collection opened at s[0].
func consumeYAMLFlow(s string) (int, error) {
	var stack []byte
	atTokenStart := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\'' {
			if !atTokenStart {
				return 0, fmt.Errorf("quote inside plain scalar in YAML flow collection is not supported (fail-closed)")
			}
			end, ok := consumeYAMLQuoted(s, i)
			if !ok {
				return 0, fmt.Errorf("unterminated quote inside YAML flow collection (fail-closed)")
			}
			i = end
			atTokenStart = false
			continue
		}
		switch c {
		case '{', '[':
			stack = append(stack, c)
			atTokenStart = true
		case '}':
			if len(stack) == 0 || stack[len(stack)-1] != '{' {
				return 0, fmt.Errorf("mismatched '}' in YAML flow collection (fail-closed)")
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i, nil
			}
			atTokenStart = false
		case ']':
			if len(stack) == 0 || stack[len(stack)-1] != '[' {
				return 0, fmt.Errorf("mismatched ']' in YAML flow collection (fail-closed)")
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i, nil
			}
			atTokenStart = false
		case ',', ':':
			atTokenStart = true
		case ' ', '\t':
		default:
			atTokenStart = false
		}
	}
	return 0, fmt.Errorf("multi-line YAML flow collection is not supported (fail-closed)")
}

func consumeYAMLQuoted(s string, start int) (int, bool) {
	q := s[start]
	escaped := false
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if q == '"' {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				return i, true
			}
		} else {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					return i, true
				}
			}
		}
	}
	return start, false
}

func parsePNPMLockJSON(relPath string, data []byte) ([]Package, error) {
	top, err := decodeStrictJSONObject(data, map[string]bool{"packages": true, "snapshots": true})
	if err != nil {
		return nil, fmt.Errorf("parse JSON %s: %w", relPath, err)
	}
	var pkgs []Package
	seenPkgKeys := map[string]bool{}

	if rawPkgs, ok := top["packages"]; ok && len(bytes.TrimSpace(rawPkgs)) > 0 && string(bytes.TrimSpace(rawPkgs)) != "null" {
		pkgMap, err := decodeStrictJSONObject(rawPkgs, nil)
		if err != nil {
			return nil, fmt.Errorf("parse JSON %s packages: %w", relPath, err)
		}
		for key, raw := range pkgMap {
			if key == "" {
				return nil, fmt.Errorf("parse JSON %s: empty package key is not supported (fail-closed)", relPath)
			}
			name, ver, isLocal := parsePNPMPackageKey(key)
			if name == "" {
				name = key
			}
			if ver == "" {
				ver = "(unversioned)"
			}
			pkg := Package{
				Ecosystem: EcosystemNPM,
				Name:      name,
				Version:   ver,
				File:      relPath,
			}
			seenPkgKeys[pkg.Key()] = true
			entry, err := decodeStrictJSONObject(raw, map[string]bool{"resolution": true, "version": true, "name": true})
			if err != nil {
				return nil, fmt.Errorf("parse JSON %s package %q: %w", relPath, key, err)
			}
			for k := range entry {
				if !allowedPNPMPackageChildKeys[k] {
					return nil, fmt.Errorf("parse JSON %s package %q: unexpected key %q in packages entry (fail-closed)", relPath, key, k)
				}
			}
			var hasRemote, isDir bool
			resSeen := map[string]string{}
			if resRaw, ok := entry["resolution"]; ok {
				resObj, err := decodeStrictJSONObject(resRaw, nil)
				if err != nil {
					return nil, fmt.Errorf("parse JSON %s resolution for %q: %w", relPath, key, err)
				}
				for rk, rv := range resObj {
					var valStr string
					if rk == "gitHosted" {
						b, err := decodeStrictJSONBool(rv, rk)
						if err != nil {
							return nil, fmt.Errorf("parse JSON %s resolution for %q: %w", relPath, key, err)
						}
						if b {
							valStr = "true"
						} else {
							valStr = "false"
						}
					} else {
						var err error
						valStr, err = decodeStrictJSONString(rv, rk)
						if err != nil {
							return nil, fmt.Errorf("parse JSON %s resolution for %q: %w", relPath, key, err)
						}
					}
					resSeen[rk] = valStr
					r, d, err := applyPNPMResolutionField(&pkg, rk, valStr)
					if err != nil {
						return nil, fmt.Errorf("parse JSON %s resolution for %q: %w", relPath, key, err)
					}
					hasRemote = hasRemote || r
					isDir = isDir || d
				}
			}
			verRaw, hasVer := entry["version"]
			hasVer = hasVer && string(bytes.TrimSpace(verRaw)) != "null"
			verChild, err := decodeStrictJSONString(verRaw, "version")
			if err != nil {
				return nil, fmt.Errorf("parse JSON %s package %q: %w", relPath, key, err)
			}
			if hasVer && (verChild == "" || hasQuotedEscape(string(bytes.TrimSpace(verRaw)))) {
				return nil, fmt.Errorf("parse JSON %s package %q: empty or escaped version (fail-closed)", relPath, key)
			}
			nameRaw, hasName := entry["name"]
			hasName = hasName && string(bytes.TrimSpace(nameRaw)) != "null"
			nameChild, err := decodeStrictJSONString(nameRaw, "name")
			if err != nil {
				return nil, fmt.Errorf("parse JSON %s package %q: %w", relPath, key, err)
			}
			if hasName && (nameChild == "" || hasQuotedEscape(string(bytes.TrimSpace(nameRaw)))) {
				return nil, fmt.Errorf("parse JSON %s package %q: empty or escaped name (fail-closed)", relPath, key)
			}
			if err := checkPNPMRegistryShape(key, name, ver, isLocal, resSeen, verChild, hasVer, nameChild, hasName); err != nil {
				return nil, fmt.Errorf("parse JSON %s: %w", relPath, err)
			}
			if normalizePNPMDirectTarballAlias(&pkg, resSeen, verChild, hasVer) {
				seenPkgKeys[pkg.Key()] = true
			}
			if isLocal && !hasRemote && (isDir || (!pkg.NonStandardSource && pkg.SourceURL == "")) {
				continue
			}
			pkgs = append(pkgs, pkg)
		}
	}

	if rawSnaps, ok := top["snapshots"]; ok && len(bytes.TrimSpace(rawSnaps)) > 0 && string(bytes.TrimSpace(rawSnaps)) != "null" {
		snapMap, err := decodeStrictJSONObject(rawSnaps, nil)
		if err != nil {
			return nil, fmt.Errorf("parse JSON %s snapshots: %w", relPath, err)
		}
		for key, raw := range snapMap {
			if key == "" {
				return nil, fmt.Errorf("parse JSON %s: empty snapshot key is not supported (fail-closed)", relPath)
			}
			entry, err := decodeStrictJSONObject(raw, map[string]bool{"resolution": true, "version": true, "name": true})
			if err != nil {
				return nil, fmt.Errorf("parse JSON %s snapshot %q: %w", relPath, key, err)
			}
			// pnpm merges each snapshot entry over its packages entry (Object.assign(snapshot,
			// packages[id])), so a `version` or `resolution` written on the snapshot is read
			// exactly like one written on the packages entry. Same whitelist as the YAML path.
			for k := range entry {
				if !allowedPNPMSnapshotChildKeys[k] {
					return nil, fmt.Errorf("parse JSON %s snapshot %q: unexpected key %q in snapshots entry (fail-closed)", relPath, key, k)
				}
			}
			if _, hasRes := entry["resolution"]; hasRes {
				return nil, fmt.Errorf("parse JSON %s snapshot %q: unexpected resolution in snapshots (fail-closed)", relPath, key)
			}
			name, ver, isLocal := parsePNPMPackageKey(key)
			if isLocal || name == "" || ver == "" {
				continue
			}
			sp := Package{
				Ecosystem: EcosystemNPM,
				Name:      name,
				Version:   ver,
				File:      relPath,
			}
			if !seenPkgKeys[sp.Key()] {
				pkgs = append(pkgs, sp)
			}
		}
	}

	return Deduplicate(pkgs), nil
}

// pnpmRegistryKeyRE is the only key shape accepted for a packages entry that pnpm resolves
// against the registry from the key text: [/][@scope/]name(@|/)version[_v5suffix|(peers)].
var pnpmRegistryKeyRE = regexp.MustCompile(`^/?((?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+)[@/]([0-9A-Za-z.+-]+)(?:_[0-9A-Za-z.+_-]*|\(.*\))?$`)

// parseCanonicalDefaultNPMTarballURL extracts the true (name, version) from a canonical
// default-registry npm tarball URL (`https://registry.npmjs.org/<name>/-/<unscoped>-<ver>.tgz`
// or `registry.yarnpkg.com`) with strict path validation.
func parseCanonicalDefaultNPMTarballURL(raw string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if host != "registry.npmjs.org" && host != "registry.yarnpkg.com" {
		return "", "", false
	}
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "//") || strings.Contains(esc, "%2e") || strings.Contains(esc, "%2f") || strings.Contains(esc, `\`) {
		return "", "", false
	}
	sep := strings.Index(u.Path, "/-/")
	if sep <= 1 {
		return "", "", false
	}
	realName := u.Path[1:sep]
	file := u.Path[sep+3:]
	if !strings.HasSuffix(file, ".tgz") {
		return "", "", false
	}
	unscoped := realName
	if slash := strings.LastIndexByte(realName, '/'); slash >= 0 {
		unscoped = realName[slash+1:]
	}
	prefix := unscoped + "-"
	if !strings.HasPrefix(file, prefix) {
		return "", "", false
	}
	realVer := strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tgz")
	if !matchesNPMTarballPath(u.Path, realName, realVer) {
		return "", "", false
	}
	return realName, realVer, true
}

// normalizePNPMDirectTarballAlias recognizes pnpm's explicit direct-tarball alias key
// `<alias>@https://...` when `resolution.tarball` matches that exact declared URL.
// For canonical default-registry tarballs, it adopts the true `(name, version)` from the
// tarball URL (never trusting attacker-chosen alias or mismatched `version:` text) and
// marks VerifyPublicIdentity=true so OSV and cooldown checks vet the real package while
// keeping NonStandardSource=true (HIGH VLT004). If a child `version:` conflicts with the
// tarball's real version, SourceMismatch stays true (CRITICAL).
func normalizePNPMDirectTarballAlias(pkg *Package, res map[string]string, versionChild string, hasVersionChild bool) bool {
	keyVer := pkg.Version
	if (!strings.HasPrefix(keyVer, "http://") && !strings.HasPrefix(keyVer, "https://")) || res["tarball"] == "" || res["tarball"] != keyVer {
		return false
	}
	realName, realVer, ok := parseCanonicalDefaultNPMTarballURL(keyVer)
	if !ok {
		return false
	}
	if hasVersionChild && versionChild != realVer {
		pkg.SourceMismatch = true
		pkg.NonStandardSource = true
		return false
	}
	pkg.Name = realName
	pkg.Version = realVer
	pkg.SourceMismatch = false
	pkg.NonStandardSource = true
	pkg.VerifyPublicIdentity = true
	return true
}

// checkPNPMRegistryShape fails closed on a packages entry whose resolution has neither a
// tarball nor type git/directory. pnpm then builds the registry tarball URL itself:
// pnpm 10.34 and 11 take the version from a `version:` child, and pnpm 12 pastes the key's
// version text into the URL, so `../` segments select any other package's tarball.
func checkPNPMRegistryShape(key, name, keyVersion string, isLocal bool, res map[string]string, versionChild string, hasVersionChild bool, nameChild string, hasNameChild bool) error {
	if res["tarball"] != "" || res["type"] == "git" || res["type"] == "directory" {
		return nil
	}
	if isLocal {
		return fmt.Errorf("local package key %q has no tarball or git/directory resolution (fail-closed)", key)
	}
	m := pnpmRegistryKeyRE.FindStringSubmatch(key)
	if m == nil || m[1] != name || m[2] != keyVersion || !npmRegistryNameRE.MatchString(name) {
		return fmt.Errorf("non-canonical registry package key %q (fail-closed)", key)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(m[1], "@"), "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("non-canonical registry package key %q (fail-closed)", key)
		}
	}
	if hasVersionChild && versionChild != keyVersion {
		return fmt.Errorf("version %q of %q differs from its key and no tarball or git/directory resolution pins the source (fail-closed)", versionChild, key)
	}
	if hasNameChild && nameChild != name {
		return fmt.Errorf("name %q of %q differs from its key and no tarball or git/directory resolution pins the source (fail-closed)", nameChild, key)
	}
	return nil
}

// trimYAMLSpace trims only YAML ASCII whitespace (space, tab, CR) so non-ASCII
// characters like U+00A0 (NBSP) remain part of keys/scalars as YAML requires.
func trimYAMLSpace(s string) string {
	return strings.Trim(s, " \t\r")
}

// splitYAMLMapping splits a YAML mapping entry into key and value at the first ':'
// outside a leading quoted key (quotes are ONLY recognized if they start at index 0,
// matching YAML's rule that mid-scalar quotes in plain keys do not start a quoted scalar).
func splitYAMLMapping(s string) (string, string, bool) {
	if len(s) == 0 {
		return "", "", false
	}
	start := 0
	if s[0] == '\'' || s[0] == '"' {
		end, ok := consumeYAMLQuoted(s, 0)
		if !ok {
			return "", "", false
		}
		start = end + 1
	}
	for i := start; i < len(s); i++ {
		if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return trimYAMLSpace(s[:i]), trimYAMLSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

// scanYAMLNodeIndicators detects YAML tags (`!custom`, `!!str`, `!`) and anchors/aliases
// (`&anchor`, `*alias`) ONLY when preceded by a YAML node-start position (start of line,
// block indicator `-`/`?`/`:` + space, mapping `:` + space or after quoted key, or flow
// `{`/`[`/`,` + optional whitespace). Mid-scalar occurrences such as unquoted `deprecated:`
// strings containing `&&`, `**bold**`, or `!=` are not flagged.
func scanYAMLNodeIndicators(s string) (hasTag bool, hasAnchorOrAlias bool) {
	atNodeStart := true
	justClosedQuote := false
	flowDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			continue
		}
		if atNodeStart {
			if flowDepth == 0 && (c == '-' || c == '?' || c == ':') && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
				justClosedQuote = false
				continue
			}
			if c == '!' {
				hasTag = true
				for i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' && s[i+1] != ',' && s[i+1] != '}' && s[i+1] != ']' {
					i++
				}
				justClosedQuote = false
				continue
			}
			if c == '&' {
				if i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' && s[i+1] != ',' && s[i+1] != '}' && s[i+1] != ']' {
					hasAnchorOrAlias = true
					for i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' && s[i+1] != ',' && s[i+1] != '}' && s[i+1] != ']' {
						i++
					}
					justClosedQuote = false
					continue
				}
			}
			if c == '*' {
				if i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' && s[i+1] != ',' && s[i+1] != '}' && s[i+1] != ']' {
					hasAnchorOrAlias = true
				}
				atNodeStart = false
				justClosedQuote = false
				continue
			}
			if c == '\'' || c == '"' {
				end, ok := consumeYAMLQuoted(s, i)
				if !ok {
					return hasTag, hasAnchorOrAlias
				}
				i = end
				atNodeStart = false
				justClosedQuote = true
				continue
			}
			if c == '{' || c == '[' {
				flowDepth++
				atNodeStart = true
				justClosedQuote = false
				continue
			}
			atNodeStart = false
			justClosedQuote = false
			if c == '}' || c == ']' {
				if flowDepth > 0 {
					flowDepth--
				}
			} else if c == ',' && flowDepth > 0 {
				atNodeStart = true
			} else if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
				atNodeStart = true
			}
			continue
		}

		if c == ':' && (justClosedQuote || i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			atNodeStart = true
			justClosedQuote = false
			continue
		}
		justClosedQuote = false
		if flowDepth > 0 {
			switch c {
			case '{', '[':
				flowDepth++
				atNodeStart = true
			case '}', ']':
				flowDepth--
				atNodeStart = false
			case ',':
				atNodeStart = true
			}
		}
	}
	return hasTag, hasAnchorOrAlias
}

// hasYAMLTag detects YAML tags such as `!!str`, `!!map`, `!custom` at YAML node-start positions.
func hasYAMLTag(s string) bool {
	tag, _ := scanYAMLNodeIndicators(s)
	return tag
}

// hasYAMLAnchorOrAlias detects any YAML anchor (`&...`) or alias (`*...`) at YAML node-start
// positions, including non-alphanumeric anchor names like `*.r` while allowing `workspace:*`
// and unquoted scalars containing `&&` or `**bold**`.
func hasYAMLAnchorOrAlias(s string) bool {
	_, anchorOrAlias := scanYAMLNodeIndicators(s)
	return anchorOrAlias
}

func hasQuotedEscape(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' && strings.ContainsRune(s, '\\')
}

// stripYAMLHashComment strips YAML `#` comments (which require start-of-line or preceding whitespace).
func stripYAMLHashComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// stripTOMLComment strips TOML `#` comments anywhere outside string literals
// (per TOML spec, `#` does NOT require preceding whitespace).
func stripTOMLComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func unquoteYAMLKey(s string) string {
	s = trimYAMLSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// parsePNPMPackageKey returns (name, version, isLocalKey).
// Local key forms (file:/link:/workspace:) are still returned so their resolution
// can be inspected before deciding whether to skip them.
func parsePNPMPackageKey(key string) (string, string, bool) {
	key = strings.TrimPrefix(key, "/")
	if key == "" {
		return "", "", false
	}
	if strings.HasPrefix(key, "file:") || strings.HasPrefix(key, "link:") || strings.HasPrefix(key, "workspace:") {
		return key, "(local)", true
	}

	// Check for a direct URL or git specifier BEFORE stripping at '(' so a '(' inside
	// URL userinfo never truncates credentials before they can be parsed and redacted.
	if specAt := findPNPMDirectSpecAt(key); specAt > 0 {
		return key[:specAt], stripPNPMDirectSpecPeers(key[specAt+1:]), false
	}

	if idx := strings.IndexByte(key, '('); idx > 0 {
		key = key[:idx]
	}

	if at := strings.LastIndexByte(key, '@'); at > 0 {
		name := key[:at]
		ver := key[at+1:]
		if under := strings.IndexByte(ver, '_'); under > 0 {
			ver = ver[:under]
		}
		if strings.HasPrefix(ver, "link:") || strings.HasPrefix(ver, "file:") || strings.HasPrefix(ver, "workspace:") {
			return name, ver, true
		}
		if name != "" && ver != "" {
			return name, ver, false
		}
		return name, "", false
	}

	parts := strings.Split(key, "/")
	if strings.HasPrefix(key, "@") && len(parts) >= 3 {
		return parts[0] + "/" + parts[1], parts[2], false
	}
	if !strings.HasPrefix(key, "@") && len(parts) >= 2 {
		return parts[0], parts[1], false
	}
	return key, "", false
}

func findPNPMDirectSpecAt(key string) int {
	start := 0
	if strings.HasPrefix(key, "@") {
		start = 1
	}
	lower := strings.ToLower(key)
	for i := start; i < len(lower); i++ {
		if lower[i] != '@' {
			continue
		}
		rest := lower[i+1:]
		if strings.HasPrefix(rest, "https://") ||
			strings.HasPrefix(rest, "http://") ||
			strings.HasPrefix(rest, "git+") ||
			strings.HasPrefix(rest, "git://") ||
			strings.HasPrefix(rest, "ssh://") ||
			strings.HasPrefix(rest, "github:") ||
			strings.HasPrefix(rest, "gitlab:") ||
			strings.HasPrefix(rest, "bitbucket:") ||
			strings.HasPrefix(rest, "//") {
			return i
		}
	}
	return -1
}

// stripPNPMDirectSpecPeers removes trailing pnpm peer-dependency suffix "(peer@1.0.0)"
// from a direct-URL specifier ONLY when '(' appears after the URL authority (host/path).
func stripPNPMDirectSpecPeers(ver string) string {
	if !strings.HasSuffix(ver, ")") {
		return ver
	}
	authEnd := 0
	if idx := strings.Index(ver, "://"); idx >= 0 {
		authEnd = idx + 3
	} else if strings.HasPrefix(ver, "//") {
		authEnd = 2
	}
	if slash := strings.IndexByte(ver[authEnd:], '/'); slash >= 0 {
		authEnd += slash
	} else {
		return ver
	}
	if open := strings.IndexByte(ver[authEnd:], '('); open >= 0 {
		return ver[:authEnd+open]
	}
	return ver
}
