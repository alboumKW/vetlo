package lockfile

import (
	"bytes"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type Ecosystem string

const (
	EcosystemNPM   Ecosystem = "npm"
	EcosystemCargo Ecosystem = "cargo"
	EcosystemPyPI  Ecosystem = "pypi"
	EcosystemGo    Ecosystem = "go"
)

// ArtifactFile is a locked distribution that the lockfile identifies by file name and hash
// ("algorithm:digest"), without a URL.
type ArtifactFile struct {
	Name string
	Hash string
}

type Package struct {
	Ecosystem              Ecosystem
	Name                   string
	Version                string
	InstallPath            string
	SourceURL              string
	PrevSourceURL          string
	DeclaredSource         string
	PrevDeclaredSource     string
	Index                  string // name of the package index that poetry.lock selects, in lower case
	PrevIndex              string // set if the matched base entry selects another one
	Integrity              string
	PrevIntegrity          string
	PrevVersion            string
	MatchedBaseSameVersion bool
	ArtifactURLs           []string
	PrevArtifactURLs       []string
	ArtifactFiles          []ArtifactFile
	PrevArtifactFiles      []ArtifactFile
	uvHashes               map[string][]string // by artifact URL (uv.lock) or file name (poetry.lock)
	prevUVHashes           map[string][]string
	yarnFormat             string            // checksum format shared by the entries of one yarn.lock
	yarnTarballSHA1        string            // sha1 fragment of a Yarn Classic URL
	yarnUnlocked           []string          // sorted dependency patterns that one yarn.lock has no entry for
	yarnPatched            map[string]string // Yarn Berry patch: locator to the checksum of its archive
	File                   string
	NonStandardSource      bool
	SourceMismatch         bool
	VerifyPublicIdentity   bool
}

// ImplicitDefaultSource returns a comparable label representing a lockfile entry with
// no explicit URL (implicitly fetched from the ecosystem's default registry).
func ImplicitDefaultSource(eco Ecosystem) string {
	return "(default " + string(eco) + " registry)"
}

func isImplicitDefaultLabel(s string) bool {
	return s == ImplicitDefaultSource(EcosystemNPM) ||
		s == ImplicitDefaultSource(EcosystemCargo) ||
		s == ImplicitDefaultSource(EcosystemPyPI) ||
		s == ImplicitDefaultSource(EcosystemGo)
}

func formatSafeFileSourceLabel(trimmed string) (string, bool) {
	if !strings.HasPrefix(strings.ToLower(trimmed), "file:") {
		return "", false
	}
	if strings.ContainsAny(trimmed, `\?#`) {
		return "file:(local path)", true
	}
	rest := trimmed[len("file:"):]
	// Never expose host absolute paths (e.g. file:///Users/alice/...) in reports.
	if strings.HasPrefix(rest, "/") || (len(rest) >= 2 && rest[1] == ':') {
		return "file://(local path)", true
	}
	cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rest)), "./")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "file:(local path)", true
	}
	return "file:" + cleaned, true
}

func formatSafeGoReplaceLabel(trimmed string, hostOnly bool) (string, bool) {
	if !strings.HasPrefix(trimmed, "replace ") {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[len("replace "):])
	arrow := strings.Index(rest, "=>")
	if arrow <= 0 {
		return "", false
	}
	right := strings.Fields(strings.TrimSpace(rest[arrow+2:]))
	if len(right) < 1 {
		return "", false
	}
	target := right[0]
	if strings.ContainsAny(target, ":@?#\\") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, ".") {
		return "", false
	}
	segs := strings.Split(target, "/")
	host := segs[0]
	if host == "" {
		return "", false
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host == "" || u.User != nil || !strings.EqualFold(u.Host, host) {
		return "", false
	}
	if hostOnly {
		return u.Host, true
	}
	return "replace " + target, true
}

// SourceHostLabel returns only the host[:port] of a parseable URL, an implicit default
// registry label, a safe repo-relative file: label, a safe go.mod replace host, or a fixed
// "(unparsed source)" sentinel so paths/tokens never leak.
func SourceHostLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if isImplicitDefaultLabel(trimmed) {
		return trimmed
	}
	if strings.ContainsAny(trimmed, "\\\x00\r\n") {
		return "(unparsed source)"
	}
	if lbl, ok := formatSafeFileSourceLabel(trimmed); ok {
		return lbl
	}
	if lbl, ok := formatSafeGoReplaceLabel(trimmed, true); ok {
		return lbl
	}
	target := trimmed
	for _, p := range []string{"git+", "registry+", "sparse+"} {
		if strings.HasPrefix(strings.ToLower(target), p) {
			target = target[len(p):]
			break
		}
	}
	if u, err := url.Parse(target); err == nil && u.Host != "" && u.Opaque == "" {
		return u.Host
	}
	return "(unparsed source)"
}

// SourceOriginLabel returns only scheme://host[:port] (dropping userinfo, path, query,
// and fragment), an implicit default registry label, a safe repo-relative file: label,
// a safe go.mod replace module label, or "(unparsed source)".
func SourceOriginLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if isImplicitDefaultLabel(trimmed) {
		return trimmed
	}
	if strings.ContainsAny(trimmed, "\\\x00\r\n") {
		return "(unparsed source)"
	}
	if lbl, ok := formatSafeFileSourceLabel(trimmed); ok {
		return lbl
	}
	if lbl, ok := formatSafeGoReplaceLabel(trimmed, false); ok {
		return lbl
	}
	prefix := ""
	target := trimmed
	for _, p := range []string{"git+", "registry+", "sparse+"} {
		if strings.HasPrefix(strings.ToLower(target), p) {
			prefix = target[:len(p)]
			target = target[len(p):]
			break
		}
	}
	if u, err := url.Parse(target); err == nil && u.Host != "" && u.Opaque == "" {
		if u.Scheme != "" {
			return prefix + strings.ToLower(u.Scheme) + "://" + u.Host
		}
		return prefix + "//" + u.Host
	}
	return "(unparsed source)"
}

func (p Package) Key() string {
	name := p.Name
	// Go module paths are case-sensitive (GOPROXY escapes uppercase letters with '!').
	if p.Ecosystem == EcosystemPyPI {
		name = pypiNormalizeName(name)
	} else if p.Ecosystem != EcosystemGo {
		name = strings.ToLower(name)
	}
	return string(p.Ecosystem) + ":" + name + "@" + p.Version
}

func encodeKeyParts(parts ...string) string {
	var b strings.Builder
	for _, s := range parts {
		fmt.Fprintf(&b, "%d:%s|", len(s), s)
	}
	return b.String()
}

func (p Package) DiffKey() string {
	parts := []string{
		p.Key(),
		p.InstallPath,
		strings.TrimSpace(p.DeclaredSource),
		strings.TrimSpace(p.SourceURL),
		strings.TrimSpace(p.Integrity),
		fmt.Sprintf("%t", p.NonStandardSource),
		fmt.Sprintf("%t", p.SourceMismatch),
	}
	if p.Index != "" {
		parts = append(parts, p.Index)
	}
	if len(p.ArtifactURLs) > 0 {
		cp := append([]string(nil), p.ArtifactURLs...)
		sort.Strings(cp)
		parts = append(parts, cp...)
	}
	return encodeKeyParts(parts...)
}

func IsSupportedLockfile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if strings.HasPrefix(base, "pnpm-lock.") && strings.HasSuffix(base, ".yaml") {
		return true
	}
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "cargo.lock", "uv.lock", "poetry.lock", "go.mod", "go.work", "yarn.lock":
		return true
	default:
		return false
	}
}

func IsUnsupportedLockfile(path string) bool {
	switch strings.ToLower(filepath.Base(path)) {
	case "bun.lock", "bun.lockb", "pipfile.lock", "pdm.lock":
		return true
	default:
		return false
	}
}

func Parse(relPath string, data []byte) ([]Package, error) {
	norm := filepath.ToSlash(relPath)
	// Strip at most ONE leading UTF-8 BOM; fail closed if another U+FEFF remains
	// (e.g. double BOM `<BOM><BOM>packages:`).
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if bytes.Contains(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("parse %s: unexpected extra UTF-8 BOM / U+FEFF (fail-closed)", relPath)
	}

	// Reject bare CR (\r not followed by \n) across all lockfiles (fail-closed):
	// parsers like pnpm treat bare CR as a line break while line scanners do not.
	if hasBareCR(data) {
		return nil, fmt.Errorf("parse %s: bare CR line ending is not supported (fail-closed)", relPath)
	}

	base := strings.ToLower(filepath.Base(norm))
	var (
		pkgs []Package
		err  error
	)
	if strings.HasPrefix(base, "pnpm-lock.") && strings.HasSuffix(base, ".yaml") {
		pkgs, err = parsePNPMLock(norm, data)
	} else {
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			pkgs, err = parseNPMLock(norm, data)
		case "cargo.lock":
			pkgs, err = parseCargoLock(norm, data)
		case "uv.lock":
			pkgs, err = parseUVLock(norm, data)
		case "poetry.lock":
			pkgs, err = parsePoetryLock(norm, data)
		case "go.mod", "go.work":
			pkgs, err = parseGoMod(norm, data)
		case "yarn.lock":
			pkgs, err = parseYarnLock(norm, data)
		default:
			return nil, fmt.Errorf("unsupported lockfile %s", relPath)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s", RedactErrorText(err.Error()))
	}
	return pkgs, nil
}

func hasBareCR(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return true
		}
	}
	return false
}

// Deduplicate merges identical (ecosystem, name, version, source, artifacts) entries
// while preserving distinct suspicious sources on the same name@version.
func Deduplicate(pkgs []Package) []Package {
	return deduplicatePackages(pkgs, false)
}

// DeduplicateByFile preserves distinct lockfile origins (File) so path-based policy
// filters (ignore_paths) on one lockfile never suppress findings from another lockfile,
// and worker completion order never decides which lockfile path survives.
func DeduplicateByFile(pkgs []Package) []Package {
	return deduplicatePackages(pkgs, true)
}

func deduplicatePackages(pkgs []Package, includeFile bool) []Package {
	seen := make(map[string]int, len(pkgs))
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if p.Name == "" || p.Version == "" {
			continue
		}
		if len(p.ArtifactURLs) > 1 {
			sort.Strings(p.ArtifactURLs)
		}
		k := p.DiffKey()
		if includeFile {
			k = p.File + "\x00" + k
		}
		if prevIdx, ok := seen[k]; ok {
			verify := out[prevIdx].VerifyPublicIdentity || p.VerifyPublicIdentity
			prevInt := out[prevIdx].PrevIntegrity
			prevUVHashes := out[prevIdx].prevUVHashes
			// Preserve CRITICAL same-version swap transitions if another platform comparison
			// (e.g. exact-case Linux vs case-insensitive Windows) saw a same-version swap
			// for the exact same head package while an earlier pass saw a version upgrade.
			if p.MatchedBaseSameVersion && !out[prevIdx].MatchedBaseSameVersion {
				out[prevIdx] = p
			} else if p.MatchedBaseSameVersion && out[prevIdx].MatchedBaseSameVersion && p.PrevSourceURL != out[prevIdx].PrevSourceURL {
				// Distinct same-version source transitions: keep both under distinct key.
				p.VerifyPublicIdentity = verify
				out = append(out, p)
			} else if p.PrevSourceURL != "" && out[prevIdx].PrevSourceURL == "" {
				out[prevIdx] = p
			} else if p.PrevIntegrity != "" && out[prevIdx].PrevIntegrity == "" {
				out[prevIdx].PrevIntegrity = p.PrevIntegrity
				out[prevIdx].prevUVHashes = p.prevUVHashes
			}
			if out[prevIdx].PrevIntegrity == "" && prevInt != "" {
				out[prevIdx].PrevIntegrity = prevInt
				out[prevIdx].prevUVHashes = prevUVHashes
			}
			out[prevIdx].VerifyPublicIdentity = verify
			continue
		}
		seen[k] = len(out)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if includeFile && out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].SourceURL != out[j].SourceURL {
			return out[i].SourceURL < out[j].SourceURL
		}
		if out[i].InstallPath != out[j].InstallPath {
			return out[i].InstallPath < out[j].InstallPath
		}
		return out[i].File < out[j].File
	})
	return out
}

func pkgNameKey(p Package) string {
	name := p.Name
	if p.Ecosystem == EcosystemPyPI {
		name = pypiNormalizeName(name)
	} else if p.Ecosystem != EcosystemGo {
		name = strings.ToLower(name)
	}
	return string(p.Ecosystem) + ":" + name
}

func effectiveComparableSource(p Package) string {
	if s := strings.TrimSpace(p.SourceURL); s != "" {
		return s
	}
	return ImplicitDefaultSource(p.Ecosystem)
}

func comparablePackageVersion(p Package) string {
	if p.Ecosystem == EcosystemPyPI {
		if _, eq, ok := canonicalizePEP440(p.Version); ok {
			return eq
		}
	}
	return p.Version
}

func samePackageVersion(a, b Package) bool {
	if a.Version == b.Version {
		return true
	}
	if a.Ecosystem == EcosystemPyPI && b.Ecosystem == EcosystemPyPI {
		_, eqA, okA := canonicalizePEP440(a.Version)
		_, eqB, okB := canonicalizePEP440(b.Version)
		return okA && okB && eqA == eqB
	}
	return false
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]string(nil), a...)
	cb := append([]string(nil), b...)
	sort.Strings(ca)
	sort.Strings(cb)
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

// DiffAddedOrUpdated returns packages present in head whose (ecosystem, name, version,
// install path, source, artifacts) was not present in base, catching new versions,
// resolved URL swaps (including implicit-registry transitions and duplicate installations),
// and individual wheel/sdist URL swaps.
func DiffAddedOrUpdated(base, head []Package) []Package {
	base, head = comparableYarnChecksums(base, head)
	baseSet := make(map[string]bool, len(base))
	headSet := make(map[string]bool, len(head))
	baseByInstall := make(map[string]Package, len(base))
	baseByName := make(map[string][]Package, len(base))
	for _, p := range head {
		headSet[p.DiffKey()] = true
	}
	for _, p := range base {
		baseSet[p.DiffKey()] = true
		nk := pkgNameKey(p)
		if p.InstallPath != "" {
			baseByInstall[nk+"\x00"+p.InstallPath] = p
		}
		baseByName[nk] = append(baseByName[nk], p)
	}
	var added []Package
	for _, p := range head {
		if baseSet[p.DiffKey()] {
			continue
		}
		nk := pkgNameKey(p)
		if yarnClassicPinRetained(baseByName[nk], p) {
			continue
		}
		headEff := effectiveComparableSource(p)
		headDecl := strings.TrimSpace(p.DeclaredSource)
		headInt := strings.TrimSpace(p.Integrity)

		// Prefer comparing against the exact same installation path (e.g. nested node_modules).
		var matchedBase *Package
		if p.InstallPath != "" {
			if b, ok := baseByInstall[nk+"\x00"+p.InstallPath]; ok {
				matchedBase = &b
			}
		}
		if matchedBase == nil {
			if prevs := baseByName[nk]; len(prevs) > 0 {
				// If a baseline entry for the same package and version already uses the exact same
				// source, integrity, and artifacts, treat this new install path as an addition rather than a swap.
				alreadyExistsAtSameVersion := false
				for i := range prevs {
					b := &prevs[i]
					if samePackageVersion(*b, p) &&
						effectiveComparableSource(*b) == headEff &&
						b.Index == p.Index &&
						strings.TrimSpace(b.DeclaredSource) == headDecl &&
						strings.TrimSpace(b.Integrity) == headInt &&
						stringSlicesEqual(b.ArtifactURLs, p.ArtifactURLs) {
						alreadyExistsAtSameVersion = true
						break
					}
				}
				if !alreadyExistsAtSameVersion {
					// For lockfiles with InstallPath (e.g. nested node_modules), reserve same-version
					// swap matching for a displaced baseline entry so adding a new install path
					// alongside untouched entries never invents a swap. For lockfiles without
					// InstallPath (e.g. poetry.lock), match any existing same-version baseline entry
					// even when retained in head so duplicate entries cannot strip hashes, switch
					// indexes, or swap hashes on a private registry silently.
					var displacedSameVer *Package
					var displacedSameVerExactSrc *Package
					var anySameVer *Package
					var anySameVerExactSrc *Package
					var displacedDiffVer *Package
					var anyDiffVer *Package
					for i := range prevs {
						b := &prevs[i]
						baseEff := effectiveComparableSource(*b)
						if baseEff == headEff && b.Index == p.Index && strings.TrimSpace(b.DeclaredSource) == headDecl && strings.TrimSpace(b.Integrity) == headInt && stringSlicesEqual(b.ArtifactURLs, p.ArtifactURLs) {
							continue
						}
						sameV := samePackageVersion(*b, p)
						sameSrc := baseEff == headEff && b.Index == p.Index
						displaced := !headSet[b.DiffKey()]
						if displaced {
							if sameV {
								if displacedSameVer == nil {
									displacedSameVer = b
								}
								if sameSrc && displacedSameVerExactSrc == nil {
									displacedSameVerExactSrc = b
								}
							} else if displacedDiffVer == nil {
								displacedDiffVer = b
							}
						} else if sameV {
							if anySameVer == nil {
								anySameVer = b
							}
							if sameSrc && anySameVerExactSrc == nil {
								anySameVerExactSrc = b
							}
						} else if anyDiffVer == nil {
							anyDiffVer = b
						}
					}
					switch {
					case displacedSameVerExactSrc != nil:
						matchedBase = displacedSameVerExactSrc
					case displacedSameVer != nil:
						matchedBase = displacedSameVer
					case p.InstallPath == "" && anySameVerExactSrc != nil:
						matchedBase = anySameVerExactSrc
					case p.InstallPath == "" && anySameVer != nil:
						matchedBase = anySameVer
					case displacedDiffVer != nil:
						matchedBase = displacedDiffVer
					case p.InstallPath == "" && anyDiffVer != nil:
						matchedBase = anyDiffVer
					}
					// If a new nested install path adds the same (name, version, source) as an
					// untouched baseline entry but with a DIFFERENT same-algorithm integrity hash,
					// surface the integrity mismatch rather than silently accepting it as a clean addition.
					if matchedBase == nil && headInt != "" {
						for i := range prevs {
							b := &prevs[i]
							baseInt := strings.TrimSpace(b.Integrity)
							if samePackageVersion(*b, p) && effectiveComparableSource(*b) == headEff &&
								baseInt != "" && baseInt != headInt && integrityKind(*b) == integrityKind(p) {
								matchedBase = b
								break
							}
						}
					}
				}
			}
		}
		if matchedBase != nil {
			sameMatchedVer := samePackageVersion(*matchedBase, p)
			if sameMatchedVer {
				p.MatchedBaseSameVersion = true
				p.PrevVersion = matchedBase.Version
			}
			baseEff := effectiveComparableSource(*matchedBase)
			if baseEff != headEff {
				p.PrevSourceURL = baseEff
				p.PrevVersion = matchedBase.Version
			}
			if matchedBase.Index != p.Index {
				p.PrevIndex = matchedBase.Index
			}
			baseDecl := strings.TrimSpace(matchedBase.DeclaredSource)
			headDecl := strings.TrimSpace(p.DeclaredSource)
			if baseDecl != headDecl {
				if baseDecl == "" {
					baseDecl = ImplicitDefaultSource(matchedBase.Ecosystem)
				}
				p.PrevDeclaredSource = baseDecl
				if p.PrevVersion == "" {
					p.PrevVersion = matchedBase.Version
				}
			}
			baseInt := strings.TrimSpace(matchedBase.Integrity)
			if baseInt != "" && baseInt != headInt && (headInt != "" || sameMatchedVer) {
				p.PrevIntegrity = baseInt
				p.prevUVHashes = matchedBase.uvHashes
				if p.PrevVersion == "" {
					p.PrevVersion = matchedBase.Version
				}
			}
			if len(matchedBase.ArtifactURLs) > 0 {
				p.PrevArtifactURLs = append([]string(nil), matchedBase.ArtifactURLs...)
			}
			p.PrevArtifactFiles = slices.Clone(matchedBase.ArtifactFiles)
			if !stringSlicesEqual(matchedBase.ArtifactURLs, p.ArtifactURLs) && p.PrevVersion == "" {
				p.PrevVersion = matchedBase.Version
			}
		}
		added = append(added, p)
	}
	// Detect two newly added install paths in head for the same (name, version, source)
	// carrying conflicting integrity hashes of the same algorithm.
	seenAddedInt := make(map[string]int, len(added))
	for i := range added {
		hi := strings.TrimSpace(added[i].Integrity)
		if hi == "" {
			continue
		}
		k := pkgNameKey(added[i]) + "\x00" + comparablePackageVersion(added[i]) + "\x00" + effectiveComparableSource(added[i]) + "\x00" + integrityKind(added[i])
		if idx, ok := seenAddedInt[k]; ok {
			prev := strings.TrimSpace(added[idx].Integrity)
			if prev != hi && added[i].PrevIntegrity == "" {
				added[i].MatchedBaseSameVersion = true
				added[i].PrevVersion = added[i].Version
				added[i].PrevIntegrity = prev
				added[i].prevUVHashes = added[idx].uvHashes
			}
		} else {
			seenAddedInt[k] = i
		}
	}
	return Deduplicate(append(added, yarnPatchedChecksumChanges(base, head)...))
}

// IntegrityChanges compares existing digests independently of artifact additions
// and removals. A package may lose one digest and change another in the same diff.
func (p Package) IntegrityChanges() (changed, removed bool) {
	prev, current := strings.TrimSpace(p.PrevIntegrity), strings.TrimSpace(p.Integrity)
	if prev == "" || prev == current {
		return false, false
	}
	// Packages without structured uv or Poetry data use the original checksum comparison.
	if p.prevUVHashes == nil || p.uvHashes == nil {
		return current != "", current == ""
	}
	for url, before := range p.prevUVHashes {
		after, retained := p.uvHashes[url]
		// Hash-only entries have no URL to track, so compare them as a group
		// even if the last such hash was removed.
		if len(before) == 0 || (!retained && url != "") {
			continue
		}
		if len(after) == 0 {
			removed = true
		} else if !slices.Equal(before, after) {
			changed = true
		}
	}
	return changed, removed
}

// ArtifactFileChanges returns the sorted names of the files that were added to and removed from
// an existing list while the version stayed the same. IntegrityChanges covers retained files.
func (p Package) ArtifactFileChanges() (added, removed []string) {
	if !p.MatchedBaseSameVersion || len(p.PrevArtifactFiles) == 0 {
		return nil, nil
	}
	missing := func(files, from []ArtifactFile) []string {
		skip := make(map[string]bool, len(from)+len(files))
		for _, f := range from {
			skip[f.Name] = true
		}
		var names []string
		for _, f := range files {
			if !skip[f.Name] {
				skip[f.Name] = true
				names = append(names, f.Name)
			}
		}
		sort.Strings(names)
		return names
	}
	return missing(p.ArtifactFiles, p.PrevArtifactFiles), missing(p.PrevArtifactFiles, p.ArtifactFiles)
}

func integrityAlgorithm(h string) string {
	fields := strings.Fields(strings.TrimSpace(h))
	if len(fields) == 0 {
		return ""
	}
	first := fields[0]
	if dash := strings.IndexByte(first, '-'); dash > 0 {
		return strings.ToLower(first[:dash])
	}
	return "raw"
}

// integrityKind says which packages have comparable digests. A list of locked files starts with
// a file name instead of an algorithm.
func integrityKind(p Package) string {
	if len(p.ArtifactFiles) > 0 {
		return "files"
	}
	return integrityAlgorithm(p.Integrity)
}

// IsURIReference reports whether s is a URL ("://" or leading "//") or an RFC 3986
// scheme-prefixed URI (such as "scheme:artifact?token=..." or "npm:https://...").
func IsURIReference(s string) bool {
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
		return true
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}
	if !isAlpha(s[0]) {
		return false
	}
	for i := 1; i < colon; i++ {
		if !isURLSchemeChar(s[i]) {
			return false
		}
	}
	return true
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// RedactErrorText strips URL/URI userinfo, query values, and fragments from parser error
// strings so credential-bearing lockfile keys, opaque URIs, or URLs never leak into VLT014 reports.
func RedactErrorText(s string) string {
	if !strings.ContainsAny(s, ":/?#") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if isErrorTokenDelim(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		start := i
		for i < len(s) {
			if isErrorTokenDelim(s[i]) && !(s[i] == '"' && i > start && s[i-1] == '\\') {
				break
			}
			i++
		}
		b.WriteString(redactErrorToken(s[start:i]))
	}
	return b.String()
}

func redactErrorToken(tok string) string {
	if strings.HasPrefix(tok, "//") {
		return redactURLToken(tok)
	}
	// If the whole token starts with an RFC 3986 scheme before any '?', '#', or '@',
	// redact it as one complete URL/URI so earlier query/fragment values before a nested
	// URL can never survive verbatim.
	if colon, ok := hasLeadingScheme(tok); ok && colon+1 < len(tok) && !strings.HasPrefix(tok[colon+1:], `\`) {
		if strings.HasPrefix(tok[colon:], "://") || strings.ContainsAny(tok[colon+1:], "?#@") {
			return redactURLToken(tok)
		}
	}
	q := strings.IndexAny(tok, "?#")
	// Opaque or scheme-prefixed URI embedded after any '@' in a pnpm key,
	// ONLY when it starts before any '?' or '#' in the token.
	if idx := findOpaqueURIStart(tok); idx >= 0 && (q < 0 || idx < q) {
		return tok[:idx] + redactURLToken(tok[idx:])
	}
	// Embedded "://" URL (e.g. "priv@https://..."), ONLY when it starts before any '?' or '#'.
	if idx := strings.Index(tok, "://"); idx >= 0 {
		start := idx
		for start > 0 && isURLSchemeChar(tok[start-1]) {
			start--
		}
		if q < 0 || start < q {
			return tok[:start] + redactURLToken(tok[start:])
		}
	}
	// Scheme-less references carrying query parameters or fragments (including any nested URL
	// inside the query/fragment), e.g. "@scope/priv@1.0.0?token=SECRET&next=https://host/a.tgz".
	if q >= 0 {
		return tok[:q] + "?REDACTED"
	}
	return tok
}

func hasLeadingScheme(s string) (int, bool) {
	colon := strings.IndexByte(s, ':')
	if colon <= 0 || !isAlpha(s[0]) {
		return -1, false
	}
	for i := 1; i < colon; i++ {
		if !isURLSchemeChar(s[i]) {
			return -1, false
		}
	}
	return colon, true
}

func findOpaqueURIStart(tok string) int {
	check := func(s string) bool {
		colon, ok := hasLeadingScheme(s)
		if !ok || colon+1 >= len(s) {
			return false
		}
		rest := s[colon+1:]
		if strings.HasPrefix(rest, `\`) {
			return false
		}
		return strings.HasPrefix(rest, "//") || strings.ContainsAny(rest, "?#@")
	}
	if check(tok) {
		return 0
	}
	for offset := 0; offset < len(tok); {
		at := strings.IndexByte(tok[offset:], '@')
		if at < 0 {
			break
		}
		pos := offset + at + 1
		if pos < len(tok) && check(tok[pos:]) {
			return pos
		}
		offset = pos
	}
	return -1
}

func isURLSchemeChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
}

func isErrorTokenDelim(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"'
}

func redactURLToken(raw string) string {
	prefix := ""
	target := raw
	for _, p := range []string{"git+", "registry+"} {
		if strings.HasPrefix(strings.ToLower(target), p) {
			prefix = target[:len(p)]
			target = target[len(p):]
			break
		}
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme == "" && !(strings.HasPrefix(target, "//") && u.Host != "")) {
		qAll := strings.IndexAny(raw, "?#")
		start := -1
		if idx := strings.Index(raw, "://"); idx >= 0 && (qAll < 0 || idx < qAll) {
			start = idx + 3
		} else if strings.HasPrefix(raw, "//") {
			start = 2
		}
		if start >= 0 {
			rest := raw[start:]
			authEnd := strings.IndexAny(rest, "/?#")
			if authEnd < 0 {
				authEnd = len(rest)
			}
			hostPart := rest[:authEnd]
			if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
				hostPart = hostPart[at+1:]
			}
			// Fail closed to a fixed redacted label if the authority cannot be validated
			// cleanly, and NEVER emit the raw path/query/fragment from a malformed URL.
			if hostPart == "" || strings.ContainsAny(hostPart, "% \t\r\n<>\"'") {
				return prefix + "REDACTED_URL"
			}
			if _, hostErr := url.Parse("https://" + hostPart); hostErr != nil {
				return prefix + "REDACTED_URL"
			}
			return raw[:start] + hostPart + "/REDACTED"
		}
		if qAll >= 0 {
			return raw[:qAll] + "?REDACTED"
		}
		if err != nil {
			return prefix + "REDACTED_URL"
		}
		return raw
	}
	if u.Opaque != "" {
		if strings.Contains(u.Opaque, "://") || strings.HasPrefix(u.Opaque, "//") {
			u.Opaque = RedactErrorText(u.Opaque)
		} else if at := strings.LastIndexByte(u.Opaque, '@'); at >= 0 {
			u.Opaque = "REDACTED@" + u.Opaque[at+1:]
		}
	}
	// Strip path, userinfo, query, and fragment from authority-bearing URLs so credentials
	// embedded in artifact URL paths never leak into VLT014 parser errors.
	if u.Host != "" && u.Opaque == "" {
		hadSensitive := u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/")
		scheme := strings.ToLower(u.Scheme)
		origin := "//" + u.Host
		if scheme != "" {
			origin = scheme + "://" + u.Host
		}
		if hadSensitive {
			return prefix + origin + "/REDACTED"
		}
		return prefix + origin
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	if u.RawQuery != "" {
		u.RawQuery = "REDACTED"
	}
	if u.Fragment != "" {
		u.Fragment = "REDACTED"
	}
	return prefix + u.String()
}
