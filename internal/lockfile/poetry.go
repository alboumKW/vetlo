package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// maxPoetrySharedFiles bounds how many file entries packages may take from metadata.files lists
// they share. Each entry can go to several packages, so a small lock could otherwise expand
// into a very large package list.
const maxPoetrySharedFiles = 100000

// poetryPyPIIndex is the name that Poetry reserves for PyPI. The parser also gives it to packages without a source.
const (
	poetryPyPIIndex = "pypi"
	poetryPyPIURL   = "https://pypi.org/simple"
)

var (
	poetryLockVersionRE = regexp.MustCompile(`^[12](?:\.[0-9]+)*$`)
	poetryNameRE        = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	poetryVersionRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.!+_-]*$`)
	// Findings print file names, so a URL or path in place of a name must not get through.
	poetryFileNameRE = regexp.MustCompile(`^[A-Za-z0-9._+!%-]+$`)
	poetryFileHashRE = regexp.MustCompile(`^[a-z0-9_]+:[0-9A-Fa-f]+$`)
	// Git's scp-like form, such as git@github.com:org/repo.git. One letter is a Windows drive.
	poetrySCPRE = regexp.MustCompile(`^((?:[A-Za-z0-9._-]+@)?[A-Za-z0-9.-]{2,}):/?([^/\\:@][^\\:@]*)$`)
)

type poetryPackage struct {
	name     string
	version  string
	keys     map[string]bool
	source   map[string]string
	files    []ArtifactFile
	hasFiles bool
}

// parsePoetryLock strictly parses the poetry.lock files that Poetry 1.0 and later write
// (lock-version 1.x and 2.x). As in parseUVLock, any other TOML spelling of the parts that
// decide what gets installed fails closed.
func parsePoetryLock(relPath string, data []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	var pkgs []*poetryPackage
	var cur *poetryPackage
	section := "" // "", "package", "package.source", "package.files", "other", "metadata", "metadata.files"
	seenPackages := false
	emptyPackages := false
	tables := map[string]bool{}
	metadataKeys := map[string]bool{}
	metadataFiles := map[string][]ArtifactFile{}
	lockVersion := "1.0" // Poetry 1.0 did not always write one.
	arrayDepth := 0
	var fileArray strings.Builder
	var storeFiles func([]ArtifactFile) // set while a file list is being read
	lineNo := 0

	fail := func(format string, args ...any) ([]Package, error) {
		msg := strings.TrimSuffix(fmt.Sprintf(format, args...), " (fail-closed)")
		return nil, fmt.Errorf("parse %s: line %d: %s (fail-closed)", relPath, lineNo, msg)
	}
	finishFiles := func() error {
		if arrayDepth != 0 || storeFiles == nil {
			return nil
		}
		files, err := parsePoetryFileArray(fileArray.String())
		if err != nil {
			return err
		}
		storeFiles(files)
		storeFiles = nil
		return nil
	}
	startFiles := func(val string, store func([]ArtifactFile)) error {
		if !strings.HasPrefix(val, "[") {
			return fmt.Errorf("file list is not an array")
		}
		fileArray.Reset()
		fileArray.WriteString(val)
		storeFiles = store
		arrayDepth = netBracketDeltaOutsideQuotes(val)
		return finishFiles()
	}

	for scanner.Scan() {
		lineNo++
		rawLine := scanner.Text()
		if hasTOMLTripleQuote(rawLine) {
			return fail("multiline TOML triple-quoted strings are not supported")
		}
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		if endsInsideTOMLString(line) {
			return fail("unterminated string")
		}
		if netBraceDeltaOutsideQuotes(line) != 0 {
			return fail("multi-line inline table is not supported")
		}

		if arrayDepth > 0 {
			if storeFiles != nil {
				fileArray.WriteByte(' ')
				fileArray.WriteString(line)
			}
			arrayDepth += netBracketDeltaOutsideQuotes(line)
			if arrayDepth < 0 {
				return fail("unbalanced array brackets")
			}
			if err := finishFiles(); err != nil {
				return fail("%v", err)
			}
			continue
		}

		if strings.HasPrefix(line, "[") {
			switch {
			case isBareTOMLArrayHeader(line, "package"):
				if emptyPackages {
					return fail("package entry after an empty package list")
				}
				cur = &poetryPackage{keys: map[string]bool{}}
				pkgs = append(pkgs, cur)
				seenPackages = true
				section = "package"
			case cur != nil && isBareTOMLTableHeader(line, "package.source"):
				if cur.source != nil {
					return fail("duplicate [package.source]")
				}
				cur.source = map[string]string{}
				section = "package.source"
			case cur != nil && isBareTOMLArrayHeader(line, "package.files"):
				if cur.keys["files"] {
					return fail("duplicate package file list")
				}
				cur.hasFiles = true
				cur.files = append(cur.files, ArtifactFile{})
				section = "package.files"
			case cur != nil && isPoetryDependencyHeader(line):
				section = "other"
			case isBareTOMLTableHeader(line, "metadata"), isBareTOMLTableHeader(line, "metadata.files"), isBareTOMLTableHeader(line, "extras"):
				section = strings.TrimSpace(strings.Trim(line, "[]"))
				if tables[section] {
					return fail("duplicate table [%s]", section)
				}
				tables[section] = true
				cur = nil
			case isBareTOMLTableHeader(line, "metadata.hashes"):
				return fail("[metadata.hashes] from Poetry before 1.0 does not name the locked files; run `poetry lock` with a current version")
			default:
				return fail("non-canonical TOML header %q", line)
			}
			continue
		}

		key, val, ok := splitTOMLRawKeyVal(line)
		if !ok || val == "" {
			return fail("unparseable line")
		}
		if section != "metadata.files" && section != "other" && section != "extras" && !isBareTOMLIdent(key) {
			return fail("non-canonical/quoted/dotted TOML key %q", key)
		}

		switch section {
		case "":
			if key != "package" || val != "[]" || emptyPackages {
				return fail("unexpected top-level key %q", key)
			}
			seenPackages = true
			emptyPackages = true
			continue
		case "package":
			if cur.keys[key] {
				return fail("duplicate package key %q", key)
			}
			cur.keys[key] = true
			var err error
			switch key {
			case "name":
				cur.name, err = plainTOMLString(val)
			case "version":
				cur.version, err = plainTOMLString(val)
			case "source":
				return fail("inline package source is not supported")
			case "files":
				p := cur
				p.hasFiles = true
				err = startFiles(val, func(files []ArtifactFile) { p.files = files })
			default:
				arrayDepth = tomlArrayDepth(val)
			}
			if err != nil {
				return fail("package %s: %v", key, err)
			}
		case "package.source":
			if _, dup := cur.source[key]; dup {
				return fail("duplicate package source key %q", key)
			}
			s, err := plainTOMLString(val)
			if err != nil {
				return fail("package source %s: %v", key, err)
			}
			cur.source[key] = s
		case "package.files":
			f := &cur.files[len(cur.files)-1]
			var err error
			switch key {
			case "file":
				if f.Name != "" {
					return fail("duplicate package file key %q", key)
				}
				f.Name, err = plainTOMLString(val)
			case "hash":
				if f.Hash != "" {
					return fail("duplicate package file key %q", key)
				}
				f.Hash, err = plainTOMLString(val)
			default:
				arrayDepth = tomlArrayDepth(val)
			}
			if err != nil {
				return fail("package file %s: %v", key, err)
			}
		case "metadata":
			if key == "files" || key == "hashes" {
				return fail("unsupported metadata key %q", key)
			}
			if metadataKeys[key] {
				return fail("duplicate metadata key %q", key)
			}
			metadataKeys[key] = true
			if key == "lock-version" {
				s, err := plainTOMLString(val)
				if err != nil {
					return fail("lock-version: %v", err)
				}
				lockVersion = s
			}
			arrayDepth = tomlArrayDepth(val)
		case "metadata.files":
			name := key
			if !isBareTOMLIdent(key) {
				s, err := plainTOMLString(key)
				if err != nil {
					return fail("metadata.files key: %v", err)
				}
				name = s
			}
			if _, dup := metadataFiles[name]; dup {
				return fail("duplicate metadata.files key %q", name)
			}
			metadataFiles[name] = nil
			if err := startFiles(val, func(files []ArtifactFile) { metadataFiles[name] = files }); err != nil {
				return fail("metadata.files: %v", err)
			}
		default:
			arrayDepth = tomlArrayDepth(val)
		}
		if arrayDepth < 0 {
			return fail("unbalanced array brackets")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}

	failLock := func(format string, args ...any) ([]Package, error) {
		return nil, fmt.Errorf("parse %s: %s (fail-closed)", relPath, fmt.Sprintf(format, args...))
	}
	if arrayDepth != 0 {
		return failLock("unclosed array bracket")
	}
	if !tables["metadata"] {
		return failLock("no [metadata] table")
	}
	if !seenPackages {
		return failLock("no package list")
	}
	if !poetryLockVersionRE.MatchString(lockVersion) {
		return failLock("unsupported lock-version %q", lockVersion)
	}

	// metadata.files has one list per name as spelled in the lock, even if several versions are locked.
	versions := map[string]map[string]bool{}
	entries := map[string]int{}
	for _, p := range pkgs {
		if !poetryNameRE.MatchString(p.name) || !poetryVersionRE.MatchString(p.version) {
			return failLock("package entry without a valid name and version")
		}
		entries[p.name]++
		if versions[p.name] == nil {
			versions[p.name] = map[string]bool{}
		}
		versions[p.name][p.version] = true
	}
	split := map[string]poetryFileSplit{}
	sharedFiles := 0
	indexURLs := map[string]string{}

	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		kind := p.source["type"]
		shared := false
		files := p.files
		if p.hasFiles {
			// Old Poetry versions read metadata.files, new ones prefer the package's own list.
			if tables["metadata.files"] {
				return failLock("package %q lists files while [metadata.files] is present; both cannot apply", p.name)
			}
		} else {
			listed, ok := metadataFiles[p.name]
			if !ok && kind != "git" && kind != "url" && kind != "directory" {
				return failLock("no file list for package %q", p.name)
			}
			shared = entries[p.name] > 1
			visited := 0
			switch {
			case kind == "file":
				visited = len(listed)
				files = nil
				for _, f := range listed {
					if f.Name == path.Base(p.source["url"]) {
						files = append(files, f)
					}
				}
			case shared:
				s, done := split[p.name]
				if !done {
					s = splitPoetryFiles(listed, versions[p.name])
					split[p.name] = s
				}
				files = slices.Concat(s.byVersion[p.version], s.rest)
				visited = len(files)
			default:
				files = listed
			}
			if shared {
				if sharedFiles += visited; sharedFiles > maxPoetrySharedFiles {
					return failLock("shared file list of package %q is too large", p.name)
				}
			}
		}
		for _, f := range files {
			if err := checkPoetryFile(f); err != nil {
				return failLock("package %q: %v", p.name, err)
			}
		}

		pkg := Package{Ecosystem: EcosystemPyPI, Name: pypiNormalizeName(p.name), Version: p.version, File: relPath}
		pkg.setArtifactFiles(files)
		if p.source == nil {
			pkg.Index = poetryPyPIIndex
			pkg.SourceURL = poetryPyPIURL
		} else {
			pkg.NonStandardSource = true
			src := p.source["url"]
			if src == "" {
				return failLock("package %q has a source without a url", p.name)
			}
			if (kind == "file" || kind == "directory") && strings.Contains(src, "://") {
				return failLock("package %q has a %s source that is not a local path", p.name, kind)
			}
			switch kind {
			case "directory":
				// A shared list may belong to another entry of the same name.
				if len(files) > 0 && !shared {
					return failLock("directory package %q lists files", p.name)
				}
				continue
			case "legacy":
				// Poetry finds the index by its name (the reference) and does not use the url, so
				// the url counts only as far as nothing in the lock contradicts it.
				index := asciiLower(p.source["reference"])
				if index == "" {
					return failLock("package %q has an index source without a name", p.name)
				}
				official := !isNonStandardPyPISource(src)
				if official {
					src = poetryPyPIURL
				}
				base := strings.TrimRight(src, "/")
				if known, ok := indexURLs[index]; (ok && known != base) || (index == poetryPyPIIndex && !official) {
					return failLock("package %q names an index that has another url", p.name)
				}
				indexURLs[index] = base
				pkg.Index = index
				pkg.SourceURL = src
				pkg.NonStandardSource = !official || pkg.HasUnconfirmedIndex()
			case "url":
				pkg.SourceURL = src
			case "file":
				pkg.SourceURL = "file:" + src
			case "git":
				pkg.SourceURL = poetryGitSource(p.source)
			default:
				return failLock("package %q has unsupported source type %q", p.name, kind)
			}
		}
		out = append(out, pkg)
	}
	return Deduplicate(out), nil
}

// setArtifactFiles records files in a stable order and derives the integrity fields from them.
func (p *Package) setArtifactFiles(files []ArtifactFile) {
	files = slices.Clone(files)
	slices.SortFunc(files, func(a, b ArtifactFile) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Hash, b.Hash)
	})
	p.ArtifactFiles = slices.Compact(files)
	// Keep the map even for an empty list, so that IntegrityChanges never compares the joined text.
	p.uvHashes = make(map[string][]string, len(p.ArtifactFiles))
	pairs := make([]string, 0, len(p.ArtifactFiles))
	for _, f := range p.ArtifactFiles {
		p.uvHashes[f.Name] = append(p.uvHashes[f.Name], f.Hash)
		pairs = append(pairs, f.Name+"="+f.Hash)
	}
	p.Integrity = strings.Join(pairs, ";")
}

// HasUnconfirmedIndex reports whether the lockfile gives a package a PyPI URL but takes it from
// an index with another name, and has no hash that could show the two to be the same.
func (p Package) HasUnconfirmedIndex() bool {
	return p.Index != "" && p.Index != poetryPyPIIndex && p.SourceURL == poetryPyPIURL && len(p.ArtifactFiles) == 0
}

// IndexChange reports whether the lockfile now selects another index than before without
// recording another URL. If pinned is true, the version and its locked files are still the same.
// PyPI's own name needs no report, since Poetry does not allow it for any other index.
func (p Package) IndexChange() (changed, pinned bool) {
	if p.PrevIndex == "" || p.Index == poetryPyPIIndex || p.PrevSourceURL != "" {
		return false, false
	}
	return true, p.MatchedBaseSameVersion && len(p.ArtifactFiles) > 0 && slices.Equal(p.ArtifactFiles, p.PrevArtifactFiles)
}

// asciiLower leaves other letters alone, because Go and Python lower some of them differently.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// poetryGitSource joins the parts of a git source that select the installed code.
func poetryGitSource(source map[string]string) string {
	src := source["url"]
	if m := poetrySCPRE.FindStringSubmatch(src); m != nil {
		// Spelled as a URL, reports can name the host.
		src = "ssh://" + m[1] + "/" + m[2]
	}
	src = "git+" + src
	if dir := source["subdirectory"]; dir != "" {
		src += "?subdirectory=" + dir
	}
	rev := source["resolved_reference"]
	if rev == "" {
		rev = source["reference"]
	}
	if rev != "" {
		src += "#" + rev
	}
	return src
}

// poetryFileSplit indexes a file list that several versions of one package share.
type poetryFileSplit struct {
	byVersion map[string][]ArtifactFile
	rest      []ArtifactFile // names no locked version, so it may belong to any
}

func splitPoetryFiles(files []ArtifactFile, versions map[string]bool) poetryFileSplit {
	s := poetryFileSplit{byVersion: map[string][]ArtifactFile{}}
	for _, f := range files {
		if v := distFileVersion(f.Name); versions[v] {
			s.byVersion[v] = append(s.byVersion[v], f)
		} else {
			s.rest = append(s.rest, f)
		}
	}
	return s
}

// distFileVersion returns the version field of a wheel, egg or sdist file name, or "".
func distFileVersion(name string) string {
	for _, ext := range []string{".whl", ".egg"} {
		if stem, ok := strings.CutSuffix(name, ext); ok {
			if parts := strings.Split(stem, "-"); len(parts) > 2 {
				return parts[1]
			}
			return ""
		}
	}
	for _, ext := range pypiSdistExts {
		if stem, ok := strings.CutSuffix(name, ext); ok {
			return stem[strings.LastIndexByte(stem, '-')+1:]
		}
	}
	return ""
}

// parsePoetryFileArray reads `[{file = "...", hash = "..."}, ...]`, with its lines joined.
func parsePoetryFileArray(s string) ([]ArtifactFile, error) {
	if !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("malformed file list")
	}
	var out []ArtifactFile
	for rest := strings.TrimSpace(s[1 : len(s)-1]); rest != ""; {
		end := inlineTOMLTableEnd(rest)
		if end < 0 {
			return nil, fmt.Errorf("file entry is not an inline table")
		}
		fields, err := parseInlineTOMLTableStrict(rest[:end])
		if err != nil {
			return nil, err
		}
		out = append(out, ArtifactFile{Name: fields["file"], Hash: fields["hash"]})
		rest = strings.TrimSpace(rest[end:])
		if rest == "" {
			break
		}
		if rest[0] != ',' {
			return nil, fmt.Errorf("file entry is not followed by a comma")
		}
		rest = strings.TrimSpace(rest[1:])
	}
	return out, nil
}

// checkPoetryFile does not repeat a rejected name, which could hold a credential.
func checkPoetryFile(f ArtifactFile) error {
	if !poetryFileNameRE.MatchString(f.Name) {
		return fmt.Errorf("file entry without a plain file name")
	}
	if !poetryFileHashRE.MatchString(f.Hash) {
		return fmt.Errorf("file entry without an algorithm:digest hash")
	}
	return nil
}

// inlineTOMLTableEnd returns the length of the inline table that s starts with, or -1.
func inlineTOMLTableEnd(s string) int {
	if s == "" || s[0] != '{' {
		return -1
	}
	depth := 0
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
		switch c {
		case '"', '\'':
			quote = c
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// endsInsideTOMLString reports whether a quoted string is still open at the end of line.
func endsInsideTOMLString(line string) bool {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote == 0 {
			if c == '"' || c == '\'' {
				quote = c
			}
			continue
		}
		if escaped {
			escaped = false
		} else if c == '\\' && quote == '"' {
			escaped = true
		} else if c == quote {
			quote = 0
		}
	}
	return quote != 0
}

// tomlArrayDepth returns how many array brackets val leaves open.
func tomlArrayDepth(val string) int {
	if !strings.HasPrefix(val, "[") {
		return 0
	}
	return netBracketDeltaOutsideQuotes(val)
}

// plainTOMLString reads a value that is exactly one quoted string without escapes.
func plainTOMLString(val string) (string, error) {
	if len(val) < 2 || (val[0] != '"' && val[0] != '\'') || val[len(val)-1] != val[0] {
		return "", fmt.Errorf("expected a quoted string")
	}
	s := val[1 : len(val)-1]
	if strings.IndexByte(s, val[0]) >= 0 || strings.IndexByte(s, '\\') >= 0 {
		return "", fmt.Errorf("escape in a quoted string is not supported")
	}
	return s, nil
}

// isPoetryDependencyHeader accepts the dependency and extras tables of a package. Their
// sub-tables are named after other packages, so those parts may be quoted.
func isPoetryDependencyHeader(line string) bool {
	inner := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "["), "["))
	if !strings.HasSuffix(inner, "]") {
		return false
	}
	inner = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(inner, "]"), "]"))
	for _, table := range []string{"package.dependencies", "package.extras"} {
		if inner == table || strings.HasPrefix(inner, table+".") {
			return true
		}
	}
	return false
}
