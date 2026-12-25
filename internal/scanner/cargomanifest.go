package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/safefs"
)

const (
	maxCargoTOMLDepth    = 128 // Cargo stops at 80
	maxCargoBuildScripts = 256
	maxCargoKeyParts     = 3 // package.build and one more part, for a table below it

	// MaxCargoCaseVariants limits the files that a script path matches when letter case is
	// ignored, normally one. Many paths that each match many files would take quadratic time.
	MaxCargoCaseVariants = 16
)

// ErrCargoCaseVariants reports a script path that matches too many files.
var ErrCargoCaseVariants = fmt.Errorf("more than %d files differ from the path only in letter case", MaxCargoCaseVariants)

func isCargoManifestPath(base string) bool { return base == "cargo.toml" }

// IsCargoManifest reports whether relPath is a Cargo package manifest.
func IsCargoManifest(relPath string) bool {
	return isCargoManifestPath(strings.ToLower(path.Base(filepath.ToSlash(relPath))))
}

// cargoBuildError says why the build scripts of a manifest are unknown.
type cargoBuildError struct {
	line   int // 0 when the problem is not on one line
	reason string
	raw    string // source text of the build value, if the problem is in it
}

func (e *cargoBuildError) Error() string {
	if e.line == 0 {
		return e.reason
	}
	return fmt.Sprintf("line %d: %s", e.line, e.reason)
}

// fingerprint leaves the line out, so that an edit above the key does not make an old
// finding look new in a diff.
func (e *cargoBuildError) fingerprint() string {
	return "cargo-build:" + sha256Hex(e.reason+"\x00"+e.raw)
}

type tomlKind uint8

const (
	tomlOther tomlKind = iota
	tomlString
	tomlBool
	tomlArray
	tomlTable
)

type tomlValue struct {
	kind  tomlKind
	str   string
	b     bool
	items []string // the first maxCargoBuildScripts strings of an array
	more  bool     // the array holds more strings
	mixed bool     // the array holds something other than strings
}

type cargoBuildValue struct {
	tomlValue
	line int
	raw  string
}

type cargoPackageTable struct {
	seen  bool
	build *cargoBuildValue
}

// cargoTOML reads a manifest with TOML 1.1's own string, array and table rules, so that text
// inside a value cannot pose as a key. It accepts everything Cargo accepts. It may accept
// more: Cargo then refuses the manifest and runs nothing.
type cargoTOML struct {
	s            string
	pos          int
	pkg, project cargoPackageTable
}

func (r *cargoTOML) lineAt(pos int) int { return 1 + strings.Count(r.s[:pos], "\n") }

func (r *cargoTOML) fail(reason string) *cargoBuildError {
	return &cargoBuildError{line: r.lineAt(r.pos), reason: reason}
}

func (r *cargoTOML) peek() byte {
	if r.pos < len(r.s) {
		return r.s[r.pos]
	}
	return 0
}

// blank skips spaces. With newlines set it also skips line breaks and comments.
func (r *cargoTOML) blank(newlines bool) {
	for r.pos < len(r.s) {
		switch c := r.s[r.pos]; {
		case c == ' ' || c == '\t' || newlines && (c == '\n' || c == '\r'):
			r.pos++
		case newlines && c == '#':
			r.comment()
		default:
			return
		}
	}
}

func (r *cargoTOML) comment() {
	if i := strings.IndexByte(r.s[r.pos:], '\n'); i >= 0 {
		r.pos += i
	} else {
		r.pos = len(r.s)
	}
}

func (r *cargoTOML) endOfLine() *cargoBuildError {
	r.blank(false)
	if r.peek() == '#' {
		r.comment()
	}
	if r.pos < len(r.s) && r.s[r.pos] != '\n' && r.s[r.pos] != '\r' {
		return r.fail("unexpected text at the end of a line")
	}
	return nil
}

func (r *cargoTOML) key() ([]string, *cargoBuildError) {
	var parts []string
	for {
		r.blank(false)
		if c := r.peek(); c == '"' || c == '\'' {
			s, err := r.str()
			if err != nil {
				return nil, err
			}
			parts = append(parts, s)
		} else {
			start := r.pos
			for r.pos < len(r.s) && (isRustIdentByte(r.s[r.pos]) || r.s[r.pos] == '-') {
				r.pos++
			}
			if r.pos == start {
				return nil, r.fail("invalid key")
			}
			parts = append(parts, r.s[start:r.pos])
		}
		r.blank(false)
		if r.peek() != '.' {
			return parts, nil
		}
		r.pos++
	}
}

// str reads the string that starts at the current quote.
func (r *cargoTOML) str() (string, *cargoBuildError) {
	q := r.s[r.pos]
	multi := strings.HasPrefix(r.s[r.pos:], strings.Repeat(string(q), 3))
	r.pos++
	if multi {
		r.pos += 2
		if strings.HasPrefix(r.s[r.pos:], "\r\n") {
			r.pos++
		}
		if r.peek() == '\n' {
			r.pos++
		}
	}
	var b strings.Builder
	for r.pos < len(r.s) {
		c := r.s[r.pos]
		switch {
		case c == q && !multi:
			r.pos++
			return b.String(), nil
		case c == q:
			// Up to two quotes may stand directly before the closing three.
			n := 1
			for n < 5 && r.pos+n < len(r.s) && r.s[r.pos+n] == q {
				n++
			}
			r.pos += n
			if n >= 3 {
				b.WriteString(strings.Repeat(string(q), n-3))
				return b.String(), nil
			}
			b.WriteString(strings.Repeat(string(q), n))
		case c == '\n' && !multi:
			return "", r.fail("unterminated string")
		case c == '\\' && q == '"':
			if err := r.escape(&b, multi); err != nil {
				return "", err
			}
		default:
			b.WriteByte(c)
			r.pos++
		}
	}
	return "", r.fail("unterminated string")
}

// escape reads the escape sequence that starts at the current backslash.
func (r *cargoTOML) escape(b *strings.Builder, multi bool) *cargoBuildError {
	rest := r.s[r.pos+1:]
	if multi {
		// A backslash at the end of a line removes all blanks up to the next text.
		text := strings.TrimLeft(rest, " \t\r\n")
		if blank := rest[:len(rest)-len(text)]; strings.Contains(blank, "\n") {
			r.pos += 1 + len(blank)
			return nil
		}
	}
	if rest == "" {
		return r.fail("unterminated string")
	}
	digits := 0
	switch rest[0] {
	case 'b':
		b.WriteByte('\b')
	case 't':
		b.WriteByte('\t')
	case 'n':
		b.WriteByte('\n')
	case 'f':
		b.WriteByte('\f')
	case 'r':
		b.WriteByte('\r')
	case 'e':
		b.WriteByte(0x1b)
	case '"', '\\':
		b.WriteByte(rest[0])
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return r.fail("unsupported escape in a string")
	}
	if digits > 0 {
		if len(rest) < 1+digits {
			return r.fail("unsupported escape in a string")
		}
		n, err := strconv.ParseUint(rest[1:1+digits], 16, 32)
		if err != nil || n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
			return r.fail("unsupported escape in a string")
		}
		b.WriteRune(rune(n))
	}
	r.pos += 2 + digits
	return nil
}

// cargoArrayElement is the path of a value inside an array, which is never a package key.
var cargoArrayElement = []string{""}

// value reads the value at the current position. keyPath is its full key.
func (r *cargoTOML) value(keyPath []string, depth int) (tomlValue, *cargoBuildError) {
	if depth > maxCargoTOMLDepth {
		return tomlValue{}, r.fail("value is nested too deeply")
	}
	switch r.peek() {
	case '"', '\'':
		s, err := r.str()
		return tomlValue{kind: tomlString, str: s}, err
	case '[':
		r.pos++
		v := tomlValue{kind: tomlArray}
		for {
			r.blank(true)
			if r.peek() == ']' {
				r.pos++
				return v, nil
			}
			e, err := r.value(cargoArrayElement, depth+1)
			if err != nil {
				return v, err
			}
			switch {
			case e.kind != tomlString:
				v.mixed = true
			case len(v.items) == maxCargoBuildScripts:
				v.more = true
			default:
				v.items = append(v.items, e.str)
			}
			r.blank(true)
			if r.peek() == ',' {
				r.pos++
			} else if r.peek() != ']' {
				return v, r.fail("malformed array")
			}
		}
	case '{':
		r.pos++
		for {
			r.blank(true)
			if r.peek() == '}' {
				r.pos++
				return tomlValue{kind: tomlTable}, nil
			}
			if err := r.pair(keyPath, depth+1); err != nil {
				return tomlValue{}, err
			}
			r.blank(true)
			if r.peek() == ',' {
				r.pos++
			} else if r.peek() != '}' {
				return tomlValue{}, r.fail("malformed inline table")
			}
		}
	}
	end := strings.IndexAny(r.s[r.pos:], ",]}#\r\n")
	if end < 0 {
		end = len(r.s) - r.pos
	}
	tok := strings.TrimRight(r.s[r.pos:r.pos+end], " \t")
	if tok == "" || strings.ContainsAny(tok, "\"'[{=") {
		return tomlValue{}, r.fail("malformed value")
	}
	r.pos += len(tok)
	if tok == "true" || tok == "false" {
		return tomlValue{kind: tomlBool, b: tok == "true"}, nil
	}
	return tomlValue{kind: tomlOther}, nil
}

// pair reads one key = value line or inline table entry of the given table.
func (r *cargoTOML) pair(table []string, depth int) *cargoBuildError {
	start := r.pos
	k, err := r.key()
	if err != nil {
		return err
	}
	if r.peek() != '=' {
		return r.fail("expected = after a key")
	}
	r.pos++
	r.blank(false)
	// Later parts never matter, and copying a long table name for every key would be slow.
	full := slices.Concat(table, k[:min(len(k), maxCargoKeyParts)])
	full = full[:min(len(full), maxCargoKeyParts)]
	valueStart := r.pos
	v, err := r.value(full, depth)
	if err != nil {
		return err
	}
	return r.record(full, v, start, r.s[valueStart:r.pos])
}

// record keeps what matters of a finished value: that a package table exists, and its build key.
func (r *cargoTOML) record(full []string, v tomlValue, start int, raw string) *cargoBuildError {
	t := &r.pkg
	switch full[0] {
	case "package":
	case "project":
		t = &r.project
	default:
		return nil
	}
	if len(full) == 1 && v.kind != tomlTable {
		return r.fail(full[0] + " is not a table")
	}
	t.seen = true
	if len(full) == 1 || full[1] != "build" {
		return nil
	}
	if len(full) > 2 {
		v = tomlValue{kind: tomlTable}
	}
	line := r.lineAt(start)
	if t.build != nil {
		return &cargoBuildError{line: line, reason: full[0] + ".build is defined more than once", raw: raw}
	}
	t.build = &cargoBuildValue{tomlValue: v, line: line, raw: raw}
	return nil
}

func (r *cargoTOML) header() ([]string, *cargoBuildError) {
	start := r.pos
	closing := "]"
	if strings.HasPrefix(r.s[r.pos:], "[[") {
		closing = "]]"
	}
	r.pos += len(closing)
	k, err := r.key()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(r.s[r.pos:], closing) {
		return nil, r.fail("malformed table header")
	}
	r.pos += len(closing)
	k = k[:min(len(k), maxCargoKeyParts)]
	v := tomlValue{kind: tomlTable}
	if len(k) == 1 && closing == "]]" {
		v.kind = tomlArray
	}
	if err := r.record(k, v, start, r.s[start:r.pos]); err != nil {
		return nil, err
	}
	return k, r.endOfLine()
}

// parseCargoBuild finds the build value that Cargo would use. The result is nil when the
// manifest has no package. A package without the key gets the default, build = true.
func parseCargoBuild(data []byte) (*cargoBuildValue, *cargoBuildError) {
	r := &cargoTOML{s: strings.TrimPrefix(string(data), "\uFEFF")}
	if strings.IndexByte(r.s, 0) >= 0 || !utf8.ValidString(r.s) {
		return nil, &cargoBuildError{reason: "the file is not plain UTF-8 text"}
	}
	if s := strings.ReplaceAll(r.s, "\r\n", "\n"); strings.IndexByte(s, '\r') >= 0 {
		return nil, &cargoBuildError{reason: "the file has bare CR line endings"}
	}
	var table []string
	for {
		r.blank(true)
		if r.pos >= len(r.s) {
			break
		}
		var err *cargoBuildError
		if r.peek() == '[' {
			table, err = r.header()
		} else if err = r.pair(table, 0); err == nil {
			err = r.endOfLine()
		}
		if err != nil {
			return nil, err
		}
	}
	t := r.pkg
	if !t.seen {
		t = r.project // the old name, which Cargo reads only when [package] is absent
	}
	if t.seen && t.build == nil {
		return &cargoBuildValue{tomlValue: tomlValue{kind: tomlBool, b: true}}, nil
	}
	return t.build, nil
}

// cargoBuildKey matches a build key that has a value, also in a comment or a string, and the
// escapes that can spell a letter of a quoted key. It leaves out build as a table, which
// cannot name a script.
var cargoBuildKey = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])build["']?[ \t]*=|\\[xuU]`)

// cargoManifestMayDefineBuild over-approximates "the document has a value for a build key".
func cargoManifestMayDefineBuild(data []byte) bool {
	return cargoBuildKey.Match(data) || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
}

// CargoBuildScript is a file that Cargo compiles and runs before it builds a package.
type CargoBuildScript struct {
	Path     string // relative to the repository; ".." stays in it where a symlink could matter
	Implicit bool   // the default build.rs, not a path in the manifest
}

// resolveCargoBuildPath joins a build value to the directory of its manifest.
func resolveCargoBuildPath(dir, raw string) (string, error) {
	if len(raw) > maxHookTargetBytes || strings.Count(dir, "/")+strings.Count(raw, "/")+2 > maxHookTargetComponents {
		return "", errHookPathLimitExceeded
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) || len(raw) >= 2 && raw[1] == ':' {
		return "", errors.New("the path is absolute")
	}
	if clean := path.Clean(raw); clean == "." || path.Base(clean) == ".." {
		return "", errors.New("the path has no file name")
	}
	p := path.Join(dir, raw)
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", errors.New("the path leaves the scanned directory")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || len(p) >= 2 && p[1] == ':' {
		return "", errors.New("the path is absolute")
	}
	return p, nil
}

// ExtractCargoBuildScripts returns the build scripts of the package in a manifest. ScanFile
// reports the values this leaves out.
func ExtractCargoBuildScripts(relPath string, data []byte) []CargoBuildScript {
	scripts, _ := cargoBuildScripts(relPath, data)
	return scripts
}

func cargoBuildScripts(relPath string, data []byte) ([]CargoBuildScript, *cargoBuildError) {
	v, err := parseCargoBuild(data)
	if err != nil {
		if err.raw == "" && !cargoManifestMayDefineBuild(data) {
			return nil, nil
		}
		return nil, err
	}
	if v == nil {
		return nil, nil
	}
	dir := path.Dir(filepath.ToSlash(strings.TrimPrefix(relPath, "./")))
	fail := func(format string, args ...any) {
		if err == nil {
			err = &cargoBuildError{line: v.line, reason: fmt.Sprintf(format, args...), raw: v.raw}
		}
	}
	var raws []string
	switch {
	case v.kind == tomlBool && v.b:
		return []CargoBuildScript{{Path: path.Join(dir, "build.rs"), Implicit: true}}, nil
	case v.kind == tomlBool:
		return nil, nil
	case v.kind == tomlString:
		raws = []string{v.str}
	case v.kind == tomlArray && !v.mixed:
		raws = v.items
		if v.more {
			fail("more than %d build scripts", maxCargoBuildScripts)
		}
	default:
		fail("build is not a boolean, a path or an array of paths")
	}
	var out []CargoBuildScript
	add := func(p string) {
		if s := (CargoBuildScript{Path: p}); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, raw := range raws {
		if hasAmbiguousWindowsFolderSegment(raw) || hasNonASCIIByte(raw) {
			fail("build script %q: the path uses a Windows alias or a non-ASCII name", truncateText(raw, 120))
		}
		// A backslash is a separator on Windows and part of a file name elsewhere.
		spellings := []string{raw}
		if strings.Contains(raw, `\`) {
			spellings = append(spellings, strings.ReplaceAll(raw, `\`, "/"))
		}
		var resolved []string
		valid := true
		for _, s := range spellings {
			p, perr := resolveCargoBuildPath(dir, s)
			if perr != nil {
				fail("build script %q: %v", truncateText(raw, 120), perr)
				valid = false
				break
			}
			// Cargo removes ".." from a single path but leaves it in an array for the
			// filesystem. Return both readings for a single string and only the raw path
			// for an array so the cleaned path does not mask symlink changes in diffs.
			if containsDotDotSegment(s) {
				if v.kind != tomlArray {
					resolved = append(resolved, p)
				}
				resolved = append(resolved, strings.TrimPrefix(dir+"/"+s, "./"))
			} else {
				resolved = append(resolved, p)
			}
		}
		if valid {
			for _, p := range resolved {
				add(p)
			}
		}
	}
	return out, err
}

func scanCargoManifest(relPath string, data []byte) []finding.Finding {
	_, err := cargoBuildScripts(relPath, data)
	if err == nil {
		return nil
	}
	return []finding.Finding{{
		RuleID:      "VLT014",
		Severity:    finding.SeverityHigh,
		Title:       "Build script named in Cargo.toml cannot be inspected",
		Detail:      err.Error() + "; Cargo compiles and runs the script that the package build key names",
		File:        relPath,
		Line:        err.line,
		Fingerprint: err.fingerprint(),
	}}
}

// ScanCargoBuildScript applies the build.rs rules to a file that a Cargo.toml selects.
func ScanCargoBuildScript(relPath string, data []byte) []finding.Finding {
	return append(scanBuildScript(relPath, data, false), scanHiddenUnicode(relPath, data)...)
}

type cargoBuildTarget struct {
	manifest string
	path     string
}

func cargoBuildTargets(manifest string, data []byte) []cargoBuildTarget {
	var out []cargoBuildTarget
	for _, s := range ExtractCargoBuildScripts(manifest, data) {
		if !s.Implicit { // the walk scans every build.rs
			out = append(out, cargoBuildTarget{manifest: manifest, path: s.Path})
		}
	}
	return out
}

// scanCargoBuildTargets scans the scripts that manifests name. walked holds the files the
// walk has already read and reported its findings.
func scanCargoBuildTargets(safeDir *safefs.Dir, targets []cargoBuildTarget, walked []scanJob, reported []finding.Finding, filesByLower, symlinksByLower, dirsByLower map[string][]string) []finding.Finding {
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].path != targets[j].path {
			return targets[i].path < targets[j].path
		}
		return targets[i].manifest < targets[j].manifest
	})
	scanned := map[string]bool{}
	unicodeScanned := map[string]bool{}
	for _, job := range walked {
		scanned[job.relPath] = strings.EqualFold(path.Base(job.relPath), "build.rs")
		unicodeScanned[job.relPath] = job.isLockfile || IsUnicodeTextPath(job.relPath)
	}
	failed := map[string]bool{}
	for _, f := range reported {
		if f.RuleID == "VLT014" {
			failed[f.File] = true
		}
	}

	links := safefs.NewLinkFinder(safeDir)
	defer links.Close()
	var out []finding.Finding
	fail := func(t cargoBuildTarget, file, title string, err error) {
		if failed[file] {
			return
		}
		failed[file] = true
		out = append(out, finding.Finding{
			RuleID:        "VLT014",
			Severity:      finding.SeverityHigh,
			Title:         title,
			Detail:        fmt.Sprintf("%v; build script of %s", err, t.manifest),
			File:          file,
			CoverageCheck: "static",
		})
	}
	for i, t := range targets {
		if i > 0 && t.path == targets[i-1].path {
			continue
		}
		files, err := resolveCargoScriptPath(safeDir, links, t.path, filesByLower, symlinksByLower, dirsByLower)
		if err != nil {
			fail(t, path.Clean(t.path), "Cargo build script path could not be resolved safely", err)
		}
		for _, file := range files {
			if scanned[file] {
				continue
			}
			scanned[file] = true
			data, err := readRegularFileFromRoot(safeDir, filepath.FromSlash(file), maxScanFileBytes)
			if errors.Is(err, os.ErrNotExist) {
				continue // Cargo cannot compile it either
			}
			if err != nil {
				fail(t, file, "Cargo build script could not be read safely", err)
				continue
			}
			found := scanBuildScript(file, data, false)
			if !unicodeScanned[file] {
				found = append(found, scanHiddenUnicode(file, data)...)
			}
			for _, f := range found {
				f.Detail += "; build script of " + t.manifest
				if f.RuleID == "VLT014" {
					f.CoverageCheck = "static"
				}
				out = append(out, f)
			}
		}
	}
	return out
}

// resolveCargoScriptPath returns the regular files a script path can mean: with exact names,
// as on Linux, and with letter case ignored, as on Windows and macOS. Both are needed, because
// a harmless case variant could otherwise hide the file that Cargo runs.
func resolveCargoScriptPath(safeDir *safefs.Dir, finder *safefs.LinkFinder, p string, filesByLower, symlinksByLower, dirsByLower map[string][]string) ([]string, error) {
	if os.PathSeparator == '\\' && strings.Contains(p, `\`) {
		return nil, nil // the manifest reader also returns this path with slashes
	}
	exact, err := followCargoScriptLinks(safeDir, finder, p, nil, nil, nil)
	folded, foldErr := followCargoScriptLinks(safeDir, finder, p, symlinksByLower, filesByLower, dirsByLower)
	if err == nil {
		err = foldErr
	}
	var files []string
	for _, r := range []string{exact, folded} {
		if r == "" {
			continue
		}
		variants := filesByLower[strings.ToLower(r)]
		if len(variants) > MaxCargoCaseVariants {
			variants, err = nil, ErrCargoCaseVariants
		}
		files = append(files, variants...)
		// The walk did not see r itself if r is in a skipped directory, or if it is only
		// another spelling of a variant on a case-insensitive filesystem. Such a filesystem
		// does not have two variants.
		if !slices.Contains(variants, r) && (len(variants) != 1 || !safeDir.SameFile(filepath.FromSlash(variants[0]), filepath.FromSlash(r))) {
			files = append(files, r)
		}
	}
	return files, err
}

// followCargoScriptLinks replaces the symlinks in a path with their targets. It reads only the
// links themselves, so the file opened afterwards is a regular file inside the repository.
func followCargoScriptLinks(safeDir *safefs.Dir, finder *safefs.LinkFinder, p string, symlinksByLower, filesByLower, dirsByLower map[string][]string) (string, error) {
	const maxHops = 8
	rest := strings.Split(p, "/")
	var done []string
	for hops := 0; len(rest) > 0; {
		part := rest[0]
		rest = rest[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(done) == 0 {
				return "", errors.New("a symlink leaves the scanned directory")
			}
			done = done[:len(done)-1]
			continue
		}
		done = append(done, part)
		link := strings.Join(done, "/")
		low := strings.ToLower(link)
		if links := symlinksByLower[low]; len(links) > 1 {
			return "", errors.New("symlinks differ only in letter case")
		} else if len(links) == 1 {
			if len(filesByLower[low]) > 0 || len(dirsByLower[low]) > 0 {
				return "", errors.New("a symlink collides in letter case with another path")
			}
			link = links[0]
		} else if !finder.IsSymlink(filepath.FromSlash(link)) {
			continue
		}
		if hops++; hops > maxHops {
			return "", errors.New("too many symlinks")
		}
		target, err := safeDir.Readlink(filepath.FromSlash(link))
		if err != nil {
			return "", err
		}
		if os.PathSeparator == '\\' {
			target = strings.ReplaceAll(target, `\`, "/")
		}
		if target == "" || target[0] == '/' || strings.ContainsAny(target, "\\:\x00\r\n") {
			return "", errors.New("a symlink has an absolute or unsupported target")
		}
		done = done[:len(done)-1]
		rest = append(strings.Split(target, "/"), rest...)
		if len(done)+len(rest) > 2*maxHookTargetComponents {
			return "", errHookPathLimitExceeded
		}
	}
	return strings.Join(done, "/"), nil
}
