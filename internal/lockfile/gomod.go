package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"go/version"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	goModulePath       = regexp.MustCompile(`^[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*(/[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*)*$`)
	goRetractedVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+incompatible)?$`)
	goDebugSetting     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]*=(go[0-9]+\.)?[0-9]+$`)
)

// IsDependencyFreeGoFile recognizes common go.mod and go.work files left
// after the last dependency or replacement is removed. Parse alone cannot
// establish this: it ignores unrelated directives and can also return no
// packages for a truncated file. Keep the warning for unrecognized forms.
func IsDependencyFreeGoFile(relPath string, data []byte) bool {
	name := filepath.Base(relPath)
	workspace := name == "go.work"
	if !workspace && name != "go.mod" {
		return false
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	seen := make(map[string]bool)
	var block string
	for raw := range bytes.Lines(data) {
		line := strings.TrimSpace(stripGoModComment(string(raw)))
		if line == "" {
			continue
		}
		kw, arg := splitGoModKeyword(line)
		if block != "" {
			if line == ")" {
				block = ""
				continue
			}
			kw, arg = block, line
		}
		if (kw == "use" && !workspace) || (kw == "retract" && workspace) {
			return false
		}
		switch kw {
		case "godebug", "retract", "use":
			if block == "" && arg == "(" {
				block = kw
				continue
			}
		default:
			if seen[kw] || strings.ContainsAny(arg, " \t") {
				return false
			}
			seen[kw] = true
		}
		switch kw {
		case "module":
			if workspace || !goModulePath.MatchString(arg) || strings.HasSuffix(arg, ".") || strings.Contains(arg, "./") {
				return false
			}
		case "go":
			if !strings.Contains(arg, ".") || strings.Contains(arg, "-") || !version.IsValid("go"+arg) {
				return false
			}
		case "toolchain":
			if arg != "default" && (!strings.Contains(arg, ".") || !version.IsValid(arg)) {
				return false
			}
		case "godebug":
			if !goDebugSetting.MatchString(arg) {
				return false
			}
		case "use":
			if strings.HasPrefix(arg, `"`) {
				dir, err := strconv.Unquote(arg)
				if err != nil {
					return false
				}
				arg = dir
			} else if strings.ContainsAny(arg, " \t\"") {
				return false
			}
			if !isGoModDirectoryPath(arg) {
				return false
			}
		case "retract":
			if !validGoRetraction(arg) {
				return false
			}
		default:
			return false
		}
	}
	return block == "" && (seen["module"] || workspace && seen["go"])
}

func validGoRetraction(arg string) bool {
	if strings.HasPrefix(arg, "[") && strings.HasSuffix(arg, "]") {
		lo, hi, ok := strings.Cut(arg[1:len(arg)-1], ",")
		return ok && goRetractedVersion.MatchString(strings.TrimSpace(lo)) && goRetractedVersion.MatchString(strings.TrimSpace(hi))
	}
	return goRetractedVersion.MatchString(arg)
}

func parseGoMod(relPath string, data []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	type module struct{ path, version string }
	var requirements []module
	// An empty version on the left matches all versions. A zero target is local.
	replacements := map[module]module{}
	inRequire := false
	inReplace := false

	recordReplace := func(left []string, target module) {
		if len(left) == 0 {
			return
		}
		old := module{path: left[0]}
		if len(left) >= 2 {
			old.version = left[1]
		}
		replacements[old] = target
	}

	parseRequireSpec := func(spec string) {
		fields := strings.Fields(spec)
		if len(fields) >= 2 {
			requirements = append(requirements, module{path: fields[0], version: fields[1]})
		}
	}

	parseReplaceLine := func(line string) {
		arrow := strings.Index(line, "=>")
		if arrow <= 0 {
			return
		}
		left := strings.Fields(strings.TrimSpace(line[:arrow]))
		right := strings.Fields(strings.TrimSpace(line[arrow+2:]))
		if len(left) == 0 || len(right) == 0 {
			return
		}
		if isGoModDirectoryPath(right[0]) {
			recordReplace(left, module{})
		} else if len(right) >= 2 {
			recordReplace(left, module{path: right[0], version: right[1]})
		}
	}

	// Go reads a quoted token as a Go string literal: `require "example.com/\x6dod" v1.0.0`
	// requires example.com/mod. This line parser would list the raw text instead, a name no
	// registry or advisory database knows. `go mod tidy` never quotes a module path or a
	// version, so a quoted token in a require or replace line fails closed. The one form go
	// does write, a quoted local directory (`=> "../my dir"`), is skipped like any other
	// local replacement.
	requireSpec := func(spec string) error {
		if hasGoModQuote(spec) {
			return fmt.Errorf("parse %s: quoted token in require %q is not supported (fail-closed)", relPath, spec)
		}
		parseRequireSpec(spec)
		return nil
	}
	replaceSpec := func(spec string) error {
		if hasGoModQuote(spec) {
			arrow := strings.Index(spec, "=>")
			if arrow > 0 && !hasGoModQuote(spec[:arrow]) {
				if dir, err := strconv.Unquote(strings.TrimSpace(spec[arrow+2:])); err == nil && isGoModDirectoryPath(dir) {
					recordReplace(strings.Fields(spec[:arrow]), module{})
					return nil
				}
			}
			return fmt.Errorf("parse %s: quoted token in replace %q is not supported (fail-closed)", relPath, spec)
		}
		parseReplaceLine(spec)
		return nil
	}

	for scanner.Scan() {
		line := stripGoModComment(scanner.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			if err := requireSpec(line); err != nil {
				return nil, err
			}
			continue
		}
		if inReplace {
			if line == ")" {
				inReplace = false
				continue
			}
			if err := replaceSpec(line); err != nil {
				return nil, err
			}
			continue
		}

		kw, rest := splitGoModKeyword(line)
		var err error
		switch kw {
		case "require":
			if rest == "(" {
				inRequire = true
			} else if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
				err = requireSpec(strings.TrimSpace(rest[1 : len(rest)-1]))
			} else if rest != "" {
				err = requireSpec(rest)
			}
		case "replace":
			if rest == "(" {
				inReplace = true
			} else if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
				err = replaceSpec(strings.TrimSpace(rest[1 : len(rest)-1]))
			} else if rest != "" {
				err = replaceSpec(rest)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}
	if inRequire || inReplace {
		return nil, fmt.Errorf("parse %s: unterminated require or replace block (fail-closed)", relPath)
	}
	pkgs := make([]Package, 0, len(requirements))
	addPackage := func(original string, target module) {
		if target.path == "" {
			return
		}
		p := Package{Ecosystem: EcosystemGo, Name: target.path, Version: target.version, File: relPath}
		// Go module paths are case-sensitive, including case-only source changes.
		if original != target.path {
			p.NonStandardSource = true
			p.SourceURL = fmt.Sprintf("replace %s => %s %s", original, target.path, target.version)
		}
		pkgs = append(pkgs, p)
	}
	required := make(map[string]bool, len(requirements))
	for _, req := range requirements {
		required[req.path] = true
		target, ok := replacements[req]
		if !ok {
			target, ok = replacements[module{path: req.path}]
		}
		if !ok {
			target = req
		}
		addPackage(req.path, target)
	}
	// Without a requirement in this file, a transitive dependency or workspace
	// member could select any of the replacement versions.
	for old, target := range replacements {
		if !required[old.path] {
			addPackage(old.path, target)
		}
	}
	return Deduplicate(pkgs), nil
}

func hasGoModQuote(s string) bool {
	return strings.ContainsAny(s, "\"`")
}

// isGoModDirectoryPath mirrors modfile.IsDirectoryPath: the replacement targets go treats as
// a local directory, in both Unix and Windows spelling.
func isGoModDirectoryPath(ns string) bool {
	return ns == "." || strings.HasPrefix(ns, "./") || strings.HasPrefix(ns, `.\`) ||
		ns == ".." || strings.HasPrefix(ns, "../") || strings.HasPrefix(ns, `..\`) ||
		strings.HasPrefix(ns, "/") || strings.HasPrefix(ns, `\`) ||
		len(ns) >= 2 && ('A' <= ns[0] && ns[0] <= 'Z' || 'a' <= ns[0] && ns[0] <= 'z') && ns[1] == ':'
}

func stripGoModComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}

func splitGoModKeyword(line string) (string, string) {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == ' ' || c == '\t' || c == '(' {
			return line[:i], strings.TrimSpace(line[i:])
		}
	}
	return line, ""
}
