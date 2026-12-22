package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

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
