package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// parseCargoLock strictly parses canonical Cargo.lock (v1..v4).
// Any non-canonical TOML feature (quoted/escaped table headers or keys, dotted keys,
// inline package arrays, or unknown section headers) fails closed with an error.
func parseCargoLock(relPath string, data []byte) ([]Package, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 8*1024*1024)

	var pkgs []Package
	var cur Package
	section := ""
	bracketDepth := 0

	flush := func() {
		// Local workspace crates in Cargo.lock have no source field; skip them.
		if section == "package" && cur.Name != "" && cur.Version != "" && cur.SourceURL != "" {
			cur.Ecosystem = EcosystemCargo
			cur.File = relPath
			cur.NonStandardSource = isNonStandardCargoSource(cur.SourceURL)
			pkgs = append(pkgs, cur)
		}
		cur = Package{}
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

		if bracketDepth > 0 {
			bracketDepth += netBracketDeltaOutsideQuotes(line)
			if bracketDepth < 0 {
				return nil, fmt.Errorf("parse %s: unbalanced brackets (fail-closed)", relPath)
			}
			continue
		}

		if strings.HasPrefix(line, "[") {
			flush()
			if isBareTOMLArrayHeader(line, "package") {
				section = "package"
				continue
			}
			if isBareTOMLArrayHeader(line, "patch.unused") {
				section = "patch.unused"
				continue
			}
			if isBareTOMLTableHeader(line, "metadata") {
				section = "metadata"
				continue
			}
			if isBareTOMLTableHeader(line, "root") {
				section = "root"
				continue
			}
			return nil, fmt.Errorf("parse %s: non-canonical TOML header %q (fail-closed)", relPath, line)
		}

		if section == "metadata" {
			// Legacy Cargo.lock v1/v2 [metadata] entries have quoted checksum keys.
			continue
		}

		rawKey, rawVal, ok := splitTOMLRawKeyVal(line)
		if !ok {
			return nil, fmt.Errorf("parse %s: unparseable line %q (fail-closed)", relPath, line)
		}
		if !isBareTOMLIdent(rawKey) {
			return nil, fmt.Errorf("parse %s: non-canonical/quoted TOML key %q (fail-closed)", relPath, rawKey)
		}

		val := strings.TrimSpace(rawVal)
		if hasQuotedEscape(val) {
			return nil, fmt.Errorf("parse %s: escaped string value for %q is not supported (fail-closed)", relPath, rawKey)
		}

		if section == "" {
			switch rawKey {
			case "version":
				continue
			default:
				return nil, fmt.Errorf("parse %s: unexpected top-level key %q (fail-closed)", relPath, rawKey)
			}
		}

		if section == "root" || section == "patch.unused" {
			if strings.HasPrefix(val, "[") {
				bracketDepth += netBracketDeltaOutsideQuotes(val)
			}
			continue
		}

		// section == "package"
		switch rawKey {
		case "name":
			cur.Name = unquoteTOMLString(val)
		case "version":
			cur.Version = unquoteTOMLString(val)
		case "source":
			cur.SourceURL = unquoteTOMLString(val)
		case "checksum":
			cur.Integrity = unquoteTOMLString(val)
		case "replace":
			// Allowed canonical field.
		case "dependencies":
			if strings.HasPrefix(val, "[") {
				bracketDepth += netBracketDeltaOutsideQuotes(val)
			}
		default:
			return nil, fmt.Errorf("parse %s: unexpected package field %q (fail-closed)", relPath, rawKey)
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("parse %s: %w", relPath, err)
	}
	if bracketDepth != 0 {
		return nil, fmt.Errorf("parse %s: unclosed array bracket (fail-closed)", relPath)
	}
	return Deduplicate(pkgs), nil
}

// hasTOMLTripleQuote reports whether line opens a TOML triple-quoted string (`"""` or `”'`)
// outside a single-line string literal or `#` comment.
func hasTOMLTripleQuote(line string) bool {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '#' {
			return false
		}
		if c != '"' && c != '\'' {
			continue
		}
		if i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			return true
		}
		escaped := false
		for i++; i < len(line); i++ {
			ch := line[i]
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && c == '"' {
				escaped = true
				continue
			}
			if ch == c {
				break
			}
		}
	}
	return false
}

func isBareTOMLArrayHeader(line, expected string) bool {
	if !strings.HasPrefix(line, "[[") || !strings.HasSuffix(line, "]]") {
		return false
	}
	inner := strings.TrimSpace(line[2 : len(line)-2])
	return inner == expected
}

func isBareTOMLTableHeader(line, expected string) bool {
	if !strings.HasPrefix(line, "[") || strings.HasPrefix(line, "[[") || !strings.HasSuffix(line, "]") {
		return false
	}
	inner := strings.TrimSpace(line[1 : len(line)-1])
	return inner == expected
}

func isBareTOMLIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func splitTOMLRawKeyVal(line string) (string, string, bool) {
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
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '=' {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), i > 0
		}
	}
	return "", "", false
}

func netBracketDeltaOutsideQuotes(s string) int {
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
		if c == '[' {
			delta++
		} else if c == ']' {
			delta--
		}
	}
	return delta
}

func unquoteTOMLString(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func isNonStandardCargoSource(src string) bool {
	lower := strings.ToLower(strings.TrimSpace(src))
	if lower == "registry+https://github.com/rust-lang/crates.io-index" ||
		lower == "sparse+https://index.crates.io/" {
		return false
	}
	return true
}
