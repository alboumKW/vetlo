package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
)

var errAmbiguousLineComment = errors.New("a // comment holds a bare CR, U+2028 or U+2029: VS Code ends the comment there and reads the rest of the line, other JSONC readers do not")

// decodeJSONC reads a VS Code, MCP or agent settings file: UTF-8 BOM, comments and trailing
// commas are removed, the rest must be strict JSON.
func decodeJSONC(data []byte, v any) error {
	clean, err := stripJSONC(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if err != nil {
		return err
	}
	return json.Unmarshal(clean, v)
}

// stripJSONC strips // line comments, /* */ block comments, and trailing commas
// outside JSON string literals so VS Code and MCP configs parse with encoding/json.
//
// A `//` comment ends at LF for every reader. VS Code also ends it at a bare CR, U+2028 and
// U+2029, so text after one of those is live for VS Code and comment for others. vetlo cannot
// pick one reading, so such a file is refused and the caller reports VLT014.
func stripJSONC(in []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(in))

	inStr := false
	escaped := false
	n := len(in)
	for i := 0; i < n; i++ {
		c := in[i]
		if inStr {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < n && in[i+1] == '/' {
			i += 2
			for i < n && in[i] != '\n' {
				if in[i] == '\r' && i+1 < n && in[i+1] != '\n' {
					return nil, errAmbiguousLineComment
				}
				if in[i] == 0xE2 && i+2 < n && in[i+1] == 0x80 && (in[i+2] == 0xA8 || in[i+2] == 0xA9) {
					return nil, errAmbiguousLineComment
				}
				i++
			}
			if i < n {
				out.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < n && in[i+1] == '*' {
			i += 2
			for i+1 < n && !(in[i] == '*' && in[i+1] == '/') {
				if in[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			i++
			continue
		}
		out.WriteByte(c)
	}

	// Remove trailing commas before } or ] outside strings.
	raw := out.Bytes()
	var clean bytes.Buffer
	clean.Grow(len(raw))
	inStr = false
	escaped = false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inStr {
			clean.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			clean.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\r' || raw[j] == '\n') {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
		}
		clean.WriteByte(c)
	}
	return clean.Bytes(), nil
}
