package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const maxJSONCDepth = 512

var (
	errAmbiguousLineComment     = errors.New("a // comment holds a bare CR, U+2028 or U+2029: VS Code ends the comment there and reads the rest of the line, other JSONC readers do not")
	errUnterminatedBlockComment = errors.New("unterminated /* block comment")
	errJSONCNestingExceeded     = errors.New("JSONC nesting depth exceeded safety limit")
	errLoneSurrogateEscape      = errors.New("JSONC string contains unpaired UTF-16 surrogate escape")
)

// decodeJSONC reads a VS Code, MCP or agent settings file: UTF-8 BOM, comments and trailing
// commas are removed, nesting depth is bounded, unpaired UTF-16 surrogates are rejected, and
// duplicate object keys are rejected so parser differentials cannot shadow security-relevant fields.
func decodeJSONC(data []byte, v any) error {
	return decodeJSONWithComments(data, v, true)
}

// decodeJSONStrictComments matches Node.js `JSON.parse(stripJsonComments(content))` used by
// Gemini CLI: // and /* */ comments are stripped, while trailing commas, leading UTF-8 BOM,
// duplicate keys, unpaired UTF-16 surrogates, and excessive nesting fail closed.
func decodeJSONStrictComments(data []byte, v any) error {
	return decodeJSONWithComments(data, v, false)
}

func decodeJSONWithComments(data []byte, v any, allowTrailingCommas bool) error {
	var clean []byte
	var err error
	if allowTrailingCommas {
		clean, err = stripJSONC(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	} else {
		clean, err = stripJSONCComments(data)
	}
	if err != nil {
		return err
	}
	if !json.Valid(clean) {
		var dummy any
		if err := json.Unmarshal(clean, &dummy); err != nil {
			return err
		}
		return errors.New("invalid JSON syntax")
	}
	if err := rejectLoneSurrogates(clean); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(clean))
	val, err := parseStrictJSONValue(dec, 0)
	if err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	switch dst := v.(type) {
	case *any:
		*dst = val
		return nil
	case *map[string]any:
		if val == nil {
			return errors.New("expected JSON object, got null")
		}
		m, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("expected JSON object, got %T", val)
		}
		*dst = m
		return nil
	default:
		return json.Unmarshal(clean, v)
	}
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var out uint16
	for _, c := range b {
		out <<= 4
		switch {
		case c >= '0' && c <= '9':
			out |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			out |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			out |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return out, true
}

// rejectLoneSurrogates rejects unpaired UTF-16 surrogate escapes (\uD800..\uDFFF) inside
// JSON strings because Go's encoding/json replaces them with U+FFFD while JS/VS Code
// preserves the escaped code unit verbatim, causing distinct strings to collide.
func rejectLoneSurrogates(in []byte) error {
	inStr := false
	n := len(in)
	for i := 0; i < n; i++ {
		c := in[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			continue
		}
		if c == '"' {
			inStr = false
			continue
		}
		if c == '\\' {
			if i+5 < n && in[i+1] == 'u' {
				u1, ok := parseHex4(in[i+2 : i+6])
				if ok {
					if u1 >= 0xD800 && u1 <= 0xDBFF {
						if i+11 >= n || in[i+6] != '\\' || in[i+7] != 'u' {
							return errLoneSurrogateEscape
						}
						u2, ok2 := parseHex4(in[i+8 : i+12])
						if !ok2 || u2 < 0xDC00 || u2 > 0xDFFF {
							return errLoneSurrogateEscape
						}
						i += 11
						continue
					}
					if u1 >= 0xDC00 && u1 <= 0xDFFF {
						return errLoneSurrogateEscape
					}
				}
				i += 5
				continue
			}
			i++
		}
	}
	return nil
}

func parseStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	if depth >= maxJSONCDepth {
		return nil, errJSONCNestingExceeded
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected JSON object key string, got %T", keyTok)
			}
			if key == "__proto__" {
				return nil, fmt.Errorf("disallowed JSON object key %q near byte offset %d", key, dec.InputOffset())
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON object key near byte offset %d", dec.InputOffset())
			}
			child, err := parseStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = child
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim('}') {
			return nil, fmt.Errorf("expected closing '}', got %v", endTok)
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, err := parseStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim(']') {
			return nil, fmt.Errorf("expected closing ']', got %v", endTok)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

// stripJSONC strips // line comments, /* */ block comments, and trailing commas
// outside JSON string literals so VS Code and MCP configs parse with encoding/json.
//
// A `//` comment ends at LF for every reader. VS Code also ends it at a bare CR, U+2028 and
// U+2029, so text after one of those is live for VS Code and comment for others. vetlo cannot
// pick one reading, so such a file is refused and the caller reports VLT014.
func stripJSONC(in []byte) ([]byte, error) {
	raw, err := stripJSONCComments(in)
	if err != nil {
		return nil, err
	}
	return stripJSONTrailingCommas(raw), nil
}

func stripJSONCComments(in []byte) ([]byte, error) {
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
			closed := false
			wroteNewline := false
			for i+1 < n {
				if in[i] == '*' && in[i+1] == '/' {
					closed = true
					i++
					break
				}
				if in[i] == '\n' {
					out.WriteByte('\n')
					wroteNewline = true
				}
				i++
			}
			if !closed {
				return nil, errUnterminatedBlockComment
			}
			if !wroteNewline {
				out.WriteByte(' ')
			}
			continue
		}
		out.WriteByte(c)
	}
	return out.Bytes(), nil
}

func stripJSONTrailingCommas(raw []byte) []byte {
	// Remove trailing commas before } or ] outside strings, only after a value token.
	var clean bytes.Buffer
	clean.Grow(len(raw))
	inStr := false
	escaped := false
	var prevNonWS byte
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
				prevNonWS = '"'
			}
			continue
		}
		if c == '"' {
			inStr = true
			clean.WriteByte(c)
			continue
		}
		if c == ',' && prevNonWS != 0 && prevNonWS != '{' && prevNonWS != '[' && prevNonWS != ',' && prevNonWS != ':' {
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '\r' || raw[j] == '\n') {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
		}
		clean.WriteByte(c)
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			prevNonWS = c
		}
	}
	return clean.Bytes()
}
