package scanner

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxTOMLNodes bounds the tables, arrays and values built for one TOML document.
const maxTOMLNodes = 20000

// tomlScalar is a TOML number, date or time. Nothing vetlo reads needs its value, so the
// source text is kept in a distinct type that callers cannot mistake for a string.
type tomlScalar string

// tomlTableNode is a table that later headers or dotted keys may still extend. Inline tables are
// closed as soon as they end, so they are stored as a plain map[string]any instead.
type tomlTableNode struct {
	values map[string]any
	// How the table came to exist decides what may extend it: [a.b] leaves "a" implicit, and
	// a header or dotted key may define it once later. Tables made by dotted keys are never
	// reopened by a header.
	origin tomlOrigin
}

type tomlOrigin int

const (
	tomlImplicit tomlOrigin = iota
	tomlHeader
	tomlDotted
)

// tomlTableArray is an array built from [[name]] headers. Static arrays are plain []any.
type tomlTableArray struct {
	tables []*tomlTableNode
}

type tomlParser struct {
	s     string
	pos   int
	nodes int
}

// decodeTOMLTree decodes a TOML document into strings, bools, tomlScalar, []any and
// map[string]any. It is strict: text that a TOML reader could reject or read in another way
// is an error, so a caller can fail closed. TOML 1.1 additions (newlines and trailing commas
// in inline tables, \e and \xHH) are accepted, because readers that support them would run
// what the document configures. Numbers and dates are only checked for their characters.
// Errors name a line and never quote file content.
func decodeTOMLTree(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("TOML document is not valid UTF-8")
	}
	s := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
	if strings.ContainsAny(s, "\x00\r") {
		return nil, errors.New("TOML document contains a NUL byte or a bare CR")
	}
	p := &tomlParser{s: s}
	root, err := p.document()
	if err != nil {
		return nil, fmt.Errorf("line %d: %w", 1+strings.Count(p.s[:p.pos], "\n"), err)
	}
	return root.plain(), nil
}

func (t *tomlTableNode) plain() map[string]any {
	out := make(map[string]any, len(t.values))
	for k, v := range t.values {
		switch x := v.(type) {
		case *tomlTableNode:
			out[k] = x.plain()
		case *tomlTableArray:
			items := make([]any, len(x.tables))
			for i, item := range x.tables {
				items[i] = item.plain()
			}
			out[k] = items
		default:
			out[k] = v
		}
	}
	return out
}

func (p *tomlParser) document() (*tomlTableNode, error) {
	root := &tomlTableNode{values: map[string]any{}, origin: tomlHeader}
	cur, depth := root, 0
	for {
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		if p.pos == len(p.s) {
			return root, nil
		}
		var err error
		if p.s[p.pos] == '[' {
			cur, depth, err = p.header(root)
		} else {
			err = p.keyValue(cur, depth)
		}
		if err != nil {
			return nil, err
		}
		p.skipSpaces()
		if err := p.skipComment(); err != nil {
			return nil, err
		}
		if p.pos < len(p.s) && p.s[p.pos] != '\n' {
			return nil, errors.New("unexpected text after a value or table header")
		}
	}
}

func (p *tomlParser) skipSpaces() {
	for p.pos < len(p.s) && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipComment() error {
	if p.pos == len(p.s) || p.s[p.pos] != '#' {
		return nil
	}
	for ; p.pos < len(p.s) && p.s[p.pos] != '\n'; p.pos++ {
		if isTOMLControl(p.s[p.pos]) {
			return errors.New("control character in a comment")
		}
	}
	return nil
}

// skipBlank skips whitespace, newlines and comments.
func (p *tomlParser) skipBlank() error {
	for {
		p.skipSpaces()
		if err := p.skipComment(); err != nil {
			return err
		}
		if p.pos == len(p.s) || p.s[p.pos] != '\n' {
			return nil
		}
		p.pos++
	}
}

func isTOMLControl(c byte) bool {
	return c < 0x20 && c != '\t' || c == 0x7f
}

func (p *tomlParser) countNode() error {
	p.nodes++
	if p.nodes > maxTOMLNodes {
		return errors.New("too many values in a TOML document")
	}
	return nil
}

// header parses [a.b] or [[a.b]] and returns the table that the following keys belong to.
func (p *tomlParser) header(root *tomlTableNode) (*tomlTableNode, int, error) {
	p.pos++
	isArray := p.pos < len(p.s) && p.s[p.pos] == '['
	closing := "]"
	if isArray {
		p.pos++
		closing = "]]"
	}
	key, err := p.key(0)
	if err != nil {
		return nil, 0, err
	}
	if !strings.HasPrefix(p.s[p.pos:], closing) {
		return nil, 0, errors.New("unclosed table header")
	}
	p.pos += len(closing)

	cur := root
	for _, part := range key[:len(key)-1] {
		switch x := cur.values[part].(type) {
		case nil:
			if cur, err = p.newTable(cur, part, tomlImplicit); err != nil {
				return nil, 0, err
			}
		case *tomlTableNode:
			cur = x
		case *tomlTableArray:
			cur = x.tables[len(x.tables)-1]
		default:
			return nil, 0, errors.New("table header extends a value that is already complete")
		}
	}
	last := key[len(key)-1]
	switch x := cur.values[last].(type) {
	case nil:
		if !isArray {
			cur, err = p.newTable(cur, last, tomlHeader)
			return cur, len(key), err
		}
		arr := &tomlTableArray{}
		cur.values[last] = arr
		cur, err = p.appendTable(arr)
		return cur, len(key), err
	case *tomlTableNode:
		if !isArray && x.origin == tomlImplicit {
			x.origin = tomlHeader
			return x, len(key), nil
		}
	case *tomlTableArray:
		if isArray {
			cur, err = p.appendTable(x)
			return cur, len(key), err
		}
	}
	return nil, 0, errors.New("table is defined twice")
}

func (p *tomlParser) newTable(parent *tomlTableNode, name string, origin tomlOrigin) (*tomlTableNode, error) {
	if err := p.countNode(); err != nil {
		return nil, err
	}
	t := &tomlTableNode{values: map[string]any{}, origin: origin}
	parent.values[name] = t
	return t, nil
}

func (p *tomlParser) appendTable(arr *tomlTableArray) (*tomlTableNode, error) {
	if err := p.countNode(); err != nil {
		return nil, err
	}
	t := &tomlTableNode{values: map[string]any{}, origin: tomlHeader}
	arr.tables = append(arr.tables, t)
	return t, nil
}

// keyValue parses `a.b = value` into table. depth is the nesting depth of table itself.
func (p *tomlParser) keyValue(table *tomlTableNode, depth int) error {
	key, err := p.key(depth)
	if err != nil {
		return err
	}
	if p.pos == len(p.s) || p.s[p.pos] != '=' {
		return errors.New("expected '=' after a key")
	}
	p.pos++
	p.skipSpaces()
	for _, part := range key[:len(key)-1] {
		switch x := table.values[part].(type) {
		case nil:
			if table, err = p.newTable(table, part, tomlDotted); err != nil {
				return err
			}
		case *tomlTableNode:
			if x.origin != tomlDotted && x.origin != tomlImplicit {
				return errors.New("dotted key extends a table defined elsewhere")
			}
			x.origin = tomlDotted
			table = x
		default:
			return errors.New("dotted key extends a value that is not a table")
		}
	}
	last := key[len(key)-1]
	if _, exists := table.values[last]; exists {
		return errors.New("key is defined twice")
	}
	v, err := p.value(depth + len(key))
	if err != nil {
		return err
	}
	table.values[last] = v
	return nil
}

// key parses a possibly dotted key and the spaces around it.
func (p *tomlParser) key(depth int) ([]string, error) {
	var parts []string
	for {
		p.skipSpaces()
		var part string
		var err error
		start := p.pos
		switch {
		case p.pos < len(p.s) && p.s[p.pos] == '"':
			part, err = p.basicString(false)
		case p.pos < len(p.s) && p.s[p.pos] == '\'':
			part, err = p.literalString(false)
		default:
			for p.pos < len(p.s) && isValidTOMLBareKey(p.s[p.pos:p.pos+1]) {
				p.pos++
			}
			if part = p.s[start:p.pos]; part == "" {
				err = errors.New("expected a key")
			}
		}
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
		if depth+len(parts) > maxPyProjectKeyDepth {
			return nil, errors.New("tables or keys are nested too deeply")
		}
		p.skipSpaces()
		if p.pos == len(p.s) || p.s[p.pos] != '.' {
			return parts, nil
		}
		p.pos++
	}
}

func (p *tomlParser) value(depth int) (any, error) {
	if depth > maxPyProjectKeyDepth {
		return nil, errors.New("values are nested too deeply")
	}
	if err := p.countNode(); err != nil {
		return nil, err
	}
	rest := p.s[p.pos:]
	switch {
	case strings.HasPrefix(rest, `"""`):
		return p.basicString(true)
	case strings.HasPrefix(rest, `"`):
		return p.basicString(false)
	case strings.HasPrefix(rest, `'''`):
		return p.literalString(true)
	case strings.HasPrefix(rest, `'`):
		return p.literalString(false)
	case strings.HasPrefix(rest, "["):
		return p.array(depth)
	case strings.HasPrefix(rest, "{"):
		return p.inlineTable(depth)
	}
	return p.scalar()
}

func (p *tomlParser) array(depth int) (any, error) {
	p.pos++
	out := []any{}
	for {
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		if p.pos < len(p.s) && p.s[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if err := p.endOfItem(']'); err != nil {
			return nil, err
		}
	}
}

func (p *tomlParser) inlineTable(depth int) (any, error) {
	p.pos++
	t := &tomlTableNode{values: map[string]any{}}
	for {
		if err := p.skipBlank(); err != nil {
			return nil, err
		}
		if p.pos < len(p.s) && p.s[p.pos] == '}' {
			p.pos++
			return t.plain(), nil
		}
		if err := p.keyValue(t, depth); err != nil {
			return nil, err
		}
		if err := p.endOfItem('}'); err != nil {
			return nil, err
		}
	}
}

// endOfItem consumes the comma after an array or inline table item. The closing bracket is
// left for the caller.
func (p *tomlParser) endOfItem(closing byte) error {
	if err := p.skipBlank(); err != nil {
		return err
	}
	if p.pos < len(p.s) {
		if p.s[p.pos] == ',' {
			p.pos++
			return nil
		}
		if p.s[p.pos] == closing {
			return nil
		}
	}
	return errors.New("unclosed array or inline table")
}

func (p *tomlParser) scalar() (any, error) {
	word := func(from int) int {
		end := from
		for end < len(p.s) && !strings.ContainsRune(" \t\n,]}#", rune(p.s[end])) {
			end++
		}
		return end
	}
	end := word(p.pos)
	text := p.s[p.pos:end]
	switch text {
	case "true", "false":
		p.pos = end
		return text == "true", nil
	}
	// A date and a time may be separated by one space.
	if len(text) == len("2006-01-02") && text[4] == '-' && text[7] == '-' && strings.HasPrefix(p.s[end:], " ") {
		if timeEnd := word(end + 1); timeEnd-end > 3 && p.s[end+3] == ':' {
			end = timeEnd
			text = p.s[p.pos:end]
		}
	}
	unsigned := strings.TrimLeft(text, "+-")
	if len(text)-len(unsigned) > 1 || unsigned == "" {
		return nil, errors.New("invalid value")
	}
	if unsigned != "inf" && unsigned != "nan" {
		if unsigned[0] < '0' || unsigned[0] > '9' || strings.Trim(unsigned, "0123456789abcdefABCDEFxo_+-.:TtZz ") != "" {
			return nil, errors.New("invalid value")
		}
	}
	p.pos = end
	return tomlScalar(text), nil
}

// literalString parses a string in single quotes, or in triple single quotes when multi is set.
func (p *tomlParser) literalString(multi bool) (string, error) {
	p.openString(multi)
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '\'' {
			if n := p.closingQuotes('\'', multi); n >= 0 {
				out := p.s[start : p.pos+n]
				p.closeString(n, multi)
				return out, nil
			}
		} else if isTOMLControl(c) && !(multi && c == '\n') {
			return "", errors.New("newline or control character in a string")
		}
		p.pos++
	}
	return "", errors.New("unclosed string")
}

// basicString parses a string in double quotes, or in triple double quotes when multi is
// set, and decodes its escapes.
func (p *tomlParser) basicString(multi bool) (string, error) {
	p.openString(multi)
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			if n := p.closingQuotes('"', multi); n >= 0 {
				b.WriteString(p.s[p.pos : p.pos+n])
				p.closeString(n, multi)
				return b.String(), nil
			}
		case c == '\\':
			p.pos++
			if multi && p.skipLineEndingBackslash() {
				continue
			}
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			continue
		case isTOMLControl(c) && !(multi && c == '\n'):
			return "", errors.New("newline or control character in a string")
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", errors.New("unclosed string")
}

func (p *tomlParser) openString(multi bool) {
	if !multi {
		p.pos++
		return
	}
	p.pos += 3
	// A newline right after the opening delimiter is not part of the string.
	if p.pos < len(p.s) && p.s[p.pos] == '\n' {
		p.pos++
	}
}

// closingQuotes reports how many quotes at the cursor still belong to the string before its
// closing delimiter, or -1 when the string does not end here. A multi-line string may end
// with up to two quotes of its own.
func (p *tomlParser) closingQuotes(q byte, multi bool) int {
	if !multi {
		return 0
	}
	n := 0
	for n < 5 && p.pos+n < len(p.s) && p.s[p.pos+n] == q {
		n++
	}
	return max(n-3, -1)
}

func (p *tomlParser) closeString(ownQuotes int, multi bool) {
	p.pos += ownQuotes + 1
	if multi {
		p.pos += 2
	}
}

// skipLineEndingBackslash skips the whitespace that a backslash at the end of a line removes.
func (p *tomlParser) skipLineEndingBackslash() bool {
	rest := strings.TrimLeft(p.s[p.pos:], " \t")
	if !strings.HasPrefix(rest, "\n") {
		return false
	}
	p.pos = len(p.s) - len(strings.TrimLeft(rest, " \t\n"))
	return true
}

func (p *tomlParser) escape() (rune, error) {
	if p.pos == len(p.s) {
		return 0, errors.New("unclosed string")
	}
	c := p.s[p.pos]
	digits := 0
	switch c {
	case 'b', 't', 'n', 'f', 'r', 'e', '"', '\\':
		p.pos++
		return map[byte]rune{'b': '\b', 't': '\t', 'n': '\n', 'f': '\f', 'r': '\r', 'e': 0x1b, '"': '"', '\\': '\\'}[c], nil
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	case 'U':
		digits = 8
	default:
		return 0, errors.New("unsupported escape in a string")
	}
	if len(p.s)-p.pos-1 < digits {
		return 0, errors.New("truncated escape in a string")
	}
	v, err := strconv.ParseUint(p.s[p.pos+1:p.pos+1+digits], 16, 32)
	if err != nil || v > utf8.MaxRune || utf16.IsSurrogate(rune(v)) {
		return 0, errors.New("invalid code point in a string escape")
	}
	p.pos += 1 + digits
	return rune(v), nil
}
