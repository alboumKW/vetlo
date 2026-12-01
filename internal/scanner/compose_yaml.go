package scanner

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The mount extractor needs both the node's value and its YAML presentation.
// For example, it supports a single-line flow list but rejects a flow service.
type composeYAMLKind uint8

const (
	yamlNull composeYAMLKind = iota
	yamlScalar
	yamlAlias
	yamlLiteral
	yamlMap
	yamlSeq
)

type composeYAMLNode struct {
	kind                              composeYAMLKind
	value                             string
	fields                            map[string]composeYAMLNode
	keys                              []string
	items                             []composeYAMLNode
	flow, quoted, multiline, detached bool
}

type composeYAMLLine struct {
	text      string
	indent    int
	blank     bool
	breakRune rune
	physical  int
}

type composeYAML struct {
	lines                []composeYAMLLine
	row, col             int
	handles              map[string]string
	started, lastLiteral bool
	maxNodes             int
	maxDepth             int
	nodeCount            int
	rejectBlockScalar    bool
}

func newComposeYAML(data []byte) (*composeYAML, error) {
	return newComposeYAMLWithLimits(data, 0, 0, 0, false)
}

func newComposeYAMLWithLimits(data []byte, maxLines, maxNodes, maxDepth int, rejectBlockScalar bool) (*composeYAML, error) {
	s := strings.TrimPrefix(string(data), "\uFEFF")
	p := &composeYAML{
		maxNodes:          maxNodes,
		maxDepth:          maxDepth,
		rejectBlockScalar: rejectBlockScalar,
	}
	physical := 0
	addLine := func(text string, br rune) error {
		if maxLines > 0 && len(p.lines) >= maxLines {
			return fmt.Errorf("YAML line limit exceeded")
		}
		body := strings.TrimLeft(text, " ")
		rest := strings.TrimLeft(body, "\t ")
		p.lines = append(p.lines, composeYAMLLine{
			text: text, indent: len(text) - len(body), blank: rest == "" || rest[0] == '#',
			breakRune: br, physical: physical,
		})
		return nil
	}
	start := 0
	for i := 0; i < len(s); {
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			return nil, fmt.Errorf("invalid UTF-8 in Compose YAML")
		}
		switch c {
		case '\r', '\n', '\u0085', '\u2028', '\u2029':
			br := c
			if c != '\u2028' && c != '\u2029' {
				br = '\n'
			}
			if err := addLine(s[start:i], br); err != nil {
				return nil, err
			}
			if c == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				size++
			}
			if c == '\r' || c == '\n' {
				physical++
			}
			start = i + size
		default:
			if c < ' ' && c != '\t' || c >= 0x7f && c <= 0x9f || c == 0xfffe || c == 0xffff {
				return nil, fmt.Errorf("invalid control character in Compose YAML")
			}
		}
		i += size
	}
	if err := addLine(s[start:], 0); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *composeYAML) bumpNode() error {
	if p.maxNodes <= 0 {
		return nil
	}
	p.nodeCount++
	if p.nodeCount > p.maxNodes {
		return fmt.Errorf("YAML node limit exceeded")
	}
	return nil
}

func (p *composeYAML) depthLimit() int {
	if p.maxDepth > 0 && p.maxDepth < composeMaxDepth {
		return p.maxDepth
	}
	return composeMaxDepth
}

func (p *composeYAML) rest() string { return p.lines[p.row].text[p.col:] }
func (p *composeYAML) next() {
	p.row++
	p.col = 0
}

func (p *composeYAML) spaces() {
	s := p.rest()
	p.col += len(s) - len(strings.TrimLeft(s, " \t"))
}

func (p *composeYAML) skipBlank() {
	for p.row < len(p.lines) && p.lines[p.row].blank {
		p.next()
	}
	if p.row < len(p.lines) {
		p.col = p.lines[p.row].indent
	}
}

func yamlIndicator(s string, token string) bool {
	return strings.HasPrefix(s, token) && (len(s) == len(token) || s[len(token)] == ' ' || s[len(token)] == '\t')
}

func (p *composeYAML) boundary() bool {
	if p.row == len(p.lines) {
		return true
	}
	s := p.lines[p.row].text
	return yamlIndicator(s, "---") || yamlIndicator(s, "...") || strings.HasPrefix(s, "%")
}

func (p *composeYAML) endLine() error {
	p.spaces()
	if rest := p.rest(); rest != "" && rest[0] != '#' {
		return fmt.Errorf("unexpected content after YAML node")
	}
	p.next()
	return nil
}

func (p *composeYAML) document() (*composeYAMLNode, error) {
	p.skipBlank()
	if p.row == len(p.lines) {
		if !p.started {
			return nil, fmt.Errorf("empty Compose document")
		}
		return nil, nil
	}
	p.handles = nil
	directives, version := false, false
	for p.col == 0 && strings.HasPrefix(p.rest(), "%") {
		fields := strings.FieldsFunc(p.rest(), func(c rune) bool { return c == ' ' || c == '\t' })
		for i, field := range fields {
			if strings.HasPrefix(field, "#") {
				fields = fields[:i]
				break
			}
		}
		switch fields[0] {
		case "%TAG":
			if len(fields) != 3 || !isValidYAMLTagHandle(fields[1]) || !validComposeTagURI(fields[2], true) {
				return nil, fmt.Errorf("invalid %%TAG directive")
			}
			if p.handles == nil {
				p.handles = make(map[string]string)
			}
			if _, duplicate := p.handles[fields[1]]; duplicate {
				return nil, fmt.Errorf("duplicate %%TAG handle")
			}
			p.handles[fields[1]] = fields[2]
		case "%YAML":
			if version || len(fields) != 2 || fields[1] != "1.1" && fields[1] != "1.2" {
				return nil, fmt.Errorf("invalid or unsupported %%YAML directive")
			}
			version = true
		default:
			return nil, fmt.Errorf("unsupported Compose YAML directive")
		}
		directives = true
		p.next()
		p.skipBlank()
		if p.row == len(p.lines) {
			return nil, fmt.Errorf("unterminated Compose YAML directives")
		}
	}
	explicit := p.col == 0 && yamlIndicator(p.rest(), "---")
	if (directives || p.started) && !explicit {
		return nil, fmt.Errorf("expected YAML document-start marker")
	}
	if explicit {
		p.col = 3
		p.spaces()
		if p.rest() == "" || p.rest()[0] == '#' {
			p.next()
			p.skipBlank()
			if p.row == len(p.lines) && p.lastLiteral && !directives {
				// Historical root-scalar streams can end with a bare start marker.
				return nil, nil
			}
			if p.boundary() {
				return nil, fmt.Errorf("empty Compose document")
			}
		}
	} else if p.boundary() {
		return nil, fmt.Errorf("empty Compose document")
	}
	p.started = true
	// A document-start marker can carry properties or a scalar. A block
	// collection must begin on its own line.
	sameLine := yamlIndicator(p.lines[p.row].text, "---")
	if sameLine {
		col := p.col
		_, err := p.properties()
		if err != nil {
			return nil, err
		}
		rest := p.rest()
		p.col = col
		if yamlIndicator(rest, "-") || composeBlockColon(rest) >= 0 {
			return nil, fmt.Errorf("block collection on YAML document-start line")
		}
	}
	n, err := p.block(-1, 0, yamlProperties{}, true)
	if err != nil {
		return nil, err
	}
	p.lastLiteral = n.kind == yamlLiteral
	p.skipBlank()
	if !p.boundary() || p.row < len(p.lines) && strings.HasPrefix(p.lines[p.row].text, "%") {
		return nil, fmt.Errorf("unexpected content after Compose document")
	}
	for p.row < len(p.lines) && yamlIndicator(p.lines[p.row].text, "...") {
		p.col = 3
		if err := p.endLine(); err != nil {
			return nil, err
		}
		p.skipBlank()
	}
	return &n, nil
}

type yamlProperties struct {
	tag    string
	anchor bool
}

func (a yamlProperties) with(b yamlProperties) (yamlProperties, error) {
	if a.tag != "" && b.tag != "" || a.anchor && b.anchor {
		return a, fmt.Errorf("duplicate YAML tag or anchor")
	}
	if b.tag != "" {
		a.tag = b.tag
	}
	a.anchor = a.anchor || b.anchor
	return a, nil
}

func (p *composeYAML) properties() (yamlProperties, error) {
	var props yamlProperties
	for {
		s := p.rest()
		if len(s) == 0 || s[0] != '!' && s[0] != '&' {
			return props, nil
		}
		var tok string
		if strings.HasPrefix(s, "!<") {
			end := strings.IndexByte(s, '>')
			if end < 0 {
				return props, fmt.Errorf("unterminated YAML tag")
			}
			tok = s[:end+1]
		} else {
			i := strings.IndexAny(s, " \t[]{},")
			if i < 0 {
				i = len(s)
			}
			tok = s[:i]
		}
		var v yamlProperties
		if s[0] == '&' {
			if !validComposeAnchor(tok[1:]) {
				return props, fmt.Errorf("invalid YAML anchor")
			}
			v.anchor = true
		} else {
			if !isValidYAMLTagToken(tok, p.handles) {
				return props, fmt.Errorf("invalid or undeclared YAML tag")
			}
			if p.changesComposeMerge(tok) {
				return props, fmt.Errorf("unsupported Compose merge tag %q", tok)
			}
			v.tag = tok
		}
		var err error
		props, err = props.with(v)
		if err != nil {
			return props, err
		}
		p.col += len(tok)
		if rest := p.rest(); rest != "" && rest[0] != ' ' && rest[0] != '\t' &&
			!strings.ContainsRune(",]}", rune(rest[0])) {
			return props, fmt.Errorf("expected separation after YAML property")
		}
		p.spaces()
	}
}

func validComposeAnchor(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isYAMLWordChar(s[i]) && s[i] != '_' {
			return false
		}
	}
	return true
}

// resolvedTagURI resolves a YAML tag token using declared %TAG handles or standard defaults.
func (p *composeYAML) resolvedTagURI(tag string) string {
	if tag == "" || tag == "!" {
		return tag
	}
	var raw string
	if strings.HasPrefix(tag, "!<") {
		raw = tag[2 : len(tag)-1]
	} else {
		cut := strings.LastIndexByte(tag, '!') + 1
		handle := tag[:cut]
		prefix, declared := p.handles[handle]
		if !declared {
			switch handle {
			case "!":
				prefix = "!"
			case "!!":
				prefix = "tag:yaml.org,2002:"
			}
		}
		// Bound expansion even if a very long directive is used repeatedly.
		if len(prefix)+len(tag)-cut > 3*len("tag:yaml.org,2002:merge") {
			return ""
		}
		raw = prefix + tag[cut:]
	}
	name, _ := url.PathUnescape(raw)
	return name
}

// emptyTaggedNode returns the typed empty YAML node implied by an explicit tag
// (for example `!!str` or `!` produces an empty string scalar `""`, matching js-yaml).
func (p *composeYAML) emptyTaggedNode(props yamlProperties) composeYAMLNode {
	switch p.resolvedTagURI(props.tag) {
	case "tag:yaml.org,2002:str", "!":
		return composeYAMLNode{kind: yamlScalar}
	case "tag:yaml.org,2002:map":
		return composeYAMLNode{kind: yamlMap, fields: make(map[string]composeYAMLNode)}
	case "tag:yaml.org,2002:seq":
		return composeYAMLNode{kind: yamlSeq}
	default:
		return composeYAMLNode{}
	}
}

// Merge-changing tags cannot be applied to mounts inherited from earlier
// files through the per-file extraction API. Reject them before returning any mounts.
func (p *composeYAML) changesComposeMerge(tag string) bool {
	name := p.resolvedTagURI(tag)
	return name == "tag:yaml.org,2002:merge" || name == "!reset" || name == "!override"
}

// A line can begin with a flow map containing colons. Only scalar keys
// followed by a block mapping separator introduce a block mapping.
func composeBlockColon(s string) int {
	if len(s) == 0 || strings.ContainsRune("[{|>*", rune(s[0])) {
		return -1
	}
	if s[0] == '\'' || s[0] == '"' {
		q := s[0]
		for i := 1; i < len(s); i++ {
			if q == '"' && s[i] == '\\' {
				i++
				continue
			}
			if s[i] != q {
				continue
			}
			if q == '\'' && i+1 < len(s) && s[i+1] == q {
				i++
				continue
			}
			i++
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if i < len(s) && yamlIndicator(s[i:], ":") {
				return i
			}
			return -1
		}
		return -1
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			break
		}
		if s[i] == ':' && yamlIndicator(s[i:], ":") {
			return i
		}
	}
	return -1
}

// Bound recursion on untrusted input, including non-mount extension values.
const composeMaxDepth = 512

func (p *composeYAML) block(parent, depth int, pending yamlProperties, collection bool) (composeYAMLNode, error) {
	var n composeYAMLNode
	if depth > p.depthLimit() {
		return n, fmt.Errorf("Compose YAML nesting limit exceeded")
	}
	if err := p.bumpNode(); err != nil {
		return n, err
	}
	indent := p.col
	local, err := p.properties()
	if err != nil {
		return n, err
	}
	s := p.rest()
	if collection && yamlIndicator(s, "-") && local == (yamlProperties{}) {
		return p.blockSeq(indent, depth)
	}
	if yamlIndicator(s, "?") || yamlIndicator(s, ":") {
		return n, fmt.Errorf("explicit or empty YAML key")
	}
	if colon := composeBlockColon(s); colon >= 0 {
		if !collection {
			return n, fmt.Errorf("unexpected block mapping in YAML value")
		}
		return p.blockMap(indent, depth, colon, local)
	}
	props, err := pending.with(local)
	if err != nil {
		return n, err
	}
	if s == "" || s[0] == '#' {
		p.next()
		p.skipBlank()
		if p.boundary() || p.col <= parent && !(p.col == parent && yamlIndicator(p.rest(), "-")) {
			return p.emptyTaggedNode(props), nil
		}
		value, err := p.block(parent, depth+1, props, true)
		value.detached = true
		return value, err
	}
	switch s[0] {
	case '|', '>':
		return p.literal(parent)
	case '[', '{', '\'', '"', '*':
		if s[0] == '*' && props != (yamlProperties{}) {
			return n, fmt.Errorf("YAML alias cannot have properties")
		}
		n, err = p.inline(depth, false)
		if err == nil {
			err = p.endLine()
		}
		return n, err
	default:
		return p.blockPlain(parent)
	}
}

func (p *composeYAML) child(parent, depth int, seqItem bool) (composeYAMLNode, error) {
	separation := p.rest()
	p.spaces()
	s := p.rest()
	if seqItem && strings.Contains(separation[:len(separation)-len(s)], "\t") && composeBlockColon(s) >= 0 {
		return composeYAMLNode{}, fmt.Errorf("tab in block mapping indentation")
	}
	if s != "" && s[0] != '#' {
		return p.block(parent, depth+1, yamlProperties{}, seqItem)
	}
	p.next()
	p.skipBlank()
	if p.boundary() || p.col < parent || p.col == parent && (seqItem || !yamlIndicator(p.rest(), "-")) {
		return composeYAMLNode{}, nil
	}
	n, err := p.block(parent, depth+1, yamlProperties{}, true)
	n.detached = true
	return n, err
}

func (p *composeYAML) blockMap(indent, depth, colon int, keyProps yamlProperties) (composeYAMLNode, error) {
	n := composeYAMLNode{kind: yamlMap, fields: make(map[string]composeYAMLNode)}
	for {
		if err := p.bumpNode(); err != nil {
			return n, err
		}
		s := p.rest()
		if colon <= 0 {
			return n, fmt.Errorf("expected YAML mapping key")
		}
		rawKey := strings.TrimRight(s[:colon], " \t")
		key, err := unquoteYAMLScalar(rawKey)
		if err != nil {
			return n, err
		}
		if s[0] != '\'' && s[0] != '"' && !yamlPlainStart(s) {
			return n, fmt.Errorf("unsupported YAML key")
		}
		if key == "<<" && (keyProps.tag != "" || rawKey != "<<") {
			return n, fmt.Errorf("unsupported YAML merge tag")
		}
		if _, duplicate := n.fields[key]; duplicate {
			return n, fmt.Errorf("duplicate YAML key %q", key)
		}
		p.col += colon + 1
		v, err := p.child(indent, depth, false)
		if err != nil {
			return n, err
		}
		n.fields[key] = v
		n.keys = append(n.keys, key)
		p.skipBlank()
		if p.boundary() || p.col != indent {
			return n, nil
		}
		if yamlIndicator(p.rest(), "-") {
			return n, fmt.Errorf("unexpected YAML sequence entry in mapping")
		}
		keyProps, err = p.properties()
		if err != nil {
			return n, err
		}
		colon = composeBlockColon(p.rest())
	}
}

func (p *composeYAML) blockSeq(indent, depth int) (composeYAMLNode, error) {
	n := composeYAMLNode{kind: yamlSeq}
	for {
		if err := p.bumpNode(); err != nil {
			return n, err
		}
		p.col++
		v, err := p.child(indent, depth, true)
		if err != nil {
			return n, err
		}
		n.items = append(n.items, v)
		p.skipBlank()
		if p.boundary() || p.col != indent || !yamlIndicator(p.rest(), "-") {
			return n, nil
		}
	}
}

func (p *composeYAML) literal(parent int) (composeYAMLNode, error) {
	if p.rejectBlockScalar {
		return composeYAMLNode{}, fmt.Errorf("YAML block scalars are unsupported (fail-closed)")
	}
	n := composeYAMLNode{kind: yamlLiteral}
	s := p.rest()
	i := 1
	chomp, width := false, 0
	for i < len(s) && s[i] != ' ' && s[i] != '\t' {
		c := s[i]
		switch {
		case c >= '1' && c <= '9' && width == 0:
			width = int(c - '0')
		case (c == '+' || c == '-') && !chomp:
			chomp = true
		default:
			return n, fmt.Errorf("invalid YAML block scalar header")
		}
		i++
	}
	p.col += i
	if err := p.endLine(); err != nil {
		return n, err
	}
	minimum := parent + 1
	if width != 0 {
		minimum = parent + width
	}
	for p.row < len(p.lines) {
		l := p.lines[p.row]
		if len(strings.Trim(l.text, " \t")) != 0 {
			if p.boundary() || l.indent < minimum {
				break
			}
			// A root literal can have unindented content. An apparent document
			// marker indented with non-YAML whitespace is ambiguous here.
			if parent < 0 && l.indent == 0 {
				t := strings.TrimSpace(l.text)
				if yamlIndicator(t, "---") || yamlIndicator(t, "...") {
					return n, fmt.Errorf("ambiguous YAML document marker in root scalar")
				}
			}
			if width == 0 {
				minimum = l.indent
				width = 1
			}
		}
		p.next()
	}
	return n, nil
}

func yamlPlainStart(s string) bool {
	return len(s) > 0 && !strings.ContainsRune(",[]{}#&*!|>'\"%@`", rune(s[0])) &&
		!yamlIndicator(s, "-") && !yamlIndicator(s, "?") && !yamlIndicator(s, ":") && s[0] != '\t'
}

// Plain continuations are text, even when their first character would open a
// flow or quote at a node boundary. Blank lines fold according to YAML rules.
func (p *composeYAML) blockPlain(parent int) (composeYAMLNode, error) {
	n := composeYAMLNode{kind: yamlScalar}
	if !yamlPlainStart(p.rest()) {
		return n, fmt.Errorf("invalid YAML plain scalar")
	}
	var b strings.Builder
	for {
		s := p.rest()
		end := len(s)
		for i := 0; i < len(s); i++ {
			if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				end = i
				break
			}
			if s[i] == ':' && yamlIndicator(s[i:], ":") {
				return n, fmt.Errorf("unexpected mapping separator in plain scalar")
			}
		}
		b.WriteString(strings.TrimRight(s[:end], " \t"))
		p.next()
		if end < len(s) {
			break
		}
		before := p.row - 1
		for p.row < len(p.lines) && p.lines[p.row].blank && strings.TrimLeft(p.lines[p.row].text, " \t") == "" {
			p.next()
		}
		if p.boundary() || p.lines[p.row].blank || p.lines[p.row].indent <= parent {
			break
		}
		p.col = p.lines[p.row].indent
		p.writeBreaks(&b, before, false)
		n.multiline = true
	}
	n.value = b.String()
	return n, nil
}

func (p *composeYAML) flowSpace() error {
	for {
		p.spaces()
		s := p.rest()
		if s != "" && s[0] != '#' {
			return nil
		}
		p.next()
		if p.boundary() {
			return fmt.Errorf("unterminated YAML flow collection")
		}
	}
}

func flowSeparator(s string) bool {
	return len(s) == 1 || s[1] == ' ' || s[1] == '\t' || strings.ContainsRune(",]}", rune(s[1]))
}

func (p *composeYAML) inline(depth int, flow bool) (composeYAMLNode, error) {
	var n composeYAMLNode
	if depth > p.depthLimit() {
		return n, fmt.Errorf("Compose YAML nesting limit exceeded")
	}
	if err := p.bumpNode(); err != nil {
		return n, err
	}
	row := p.row
	s := p.rest()
	switch s[0] {
	default:
		if !flow || !yamlPlainStart(s) || s[0] == '?' {
			return n, fmt.Errorf("invalid YAML flow scalar")
		}
		return p.flowPlain()
	case '\'', '"':
		value, err := p.quoted()
		return composeYAMLNode{kind: yamlScalar, value: value, quoted: true, multiline: p.row != row}, err
	case '*':
		end := strings.IndexAny(s, " \t[]{},")
		if end < 0 {
			end = len(s)
		}
		if !validComposeAnchor(s[1:end]) {
			return n, fmt.Errorf("invalid YAML alias")
		}
		p.col += end
		return composeYAMLNode{kind: yamlAlias}, nil
	case '[', '{':
		return p.flowCollection(depth)
	}
}

// Consume folded line breaks once. A document boundary at column zero cannot
// be part of a quoted scalar or an open flow collection.
func (p *composeYAML) fold(b *strings.Builder, escaped bool) error {
	start := p.row
	for {
		p.next()
		if p.boundary() {
			return fmt.Errorf("unterminated YAML flow or quoted scalar")
		}
		p.spaces()
		if p.rest() != "" {
			break
		}
	}
	p.writeBreaks(b, start, escaped)
	return nil
}

func (p *composeYAML) writeBreaks(b *strings.Builder, start int, escaped bool) {
	first := p.lines[start].breakRune
	if !escaped {
		if first != '\n' {
			b.WriteRune(first)
		} else if p.row == start+1 {
			b.WriteByte(' ')
		}
	}
	for i := start + 1; i < p.row; i++ {
		b.WriteRune(p.lines[i].breakRune)
	}
}

func (p *composeYAML) quoted() (string, error) {
	quote := p.rest()[0]
	p.col++
	var b strings.Builder
	for {
		s := p.rest()
		if len(s) == 0 {
			if err := p.fold(&b, false); err != nil {
				return "", err
			}
			continue
		}
		c := s[0]
		p.col++
		switch {
		case c == quote:
			if quote == '\'' && len(s) > 1 && s[1] == '\'' {
				b.WriteByte('\'')
				p.col++
				continue
			}
			if quote == '"' {
				return decodeYAMLDoubleQuoted(b.String())
			}
			return b.String(), nil
		case quote == '"' && c == '\\':
			if len(s) == 1 {
				if err := p.fold(&b, true); err != nil {
					return "", err
				}
				continue
			}
			b.WriteString(s[:2])
			p.col++
		case c == ' ' || c == '\t':
			p.spaces()
			if p.rest() != "" {
				b.WriteString(s[:len(s)-len(p.rest())])
			}
		default:
			b.WriteByte(c)
		}
	}
}

func (p *composeYAML) flowPlain() (composeYAMLNode, error) {
	n := composeYAMLNode{kind: yamlScalar}
	var b strings.Builder
	for {
		s := p.rest()
		i := 0
		for i < len(s) {
			c := s[i]
			if strings.ContainsRune(",[]{}?", rune(c)) || c == ':' && flowSeparator(s[i:]) ||
				c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				break
			}
			i++
		}
		part := strings.TrimRight(s[:i], " \t")
		b.WriteString(part)
		p.col += len(part)
		if i < len(s) {
			break
		}
		p.col += i - len(part)
		// A folded break only belongs to the scalar if another word follows.
		before := p.row
		for {
			p.next()
			if p.boundary() {
				return n, fmt.Errorf("unterminated YAML flow collection")
			}
			p.spaces()
			if p.rest() != "" {
				break
			}
		}
		next := p.rest()
		if next[0] == '#' || strings.ContainsRune(",[]{}?", rune(next[0])) || next[0] == ':' && flowSeparator(next) {
			break
		}
		p.writeBreaks(&b, before, false)
		n.multiline = true
	}
	n.value = b.String()
	if n.value == "" {
		return n, fmt.Errorf("expected YAML flow scalar")
	}
	return n, nil
}

func (p *composeYAML) flowNode(depth int) (composeYAMLNode, error) {
	var props yamlProperties
	var n composeYAMLNode
	for {
		local, err := p.properties()
		if err != nil {
			return n, err
		}
		props, err = props.with(local)
		if err != nil {
			return n, err
		}
		s := p.rest()
		if len(s) != 0 && s[0] != '#' {
			break
		}
		if err = p.flowSpace(); err != nil {
			return n, err
		}
	}
	if props != (yamlProperties{}) && strings.ContainsRune(",]}", rune(p.rest()[0])) {
		return p.emptyTaggedNode(props), nil // A property can describe an empty flow node.
	}
	n, err := p.inline(depth, true)
	if props != (yamlProperties{}) && n.kind == yamlAlias {
		return n, fmt.Errorf("YAML alias cannot have properties")
	}
	return n, err
}

func (p *composeYAML) flowCollection(depth int) (composeYAMLNode, error) {
	n := composeYAMLNode{kind: yamlSeq, flow: true}
	close := byte(']')
	if p.rest()[0] == '{' {
		n.kind = yamlMap
		n.fields = make(map[string]composeYAMLNode)
		close = '}'
	}
	start := p.row
	p.col++
	for {
		if err := p.flowSpace(); err != nil {
			return n, err
		}
		if p.rest()[0] == close {
			p.col++
			n.multiline = p.lines[p.row].physical != p.lines[start].physical
			return n, nil
		}
		if err := p.bumpNode(); err != nil {
			return n, err
		}
		entryRow := p.row
		entry, err := p.flowNode(depth + 1)
		if err != nil {
			return n, err
		}
		if err = p.flowSpace(); err != nil {
			return n, err
		}
		if n.kind == yamlMap || p.rest()[0] == ':' {
			if entry.kind != yamlScalar {
				return n, fmt.Errorf("unsupported YAML mapping key")
			}
			key := entry.value
			value := composeYAMLNode{}
			if p.rest()[0] == ':' {
				if entryRow != p.row {
					return n, fmt.Errorf("multiline implicit YAML mapping key")
				}
				p.col++
				if err = p.flowSpace(); err != nil {
					return n, err
				}
				if p.rest()[0] != ',' && p.rest()[0] != close {
					value, err = p.flowNode(depth + 1)
					if err != nil {
						return n, err
					}
					if err = p.flowSpace(); err != nil {
						return n, err
					}
				}
			}
			if n.kind == yamlMap {
				if _, duplicate := n.fields[key]; duplicate {
					return n, fmt.Errorf("duplicate YAML key %q", key)
				}
				n.fields[key] = value
				n.keys = append(n.keys, key)
			} else {
				n.items = append(n.items, composeYAMLNode{kind: yamlMap, flow: true, fields: map[string]composeYAMLNode{key: value}, keys: []string{key}})
			}
		} else {
			n.items = append(n.items, entry)
		}
		switch p.rest()[0] {
		case close: // Consumed at the top of the loop.
		case ',':
			p.col++
		default:
			return n, fmt.Errorf("expected comma or %q in YAML flow collection", close)
		}
	}
}

// unquoteYAMLScalar decodes single-quoted and double-quoted YAML 1.2 scalars (including
// Section 5.7 escape sequences such as \u0020, \x20, \U00000020, \\, and \") and returns
// an error on malformed quotes or unknown escape sequences so callers fail closed.
func unquoteYAMLScalar(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", fmt.Errorf("unterminated single-quoted YAML scalar")
		}
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 >= len(inner) || inner[i+1] != '\'' {
					return "", fmt.Errorf("unescaped single quote inside single-quoted YAML scalar")
				}
				b.WriteByte('\'')
				i++
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	if s[0] == '"' {
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", fmt.Errorf("unterminated double-quoted YAML scalar")
		}
		return decodeYAMLDoubleQuoted(s[1 : len(s)-1])
	}
	return s, nil
}

func decodeYAMLDoubleQuoted(inner string) (string, error) {
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '"' {
			return "", fmt.Errorf("unescaped double quote inside double-quoted YAML scalar")
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(inner) {
			return "", fmt.Errorf("dangling backslash in double-quoted YAML scalar")
		}
		i++
		switch inner[i] {
		case '0':
			b.WriteByte(0)
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 't', '\t':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'v':
			b.WriteByte('\v')
		case 'f':
			b.WriteByte('\f')
		case 'r':
			b.WriteByte('\r')
		case 'e':
			b.WriteByte(0x1b)
		case ' ':
			b.WriteByte(' ')
		case '\n':
			for i+1 < len(inner) && (inner[i+1] == ' ' || inner[i+1] == '\t') {
				i++
			}
		case '"':
			b.WriteByte('"')
		case '/':
			b.WriteByte('/')
		case '\\':
			b.WriteByte('\\')
		case 'N':
			b.WriteRune('\u0085')
		case '_':
			b.WriteRune('\u00a0')
		case 'L':
			b.WriteRune('\u2028')
		case 'P':
			b.WriteRune('\u2029')
		case 'x':
			if i+2 >= len(inner) {
				return "", fmt.Errorf("truncated \\x escape in YAML scalar")
			}
			v, err := strconv.ParseUint(inner[i+1:i+3], 16, 32)
			if err != nil {
				return "", fmt.Errorf("invalid \\x escape in YAML scalar")
			}
			b.WriteRune(rune(v))
			i += 2
		case 'u':
			if i+4 >= len(inner) {
				return "", fmt.Errorf("truncated \\u escape in YAML scalar")
			}
			v, err := strconv.ParseUint(inner[i+1:i+5], 16, 32)
			if err != nil {
				return "", fmt.Errorf("invalid \\u escape in YAML scalar")
			}
			if utf16.IsSurrogate(rune(v)) {
				return "", fmt.Errorf("invalid Unicode surrogate in YAML scalar")
			}
			b.WriteRune(rune(v))
			i += 4
		case 'U':
			if i+8 >= len(inner) {
				return "", fmt.Errorf("truncated \\U escape in YAML scalar")
			}
			v, err := strconv.ParseUint(inner[i+1:i+9], 16, 32)
			if err != nil || v > utf8.MaxRune || utf16.IsSurrogate(rune(v)) {
				return "", fmt.Errorf("invalid \\U escape in YAML scalar")
			}
			b.WriteRune(rune(v))
			i += 8
		default:
			return "", fmt.Errorf("unsupported escape \\%c in double-quoted YAML scalar", inner[i])
		}
	}
	return b.String(), nil
}

func isYAMLWordChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-'
}

func validComposeTagURI(s string, verbatim bool) bool {
	decoded, err := url.PathUnescape(s)
	if s == "" || err != nil || !utf8.ValidString(decoded) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if isYAMLWordChar(c) || strings.IndexByte("#;/?:@&=+$_.~*'()%", c) >= 0 {
			continue
		}
		if !verbatim || strings.IndexByte(",![]", c) < 0 {
			return false
		}
	}
	return true
}

func isValidYAMLTagHandle(h string) bool {
	if h == "!" || h == "!!" {
		return true
	}
	if len(h) < 3 || h[0] != '!' || h[len(h)-1] != '!' {
		return false
	}
	for i := 1; i < len(h)-1; i++ {
		if !isYAMLWordChar(h[i]) {
			return false
		}
	}
	return true
}

func isValidYAMLTagToken(tok string, declaredHandles map[string]string) bool {
	if len(tok) == 0 || tok[0] != '!' {
		return false
	}
	if tok == "!" {
		return true
	}
	if strings.HasPrefix(tok, "!<") {
		return len(tok) >= 4 && tok[len(tok)-1] == '>' && validComposeTagURI(tok[2:len(tok)-1], true)
	}
	if strings.HasPrefix(tok, "!!") {
		return validComposeTagURI(tok[2:], false)
	}
	if idx := strings.IndexByte(tok[1:], '!'); idx >= 0 {
		handleEnd := idx + 2
		handle := tok[:handleEnd]
		if !isValidYAMLTagHandle(handle) {
			return false
		}
		if declaredHandles == nil {
			return false
		}
		if _, ok := declaredHandles[handle]; !ok {
			return false
		}
		return validComposeTagURI(tok[handleEnd:], false)
	}
	return validComposeTagURI(tok[1:], false)
}
