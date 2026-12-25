package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	maxPythonTokens        = 131072
	maxPythonFStringDepth  = 16
	maxPythonModPathBytes  = 512
	maxPythonAliases       = 4096
	maxPythonAliasBytes    = 256 * 1024
	maxPyProjectLines      = 65536
	maxPyProjectEntries    = 256
	maxPyProjectKeyDepth   = 64
	pythonCredChunkBytes   = 4096
	pythonCredOverlapBytes = 64
)

func isPythonBuildScriptPath(base string) bool {
	return base == "setup.py" || base == "hatch_build.py" || base == "pdm_build.py"
}

func isPyProjectTOMLPath(base string) bool {
	return base == "pyproject.toml"
}

// --- Python build script lexer and static analyzer (setup.py, hatch_build.py, pdm_build.py) ---

type pyTokKind uint8

const (
	pyTokIdent pyTokKind = iota
	pyTokPunct
	pyTokNewline
)

type pyToken struct {
	kind pyTokKind
	val  string
	line int
}

type pyCredHit struct {
	reason string
	line   int
}

func isPythonASCIIIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isPythonASCIIIdentPart(c byte) bool {
	return isPythonASCIIIdentStart(c) || (c >= '0' && c <= '9')
}

func isPythonStringPrefix(s string) (isRaw bool, isFString bool, ok bool) {
	if len(s) == 0 || len(s) > 2 {
		return false, false, false
	}
	lower := strings.ToLower(s)
	switch lower {
	case "r":
		return true, false, true
	case "u", "b":
		return false, false, true
	case "f", "t":
		return false, true, true
	case "rf", "fr", "rt", "tr":
		return true, true, true
	case "rb", "br":
		return true, false, true
	default:
		return false, false, false
	}
}

// checkPythonEncodingCookie enforces PEP 263 source encoding declarations on lines 1 and 2.
// Only UTF-8 / ASCII encodings are accepted; non-UTF-8 codecs such as raw_unicode_escape,
// unicode_escape, utf-7, or latin-1 fail closed so codec tricks cannot smuggle hidden calls.
func checkPythonEncodingCookie(src string) error {
	pos := 0
	for ln := 1; ln <= 2 && pos < len(src); ln++ {
		nl := strings.IndexByte(src[pos:], '\n')
		var line string
		if nl < 0 {
			line = src[pos:]
			pos = len(src)
		} else {
			line = src[pos : pos+nl]
			pos += nl + 1
		}
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, " \t\f")
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "#") {
			// Per PEP 263 / CPython tokenize.detect_encoding, line 2 is only inspected
			// when line 1 is blank or a comment line.
			return nil
		}
		rest := trimmed[1:]
		for {
			idx := strings.Index(rest, "coding")
			if idx < 0 {
				break
			}
			after := rest[idx+len("coding"):]
			if len(after) == 0 || (after[0] != ':' && after[0] != '=') {
				rest = after
				continue
			}
			after = strings.TrimLeft(after[1:], " \t")
			end := 0
			for end < len(after) {
				c := after[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
					end++
					continue
				}
				break
			}
			if end == 0 {
				rest = after
				continue
			}
			enc := strings.ReplaceAll(strings.ToLower(after[:end]), "_", "-")
			switch enc {
			case "utf-8", "utf8", "utf-8-sig", "ascii", "us-ascii":
				return nil
			default:
				return fmt.Errorf("line %d: unsupported PEP 263 source encoding declaration in Python build script", ln)
			}
		}
	}
	return nil
}

// pyStringCredScanner scans decoded Python string bytes in O(1) memory using a bounded
// rolling window so neither long strings nor large string counts can evade credential detection.
type pyStringCredScanner struct {
	line      int
	buf       []byte
	segBuf    []byte
	segTooBig bool
	seen      map[string]bool
	hits      []pyCredHit
}

func (s *pyStringCredScanner) reset(ln int) {
	s.line = ln
	s.buf = s.buf[:0]
	s.segBuf = s.segBuf[:0]
	s.segTooBig = false
	clear(s.seen)
	s.hits = s.hits[:0]
}

func (s *pyStringCredScanner) record(reason string) {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if !s.seen[reason] {
		s.seen[reason] = true
		s.hits = append(s.hits, pyCredHit{reason: reason, line: s.line})
	}
}

func (s *pyStringCredScanner) scanWindow(final bool) {
	if len(s.buf) > 0 {
		lower := strings.ToLower(string(s.buf))
		for _, cn := range pythonCredentialNeedles {
			if strings.Contains(lower, cn.needle) {
				s.record(cn.reason)
			}
		}
		if final {
			s.buf = s.buf[:0]
		} else if len(s.buf) > pythonCredOverlapBytes {
			copy(s.buf, s.buf[len(s.buf)-pythonCredOverlapBytes:])
			s.buf = s.buf[:pythonCredOverlapBytes]
		}
	}
}

func (s *pyStringCredScanner) endSegment() {
	if !s.segTooBig && len(s.segBuf) > 0 {
		key := strings.TrimSpace(strings.ToLower(string(s.segBuf)))
		if reason, ok := pythonExactCredentialLiterals[key]; ok {
			s.record(reason)
		}
	}
	s.segBuf = s.segBuf[:0]
	s.segTooBig = false
}

func (s *pyStringCredScanner) writeByte(b byte) {
	if b == 0 {
		s.endSegment()
		s.scanWindow(true)
		return
	}
	s.buf = append(s.buf, b)
	if len(s.buf) >= pythonCredChunkBytes {
		s.scanWindow(false)
	}
	if !s.segTooBig {
		if len(s.segBuf) < pythonCredOverlapBytes {
			s.segBuf = append(s.segBuf, b)
		} else {
			s.segTooBig = true
		}
	}
}

func (s *pyStringCredScanner) writeRune(r rune) {
	var tmp [utf8.UTFMax]byte
	n := utf8.EncodeRune(tmp[:], r)
	for i := 0; i < n; i++ {
		s.writeByte(tmp[i])
	}
}

func (s *pyStringCredScanner) finish() []pyCredHit {
	s.endSegment()
	s.scanWindow(true)
	return s.hits
}

func isPythonStmtEndAhead(src string, pos int) bool {
	for pos < len(src) && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r') {
		pos++
	}
	return pos >= len(src) || src[pos] == '\n' || src[pos] == '#' || src[pos] == ';'
}

// tokenizePython walks Python source in O(n) time and O(1) string-buffer memory, stripping
// `#` comments and non-f-string literal bodies while emitting code tokens inside f-string
// `{...}` expressions (including raw f-strings and nested format specs), enforcing PEP 263
// and PEP 3131 fail-closed guards, and streaming credential checks across all strings.
func tokenizePython(data []byte) ([]pyToken, []pyCredHit, error) {
	for i := 0; i < len(data); i++ {
		if data[i] == 0 {
			return nil, nil, errors.New("NUL byte in Python build script")
		}
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, nil, errors.New("unsupported bare-CR line ending in Python build script")
		}
	}
	if !utf8.Valid(data) {
		return nil, nil, errors.New("invalid UTF-8 in Python build script")
	}
	src := strings.TrimPrefix(string(data), "\uFEFF")
	if err := checkPythonEncodingCookie(src); err != nil {
		return nil, nil, err
	}

	var tokens []pyToken
	var credHits []pyCredHit
	credHitSeen := map[string]bool{}
	line := 1
	pos := 0
	n := len(src)

	addTok := func(kind pyTokKind, val string, ln int) error {
		if len(tokens) >= maxPythonTokens {
			return errors.New("Python build script exceeded token analysis budget")
		}
		tokens = append(tokens, pyToken{kind: kind, val: val, line: ln})
		return nil
	}
	addCredHits := func(hits []pyCredHit) {
		for _, h := range hits {
			if !credHitSeen[h.reason] {
				credHitSeen[h.reason] = true
				credHits = append(credHits, h)
			}
		}
	}

	var scanCode func(stopOnBrace bool, fstrTriple bool, depth int) error
	var scanString func(isRaw, isFString, docstringCandidate bool, depth int) error

	scanString = func(isRaw, isFString, docstringCandidate bool, depth int) error {
		if depth > maxPythonFStringDepth {
			return errors.New("f-string nesting depth exceeded safety limit")
		}
		startLine := line
		q := src[pos]
		triple := pos+2 < n && src[pos+1] == q && src[pos+2] == q
		if triple {
			pos += 3
		} else {
			pos++
		}
		var cs pyStringCredScanner
		cs.reset(startLine)
		for pos < n {
			c := src[pos]
			if c == '\n' {
				if !triple {
					return fmt.Errorf("line %d: unterminated string literal", startLine)
				}
				line++
				cs.writeByte('\n')
				pos++
				continue
			}
			if c == '\\' {
				if pos+1 >= n {
					return fmt.Errorf("line %d: unterminated escape in string literal", startLine)
				}
				next := src[pos+1]
				if isRaw {
					// In Python raw strings (including rf"..."), `\` only prevents an immediately
					// following matching quote or backslash from terminating the string. It NEVER
					// escapes `{` or `}` in raw f-strings (e.g. rf"\{os.system('id')}").
					if next == q || next == '\\' {
						cs.writeByte(c)
						cs.writeByte(next)
						pos += 2
						continue
					}
					cs.writeByte(c)
					pos++
					continue
				}
				if next == '\r' && pos+2 < n && src[pos+2] == '\n' {
					line++
					pos += 3
					continue
				}
				if next == '\n' {
					line++
					pos += 2
					continue
				}
				if isFString && (next == '{' || next == '}') {
					// In ordinary f-strings and t-strings, `\{` and `\}` are unknown escapes:
					// Python keeps literal `\` and STILL evaluates `{...}` as an interpolation.
					cs.writeByte('\\')
					pos++
					continue
				}
				// Decode Python string escapes (octal, \x, \u, \U) so obfuscated credential paths are caught.
				pos += 2
				switch next {
				case 'n':
					cs.writeByte('\n')
				case 'r':
					cs.writeByte('\r')
				case 't':
					cs.writeByte('\t')
				case '\\', '\'', '"':
					cs.writeByte(next)
				case '0', '1', '2', '3', '4', '5', '6', '7':
					octVal := int(next - '0')
					for k := 0; k < 2 && pos < n && src[pos] >= '0' && src[pos] <= '7'; k++ {
						octVal = octVal*8 + int(src[pos]-'0')
						pos++
					}
					cs.writeByte(byte(octVal & 0xff))
				case 'x':
					if pos+2 <= n {
						if v, err := strconv.ParseUint(src[pos:pos+2], 16, 8); err == nil {
							cs.writeByte(byte(v))
							pos += 2
							continue
						}
					}
				case 'u':
					if pos+4 <= n {
						if v, err := strconv.ParseUint(src[pos:pos+4], 16, 32); err == nil && !utf16.IsSurrogate(rune(v)) {
							cs.writeRune(rune(v))
							pos += 4
							continue
						}
					}
				case 'U':
					if pos+8 <= n {
						if v, err := strconv.ParseUint(src[pos:pos+8], 16, 32); err == nil && v <= utf8.MaxRune && !utf16.IsSurrogate(rune(v)) {
							cs.writeRune(rune(v))
							pos += 8
							continue
						}
					}
				default:
					cs.writeByte(next)
				}
				continue
			}
			if isFString && c == '{' {
				if pos+1 < n && src[pos+1] == '{' {
					cs.writeByte('{')
					pos += 2
					continue
				}
				cs.writeByte(0)
				pos++
				if err := scanCode(true, triple, depth+1); err != nil {
					return err
				}
				continue
			}
			if isFString && c == '}' {
				if pos+1 < n && src[pos+1] == '}' {
					cs.writeByte('}')
					pos += 2
					continue
				}
				pos++
				continue
			}
			if c == q {
				if triple {
					if pos+2 < n && src[pos+1] == q && src[pos+2] == q {
						pos += 3
						hits := cs.finish()
						if !(docstringCandidate && isPythonStmtEndAhead(src, pos)) {
							addCredHits(hits)
						}
						return nil
					}
				} else {
					pos++
					hits := cs.finish()
					if !(docstringCandidate && isPythonStmtEndAhead(src, pos)) {
						addCredHits(hits)
					}
					return nil
				}
			}
			cs.writeByte(c)
			pos++
		}
		return fmt.Errorf("line %d: unterminated string literal", startLine)
	}

	scanCode = func(stopOnBrace bool, fstrTriple bool, depth int) error {
		if depth > maxPythonFStringDepth {
			return errors.New("f-string nesting depth exceeded safety limit")
		}
		atLineStart := !stopOnBrace
		parenDepth := 0
		bracketDepth := 0
		braceDepth := 0
		isDocstringPos := func() bool {
			if stopOnBrace || parenDepth != 0 || bracketDepth != 0 || braceDepth != 0 {
				return false
			}
			if len(tokens) == 0 {
				return true
			}
			prev := tokens[len(tokens)-1]
			return prev.kind == pyTokNewline || (prev.kind == pyTokPunct && (prev.val == ":" || prev.val == ";"))
		}
		for pos < n {
			if atLineStart {
				if strings.HasPrefix(src[pos:], "<<<<<<<") || strings.HasPrefix(src[pos:], "=======") || strings.HasPrefix(src[pos:], ">>>>>>>") {
					return fmt.Errorf("line %d: git conflict marker in Python build script", line)
				}
				atLineStart = false
			}
			c := src[pos]
			switch c {
			case ' ', '\t', '\f', '\r':
				pos++
				continue
			case '\n':
				if !stopOnBrace && parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					if err := addTok(pyTokNewline, "\n", line); err != nil {
						return err
					}
				}
				atLineStart = true
				line++
				pos++
				continue
			case '\\':
				if pos+1 < n && src[pos+1] == '\r' && pos+2 < n && src[pos+2] == '\n' {
					line++
					pos += 3
					continue
				}
				if pos+1 < n && src[pos+1] == '\n' {
					line++
					pos += 2
					continue
				}
				pos++
				continue
			case '#':
				for pos < n && src[pos] != '\n' {
					pos++
				}
				continue
			case '\'', '"':
				if err := scanString(false, false, isDocstringPos(), depth); err != nil {
					return err
				}
				continue
			case '(':
				parenDepth++
				if err := addTok(pyTokPunct, "(", line); err != nil {
					return err
				}
				pos++
				continue
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
				if err := addTok(pyTokPunct, ")", line); err != nil {
					return err
				}
				pos++
				continue
			case '[':
				bracketDepth++
				if err := addTok(pyTokPunct, "[", line); err != nil {
					return err
				}
				pos++
				continue
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
				if err := addTok(pyTokPunct, "]", line); err != nil {
					return err
				}
				pos++
				continue
			case '{':
				braceDepth++
				if err := addTok(pyTokPunct, "{", line); err != nil {
					return err
				}
				pos++
				continue
			case '}':
				if stopOnBrace && braceDepth == 0 {
					pos++
					return nil
				}
				if braceDepth > 0 {
					braceDepth--
				}
				if err := addTok(pyTokPunct, "}", line); err != nil {
					return err
				}
				pos++
				continue
			case ':':
				if stopOnBrace && parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					pos++
					for pos < n {
						fc := src[pos]
						if fc == '\n' {
							if !fstrTriple {
								return fmt.Errorf("line %d: unterminated f-string format specifier", line)
							}
							line++
							pos++
							continue
						}
						if fc == '{' {
							// Inside an f-string/t-string format specifier, `{` always opens a
							// nested replacement field (so `{{expr}}` evaluates a set literal).
							pos++
							if err := scanCode(true, fstrTriple, depth+1); err != nil {
								return err
							}
							continue
						}
						if fc == '}' {
							pos++
							return nil
						}
						pos++
					}
					return fmt.Errorf("line %d: unterminated f-string format specifier", line)
				}
				if err := addTok(pyTokPunct, ":", line); err != nil {
					return err
				}
				pos++
				continue
			case '.', ',', '=', ';', '*':
				if err := addTok(pyTokPunct, src[pos:pos+1], line); err != nil {
					return err
				}
				pos++
				continue
			}

			r, sz := utf8.DecodeRuneInString(src[pos:])
			if r >= 0x80 {
				// CPython applies Unicode NFKC normalization to non-ASCII identifiers (PEP 3131),
				// allowing fullwidth or mathematical homoglyphs to invoke os.system/exec/etc.
				return fmt.Errorf("line %d: non-ASCII identifier or token in Python build script may normalize via PEP 3131 NFKC", line)
			}
			if isPythonASCIIIdentStart(byte(r)) {
				start := pos
				pos += sz
				for pos < n {
					nr, nsz := utf8.DecodeRuneInString(src[pos:])
					if nr >= 0x80 {
						return fmt.Errorf("line %d: non-ASCII identifier in Python build script may normalize via PEP 3131 NFKC", line)
					}
					if !isPythonASCIIIdentPart(byte(nr)) {
						break
					}
					pos += nsz
				}
				ident := src[start:pos]
				if pos < n && (src[pos] == '\'' || src[pos] == '"') {
					if isRaw, isF, ok := isPythonStringPrefix(ident); ok {
						docCand := !isF && isDocstringPos()
						if err := scanString(isRaw, isF, docCand, depth); err != nil {
							return err
						}
						continue
					}
				}
				if err := addTok(pyTokIdent, ident, line); err != nil {
					return err
				}
				continue
			}
			pos += sz
		}
		if stopOnBrace {
			return fmt.Errorf("line %d: unterminated f-string expression", line)
		}
		return nil
	}

	if err := scanCode(false, false, 0); err != nil {
		return nil, nil, err
	}
	return tokens, credHits, nil
}

var pythonHighDottedCalls = map[string]string{
	// Process / shell execution
	"os.system":                       "executes shell command via os.system",
	"os.popen":                        "executes shell command via os.popen",
	"os.spawnl":                       "spawns external process via os.spawnl",
	"os.spawnle":                      "spawns external process via os.spawnle",
	"os.spawnlp":                      "spawns external process via os.spawnlp",
	"os.spawnlpe":                     "spawns external process via os.spawnlpe",
	"os.spawnv":                       "spawns external process via os.spawnv",
	"os.spawnve":                      "spawns external process via os.spawnve",
	"os.spawnvp":                      "spawns external process via os.spawnvp",
	"os.spawnvpe":                     "spawns external process via os.spawnvpe",
	"os.execl":                        "executes external binary via os.execl",
	"os.execle":                       "executes external binary via os.execle",
	"os.execlp":                       "executes external binary via os.execlp",
	"os.execlpe":                      "executes external binary via os.execlpe",
	"os.execv":                        "executes external binary via os.execv",
	"os.execve":                       "executes external binary via os.execve",
	"os.execvp":                       "executes external binary via os.execvp",
	"os.execvpe":                      "executes external binary via os.execvpe",
	"os.posix_spawn":                  "spawns external process via os.posix_spawn",
	"os.posix_spawnp":                 "spawns external process via os.posix_spawnp",
	"os.fork":                         "forks child process via os.fork",
	"os.forkpty":                      "forks PTY process via os.forkpty",
	"os.startfile":                    "launches file or command via os.startfile",
	"nt.system":                       "executes shell command via nt.system",
	"nt.popen":                        "executes shell command via nt.popen",
	"nt.spawnl":                       "spawns external process via nt.spawnl",
	"nt.spawnle":                      "spawns external process via nt.spawnle",
	"nt.spawnlp":                      "spawns external process via nt.spawnlp",
	"nt.spawnlpe":                     "spawns external process via nt.spawnlpe",
	"nt.spawnv":                       "spawns external process via nt.spawnv",
	"nt.spawnve":                      "spawns external process via nt.spawnve",
	"nt.spawnvp":                      "spawns external process via nt.spawnvp",
	"nt.spawnvpe":                     "spawns external process via nt.spawnvpe",
	"nt.execl":                        "executes external binary via nt.execl",
	"nt.execle":                       "executes external binary via nt.execle",
	"nt.execlp":                       "executes external binary via nt.execlp",
	"nt.execlpe":                      "executes external binary via nt.execlpe",
	"nt.execv":                        "executes external binary via nt.execv",
	"nt.execve":                       "executes external binary via nt.execve",
	"nt.execvp":                       "executes external binary via nt.execvp",
	"nt.execvpe":                      "executes external binary via nt.execvpe",
	"nt.startfile":                    "launches file or command via nt.startfile",
	"posix.system":                    "executes shell command via posix.system",
	"posix.popen":                     "executes shell command via posix.popen",
	"posix.spawnl":                    "spawns external process via posix.spawnl",
	"posix.spawnle":                   "spawns external process via posix.spawnle",
	"posix.spawnlp":                   "spawns external process via posix.spawnlp",
	"posix.spawnlpe":                  "spawns external process via posix.spawnlpe",
	"posix.spawnv":                    "spawns external process via posix.spawnv",
	"posix.spawnve":                   "spawns external process via posix.spawnve",
	"posix.spawnvp":                   "spawns external process via posix.spawnvp",
	"posix.spawnvpe":                  "spawns external process via posix.spawnvpe",
	"posix.execl":                     "executes external binary via posix.execl",
	"posix.execle":                    "executes external binary via posix.execle",
	"posix.execlp":                    "executes external binary via posix.execlp",
	"posix.execlpe":                   "executes external binary via posix.execlpe",
	"posix.execv":                     "executes external binary via posix.execv",
	"posix.execve":                    "executes external binary via posix.execve",
	"posix.execvp":                    "executes external binary via posix.execvp",
	"posix.execvpe":                   "executes external binary via posix.execvpe",
	"posix.posix_spawn":               "spawns external process via posix.posix_spawn",
	"posix.posix_spawnp":              "spawns external process via posix.posix_spawnp",
	"posix.fork":                      "forks child process via posix.fork",
	"posix.forkpty":                   "forks PTY process via posix.forkpty",
	"_winapi.CreateProcess":           "spawns external process via _winapi.CreateProcess",
	"distutils.spawn.spawn":           "spawns external process via distutils.spawn.spawn",
	"subprocess.run":                  "executes subprocess via subprocess.run",
	"subprocess.Popen":                "executes subprocess via subprocess.Popen",
	"subprocess.call":                 "executes subprocess via subprocess.call",
	"subprocess.check_call":           "executes subprocess via subprocess.check_call",
	"subprocess.check_output":         "executes subprocess via subprocess.check_output",
	"subprocess.getoutput":            "executes shell command via subprocess.getoutput",
	"subprocess.getstatusoutput":      "executes shell command via subprocess.getstatusoutput",
	"asyncio.create_subprocess_exec":  "executes subprocess via asyncio.create_subprocess_exec",
	"asyncio.create_subprocess_shell": "executes shell command via asyncio.create_subprocess_shell",
	"pty.spawn":                       "spawns interactive shell via pty.spawn",
	"commands.getoutput":              "executes shell command via commands.getoutput",
	"commands.getstatusoutput":        "executes shell command via commands.getstatusoutput",
	"ctypes.CDLL":                     "loads native dynamic library via ctypes.CDLL",
	"ctypes.WinDLL":                   "loads native dynamic library via ctypes.WinDLL",
	"ctypes.OleDLL":                   "loads native dynamic library via ctypes.OleDLL",
	"ctypes.PyDLL":                    "loads native dynamic library via ctypes.PyDLL",
	"ctypes.cdll.LoadLibrary":         "loads native dynamic library via ctypes.cdll",
	"ctypes.windll.LoadLibrary":       "loads native dynamic library via ctypes.windll",
	// Network / download / exfiltration
	"urllib.request.urlopen":      "makes outbound network request via urllib.request.urlopen",
	"urllib.request.urlretrieve":  "downloads remote file via urllib.request.urlretrieve",
	"urllib2.urlopen":             "makes outbound network request via urllib2.urlopen",
	"urllib.urlopen":              "makes outbound network request via urllib.urlopen",
	"urllib3.PoolManager":         "opens HTTP connection pool via urllib3.PoolManager",
	"urllib3.request":             "makes outbound HTTP request via urllib3.request",
	"pycurl.Curl":                 "makes outbound network request via pycurl.Curl",
	"requests.get":                "makes outbound HTTP request via requests.get",
	"requests.post":               "makes outbound HTTP request via requests.post",
	"requests.put":                "makes outbound HTTP request via requests.put",
	"requests.delete":             "makes outbound HTTP request via requests.delete",
	"requests.patch":              "makes outbound HTTP request via requests.patch",
	"requests.head":               "makes outbound HTTP request via requests.head",
	"requests.request":            "makes outbound HTTP request via requests.request",
	"requests.Session":            "opens HTTP session via requests.Session",
	"httpx.get":                   "makes outbound HTTP request via httpx.get",
	"httpx.post":                  "makes outbound HTTP request via httpx.post",
	"httpx.put":                   "makes outbound HTTP request via httpx.put",
	"httpx.request":               "makes outbound HTTP request via httpx.request",
	"httpx.Client":                "opens HTTP client via httpx.Client",
	"httpx.AsyncClient":           "opens HTTP client via httpx.AsyncClient",
	"aiohttp.ClientSession":       "opens HTTP session via aiohttp.ClientSession",
	"http.client.HTTPConnection":  "opens HTTP connection via http.client.HTTPConnection",
	"http.client.HTTPSConnection": "opens HTTPS connection via http.client.HTTPSConnection",
	"httplib.HTTPConnection":      "opens HTTP connection via httplib.HTTPConnection",
	"httplib.HTTPSConnection":     "opens HTTPS connection via httplib.HTTPSConnection",
	"socket.socket":               "opens raw network socket via socket.socket",
	"socket.create_connection":    "opens raw network connection via socket.create_connection",
	"ftplib.FTP":                  "opens FTP connection via ftplib.FTP",
	"ftplib.FTP_TLS":              "opens FTP connection via ftplib.FTP_TLS",
	"smtplib.SMTP":                "opens SMTP connection via smtplib.SMTP",
	"smtplib.SMTP_SSL":            "opens SMTP connection via smtplib.SMTP_SSL",
	"xmlrpc.client.ServerProxy":   "opens XML-RPC network client",
	// Dynamic code execution / deserialization / module loader
	"builtins.exec":                          "executes dynamic Python code via builtins.exec",
	"builtins.eval":                          "evaluates dynamic Python code via builtins.eval",
	"builtins.compile":                       "compiles dynamic Python code via builtins.compile",
	"builtins.__import__":                    "dynamically imports module via builtins.__import__",
	"__builtins__.exec":                      "executes dynamic Python code via __builtins__.exec",
	"__builtins__.eval":                      "evaluates dynamic Python code via __builtins__.eval",
	"__builtins__.compile":                   "compiles dynamic Python code via __builtins__.compile",
	"__builtins__.__import__":                "dynamically imports module via __builtins__.__import__",
	"importlib.import_module":                "dynamically imports module via importlib.import_module",
	"importlib.__import__":                   "dynamically imports module via importlib.__import__",
	"importlib.util.spec_from_file_location": "loads external Python module via importlib.util.spec_from_file_location",
	"importlib.machinery.SourceFileLoader":   "loads external Python module via importlib.machinery.SourceFileLoader",
	"site.addsitedir":                        "adds executable site-packages directory via site.addsitedir",
	"zipimport.zipimporter":                  "loads Python module from archive via zipimport.zipimporter",
	"runpy.run_path":                         "executes Python script via runpy.run_path",
	"runpy.run_module":                       "executes Python module via runpy.run_module",
	"timeit.timeit":                          "executes dynamic Python code via timeit.timeit",
	"timeit.repeat":                          "executes dynamic Python code via timeit.repeat",
	"timeit.Timer":                           "executes dynamic Python code via timeit.Timer",
	"doctest.run_docstring_examples":         "executes dynamic Python code via doctest.run_docstring_examples",
	"code.InteractiveInterpreter":            "executes dynamic Python code via code.InteractiveInterpreter",
	"code.InteractiveConsole":                "executes dynamic Python code via code.InteractiveConsole",
	"cProfile.run":                           "executes dynamic Python code via cProfile.run",
	"cProfile.runctx":                        "executes dynamic Python code via cProfile.runctx",
	"profile.run":                            "executes dynamic Python code via profile.run",
	"profile.runctx":                         "executes dynamic Python code via profile.runctx",
	"pdb.run":                                "executes dynamic Python code via pdb.run",
	"pdb.runeval":                            "evaluates dynamic Python code via pdb.runeval",
	"pdb.runcall":                            "executes dynamic Python callable via pdb.runcall",
	"trace.Trace":                            "executes dynamic Python code via trace.Trace",
	"pickle.loads":                           "deserializes untrusted pickle payload via pickle.loads",
	"pickle.load":                            "deserializes untrusted pickle payload via pickle.load",
	"marshal.loads":                          "deserializes code object via marshal.loads",
	"marshal.load":                           "deserializes code object via marshal.load",
}

// pythonModuleStarCalls maps module names (e.g. "os", "subprocess", "urllib.request") to
// their dangerous callable names for O(1) resolution of `from <mod> import *`.
var pythonModuleStarCalls = func() map[string]map[string]string {
	m := map[string]map[string]string{}
	for full, reason := range pythonHighDottedCalls {
		dot := strings.LastIndexByte(full, '.')
		if dot <= 0 {
			continue
		}
		mod := full[:dot]
		fn := full[dot+1:]
		if m[mod] == nil {
			m[mod] = map[string]string{}
		}
		m[mod][fn] = reason
	}
	return m
}()

var pythonHighBareBuiltins = map[string]string{
	"exec":       "executes dynamic Python code via exec()",
	"eval":       "evaluates dynamic Python code via eval()",
	"compile":    "compiles dynamic Python code via compile()",
	"__import__": "dynamically imports module via __import__()",
}

var pythonExecOrNetModules = map[string]bool{
	"subprocess":     true,
	"urllib.request": true,
	"urllib2":        true,
	"urllib3":        true,
	"pycurl":         true,
	"requests":       true,
	"httpx":          true,
	"aiohttp":        true,
	"http.client":    true,
	"httplib":        true,
	"socket":         true,
	"pty":            true,
	"ftplib":         true,
	"smtplib":        true,
	"ctypes":         true,
	"commands":       true,
	"runpy":          true,
	"pickle":         true,
	"marshal":        true,
}

var pythonReflectionTargets = map[string]bool{
	"os":           true,
	"nt":           true,
	"posix":        true,
	"subprocess":   true,
	"builtins":     true,
	"__builtins__": true,
	"importlib":    true,
	"urllib":       true,
	"requests":     true,
	"socket":       true,
	"ctypes":       true,
}

var pythonCredentialNeedles = []struct {
	needle string
	reason string
}{
	{".ssh/", "references SSH credential directory"},
	{".ssh\\", "references SSH credential directory"},
	{".aws/credentials", "references AWS credentials file"},
	{".aws\\credentials", "references AWS credentials file"},
	{".aws/config", "references AWS config file"},
	{".aws\\config", "references AWS config file"},
	{".pypirc", "references .pypirc credentials file"},
	{".npmrc", "references .npmrc credentials file"},
	{".netrc", "references .netrc credentials file"},
	{".git-credentials", "references .git-credentials file"},
	{".kube/config", "references Kubernetes credentials file"},
	{".docker/config.json", "references Docker credentials file"},
	{"github_token", "references GITHUB_TOKEN secret"},
	{"npm_token", "references NPM_TOKEN secret"},
	{"pypi_token", "references PYPI_TOKEN secret"},
	{"aws_secret_access_key", "references AWS_SECRET_ACCESS_KEY secret"},
	{"aws_session_token", "references AWS_SESSION_TOKEN secret"},
	{"anthropic_api_key", "references ANTHROPIC_API_KEY secret"},
	{"openai_api_key", "references OPENAI_API_KEY secret"},
	{".bashrc", "references shell startup file .bashrc"},
	{".zshrc", "references shell startup file .zshrc"},
	{".bash_profile", "references shell startup file .bash_profile"},
	{"/.profile", "references shell startup file .profile"},
	{"\\.profile", "references shell startup file .profile"},
	{"~/.profile", "references shell startup file .profile"},
	{"sitecustomize.py", "references Python startup persistence file sitecustomize.py"},
	{"usercustomize.py", "references Python startup persistence file usercustomize.py"},
}

var pythonExactCredentialLiterals = map[string]string{
	".ssh":            "references SSH credential directory",
	".aws":            "references AWS credential directory",
	"id_rsa":          "references SSH private key file",
	"id_ed25519":      "references SSH private key file",
	"id_ecdsa":        "references SSH private key file",
	"authorized_keys": "references SSH authorized_keys file",
	".profile":        "references shell startup file .profile",
}

func scanPythonBuildScript(relPath string, data []byte) []finding.Finding {
	base := strings.ToLower(path.Base(relPath))
	tokens, credHits, err := tokenizePython(data)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    fmt.Sprintf("Malformed %s could not be parsed safely", base),
			Detail:   err.Error(),
			File:     relPath,
		}}
	}

	curModAlias := map[string]string{}
	curSymAlias := map[string]string{}
	sensModAlias := map[string][]string{}
	sensSymAlias := map[string][]string{}
	openerVars := map[string]bool{}
	aliasCount := 0
	aliasBytes := 0
	isPythonSensitiveTarget := func(target string) bool {
		if target == "" {
			return false
		}
		if _, ok := pythonHighDottedCalls[target]; ok {
			return true
		}
		if _, ok := pythonHighBareBuiltins[target]; ok {
			return true
		}
		if pythonReflectionTargets[target] || pythonExecOrNetModules[target] {
			return true
		}
		switch target {
		case "getattr", "builtins.getattr", "__builtins__.getattr",
			"vars", "builtins.vars", "__builtins__.vars",
			"object.__getattribute__", "type.__getattribute__",
			"builtins.object.__getattribute__", "builtins.type.__getattribute__",
			"sys.modules", "sys.modules.get", "sys.modules.__getitem__", "sys.modules.pop", "sys.modules.setdefault",
			"urllib.request", "urllib.request.build_opener", "build_opener",
			"ctypes.cdll", "ctypes.windll":
			return true
		}
		if dot := strings.IndexByte(target, '.'); dot > 0 {
			head := target[:dot]
			if pythonExecOrNetModules[head] || pythonReflectionTargets[head] {
				return true
			}
		}
		return false
	}
	recordAlias := func(dst map[string]string, key, val string) error {
		if len(key)+len(val) > maxPythonModPathBytes*2 {
			return errors.New("Python build script exceeded identifier length analysis budget")
		}
		if _, exists := dst[key]; !exists {
			aliasCount++
		}
		aliasBytes += len(key) + len(val)
		if aliasCount > maxPythonAliases || aliasBytes > maxPythonAliasBytes {
			return errors.New("Python build script exceeded alias analysis budget")
		}
		dst[key] = val
		return nil
	}
	recordSensitiveAlias := func(dst map[string][]string, key, val string) error {
		if !isPythonSensitiveTarget(val) {
			return nil
		}
		if len(key)+len(val) > maxPythonModPathBytes*2 {
			return errors.New("Python build script exceeded identifier length analysis budget")
		}
		existing := dst[key]
		for _, ex := range existing {
			if ex == val {
				return nil
			}
		}
		const maxSensitiveTargetsPerAlias = 8
		if len(existing) >= maxSensitiveTargetsPerAlias {
			return errors.New("Python build script exceeded per-alias target budget")
		}
		aliasCount++
		aliasBytes += len(key) + len(val)
		if aliasCount > maxPythonAliases || aliasBytes > maxPythonAliasBytes {
			return errors.New("Python build script exceeded alias analysis budget")
		}
		dst[key] = append(existing, val)
		return nil
	}

	starCallReasons := map[string]string{}
	seenStarMod := map[string]bool{}
	var highReasons []string
	highReasonSet := map[string]bool{}
	highLine := 0
	addHigh := func(reason string, ln int) {
		if highLine == 0 || (ln > 0 && ln < highLine) {
			highLine = ln
		}
		if !highReasonSet[reason] {
			highReasonSet[reason] = true
			highReasons = append(highReasons, reason)
		}
	}

	hasCmdclass := false
	cmdclassLine := 0
	var importedRiskyMods []string
	importedRiskySet := map[string]bool{}
	importLine := 0
	addRiskyImport := func(mod string, ln int) {
		if !pythonExecOrNetModules[mod] {
			return
		}
		if importLine == 0 || (ln > 0 && ln < importLine) {
			importLine = ln
		}
		if !importedRiskySet[mod] {
			importedRiskySet[mod] = true
			importedRiskyMods = append(importedRiskyMods, mod)
		}
	}

	n := len(tokens)
	readDotted := func(idx int) (string, int, error) {
		if idx >= n || tokens[idx].kind != pyTokIdent {
			return "", idx, nil
		}
		var b strings.Builder
		b.WriteString(tokens[idx].val)
		idx++
		for idx+1 < n && tokens[idx].kind == pyTokPunct && tokens[idx].val == "." && tokens[idx+1].kind == pyTokIdent {
			if b.Len()+1+len(tokens[idx+1].val) > maxPythonModPathBytes {
				return "", idx, errors.New("Python build script exceeded dotted identifier length limit")
			}
			b.WriteByte('.')
			b.WriteString(tokens[idx+1].val)
			idx += 2
		}
		return b.String(), idx, nil
	}
	resolveChainCurrent := func(chain string) string {
		resolved := chain
		for hop := 0; hop < 4; hop++ {
			next := resolved
			if dot := strings.IndexByte(resolved, '.'); dot < 0 {
				if mapped, ok := curSymAlias[resolved]; ok {
					next = mapped
				} else if mapped, ok := curModAlias[resolved]; ok {
					next = mapped
				}
			} else {
				head := resolved[:dot]
				tail := resolved[dot+1:]
				if mapped, ok := curSymAlias[head]; ok {
					next = mapped + "." + tail
				} else if mapped, ok := curModAlias[head]; ok {
					next = mapped + "." + tail
				}
			}
			if next == resolved {
				break
			}
			resolved = next
		}
		return resolved
	}
	resolveChainAll := func(chain string) []string {
		cur := resolveChainCurrent(chain)
		out := []string{cur}
		seen := map[string]bool{cur: true}
		addCand := func(v string) {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		if dot := strings.IndexByte(chain, '.'); dot < 0 {
			for _, m := range sensSymAlias[chain] {
				addCand(m)
			}
			for _, m := range sensModAlias[chain] {
				addCand(m)
			}
		} else {
			head := chain[:dot]
			tail := chain[dot+1:]
			for _, m := range sensSymAlias[head] {
				addCand(m + "." + tail)
			}
			for _, m := range sensModAlias[head] {
				addCand(m + "." + tail)
			}
		}
		return out
	}
	isStmtBoundary := func(idx int) bool {
		if idx == 0 {
			return true
		}
		prev := tokens[idx-1]
		return prev.kind == pyTokNewline || (prev.kind == pyTokPunct && (prev.val == ";" || prev.val == ":"))
	}
	budgetErrFinding := func(bErr error) []finding.Finding {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    fmt.Sprintf("Malformed or oversized %s exceeded analysis budget", base),
			Detail:   bErr.Error(),
			File:     relPath,
		}}
	}

	// Pass 1: pre-collect sensitive imports, star-imports, and aliases so functions defined
	// before a module-level import (or aliases overwritten later by a benign import) still resolve.
	for i := 0; i < n; {
		t := tokens[i]
		if t.kind == pyTokIdent && t.val == "import" && isStmtBoundary(i) {
			i++
			for i < n && tokens[i].kind != pyTokNewline && !(tokens[i].kind == pyTokPunct && tokens[i].val == ";") {
				mod, next, rErr := readDotted(i)
				if rErr != nil {
					return budgetErrFinding(rErr)
				}
				if mod == "" {
					break
				}
				i = next
				addRiskyImport(mod, t.line)
				if dot := strings.IndexByte(mod, '.'); dot > 0 {
					addRiskyImport(mod[:dot], t.line)
				}
				if i+1 < n && tokens[i].kind == pyTokIdent && tokens[i].val == "as" && tokens[i+1].kind == pyTokIdent {
					if aErr := recordSensitiveAlias(sensModAlias, tokens[i+1].val, mod); aErr != nil {
						return budgetErrFinding(aErr)
					}
					i += 2
				} else {
					top := mod
					if dot := strings.IndexByte(top, '.'); dot > 0 {
						top = top[:dot]
					}
					if aErr := recordSensitiveAlias(sensModAlias, top, top); aErr != nil {
						return budgetErrFinding(aErr)
					}
				}
				if i < n && tokens[i].kind == pyTokPunct && tokens[i].val == "," {
					i++
					continue
				}
				break
			}
			continue
		}
		if t.kind == pyTokIdent && t.val == "from" && isStmtBoundary(i) {
			i++
			for i < n && tokens[i].kind == pyTokPunct && tokens[i].val == "." {
				i++
			}
			mod := ""
			if i < n && !(tokens[i].kind == pyTokIdent && tokens[i].val == "import") {
				var next int
				var rErr error
				mod, next, rErr = readDotted(i)
				if rErr != nil {
					return budgetErrFinding(rErr)
				}
				i = next
			}
			if mod != "" {
				addRiskyImport(mod, t.line)
				if strings.HasPrefix(mod, "setuptools.command") || strings.HasPrefix(mod, "distutils.command") {
					hasCmdclass = true
					if cmdclassLine == 0 {
						cmdclassLine = t.line
					}
				}
			}
			if i < n && tokens[i].kind == pyTokIdent && tokens[i].val == "import" {
				i++
				inParen := false
				if i < n && tokens[i].kind == pyTokPunct && tokens[i].val == "(" {
					inParen = true
					i++
				}
				for i < n {
					if tokens[i].kind == pyTokNewline {
						if inParen {
							i++
							continue
						}
						break
					}
					if tokens[i].kind == pyTokPunct && tokens[i].val == ")" {
						i++
						break
					}
					if tokens[i].kind == pyTokPunct && tokens[i].val == ";" {
						break
					}
					if tokens[i].kind == pyTokPunct && tokens[i].val == "*" {
						if mod != "" && !seenStarMod[mod] {
							seenStarMod[mod] = true
							for fn, reason := range pythonModuleStarCalls[mod] {
								starCallReasons[fn] = reason
							}
						}
						i++
						continue
					}
					if tokens[i].kind != pyTokIdent {
						i++
						continue
					}
					sym := tokens[i].val
					i++
					localName := sym
					if i+1 < n && tokens[i].kind == pyTokIdent && tokens[i].val == "as" && tokens[i+1].kind == pyTokIdent {
						localName = tokens[i+1].val
						i += 2
					}
					if mod != "" {
						full := mod + "." + sym
						if aErr := recordSensitiveAlias(sensSymAlias, localName, full); aErr != nil {
							return budgetErrFinding(aErr)
						}
						addRiskyImport(full, t.line)
					}
					if i < n && tokens[i].kind == pyTokPunct && tokens[i].val == "," {
						i++
					}
				}
			}
			continue
		}
		i++
	}

	// Precompute matching closing parenthesis index for every `(` in O(n) so chained
	// `urllib.request.build_opener(...).open(...)` inspection never rescans nested calls.
	matchCloseParen := make([]int, n)
	for i := range matchCloseParen {
		matchCloseParen[i] = -1
	}
	var parenStack []int
	for i := 0; i < n; i++ {
		if tokens[i].kind != pyTokPunct {
			continue
		}
		if tokens[i].val == "(" {
			parenStack = append(parenStack, i)
		} else if tokens[i].val == ")" && len(parenStack) > 0 {
			openIdx := parenStack[len(parenStack)-1]
			parenStack = parenStack[:len(parenStack)-1]
			matchCloseParen[openIdx] = i
		}
	}

	// Pass 2: forward-order alias/opener tracking and call inspection (including grouped
	// callables like `(os.system)('id')`, `(os).system('id')`, flow-sensitive shadowing, and
	// `urllib.request.build_opener()` receiver / chained `.open()` tracking).
	for i := 0; i < n; i++ {
		t := tokens[i]
		if t.kind == pyTokIdent && t.val == "import" && isStmtBoundary(i) {
			j := i + 1
			for j < n && tokens[j].kind != pyTokNewline && !(tokens[j].kind == pyTokPunct && tokens[j].val == ";") {
				mod, next, rErr := readDotted(j)
				if rErr != nil {
					return budgetErrFinding(rErr)
				}
				if mod == "" {
					break
				}
				j = next
				if j+1 < n && tokens[j].kind == pyTokIdent && tokens[j].val == "as" && tokens[j+1].kind == pyTokIdent {
					delete(curSymAlias, tokens[j+1].val)
					if aErr := recordAlias(curModAlias, tokens[j+1].val, mod); aErr != nil {
						return budgetErrFinding(aErr)
					}
					j += 2
				} else {
					// Plain `import mod` binds top-level name `top` back to module `top`,
					// clearing any prior alias bound to that local identifier.
					top := mod
					if dot := strings.IndexByte(top, '.'); dot > 0 {
						top = top[:dot]
					}
					delete(curModAlias, top)
					delete(curSymAlias, top)
				}
				if j < n && tokens[j].kind == pyTokPunct && tokens[j].val == "," {
					j++
					continue
				}
				break
			}
			i = j - 1
			continue
		}
		if t.kind == pyTokIdent && t.val == "from" && isStmtBoundary(i) {
			j := i + 1
			for j < n && tokens[j].kind == pyTokPunct && tokens[j].val == "." {
				j++
			}
			mod := ""
			if j < n && !(tokens[j].kind == pyTokIdent && tokens[j].val == "import") {
				var next int
				var rErr error
				mod, next, rErr = readDotted(j)
				if rErr != nil {
					return budgetErrFinding(rErr)
				}
				j = next
			}
			if j < n && tokens[j].kind == pyTokIdent && tokens[j].val == "import" {
				j++
				inParen := false
				if j < n && tokens[j].kind == pyTokPunct && tokens[j].val == "(" {
					inParen = true
					j++
				}
				for j < n {
					if tokens[j].kind == pyTokNewline {
						if inParen {
							j++
							continue
						}
						break
					}
					if tokens[j].kind == pyTokPunct && tokens[j].val == ")" {
						j++
						break
					}
					if tokens[j].kind == pyTokPunct && tokens[j].val == ";" {
						break
					}
					if tokens[j].kind == pyTokPunct && tokens[j].val == "*" {
						j++
						continue
					}
					if tokens[j].kind != pyTokIdent {
						j++
						continue
					}
					sym := tokens[j].val
					j++
					localName := sym
					if j+1 < n && tokens[j].kind == pyTokIdent && tokens[j].val == "as" && tokens[j+1].kind == pyTokIdent {
						localName = tokens[j+1].val
						j += 2
					}
					if mod != "" {
						delete(curModAlias, localName)
						if aErr := recordAlias(curSymAlias, localName, mod+"."+sym); aErr != nil {
							return budgetErrFinding(aErr)
						}
					} else {
						// Relative `from . import name [as local]` rebinds localName to the local
						// package symbol, clearing any prior current alias on that identifier.
						delete(curModAlias, localName)
						delete(curSymAlias, localName)
					}
					if j < n && tokens[j].kind == pyTokPunct && tokens[j].val == "," {
						j++
					}
				}
			}
			i = j - 1
			continue
		}
		// Simple local alias or OpenerDirector receiver assignment: `lhs = rhs`, `lhs = (rhs)`,
		// or `lhs = urllib.request.build_opener(...)`.
		if t.kind == pyTokIdent && isStmtBoundary(i) &&
			i+2 < n && tokens[i+1].kind == pyTokPunct && tokens[i+1].val == "=" {
			rhsStart := i + 2
			openP := 0
			for rhsStart < n && tokens[rhsStart].kind == pyTokPunct && tokens[rhsStart].val == "(" {
				openP++
				rhsStart++
			}
			if rhsStart < n && tokens[rhsStart].kind == pyTokIdent {
				rhs, rhsEnd, rErr := readDotted(rhsStart)
				if rErr != nil {
					return budgetErrFinding(rErr)
				}
				for openP > 0 && rhsEnd < n && tokens[rhsEnd].kind == pyTokPunct && tokens[rhsEnd].val == ")" {
					openP--
					rhsEnd++
				}
				rhsCands := resolveChainAll(rhs)
				if openP == 0 && rhsEnd < n && tokens[rhsEnd].kind == pyTokPunct && tokens[rhsEnd].val == "(" {
					for _, rc := range rhsCands {
						if rc == "urllib.request.build_opener" {
							openerVars[t.val] = true
							break
						}
					}
				} else if openP == 0 && (rhsEnd >= n || tokens[rhsEnd].kind == pyTokNewline || (tokens[rhsEnd].kind == pyTokPunct && (tokens[rhsEnd].val == ";" || tokens[rhsEnd].val == "="))) {
					if openerVars[rhs] {
						openerVars[t.val] = true
					}
					for _, rc := range rhsCands {
						if isPythonSensitiveTarget(rc) {
							if aErr := recordAlias(curSymAlias, t.val, rc); aErr != nil {
								return budgetErrFinding(aErr)
							}
							if aErr := recordSensitiveAlias(sensSymAlias, t.val, rc); aErr != nil {
								return budgetErrFinding(aErr)
							}
						}
					}
				}
			}
		}

		if t.kind != pyTokIdent {
			continue
		}
		if i > 0 && tokens[i-1].kind == pyTokPunct && tokens[i-1].val == "." {
			if t.val == "__subclasses__" {
				j := i + 1
				for j < n && tokens[j].kind == pyTokPunct && tokens[j].val == ")" {
					j++
				}
				if j < n && tokens[j].kind == pyTokPunct && tokens[j].val == "(" {
					addHigh("invokes __subclasses__() reflection gadget", t.line)
				}
			}
			continue
		}

		if t.val == "cmdclass" {
			hasCmdclass = true
			if cmdclassLine == 0 {
				cmdclassLine = t.line
			}
		}

		// Count consecutive opening `(` directly preceding token i so grouped expressions like
		// `(os).system('id')`, `(os.system)('id')`, and `((exec))('...')` resolve accurately.
		openBefore := 0
		for p := i - 1; p >= 0 && tokens[p].kind == pyTokPunct && tokens[p].val == "("; p-- {
			openBefore++
		}
		// Read dotted chain allowing balanced `)` from openBefore before `.` (e.g. `(os).system`).
		var chainBuf strings.Builder
		chainBuf.WriteString(t.val)
		endIdx := i + 1
		remParens := openBefore
		for endIdx < n {
			nextIdx := endIdx
			usedParens := 0
			for usedParens < remParens && nextIdx < n && tokens[nextIdx].kind == pyTokPunct && tokens[nextIdx].val == ")" {
				usedParens++
				nextIdx++
			}
			if nextIdx+1 < n && tokens[nextIdx].kind == pyTokPunct && tokens[nextIdx].val == "." && tokens[nextIdx+1].kind == pyTokIdent {
				if chainBuf.Len()+1+len(tokens[nextIdx+1].val) > maxPythonModPathBytes {
					return budgetErrFinding(errors.New("Python build script exceeded dotted expression length limit"))
				}
				chainBuf.WriteByte('.')
				chainBuf.WriteString(tokens[nextIdx+1].val)
				remParens -= usedParens
				endIdx = nextIdx + 2
				continue
			}
			break
		}
		chain := chainBuf.String()
		// Consume remaining balanced closing `)` after the grouped callable (e.g. `(os.system)('id')`).
		afterIdx := endIdx
		for remParens > 0 && afterIdx < n && tokens[afterIdx].kind == pyTokPunct && tokens[afterIdx].val == ")" {
			remParens--
			afterIdx++
		}

		isDefOrClass := i > 0 && tokens[i-1].kind == pyTokIdent && (tokens[i-1].val == "def" || tokens[i-1].val == "class")
		isCall := !isDefOrClass && afterIdx < n && tokens[afterIdx].kind == pyTokPunct && tokens[afterIdx].val == "("
		resolvedCands := resolveChainAll(chain)

		stripDunderCall := func(s string) string {
			for hops := 0; hops < 4 && strings.HasSuffix(s, ".__call__"); hops++ {
				s = strings.TrimSuffix(s, ".__call__")
			}
			return s
		}

		if isCall {
			if dot := strings.IndexByte(chain, '.'); dot > 0 && openerVars[chain[:dot]] && chain[dot+1:] == "open" {
				addHigh("makes outbound network request via urllib.request.OpenerDirector.open", t.line)
			}
			for _, resolved := range resolvedCands {
				baseTarget := stripDunderCall(resolved)
				if reason, ok := pythonHighDottedCalls[baseTarget]; ok {
					addHigh(reason, t.line)
				} else if !strings.Contains(baseTarget, ".") {
					if reason, ok := pythonHighBareBuiltins[baseTarget]; ok {
						addHigh(reason, t.line)
					} else if reason, ok := starCallReasons[baseTarget]; ok {
						addHigh(reason, t.line)
					}
				}
				if baseTarget == "sys.modules.get" || baseTarget == "sys.modules.__getitem__" ||
					baseTarget == "sys.modules.pop" || baseTarget == "sys.modules.setdefault" {
					addHigh("looks up module dynamically via "+baseTarget, t.line)
				}
				if resolved == "urllib.request.build_opener" {
					// Detect chained `urllib.request.build_opener(...).open(...)` in O(1).
					if closeIdx := matchCloseParen[afterIdx]; closeIdx >= 0 {
						k := closeIdx + 1
						if k+2 < n && tokens[k].kind == pyTokPunct && tokens[k].val == "." &&
							tokens[k+1].kind == pyTokIdent && tokens[k+1].val == "open" &&
							tokens[k+2].kind == pyTokPunct && tokens[k+2].val == "(" {
							addHigh("makes outbound network request via urllib.request.OpenerDirector.open", t.line)
						}
					}
				}
				if baseTarget == "getattr" || baseTarget == "builtins.getattr" || baseTarget == "__builtins__.getattr" ||
					baseTarget == "vars" || baseTarget == "builtins.vars" || baseTarget == "__builtins__.vars" ||
					baseTarget == "object.__getattribute__" || baseTarget == "type.__getattribute__" ||
					baseTarget == "builtins.object.__getattribute__" || baseTarget == "builtins.type.__getattribute__" {
					argIdx := afterIdx + 1
					for argIdx < n && tokens[argIdx].kind == pyTokPunct && tokens[argIdx].val == "(" {
						argIdx++
					}
					if argIdx < n && tokens[argIdx].kind == pyTokIdent {
						for _, targetObj := range resolveChainAll(tokens[argIdx].val) {
							if pythonReflectionTargets[targetObj] {
								addHigh(fmt.Sprintf("uses dynamic %s() on %s", baseTarget, targetObj), t.line)
							}
						}
					}
				}
				if strings.HasSuffix(baseTarget, ".urlopen") || strings.HasSuffix(baseTarget, ".urlretrieve") {
					addHigh("makes outbound network request via "+baseTarget, t.line)
				}
			}
		}
		for _, resolved := range resolvedCands {
			baseTarget := stripDunderCall(resolved)
			if !isDefOrClass {
				// Catch indirect callable references (e.g. `[os.system][0]("id")` or `map(os.system, ...)`).
				if reason, ok := pythonHighDottedCalls[baseTarget]; ok {
					addHigh(reason, t.line)
				}
				if strings.HasSuffix(baseTarget, ".__getattribute__") || strings.HasSuffix(baseTarget, ".__getattr__") {
					modPart := strings.TrimSuffix(strings.TrimSuffix(baseTarget, ".__getattribute__"), ".__getattr__")
					if pythonReflectionTargets[modPart] {
						addHigh(fmt.Sprintf("uses dynamic %s attribute lookup", baseTarget), t.line)
					}
				}
				for _, dictMeth := range []string{".__dict__.get", ".__dict__.pop", ".__dict__.setdefault", ".__dict__.values", ".__dict__.items", ".__dict__.copy", ".__dict__.__getitem__"} {
					if strings.HasSuffix(baseTarget, dictMeth) {
						modPart := strings.TrimSuffix(baseTarget, dictMeth)
						if pythonReflectionTargets[modPart] {
							addHigh(fmt.Sprintf("looks up %s.__dict__ dynamically via %s", modPart, baseTarget), t.line)
						}
						break
					}
				}
			}
			if strings.HasPrefix(resolved, "ctypes.cdll.") || strings.HasPrefix(resolved, "ctypes.windll.") {
				parts := strings.Split(resolved, ".")
				addHigh("loads native dynamic library via "+parts[0]+"."+parts[1], t.line)
			}
			if afterIdx < n && tokens[afterIdx].kind == pyTokPunct && tokens[afterIdx].val == "[" {
				if chain == "__builtins__" || resolved == "builtins.__dict__" || resolved == "__builtins__.__dict__" {
					addHigh("indexes builtins dictionary dynamically", t.line)
				} else if resolved == "sys.modules" {
					addHigh("indexes sys.modules dynamically", t.line)
				} else if strings.HasSuffix(resolved, ".__dict__") {
					modPart := strings.TrimSuffix(resolved, ".__dict__")
					if pythonReflectionTargets[modPart] {
						addHigh(fmt.Sprintf("indexes %s.__dict__ dynamically", modPart), t.line)
					}
				}
			}
		}
	}

	// Pass 3: merge streaming string literal credential hits.
	for _, ch := range credHits {
		addHigh(ch.reason, ch.line)
	}

	contentHash := sha256Hex(string(data))
	if len(highReasons) > 0 {
		preview := highReasons
		suffix := ""
		if len(preview) > 3 {
			suffix = fmt.Sprintf(" (+%d more)", len(preview)-3)
			preview = preview[:3]
		}
		title := fmt.Sprintf("Suspicious execution or network call in %s", base)
		if hasCmdclass && base == "setup.py" {
			title = "setup.py combines cmdclass install hook with suspicious execution or network call"
		}
		return []finding.Finding{{
			RuleID:      "VLT008",
			Severity:    finding.SeverityHigh,
			Title:       title,
			Detail:      fmt.Sprintf("%s%s (first match line %d; %s executes during Python package build/install)", strings.Join(preview, "; "), suffix, highLine, base),
			File:        relPath,
			Line:        highLine,
			Fingerprint: "python-build:" + base + ":high=" + contentHash,
		}}
	}

	if hasCmdclass || len(importedRiskyMods) > 0 || base == "hatch_build.py" || base == "pdm_build.py" {
		var notes []string
		firstLine := cmdclassLine
		if hasCmdclass {
			notes = append(notes, "overrides setuptools/distutils cmdclass build hook")
		}
		if len(importedRiskyMods) > 0 {
			sort.Strings(importedRiskyMods)
			notes = append(notes, "imports execution/network module(s): "+strings.Join(importedRiskyMods, ", "))
			if firstLine == 0 || (importLine > 0 && importLine < firstLine) {
				firstLine = importLine
			}
		}
		if len(notes) == 0 {
			notes = append(notes, fmt.Sprintf("%s executes during Python backend build", base))
		}
		title := fmt.Sprintf("%s defines Python build hook or execution import", base)
		if base == "hatch_build.py" || base == "pdm_build.py" {
			title = fmt.Sprintf("Committed %s Python build hook script", base)
		}
		return []finding.Finding{{
			RuleID:      "VLT008",
			Severity:    finding.SeverityMedium,
			Title:       title,
			Detail:      strings.Join(notes, "; ") + " (review before running pip install or python -m build)",
			File:        relPath,
			Line:        firstLine,
			Fingerprint: "python-build:" + base + ":medium=" + contentHash,
		}}
	}

	return nil
}

// --- Table-scoped pyproject.toml parser & per-backend hook analyzer ---

type pyProjectCustomHook struct {
	section             string
	isMetadata          bool
	targetName          string // non-empty for target-scoped hooks (`tool.hatch.build.targets.<t>.hooks.custom`)
	path                string
	enableByDefault     string // "unset", "true", "false"
	dependencies        []string
	requireRuntimeDeps  string // "unset", "true", "false"
	requireRuntimeFeats []string
	line                int
	depsLine            int
}

type pyHatchDepScope struct {
	scope               string
	targetName          string // "" for build-wide or global hooks
	isHook              bool
	enableByDefault     string // "unset", "true", "false" (only for hook scopes)
	dependencies        []string
	requireRuntimeDeps  string // "unset", "true", "false"
	requireRuntimeFeats []string
	line                int
}

type pyPoetrySource struct {
	name     string
	url      string
	line     int
	seenKeys map[string]bool
}

type pyProjectParsed struct {
	hasExplicitBackend bool
	buildBackend       string
	backendPath        []string
	backendLine        int
	requires           []string
	requiresLine       int

	hasProjectTable      bool
	projectName          string
	projectNameErr       string
	hasStaticVersion     bool
	projectDynamic       []string
	projectDynamicErr    string
	projectDeps          []string
	projectDepsLine      int
	projectDepsErr       string
	projectOptDeps       map[string][]string // PEP 503 normalized extra -> reqs
	projectOptDepsLine   map[string]int
	projectOptDepsErr    map[string]string
	projectOptDepsAllErr string

	hatchCustomHooks     map[string]*pyProjectCustomHook // section key -> hook
	hatchDepScopes       map[string]*pyHatchDepScope     // build / target / hook scope -> dep config
	hatchVersionSrc      string
	hatchVersionPath     string
	hatchVersionExpr     string
	hatchVersionSearch   []string
	hatchVersionLine     int
	hatchVersionSearchLn int

	pdmCustomHook     string
	pdmCustomHookLn   int
	pdmRunSetuptools  bool
	pdmRunSetupLn     int
	pdmPkgDir         string
	pdmVersionSrc     string
	pdmVersionGetter  string
	pdmVersionFormat  string
	pdmVersionLine    int
	pdmVersionFmtLine int

	poetryBuildScript string
	poetryBuildLine   int
	poetrySources     []*pyPoetrySource

	setuptoolsCmdclass     map[string]string // cmd -> dotted target
	setuptoolsCmdLine      int
	setuptoolsDynAttr      map[string]string // field -> attr target
	setuptoolsDynLine      int
	setuptoolsPkgDir       map[string]string // "" or pkg -> dir
	setuptoolsPkgDirErr    string
	setuptoolsFindWhere    []string
	setuptoolsFindWhereErr string

	malformed []finding.Finding
}

var errPyProjectKeyDepth = errors.New("TOML key path exceeded depth safety limit")

func (p pyProjectParsed) effectiveBuildBackend() string {
	if p.buildBackend != "" {
		return p.buildBackend
	}
	return "setuptools.build_meta:__legacy__"
}

func (p pyProjectParsed) isPDMBackend() bool {
	b := strings.ToLower(strings.TrimSpace(p.buildBackend))
	return b == "pdm.backend" || b == "pdm.pep517.api" || strings.HasPrefix(b, "pdm.backend:") || strings.HasPrefix(b, "pdm.pep517.")
}

func (p pyProjectParsed) isSetuptoolsBackend() bool {
	if !p.hasExplicitBackend {
		return true
	}
	b := strings.ToLower(strings.TrimSpace(p.buildBackend))
	return b == "setuptools.build_meta" || strings.HasPrefix(b, "setuptools.")
}

func (p pyProjectParsed) backendActive(kind string) bool {
	// Per PEP 517 / pip fallback rules, omitting build-backend falls back to legacy setuptools
	// (`setuptools.build_meta:__legacy__`, loaded through backend-path when set), leaving
	// Hatch, PDM, and Poetry tool hooks dormant.
	if !p.hasExplicitBackend {
		return kind == "setuptools"
	}
	// Custom local backend-path with an explicit build-backend can wrap or invoke tool hooks.
	if len(p.backendPath) > 0 {
		return true
	}
	b := strings.ToLower(strings.TrimSpace(p.buildBackend))
	switch kind {
	case "hatch":
		return b == "hatchling.build" || strings.HasPrefix(b, "hatchling.")
	case "pdm":
		return p.isPDMBackend()
	case "poetry":
		return b == "poetry.core.masonry.api" || b == "poetry.masonry.api" || strings.HasPrefix(b, "poetry.")
	case "setuptools":
		return p.isSetuptoolsBackend()
	default:
		return true
	}
}

func (p pyProjectParsed) dynamicVersionActive() (bool, string) {
	for _, d := range p.projectDynamic {
		if strings.EqualFold(strings.TrimSpace(d), "version") {
			return true, "dynamic"
		}
	}
	if p.hasStaticVersion {
		return false, "static"
	}
	if p.hasProjectTable && len(p.projectDynamic) > 0 {
		return false, "excluded"
	}
	return true, "unspecified"
}

func (p pyProjectParsed) setuptoolsDiscoveryDigest() string {
	pkgDirJSON, _ := json.Marshal(p.setuptoolsPkgDir)
	whereJSON, _ := json.Marshal(p.setuptoolsFindWhere)
	return sha256Hex(string(pkgDirJSON) + "\x00" + string(whereJSON))
}

// extractPEP508SelfExtras returns normalized extra names when req self-references
// the current project (`my-pkg[extra1, extra2]`) so Hatchling recursive extra expansion
// catches transitive direct URLs and dependency changes.
func extractPEP508SelfExtras(req, normProjectName string) []string {
	if normProjectName == "" {
		return nil
	}
	i := 0
	n := len(req)
	for i < n && (req[i] == ' ' || req[i] == '\t') {
		i++
	}
	start := i
	for i < n {
		c := req[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			i++
			continue
		}
		break
	}
	if i == start || normalizePEP503Extra(req[start:i]) != normProjectName {
		return nil
	}
	for i < n && (req[i] == ' ' || req[i] == '\t') {
		i++
	}
	if i >= n || req[i] != '[' {
		return nil
	}
	closeIdx := strings.IndexByte(req[i+1:], ']')
	if closeIdx < 0 {
		return nil
	}
	inner := req[i+1 : i+1+closeIdx]
	var out []string
	for _, rawExtra := range strings.Split(inner, ",") {
		ne := normalizePEP503Extra(rawExtra)
		if ne != "" {
			out = append(out, ne)
		}
	}
	return out
}

func normalizePEP503Extra(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if c == '-' || c == '_' || c == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		prevDash = false
		b.WriteByte(c)
	}
	return b.String()
}

// stripPyCallableArgs returns the module/callable identifier before any `(...)` argument list
// so literal argument values (which may contain credentials) are never echoed in Detail.
func stripPyCallableArgs(expr string) string {
	if lp := strings.IndexByte(expr, '('); lp >= 0 {
		return strings.TrimSpace(expr[:lp])
	}
	return strings.TrimSpace(expr)
}

// matchHatchCustomHookPrefix detects exact or descendant paths under Hatchling's custom
// build or metadata hook tables (including implicit TOML table creation via subtables or
// dotted keys such as `[tool.hatch.build.hooks.custom.extra]` or `build.hooks.custom.foo = 1`).
func matchHatchCustomHookPrefix(parts []string) (secKey string, isMetadata bool, targetName string, rest []string, ok bool) {
	if len(parts) >= 5 && parts[0] == "tool" && parts[1] == "hatch" && parts[2] == "build" && parts[3] == "hooks" && parts[4] == "custom" {
		return "tool.hatch.build.hooks.custom", false, "", parts[5:], true
	}
	if len(parts) >= 7 && parts[0] == "tool" && parts[1] == "hatch" && parts[2] == "build" && parts[3] == "targets" && parts[5] == "hooks" && parts[6] == "custom" {
		return "tool.hatch.build.targets." + parts[4] + ".hooks.custom", false, parts[4], parts[7:], true
	}
	if len(parts) >= 5 && parts[0] == "tool" && parts[1] == "hatch" && parts[2] == "metadata" && parts[3] == "hooks" && parts[4] == "custom" {
		return "tool.hatch.metadata.hooks.custom", true, "", parts[5:], true
	}
	return "", false, "", nil, false
}

func isHatchCustomHookSection(parts []string) (string, bool, string, bool) {
	secKey, isMeta, target, rest, ok := matchHatchCustomHookPrefix(parts)
	if ok && len(rest) == 0 {
		return secKey, isMeta, target, true
	}
	return "", false, "", false
}

// isHatchBuildHookSection identifies non-custom Hatchling build hook tables
// (`tool.hatch.build.hooks.<name>` and `tool.hatch.build.targets.<t>.hooks.<name>`)
// so single-line inline tables like `build.hooks.python-sbom = {}` parse cleanly while
// extracting any inline `dependencies`, `require-runtime-dependencies`, or `require-runtime-features`.
func isHatchBuildHookSection(parts []string) (scopeKey, targetName string, ok bool) {
	if len(parts) == 5 && parts[0] == "tool" && parts[1] == "hatch" && parts[2] == "build" && parts[3] == "hooks" && parts[4] != "custom" {
		return "tool.hatch.build.hooks." + parts[4], "", true
	}
	if len(parts) == 7 && parts[0] == "tool" && parts[1] == "hatch" && parts[2] == "build" && parts[3] == "targets" && parts[5] == "hooks" && parts[6] != "custom" {
		return "tool.hatch.build.targets." + parts[4] + ".hooks." + parts[6], parts[4], true
	}
	return "", "", false
}

// matchHatchBuildDepKey identifies Hatchling build-dependency and hook-enablement keys
// (`dependencies`, `require-runtime-dependencies`, `require-runtime-features`, and hook
// `enable-by-default`) across build-wide, target-scoped, global hook, and target-hook tables.
func matchHatchBuildDepKey(full []string) (scopeKey, targetName, field string, isHook, ok bool) {
	if len(full) < 4 || full[0] != "tool" || full[1] != "hatch" || full[2] != "build" {
		return "", "", "", false, false
	}
	k := full[len(full)-1]
	isDepField := k == "dependencies" || k == "require-runtime-dependencies" || k == "require-runtime-features"
	isEnableField := k == "enable-by-default"
	if !isDepField && !isEnableField {
		return "", "", "", false, false
	}
	switch len(full) {
	case 4:
		if isDepField {
			return "tool.hatch.build", "", k, false, true
		}
	case 6:
		if full[3] == "targets" && isDepField {
			return "tool.hatch.build.targets." + full[4], full[4], k, false, true
		}
		if full[3] == "hooks" {
			return "tool.hatch.build.hooks." + full[4], "", k, true, true
		}
	case 8:
		if full[3] == "targets" && full[5] == "hooks" {
			return "tool.hatch.build.targets." + full[4] + ".hooks." + full[6], full[4], k, true, true
		}
	}
	return "", "", "", false, false
}

func isPoetrySourceSection(parts []string) bool {
	return len(parts) == 3 && parts[0] == "tool" && parts[1] == "poetry" && parts[2] == "source"
}

func isDefaultPyPISimpleURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	if !strings.EqualFold(u.Hostname(), "pypi.org") {
		return false
	}
	return u.Path == "/simple" || u.Path == "/simple/"
}

// FormatPoetrySourceName returns a safe, secret-redacted label for a Poetry source name.
func FormatPoetrySourceName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if lockfile.IsURIReference(trimmed) || strings.ContainsAny(trimmed, ":?#@") {
		return lockfile.SourceOriginLabel(trimmed)
	}
	return formatYarnSafeLabel(trimmed, 60)
}

func isPyProjectSecuritySection(parts []string) bool {
	if len(parts) == 1 && parts[0] == "build-system" {
		return true
	}
	if _, _, _, ok := isHatchCustomHookSection(parts); ok {
		return true
	}
	if len(parts) == 3 && parts[0] == "tool" {
		switch parts[1] {
		case "hatch":
			return parts[2] == "version"
		case "pdm":
			return parts[2] == "build" || parts[2] == "version"
		case "poetry":
			return parts[2] == "build" || parts[2] == "source"
		case "setuptools":
			return parts[2] == "cmdclass" || parts[2] == "dynamic"
		}
	}
	if len(parts) > 3 && parts[0] == "tool" && parts[1] == "poetry" && parts[2] == "source" {
		return true
	}
	if len(parts) == 4 && parts[0] == "tool" && parts[1] == "setuptools" && parts[2] == "dynamic" {
		return true
	}
	return false
}

// isPyProjectSecurityInlinePrefix identifies ancestor key paths where an inline-table
// assignment (e.g. `tool = { poetry = { build = "evil.py" } }`) could conceal a security section.
func isPyProjectSecurityInlinePrefix(full []string) bool {
	switch len(full) {
	case 1:
		return full[0] == "tool"
	case 2:
		return full[0] == "tool" && (full[1] == "hatch" || full[1] == "pdm" || full[1] == "poetry" || full[1] == "setuptools")
	case 3:
		if full[0] != "tool" {
			return false
		}
		switch full[1] {
		case "hatch":
			return full[2] == "build" || full[2] == "metadata"
		case "setuptools":
			return full[2] == "dynamic"
		}
	case 4:
		return full[0] == "tool" && full[1] == "hatch" &&
			((full[2] == "build" && (full[3] == "hooks" || full[3] == "targets")) ||
				(full[2] == "metadata" && full[3] == "hooks"))
	case 5:
		return full[0] == "tool" && full[1] == "hatch" && full[2] == "build" && (full[3] == "targets" || full[3] == "hooks")
	case 6:
		return full[0] == "tool" && full[1] == "hatch" && full[2] == "build" && full[3] == "targets" && full[5] == "hooks"
	case 7:
		return full[0] == "tool" && full[1] == "hatch" && full[2] == "build" && full[3] == "targets" && full[5] == "hooks"
	}
	return false
}

func isPyProjectSecurityKeyPath(full []string) bool {
	if len(full) == 1 && full[0] == "build-system" {
		return true
	}
	if len(full) == 2 && full[0] == "build-system" {
		return full[1] == "requires" || full[1] == "build-backend" || full[1] == "backend-path"
	}
	if _, _, _, ok := isHatchCustomHookSection(full); ok {
		return true
	}
	if _, _, ok := isHatchBuildHookSection(full); ok {
		return true
	}
	if _, _, _, _, ok := matchHatchBuildDepKey(full); ok {
		return true
	}
	if _, isMeta, _, rest, ok := matchHatchCustomHookPrefix(full); ok && len(rest) == 1 {
		k := rest[0]
		if k == "path" || k == "enable-by-default" {
			return true
		}
		if !isMeta && (k == "dependencies" || k == "require-runtime-dependencies" || k == "require-runtime-features") {
			return true
		}
	}
	if len(full) == 3 && full[0] == "tool" && full[1] == "hatch" && full[2] == "version" {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "hatch" && full[2] == "version" {
		return full[3] == "source" || full[3] == "path" || full[3] == "expression" || full[3] == "search-paths"
	}
	if len(full) == 3 && full[0] == "tool" && full[1] == "pdm" && (full[2] == "build" || full[2] == "version") {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "pdm" && full[2] == "build" {
		return full[3] == "custom-hook" || full[3] == "run-setuptools"
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "pdm" && full[2] == "version" {
		return full[3] == "source" || full[3] == "getter" || full[3] == "version_format"
	}
	if len(full) == 3 && full[0] == "tool" && full[1] == "poetry" && (full[2] == "build" || full[2] == "source") {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "poetry" && full[2] == "build" && full[3] == "script" {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "poetry" && full[2] == "source" && (full[3] == "name" || full[3] == "url") {
		return true
	}
	if len(full) == 3 && full[0] == "tool" && full[1] == "setuptools" && full[2] == "cmdclass" {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "setuptools" && full[2] == "cmdclass" {
		return true
	}
	if len(full) == 4 && full[0] == "tool" && full[1] == "setuptools" && full[2] == "dynamic" {
		return full[3] != "optional-dependencies"
	}
	if len(full) == 5 && full[0] == "tool" && full[1] == "setuptools" && full[2] == "dynamic" && full[4] == "attr" {
		return true
	}
	return false
}

func isValidTOMLBareKey(s string) bool {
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

// unquotePyProjectTOMLString decodes a single-line TOML basic ("...", """...""") or literal
// ('...', ”'...”') string honoring TOML 1.0 escapes (\b, \t, \n, \f, \r, \", \\, \uXXXX, \UXXXXXXXX).
func unquotePyProjectTOMLString(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 {
		return "", errors.New("expected quoted TOML string")
	}
	if strings.HasPrefix(s, "'''") {
		if len(s) < 6 || !strings.HasSuffix(s, "'''") {
			return "", errors.New("unclosed triple-quoted literal TOML string")
		}
		return s[3 : len(s)-3], nil
	}
	if s[0] == '\'' {
		if s[len(s)-1] != '\'' {
			return "", errors.New("unclosed literal TOML string")
		}
		return s[1 : len(s)-1], nil
	}
	isTripleBasic := strings.HasPrefix(s, `"""`)
	var inner string
	if isTripleBasic {
		if len(s) < 6 || !strings.HasSuffix(s, `"""`) {
			return "", errors.New("unclosed triple-quoted basic TOML string")
		}
		inner = s[3 : len(s)-3]
	} else {
		if s[0] != '"' || s[len(s)-1] != '"' {
			return "", errors.New("expected quoted TOML string")
		}
		inner = s[1 : len(s)-1]
	}
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if !isTripleBasic && c == '"' {
			return "", errors.New("unescaped quote in TOML basic string")
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(inner) {
			return "", errors.New("dangling backslash in TOML basic string")
		}
		i++
		switch inner[i] {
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
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case 'u':
			if i+4 >= len(inner) {
				return "", errors.New("truncated \\u escape in TOML string")
			}
			v, err := strconv.ParseUint(inner[i+1:i+5], 16, 32)
			if err != nil || utf16.IsSurrogate(rune(v)) {
				return "", errors.New("invalid \\u escape in TOML string")
			}
			b.WriteRune(rune(v))
			i += 4
		case 'U':
			if i+8 >= len(inner) {
				return "", errors.New("truncated \\U escape in TOML string")
			}
			v, err := strconv.ParseUint(inner[i+1:i+9], 16, 32)
			if err != nil || v > utf8.MaxRune || utf16.IsSurrogate(rune(v)) {
				return "", errors.New("invalid \\U escape in TOML string")
			}
			b.WriteRune(rune(v))
			i += 8
		default:
			return "", errors.New("unsupported escape in TOML basic string")
		}
	}
	return b.String(), nil
}

func splitPyProjectTOMLKeyPath(raw string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false
	flush := func() error {
		if len(parts) >= maxPyProjectKeyDepth {
			return errPyProjectKeyDepth
		}
		seg := strings.TrimSpace(cur.String())
		cur.Reset()
		if seg == "" {
			return errors.New("empty TOML key segment")
		}
		if seg[0] == '"' || seg[0] == '\'' {
			if strings.HasPrefix(seg, `"""`) || strings.HasPrefix(seg, `'''`) {
				return errors.New("triple-quoted TOML key is not valid")
			}
			s, err := unquotePyProjectTOMLString(seg)
			if err != nil {
				return err
			}
			parts = append(parts, s)
			return nil
		}
		if !isValidTOMLBareKey(seg) {
			return errors.New("invalid bare TOML key")
		}
		parts = append(parts, seg)
		return nil
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			cur.WriteByte(c)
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
			cur.WriteByte(c)
			continue
		}
		if c == '.' {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote in TOML key")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return parts, nil
}

type pyTOMLLineScan struct {
	code          string
	beforeFirstML string
	hasML         bool // true if a multi-line triple-quoted string spans across lines
	mlOpen        string
	bracketDelta  int
	braceDelta    int
	err           string
}

// scanPyProjectTOMLLine scans one TOML line, stripping `#` comments outside strings and
// computing net `[`/`]` and `{`/`}` deltas. Single-line triple-quoted strings (opening and
// closing on the same line) remain inline in `code`; only true multi-line triple-quoted
// strings set `hasML` so valid TOML like `build-backend = """setuptools.build_meta"""` works.
func scanPyProjectTOMLLine(line string, inML string) pyTOMLLineScan {
	var r pyTOMLLineScan
	closeML := func(delim string, from int) (int, string) {
		q := delim[0]
		for j := from; j < len(line); j++ {
			c := line[j]
			if q == '"' && c == '\\' {
				j++
				continue
			}
			if c != q {
				continue
			}
			run := 1
			for j+run < len(line) && line[j+run] == q {
				run++
			}
			if run < 3 {
				j += run - 1
				continue
			}
			if run > 5 {
				return -1, "ambiguous run of quotes in triple-quoted TOML string"
			}
			return j + run, ""
		}
		return -1, ""
	}

	i := 0
	if inML != "" {
		r.hasML = true
		end, e := closeML(inML, 0)
		if e != "" {
			r.err = e
			return r
		}
		if end < 0 {
			r.mlOpen = inML
			return r
		}
		i = end
	}

	for i < len(line) {
		c := line[i]
		if c == '#' {
			if !r.hasML {
				r.code = line[:i]
			}
			return r
		}
		if c == '"' || c == '\'' {
			delim := strings.Repeat(string(c), 3)
			if strings.HasPrefix(line[i:], delim) {
				end, e := closeML(delim, i+3)
				if e != "" {
					r.err = e
					return r
				}
				if end < 0 {
					if !r.hasML {
						r.beforeFirstML = line[:i]
					}
					r.hasML = true
					r.mlOpen = delim
					return r
				}
				// Triple-quoted string opened and closed on the same line.
				i = end
				continue
			}
			j := i + 1
			closed := false
			for j < len(line) {
				if c == '"' && line[j] == '\\' {
					j += 2
					continue
				}
				if line[j] == c {
					closed = true
					break
				}
				j++
			}
			if !closed {
				r.err = "unterminated TOML string"
				return r
			}
			i = j + 1
			continue
		}
		switch c {
		case '[':
			r.bracketDelta++
		case ']':
			r.bracketDelta--
		case '{':
			r.braceDelta++
		case '}':
			r.braceDelta--
		}
		i++
	}
	if !r.hasML {
		r.code = line
	}
	return r
}

func parsePyProjectTOMLStringArray(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, errors.New("expected TOML string array")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []string{}, nil
	}
	var out []string
	var cur strings.Builder
	var quote byte
	triple := false
	escaped := false
	flush := func() error {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		if tok == "" {
			return nil
		}
		if len(out) >= maxPyProjectEntries {
			return errors.New("TOML array exceeded safety limit")
		}
		v, err := unquotePyProjectTOMLString(tok)
		if err != nil {
			return err
		}
		out = append(out, v)
		return nil
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if triple {
				if escaped {
					cur.WriteByte(c)
					escaped = false
					continue
				}
				if c == '\\' && quote == '"' {
					cur.WriteByte(c)
					escaped = true
					continue
				}
				if c == quote && i+2 < len(inner) && inner[i+1] == quote && inner[i+2] == quote {
					cur.WriteString(inner[i : i+3])
					i += 2
					quote = 0
					triple = false
					continue
				}
				cur.WriteByte(c)
				continue
			}
			cur.WriteByte(c)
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
			if i+2 < len(inner) && inner[i+1] == c && inner[i+2] == c {
				quote = c
				triple = true
				cur.WriteString(inner[i : i+3])
				i += 2
				continue
			}
			quote = c
			triple = false
			cur.WriteByte(c)
			continue
		}
		if c == '[' || c == ']' || c == '{' || c == '}' {
			return nil, errors.New("nested structure not supported in TOML string array")
		}
		if c == ',' {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote in TOML string array")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// parseFlatTOMLInlineTable parses a single-line TOML inline table `{ k = v, ... }`
// returning raw trimmed value strings per key (handling single-line triple quotes too).
func parseFlatTOMLInlineTable(raw string, allowNestedArrays bool) (map[string]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil, errors.New("expected single-line TOML inline table")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := map[string]string{}
	if inner == "" {
		return out, nil
	}
	var parts []string
	var cur strings.Builder
	var quote byte
	triple := false
	escaped := false
	arrDepth := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if triple {
				if escaped {
					cur.WriteByte(c)
					escaped = false
					continue
				}
				if c == '\\' && quote == '"' {
					cur.WriteByte(c)
					escaped = true
					continue
				}
				if c == quote && i+2 < len(inner) && inner[i+1] == quote && inner[i+2] == quote {
					cur.WriteString(inner[i : i+3])
					i += 2
					quote = 0
					triple = false
					continue
				}
				cur.WriteByte(c)
				continue
			}
			cur.WriteByte(c)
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
			if i+2 < len(inner) && inner[i+1] == c && inner[i+2] == c {
				quote = c
				triple = true
				cur.WriteString(inner[i : i+3])
				i += 2
				continue
			}
			quote = c
			triple = false
			cur.WriteByte(c)
			continue
		}
		if c == '{' || c == '}' {
			return nil, errors.New("nested inline table not supported in security section")
		}
		if c == '[' {
			if !allowNestedArrays {
				return nil, errors.New("nested array not supported in inline table")
			}
			arrDepth++
			cur.WriteByte(c)
			continue
		}
		if c == ']' {
			arrDepth--
			if arrDepth < 0 {
				return nil, errors.New("unbalanced bracket in inline table")
			}
			cur.WriteByte(c)
			continue
		}
		if c == ',' && arrDepth == 0 {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 || arrDepth != 0 {
		return nil, errors.New("unclosed quote or array in inline table")
	}
	if strings.TrimSpace(cur.String()) != "" {
		parts = append(parts, cur.String())
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(out) >= maxPyProjectEntries {
			return nil, errors.New("inline table exceeded safety limit")
		}
		eq := indexOutsideTOMLQuotes(p, '=')
		if eq <= 0 {
			return nil, errors.New("invalid entry in inline table")
		}
		kParts, err := splitPyProjectTOMLKeyPath(strings.TrimSpace(p[:eq]))
		if err != nil || len(kParts) != 1 {
			return nil, errors.New("invalid key in inline table")
		}
		k := kParts[0]
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate key %q in inline table", k)
		}
		out[k] = strings.TrimSpace(p[eq+1:])
	}
	return out, nil
}

// parsePyProjectTOMLInlineTableArray parses a TOML array of inline tables (`[{...}, ...]`).
func parsePyProjectTOMLInlineTableArray(raw string) ([]map[string]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, errors.New("expected TOML array of inline tables")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []map[string]string
	var cur strings.Builder
	var quote byte
	triple := false
	escaped := false
	braceDepth := 0
	bracketDepth := 0
	flush := func() error {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		if tok == "" {
			return nil
		}
		if len(out) >= maxPyProjectEntries {
			return errors.New("TOML array exceeded safety limit")
		}
		m, err := parseFlatTOMLInlineTable(tok, true)
		if err != nil {
			return err
		}
		out = append(out, m)
		return nil
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if triple {
				if escaped {
					cur.WriteByte(c)
					escaped = false
					continue
				}
				if c == '\\' && quote == '"' {
					cur.WriteByte(c)
					escaped = true
					continue
				}
				if c == quote && i+2 < len(inner) && inner[i+1] == quote && inner[i+2] == quote {
					cur.WriteString(inner[i : i+3])
					i += 2
					quote = 0
					triple = false
					continue
				}
				cur.WriteByte(c)
				continue
			}
			cur.WriteByte(c)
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
			if i+2 < len(inner) && inner[i+1] == c && inner[i+2] == c {
				quote = c
				triple = true
				cur.WriteString(inner[i : i+3])
				i += 2
				continue
			}
			quote = c
			triple = false
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '{':
			braceDepth++
			cur.WriteByte(c)
		case '}':
			braceDepth--
			if braceDepth < 0 {
				return nil, errors.New("unbalanced brace in inline table array")
			}
			cur.WriteByte(c)
		case '[':
			bracketDepth++
			cur.WriteByte(c)
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return nil, errors.New("unbalanced bracket in inline table array")
			}
			cur.WriteByte(c)
		case ',':
			if braceDepth == 0 && bracketDepth == 0 {
				if err := flush(); err != nil {
					return nil, err
				}
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if quote != 0 || braceDepth != 0 || bracketDepth != 0 {
		return nil, errors.New("unclosed quote or delimiter in inline table array")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func parsePyProjectTOML(relPath string, data []byte) pyProjectParsed {
	res := pyProjectParsed{
		projectOptDeps:     map[string][]string{},
		projectOptDepsLine: map[string]int{},
		projectOptDepsErr:  map[string]string{},
		hatchCustomHooks:   map[string]*pyProjectCustomHook{},
		hatchDepScopes:     map[string]*pyHatchDepScope{},
		setuptoolsCmdclass: map[string]string{},
		setuptoolsDynAttr:  map[string]string{},
		setuptoolsPkgDir:   map[string]string{},
	}
	addErr := func(lineNum int, msg string) {
		res.malformed = append(res.malformed, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "pyproject.toml contains malformed or unsupported syntax in build/hook section",
			Detail:   fmt.Sprintf("line %d: %s", lineNum, msg),
			File:     relPath,
			Line:     lineNum,
		})
	}

	for i := 0; i < len(data); i++ {
		if data[i] == 0 {
			addErr(1, "NUL byte in pyproject.toml")
			return res
		}
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			addErr(1, "unsupported bare-CR line ending")
			return res
		}
	}
	if !utf8.Valid(data) {
		addErr(1, "invalid UTF-8 in pyproject.toml")
		return res
	}

	text := strings.TrimPrefix(string(data), "\uFEFF")
	var sectionParts []string
	seenTableHeaders := map[string]bool{}
	inML := ""
	mlStartLine := 0
	unrelatedBracketDepth := 0
	unrelatedBraceDepth := 0
	unrelatedOpenLine := 0

	inSecArray := false
	bestEffortArrayKind := "" // "", "project-dep", "project-dynamic", "setuptools-find-where"
	var secArrayPath []string
	var secArrayBuf strings.Builder
	secArrayDepth := 0
	secArrayStartLine := 0

	inSecInline := false
	var secInlinePath []string
	var secInlineBuf strings.Builder
	secInlineBraceDepth := 0
	secInlineBracketDepth := 0
	secInlineStartLine := 0

	seenSecKeys := map[string]bool{}
	var curPoetrySource *pyPoetrySource
	hasPoetrySourceArrayTable := false
	ensureHatchHook := func(secKey string, isMetadata bool, targetName string, ln int) *pyProjectCustomHook {
		h := res.hatchCustomHooks[secKey]
		if h == nil {
			h = &pyProjectCustomHook{
				section:            secKey,
				isMetadata:         isMetadata,
				targetName:         targetName,
				path:               "hatch_build.py",
				enableByDefault:    "unset",
				requireRuntimeDeps: "unset",
				line:               ln,
			}
			res.hatchCustomHooks[secKey] = h
		}
		return h
	}
	ensureHatchDepScope := func(scopeKey, targetName string, isHook bool, ln int) *pyHatchDepScope {
		sc := res.hatchDepScopes[scopeKey]
		if sc == nil {
			sc = &pyHatchDepScope{
				scope:              scopeKey,
				targetName:         targetName,
				isHook:             isHook,
				enableByDefault:    "unset",
				requireRuntimeDeps: "unset",
				line:               ln,
			}
			res.hatchDepScopes[scopeKey] = sc
		}
		return sc
	}

	isProjectDepPath := func(full []string) bool {
		return (len(full) == 2 && full[0] == "project" && full[1] == "dependencies") ||
			(len(full) == 3 && full[0] == "project" && full[1] == "optional-dependencies")
	}
	isSetuptoolsFindWherePath := func(full []string) bool {
		return len(full) == 5 && full[0] == "tool" && full[1] == "setuptools" && full[2] == "packages" && full[3] == "find" && full[4] == "where"
	}

	var applySecScalar func(fullPath []string, rawVal string, lineNum int)
	applySecArray := func(fullPath []string, elems []string, lineNum int) {
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "dependencies" {
			res.projectDeps = elems
			res.projectDepsLine = lineNum
			return
		}
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "dynamic" {
			res.projectDynamic = elems
			return
		}
		if len(fullPath) == 3 && fullPath[0] == "project" && fullPath[1] == "optional-dependencies" {
			extra := normalizePEP503Extra(fullPath[2])
			res.projectOptDeps[extra] = elems
			res.projectOptDepsLine[extra] = lineNum
			return
		}
		if isSetuptoolsFindWherePath(fullPath) {
			res.setuptoolsFindWhere = elems
			return
		}
		joined := strings.Join(fullPath, ".")
		if seenSecKeys[joined] {
			addErr(lineNum, fmt.Sprintf("duplicate key %q in security section", joined))
			return
		}
		seenSecKeys[joined] = true
		switch {
		case len(fullPath) == 2 && fullPath[0] == "build-system":
			switch fullPath[1] {
			case "backend-path":
				res.backendPath = elems
				res.backendLine = lineNum
			case "requires":
				res.requires = elems
				res.requiresLine = lineNum
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "hatch" && fullPath[2] == "version" && fullPath[3] == "search-paths":
			res.hatchVersionSearch = elems
			res.hatchVersionSearchLn = lineNum
			if res.hatchVersionLine == 0 {
				res.hatchVersionLine = lineNum
			}
		default:
			if scopeKey, targetName, field, isHook, ok := matchHatchBuildDepKey(fullPath); ok {
				ds := ensureHatchDepScope(scopeKey, targetName, isHook, lineNum)
				switch field {
				case "dependencies":
					ds.dependencies = elems
				case "require-runtime-features":
					ds.requireRuntimeFeats = elems
				case "enable-by-default":
					addErr(lineNum, scopeKey+".enable-by-default must be a boolean")
					return
				}
				if secKey, isMeta, tName, rest, isCust := matchHatchCustomHookPrefix(fullPath); isCust && !isMeta && len(rest) == 1 {
					h := ensureHatchHook(secKey, false, tName, lineNum)
					switch rest[0] {
					case "dependencies":
						h.dependencies = elems
						h.depsLine = lineNum
					case "require-runtime-features":
						h.requireRuntimeFeats = elems
					}
				}
			}
		}
	}

	applyPoetrySourceArray := func(raw string, lineNum int) {
		if hasPoetrySourceArrayTable || seenSecKeys["tool.poetry.source"] {
			addErr(lineNum, "duplicate definition of tool.poetry.source")
			return
		}
		seenSecKeys["tool.poetry.source"] = true
		tables, err := parsePyProjectTOMLInlineTableArray(raw)
		if err != nil {
			addErr(lineNum, "tool.poetry.source: "+err.Error())
			return
		}
		for _, m := range tables {
			if len(res.poetrySources) >= maxPyProjectEntries {
				addErr(lineNum, "tool.poetry.source exceeded safety limit")
				return
			}
			src := &pyPoetrySource{line: lineNum}
			if nv, has := m["name"]; has {
				s, err := unquotePyProjectTOMLString(nv)
				if err != nil {
					addErr(lineNum, "tool.poetry.source.name must be a string")
					return
				}
				src.name = s
			}
			if uv, has := m["url"]; has {
				s, err := unquotePyProjectTOMLString(uv)
				if err != nil {
					addErr(lineNum, "tool.poetry.source.url must be a string")
					return
				}
				src.url = s
			}
			res.poetrySources = append(res.poetrySources, src)
		}
	}

	applySecScalar = func(fullPath []string, rawVal string, lineNum int) {
		if len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "poetry" && fullPath[2] == "source" {
			if curPoetrySource == nil {
				addErr(lineNum, "tool.poetry.source must be an array of tables")
				return
			}
			field := fullPath[3]
			if curPoetrySource.seenKeys[field] {
				addErr(lineNum, fmt.Sprintf("duplicate key %q in [[tool.poetry.source]]", field))
				return
			}
			curPoetrySource.seenKeys[field] = true
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "tool.poetry.source."+field+" must be a string")
				return
			}
			switch field {
			case "name":
				curPoetrySource.name = s
			case "url":
				curPoetrySource.url = s
				curPoetrySource.line = lineNum
			}
			return
		}
		joined := strings.Join(fullPath, ".")
		if seenSecKeys[joined] {
			addErr(lineNum, fmt.Sprintf("duplicate key %q in security section", joined))
			return
		}
		seenSecKeys[joined] = true

		switch {
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "poetry" && fullPath[2] == "source":
			addErr(lineNum, "tool.poetry.source must be an array of tables")
			return
		case len(fullPath) == 1 && fullPath[0] == "build-system":
			m, err := parseFlatTOMLInlineTable(rawVal, true)
			if err != nil {
				addErr(lineNum, "unsupported inline table for build-system: "+err.Error())
				return
			}
			for bk, bv := range m {
				child := []string{"build-system", bk}
				if !isPyProjectSecurityKeyPath(child) {
					continue
				}
				if strings.HasPrefix(bv, "[") {
					elems, err := parsePyProjectTOMLStringArray(bv)
					if err != nil {
						addErr(lineNum, "build-system."+bk+": "+err.Error())
						return
					}
					applySecArray(child, elems, lineNum)
				} else {
					applySecScalar(child, bv, lineNum)
				}
			}
		case len(fullPath) == 2 && fullPath[0] == "build-system" && fullPath[1] == "build-backend":
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "build-backend must be a string")
				return
			}
			res.buildBackend = s
			res.hasExplicitBackend = true
			if res.backendLine == 0 {
				res.backendLine = lineNum
			}
		case len(fullPath) == 2 && fullPath[0] == "build-system" && (fullPath[1] == "backend-path" || fullPath[1] == "requires"):
			addErr(lineNum, fullPath[1]+" must be an array of strings")
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "poetry" && fullPath[2] == "build":
			if strings.HasPrefix(rawVal, "{") {
				m, err := parseFlatTOMLInlineTable(rawVal, false)
				if err != nil {
					addErr(lineNum, "unsupported inline table for tool.poetry.build: "+err.Error())
					return
				}
				if sv, has := m["script"]; has {
					s, err := unquotePyProjectTOMLString(sv)
					if err != nil {
						addErr(lineNum, "tool.poetry.build.script must be a string")
						return
					}
					res.poetryBuildScript = s
					res.poetryBuildLine = lineNum
				}
				return
			}
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "tool.poetry.build must be a string or table")
				return
			}
			res.poetryBuildScript = s
			res.poetryBuildLine = lineNum
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "poetry" && fullPath[2] == "build" && fullPath[3] == "script":
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "tool.poetry.build.script must be a string")
				return
			}
			res.poetryBuildScript = s
			res.poetryBuildLine = lineNum
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "hatch" && fullPath[2] == "version":
			m, err := parseFlatTOMLInlineTable(rawVal, true)
			if err != nil {
				addErr(lineNum, "unsupported inline table for tool.hatch.version: "+err.Error())
				return
			}
			for hk, hv := range m {
				child := []string{"tool", "hatch", "version", hk}
				if !isPyProjectSecurityKeyPath(child) {
					continue
				}
				if strings.HasPrefix(hv, "[") {
					elems, err := parsePyProjectTOMLStringArray(hv)
					if err != nil {
						addErr(lineNum, "tool.hatch.version."+hk+": "+err.Error())
						return
					}
					applySecArray(child, elems, lineNum)
				} else {
					applySecScalar(child, hv, lineNum)
				}
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "hatch" && fullPath[2] == "version":
			switch fullPath[3] {
			case "source":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.hatch.version.source must be a string")
					return
				}
				res.hatchVersionSrc = s
				if res.hatchVersionLine == 0 {
					res.hatchVersionLine = lineNum
				}
			case "path":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.hatch.version.path must be a string")
					return
				}
				res.hatchVersionPath = s
				if res.hatchVersionLine == 0 {
					res.hatchVersionLine = lineNum
				}
			case "expression":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.hatch.version.expression must be a string")
					return
				}
				res.hatchVersionExpr = s
				if res.hatchVersionLine == 0 {
					res.hatchVersionLine = lineNum
				}
			case "search-paths":
				addErr(lineNum, "tool.hatch.version.search-paths must be an array of strings")
			}
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "pdm" && fullPath[2] == "build":
			m, err := parseFlatTOMLInlineTable(rawVal, true)
			if err != nil {
				addErr(lineNum, "unsupported inline table for tool.pdm.build: "+err.Error())
				return
			}
			for pk, pv := range m {
				if pk == "package-dir" {
					if s, err := unquotePyProjectTOMLString(pv); err == nil {
						res.pdmPkgDir = s
					}
					continue
				}
				child := []string{"tool", "pdm", "build", pk}
				if !isPyProjectSecurityKeyPath(child) {
					continue
				}
				applySecScalar(child, pv, lineNum)
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "pdm" && fullPath[2] == "build":
			switch fullPath[3] {
			case "custom-hook":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.pdm.build.custom-hook must be a string")
					return
				}
				res.pdmCustomHook = s
				res.pdmCustomHookLn = lineNum
			case "run-setuptools":
				if rawVal == "true" {
					res.pdmRunSetuptools = true
					res.pdmRunSetupLn = lineNum
				} else if rawVal != "false" {
					addErr(lineNum, "tool.pdm.build.run-setuptools must be a boolean")
				}
			}
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "pdm" && fullPath[2] == "version":
			m, err := parseFlatTOMLInlineTable(rawVal, true)
			if err != nil {
				addErr(lineNum, "unsupported inline table for tool.pdm.version: "+err.Error())
				return
			}
			for pk, pv := range m {
				child := []string{"tool", "pdm", "version", pk}
				if !isPyProjectSecurityKeyPath(child) {
					continue
				}
				applySecScalar(child, pv, lineNum)
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "pdm" && fullPath[2] == "version":
			switch fullPath[3] {
			case "source":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.pdm.version.source must be a string")
					return
				}
				res.pdmVersionSrc = s
				if res.pdmVersionLine == 0 {
					res.pdmVersionLine = lineNum
				}
			case "getter":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.pdm.version.getter must be a string")
					return
				}
				res.pdmVersionGetter = s
				if res.pdmVersionLine == 0 {
					res.pdmVersionLine = lineNum
				}
			case "version_format":
				s, err := unquotePyProjectTOMLString(rawVal)
				if err != nil {
					addErr(lineNum, "tool.pdm.version.version_format must be a string")
					return
				}
				res.pdmVersionFormat = s
				res.pdmVersionFmtLine = lineNum
				if res.pdmVersionLine == 0 {
					res.pdmVersionLine = lineNum
				}
			}
		case len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "cmdclass":
			m, err := parseFlatTOMLInlineTable(rawVal, false)
			if err != nil {
				addErr(lineNum, "unsupported inline table for tool.setuptools.cmdclass: "+err.Error())
				return
			}
			for ck, cv := range m {
				s, err := unquotePyProjectTOMLString(cv)
				if err != nil {
					addErr(lineNum, "tool.setuptools.cmdclass entry must be a string")
					continue
				}
				res.setuptoolsCmdclass[ck] = s
				if res.setuptoolsCmdLine == 0 {
					res.setuptoolsCmdLine = lineNum
				}
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "cmdclass":
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "tool.setuptools.cmdclass entry must be a string")
				return
			}
			res.setuptoolsCmdclass[fullPath[3]] = s
			if res.setuptoolsCmdLine == 0 {
				res.setuptoolsCmdLine = lineNum
			}
		case len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "dynamic":
			if strings.HasPrefix(rawVal, "{") {
				m, err := parseFlatTOMLInlineTable(rawVal, true)
				if err != nil {
					addErr(lineNum, "unsupported inline table in tool.setuptools.dynamic: "+err.Error())
					return
				}
				if av, has := m["attr"]; has {
					s, err := unquotePyProjectTOMLString(av)
					if err != nil {
						addErr(lineNum, "tool.setuptools.dynamic."+fullPath[3]+".attr must be a string")
						return
					}
					res.setuptoolsDynAttr[fullPath[3]] = s
					if res.setuptoolsDynLine == 0 {
						res.setuptoolsDynLine = lineNum
					}
				}
			}
		case len(fullPath) == 5 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "dynamic" && fullPath[4] == "attr":
			s, err := unquotePyProjectTOMLString(rawVal)
			if err != nil {
				addErr(lineNum, "tool.setuptools.dynamic."+fullPath[3]+".attr must be a string")
				return
			}
			res.setuptoolsDynAttr[fullPath[3]] = s
			if res.setuptoolsDynLine == 0 {
				res.setuptoolsDynLine = lineNum
			}
		default:
			if secKey, isMeta, targetName, ok := isHatchCustomHookSection(fullPath); ok {
				m, err := parseFlatTOMLInlineTable(rawVal, true)
				if err != nil {
					addErr(lineNum, "unsupported inline table for "+secKey+": "+err.Error())
					return
				}
				h := ensureHatchHook(secKey, isMeta, targetName, lineNum)
				if pv, has := m["path"]; has {
					s, err := unquotePyProjectTOMLString(pv)
					if err != nil {
						addErr(lineNum, secKey+".path must be a string")
						return
					}
					if s != "" {
						h.path = s
					}
				}
				if ev, has := m["enable-by-default"]; has {
					if ev == "true" || ev == "false" {
						h.enableByDefault = ev
					} else {
						addErr(lineNum, secKey+".enable-by-default must be a boolean")
					}
				}
				if !isMeta {
					ds := ensureHatchDepScope(secKey, targetName, true, lineNum)
					if h.enableByDefault != "unset" {
						ds.enableByDefault = h.enableByDefault
					}
					if dv, has := m["dependencies"]; has {
						elems, err := parsePyProjectTOMLStringArray(dv)
						if err != nil {
							addErr(lineNum, secKey+".dependencies: "+err.Error())
							return
						}
						h.dependencies = elems
						h.depsLine = lineNum
						ds.dependencies = elems
					}
					if rv, has := m["require-runtime-dependencies"]; has {
						if rv == "true" || rv == "false" {
							h.requireRuntimeDeps = rv
							ds.requireRuntimeDeps = rv
						} else {
							addErr(lineNum, secKey+".require-runtime-dependencies must be a boolean")
						}
					}
					if fv, has := m["require-runtime-features"]; has {
						elems, err := parsePyProjectTOMLStringArray(fv)
						if err != nil {
							addErr(lineNum, secKey+".require-runtime-features: "+err.Error())
							return
						}
						h.requireRuntimeFeats = elems
						ds.requireRuntimeFeats = elems
					}
				}
				return
			}
			if scopeKey, targetName, ok := isHatchBuildHookSection(fullPath); ok {
				m, err := parseFlatTOMLInlineTable(rawVal, true)
				if err != nil {
					addErr(lineNum, "unsupported inline table for "+scopeKey+": "+err.Error())
					return
				}
				if ev, has := m["enable-by-default"]; has {
					if ev == "true" || ev == "false" {
						ds := ensureHatchDepScope(scopeKey, targetName, true, lineNum)
						ds.enableByDefault = ev
					} else {
						addErr(lineNum, scopeKey+".enable-by-default must be a boolean")
					}
				}
				if dv, has := m["dependencies"]; has {
					elems, err := parsePyProjectTOMLStringArray(dv)
					if err != nil {
						addErr(lineNum, scopeKey+".dependencies: "+err.Error())
						return
					}
					ds := ensureHatchDepScope(scopeKey, targetName, true, lineNum)
					ds.dependencies = elems
				}
				if rv, has := m["require-runtime-dependencies"]; has {
					if rv == "true" || rv == "false" {
						ds := ensureHatchDepScope(scopeKey, targetName, true, lineNum)
						ds.requireRuntimeDeps = rv
					} else {
						addErr(lineNum, scopeKey+".require-runtime-dependencies must be a boolean")
					}
				}
				if fv, has := m["require-runtime-features"]; has {
					elems, err := parsePyProjectTOMLStringArray(fv)
					if err != nil {
						addErr(lineNum, scopeKey+".require-runtime-features: "+err.Error())
						return
					}
					ds := ensureHatchDepScope(scopeKey, targetName, true, lineNum)
					ds.requireRuntimeFeats = elems
				}
				return
			}
			if scopeKey, targetName, field, isHook, ok := matchHatchBuildDepKey(fullPath); ok {
				ds := ensureHatchDepScope(scopeKey, targetName, isHook, lineNum)
				switch field {
				case "dependencies", "require-runtime-features":
					addErr(lineNum, scopeKey+"."+field+" must be an array of strings")
				case "require-runtime-dependencies":
					if rawVal == "true" || rawVal == "false" {
						ds.requireRuntimeDeps = rawVal
						if secKey, isMeta, tName, rest, isCust := matchHatchCustomHookPrefix(fullPath); isCust && !isMeta && len(rest) == 1 {
							h := ensureHatchHook(secKey, false, tName, lineNum)
							h.requireRuntimeDeps = rawVal
						}
					} else {
						addErr(lineNum, scopeKey+".require-runtime-dependencies must be a boolean")
					}
				case "enable-by-default":
					if rawVal == "true" || rawVal == "false" {
						ds.enableByDefault = rawVal
						if secKey, isMeta, tName, rest, isCust := matchHatchCustomHookPrefix(fullPath); isCust && !isMeta && len(rest) == 1 {
							h := ensureHatchHook(secKey, false, tName, lineNum)
							h.enableByDefault = rawVal
						}
					} else {
						addErr(lineNum, scopeKey+".enable-by-default must be a boolean")
					}
				}
				return
			}
			if secKey, isMeta, targetName, rest, ok := matchHatchCustomHookPrefix(fullPath); ok && len(rest) == 1 {
				h := ensureHatchHook(secKey, isMeta, targetName, lineNum)
				switch rest[0] {
				case "path":
					s, err := unquotePyProjectTOMLString(rawVal)
					if err != nil {
						addErr(lineNum, secKey+".path must be a string")
						return
					}
					if s != "" {
						h.path = s
					}
				case "enable-by-default":
					if rawVal == "true" || rawVal == "false" {
						h.enableByDefault = rawVal
					} else {
						addErr(lineNum, secKey+".enable-by-default must be a boolean")
					}
				}
			}
		}
	}

	updateUnrelatedDepth := func(bd, brd, ln int) bool {
		wasZero := unrelatedBracketDepth == 0 && unrelatedBraceDepth == 0
		unrelatedBracketDepth += bd
		unrelatedBraceDepth += brd
		if unrelatedBracketDepth < 0 || unrelatedBraceDepth < 0 {
			addErr(ln, "unbalanced array or inline table delimiters in pyproject.toml")
			return false
		}
		if wasZero && (unrelatedBracketDepth > 0 || unrelatedBraceDepth > 0) {
			unrelatedOpenLine = ln
		}
		return true
	}

	recordBestEffortErr := func(kind string, fullPath []string, msg string) {
		switch kind {
		case "project-dep":
			if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "dependencies" {
				res.projectDepsErr = msg
			} else if len(fullPath) == 3 && fullPath[0] == "project" && fullPath[1] == "optional-dependencies" {
				res.projectOptDepsErr[normalizePEP503Extra(fullPath[2])] = msg
			}
		case "project-dynamic":
			res.projectDynamicErr = msg
		case "setuptools-find-where":
			res.setuptoolsFindWhereErr = msg
		}
	}

	lineNum := 0
	for pos := 0; pos <= len(text); {
		lineNum++
		if lineNum > maxPyProjectLines {
			addErr(lineNum, "pyproject.toml exceeded line limit")
			return res
		}
		nl := strings.IndexByte(text[pos:], '\n')
		var rawLine string
		if nl < 0 {
			rawLine = text[pos:]
			pos = len(text) + 1
		} else {
			rawLine = text[pos : pos+nl]
			pos += nl + 1
		}
		rawLine = strings.TrimSuffix(rawLine, "\r")

		wasInML := inML != ""
		if !wasInML && (strings.HasPrefix(rawLine, "<<<<<<<") || strings.HasPrefix(rawLine, "=======") || strings.HasPrefix(rawLine, ">>>>>>>")) {
			addErr(lineNum, "git conflict marker in pyproject.toml")
			return res
		}
		sc := scanPyProjectTOMLLine(rawLine, inML)
		if sc.err != "" {
			if isPyProjectSecuritySection(sectionParts) || (inSecArray && bestEffortArrayKind == "") || inSecInline || wasInML || sc.hasML {
				addErr(lineNum, sc.err)
				return res
			}
			if bestEffortArrayKind != "" {
				recordBestEffortErr(bestEffortArrayKind, secArrayPath, sc.err)
				inSecArray = false
				bestEffortArrayKind = ""
				secArrayPath = nil
				secArrayBuf.Reset()
			}
			if len(sectionParts) >= 3 && sectionParts[0] == "tool" && sectionParts[1] == "setuptools" && sectionParts[2] == "package-dir" {
				res.setuptoolsPkgDirErr = sc.err
			} else if len(sectionParts) >= 3 && sectionParts[0] == "tool" && sectionParts[1] == "setuptools" && sectionParts[2] == "packages" {
				res.setuptoolsFindWhereErr = sc.err
			} else if len(sectionParts) >= 1 && sectionParts[0] == "project" {
				if len(sectionParts) >= 2 && sectionParts[1] == "optional-dependencies" {
					res.projectOptDepsAllErr = sc.err
				} else {
					res.projectDepsErr = sc.err
					res.projectDynamicErr = sc.err
					res.projectNameErr = sc.err
				}
			}
			continue
		}
		if !wasInML && sc.mlOpen != "" {
			mlStartLine = lineNum
		}
		inML = sc.mlOpen

		if sc.hasML {
			if inSecInline {
				addErr(lineNum, "multiline triple-quoted string inside security inline table is not supported")
				return res
			}
			if inSecArray {
				if bestEffortArrayKind != "" {
					recordBestEffortErr(bestEffortArrayKind, secArrayPath, "multiline triple-quoted string in array")
					inSecArray = false
					bestEffortArrayKind = ""
					secArrayPath = nil
					secArrayBuf.Reset()
					if !updateUnrelatedDepth(secArrayDepth+sc.bracketDelta, sc.braceDelta, lineNum) {
						return res
					}
					secArrayDepth = 0
					continue
				}
				addErr(lineNum, "multiline triple-quoted string inside security array is not supported")
				return res
			}
			if !wasInML && unrelatedBracketDepth == 0 && unrelatedBraceDepth == 0 {
				pre := strings.TrimSpace(sc.beforeFirstML)
				if strings.HasPrefix(pre, "[") {
					addErr(lineNum, "triple-quoted string in TOML table header is not supported")
					return res
				}
				if eq := indexOutsideTOMLQuotes(pre, '='); eq > 0 {
					kp, err := splitPyProjectTOMLKeyPath(strings.TrimSpace(pre[:eq]))
					if err != nil {
						if errors.Is(err, errPyProjectKeyDepth) {
							addErr(lineNum, err.Error())
							return res
						}
						if isPyProjectSecuritySection(sectionParts) {
							addErr(lineNum, "unsupported key syntax before multiline string in security section")
							return res
						}
					} else if len(sectionParts)+len(kp) > maxPyProjectKeyDepth {
						addErr(lineNum, errPyProjectKeyDepth.Error())
						return res
					} else {
						fp := append(append([]string(nil), sectionParts...), kp...)
						if secKey, isMeta, targetName, _, ok := matchHatchCustomHookPrefix(fp); ok {
							ensureHatchHook(secKey, isMeta, targetName, lineNum)
						}
						if len(fp) == 2 && fp[0] == "project" {
							switch fp[1] {
							case "name":
								res.projectNameErr = "multiline triple-quoted string in project.name"
							case "version":
								res.hasStaticVersion = true
							case "dynamic":
								res.projectDynamicErr = "multiline triple-quoted string in project.dynamic"
							}
						}
						if isProjectDepPath(fp) {
							recordBestEffortErr("project-dep", fp, "multiline triple-quoted string in project dependency")
						}
						if len(fp) >= 3 && fp[0] == "tool" && fp[1] == "setuptools" && fp[2] == "package-dir" {
							res.setuptoolsPkgDirErr = "multiline triple-quoted string in tool.setuptools.package-dir"
						}
						if len(fp) >= 3 && fp[0] == "tool" && fp[1] == "setuptools" && fp[2] == "packages" {
							res.setuptoolsFindWhereErr = "multiline triple-quoted string in tool.setuptools.packages"
						}
						if isPyProjectSecurityKeyPath(fp) || isPyProjectSecurityInlinePrefix(fp) {
							addErr(lineNum, "multiline triple-quoted string in security key is not supported")
							return res
						}
					}
				}
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}

		line := strings.TrimSpace(sc.code)
		if line == "" {
			continue
		}

		if inSecInline {
			secInlineBuf.WriteByte(' ')
			secInlineBuf.WriteString(line)
			secInlineBraceDepth += sc.braceDelta
			secInlineBracketDepth += sc.bracketDelta
			if secInlineBraceDepth < 0 || secInlineBracketDepth < 0 {
				addErr(lineNum, "unbalanced delimiters in security inline table")
				return res
			}
			if secInlineBraceDepth == 0 && secInlineBracketDepth == 0 {
				applySecScalar(secInlinePath, secInlineBuf.String(), secInlineStartLine)
				inSecInline = false
				secInlinePath = nil
				secInlineBuf.Reset()
			}
			continue
		}

		if inSecArray {
			secArrayBuf.WriteByte(' ')
			secArrayBuf.WriteString(line)
			secArrayDepth += sc.bracketDelta
			if secArrayDepth < 0 {
				if bestEffortArrayKind != "" {
					recordBestEffortErr(bestEffortArrayKind, secArrayPath, "unbalanced brackets in array")
					inSecArray = false
					bestEffortArrayKind = ""
					secArrayPath = nil
					secArrayBuf.Reset()
					continue
				}
				addErr(lineNum, "unbalanced array brackets in security section")
				return res
			}
			if secArrayDepth == 0 {
				if isPoetrySourceSection(secArrayPath) {
					applyPoetrySourceArray(secArrayBuf.String(), secArrayStartLine)
				} else {
					elems, err := parsePyProjectTOMLStringArray(secArrayBuf.String())
					if err != nil {
						if bestEffortArrayKind != "" {
							recordBestEffortErr(bestEffortArrayKind, secArrayPath, err.Error())
						} else {
							addErr(secArrayStartLine, err.Error())
						}
					} else {
						applySecArray(secArrayPath, elems, secArrayStartLine)
					}
				}
				inSecArray = false
				bestEffortArrayKind = ""
				secArrayPath = nil
				secArrayBuf.Reset()
			}
			continue
		}

		if unrelatedBracketDepth > 0 || unrelatedBraceDepth > 0 {
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}

		if strings.HasPrefix(line, "[") {
			curPoetrySource = nil
			inner := ""
			isArrayTable := false
			if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
				inner = strings.TrimSpace(line[2 : len(line)-2])
				isArrayTable = true
			} else if strings.HasSuffix(line, "]") {
				inner = strings.TrimSpace(line[1 : len(line)-1])
			} else {
				addErr(lineNum, "malformed TOML table header")
				return res
			}
			parts, err := splitPyProjectTOMLKeyPath(inner)
			if err != nil {
				addErr(lineNum, "unsupported TOML table header: "+err.Error())
				return res
			}
			if isPoetrySourceSection(parts) {
				if !isArrayTable {
					addErr(lineNum, "table header [tool.poetry.source] must use [[tool.poetry.source]] array-of-tables syntax")
					return res
				}
				if seenSecKeys["tool.poetry.source"] {
					addErr(lineNum, "duplicate definition of tool.poetry.source")
					return res
				}
				if len(res.poetrySources) >= maxPyProjectEntries {
					addErr(lineNum, "tool.poetry.source exceeded safety limit")
					return res
				}
				hasPoetrySourceArrayTable = true
				curPoetrySource = &pyPoetrySource{line: lineNum, seenKeys: map[string]bool{}}
				res.poetrySources = append(res.poetrySources, curPoetrySource)
				sectionParts = parts
				continue
			}
			if len(parts) > 3 && parts[0] == "tool" && parts[1] == "poetry" && parts[2] == "source" {
				addErr(lineNum, "unsupported sub-table under tool.poetry.source")
				return res
			}
			if isArrayTable && isPyProjectSecuritySection(parts) {
				addErr(lineNum, "array-of-tables syntax not supported for security section")
				return res
			}
			if !isArrayTable {
				hdrKey := strings.Join(parts, "\x00")
				if seenTableHeaders[hdrKey] && isPyProjectSecuritySection(parts) {
					addErr(lineNum, fmt.Sprintf("duplicate TOML table header [%s]", strings.Join(parts, ".")))
					return res
				}
				seenTableHeaders[hdrKey] = true
				if len(parts) == 1 && parts[0] == "project" {
					res.hasProjectTable = true
				}
				if secKey, isMeta, targetName, _, ok := matchHatchCustomHookPrefix(parts); ok {
					ensureHatchHook(secKey, isMeta, targetName, lineNum)
				}
			}
			sectionParts = parts
			continue
		}

		eq := indexOutsideTOMLQuotes(line, '=')
		if eq <= 0 {
			if isPyProjectSecuritySection(sectionParts) {
				addErr(lineNum, "malformed assignment in security section")
			}
			continue
		}
		rawKey := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		keyParts, err := splitPyProjectTOMLKeyPath(rawKey)
		if err != nil {
			if errors.Is(err, errPyProjectKeyDepth) {
				addErr(lineNum, err.Error())
				return res
			}
			if isPyProjectSecuritySection(sectionParts) || isPyProjectSecurityInlinePrefix(sectionParts) {
				addErr(lineNum, "unsupported key syntax in security section")
				return res
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(sectionParts)+len(keyParts) > maxPyProjectKeyDepth {
			addErr(lineNum, errPyProjectKeyDepth.Error())
			return res
		}
		fullPath := make([]string, 0, len(sectionParts)+len(keyParts))
		fullPath = append(fullPath, sectionParts...)
		fullPath = append(fullPath, keyParts...)

		// Any dotted key under Hatchling custom hook implicitly creates the `custom` table.
		if secKey, isMeta, targetName, _, ok := matchHatchCustomHookPrefix(fullPath); ok {
			ensureHatchHook(secKey, isMeta, targetName, lineNum)
		}

		// Capture [project] metadata (name, version, dynamic, dependencies, optional-dependencies)
		// best-effort so Hatchling runtime-dep/self-extra expansion and PDM dynamic-version checks
		// work accurately without causing false VLT014s on unrelated projects.
		if len(fullPath) == 1 && fullPath[0] == "project" && strings.HasPrefix(val, "{") {
			res.hasProjectTable = true
			res.projectNameErr = "inline table for [project] is not supported"
			res.projectDynamicErr = "inline table for [project] is not supported"
			res.projectDepsErr = "inline table for [project] is not supported"
			res.projectOptDepsAllErr = "inline table for [project] is not supported"
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) >= 2 && fullPath[0] == "project" {
			res.hasProjectTable = true
		}
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "name" {
			if s, err := unquotePyProjectTOMLString(val); err == nil {
				res.projectName = normalizePEP503Extra(s)
			} else {
				res.projectNameErr = err.Error()
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "version" {
			res.hasStaticVersion = true
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "dynamic" {
			if strings.HasPrefix(val, "[") {
				if sc.bracketDelta > 0 {
					inSecArray = true
					bestEffortArrayKind = "project-dynamic"
					secArrayPath = fullPath
					secArrayStartLine = lineNum
					secArrayBuf.Reset()
					secArrayBuf.WriteString(val)
					secArrayDepth = sc.bracketDelta
					continue
				}
				if sc.bracketDelta == 0 {
					elems, err := parsePyProjectTOMLStringArray(val)
					if err != nil {
						res.projectDynamicErr = err.Error()
					} else {
						res.projectDynamic = elems
					}
					continue
				}
			}
			res.projectDynamicErr = "project.dynamic must be an array of strings"
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 2 && fullPath[0] == "project" && fullPath[1] == "optional-dependencies" && strings.HasPrefix(val, "{") {
			if sc.braceDelta == 0 {
				if m, err := parseFlatTOMLInlineTable(val, true); err == nil {
					for ek, ev := range m {
						extra := normalizePEP503Extra(ek)
						elems, err := parsePyProjectTOMLStringArray(ev)
						if err != nil {
							res.projectOptDepsErr[extra] = err.Error()
						} else {
							res.projectOptDeps[extra] = elems
							res.projectOptDepsLine[extra] = lineNum
						}
					}
				} else {
					res.projectOptDepsAllErr = err.Error()
				}
			} else {
				res.projectOptDepsAllErr = "multiline inline table for project.optional-dependencies"
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if isProjectDepPath(fullPath) {
			if strings.HasPrefix(val, "[") {
				if sc.bracketDelta > 0 {
					inSecArray = true
					bestEffortArrayKind = "project-dep"
					secArrayPath = fullPath
					secArrayStartLine = lineNum
					secArrayBuf.Reset()
					secArrayBuf.WriteString(val)
					secArrayDepth = sc.bracketDelta
					continue
				}
				if sc.bracketDelta == 0 {
					elems, err := parsePyProjectTOMLStringArray(val)
					if err != nil {
						recordBestEffortErr("project-dep", fullPath, err.Error())
					} else {
						applySecArray(fullPath, elems, lineNum)
					}
					continue
				}
			}
			recordBestEffortErr("project-dep", fullPath, "unsupported project dependency syntax")
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}

		// Capture optional [tool.setuptools.package-dir], [tool.setuptools.packages.find] where,
		// and [tool.pdm.build] package-dir best-effort (failing closed only when active).
		if len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "pdm" && fullPath[2] == "build" && fullPath[3] == "package-dir" {
			if s, err := unquotePyProjectTOMLString(val); err == nil {
				res.pdmPkgDir = s
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "package-dir" {
			if s, err := unquotePyProjectTOMLString(val); err == nil {
				res.setuptoolsPkgDir[fullPath[3]] = s
			} else {
				res.setuptoolsPkgDirErr = err.Error()
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "package-dir" {
			if strings.HasPrefix(val, "{") {
				if sc.braceDelta != 0 {
					res.setuptoolsPkgDirErr = "multiline inline table for tool.setuptools.package-dir"
				} else if m, err := parseFlatTOMLInlineTable(val, false); err == nil {
					for pk, pv := range m {
						if s, err := unquotePyProjectTOMLString(pv); err == nil {
							res.setuptoolsPkgDir[pk] = s
						} else {
							res.setuptoolsPkgDirErr = err.Error()
						}
					}
				} else {
					res.setuptoolsPkgDirErr = err.Error()
				}
			} else {
				res.setuptoolsPkgDirErr = "tool.setuptools.package-dir must be a table"
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "packages" && strings.HasPrefix(val, "{") {
			res.setuptoolsFindWhereErr = "inline table for tool.setuptools.packages is not supported"
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "packages" && fullPath[3] == "find" {
			if strings.HasPrefix(val, "{") {
				if sc.braceDelta != 0 {
					res.setuptoolsFindWhereErr = "multiline inline table for tool.setuptools.packages.find"
				} else if m, err := parseFlatTOMLInlineTable(val, true); err == nil {
					if wv, has := m["where"]; has {
						if elems, err := parsePyProjectTOMLStringArray(wv); err == nil {
							res.setuptoolsFindWhere = elems
						} else {
							res.setuptoolsFindWhereErr = "tool.setuptools.packages.find.where: " + err.Error()
						}
					}
				} else {
					res.setuptoolsFindWhereErr = err.Error()
				}
			} else {
				res.setuptoolsFindWhereErr = "tool.setuptools.packages.find must be a table"
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}
		if isSetuptoolsFindWherePath(fullPath) {
			if strings.HasPrefix(val, "[") {
				if sc.bracketDelta > 0 {
					inSecArray = true
					bestEffortArrayKind = "setuptools-find-where"
					secArrayPath = fullPath
					secArrayStartLine = lineNum
					secArrayBuf.Reset()
					secArrayBuf.WriteString(val)
					secArrayDepth = sc.bracketDelta
					continue
				}
				if sc.bracketDelta == 0 {
					elems, err := parsePyProjectTOMLStringArray(val)
					if err != nil {
						res.setuptoolsFindWhereErr = err.Error()
					} else {
						res.setuptoolsFindWhere = elems
					}
					continue
				}
			}
			res.setuptoolsFindWhereErr = "tool.setuptools.packages.find.where must be an array of strings"
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}

		if !isPyProjectSecurityKeyPath(fullPath) {
			if strings.HasPrefix(val, "{") && isPyProjectSecurityInlinePrefix(fullPath) {
				addErr(lineNum, "inline table not supported for "+strings.Join(fullPath, "."))
				return res
			}
			if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
				return res
			}
			continue
		}

		if val == "" {
			addErr(lineNum, "missing value for security key")
			continue
		}

		if strings.HasPrefix(val, "[") {
			if sc.bracketDelta < 0 {
				addErr(lineNum, "unbalanced array brackets in security section")
				return res
			}
			if sc.bracketDelta > 0 {
				inSecArray = true
				bestEffortArrayKind = ""
				secArrayPath = fullPath
				secArrayStartLine = lineNum
				secArrayBuf.Reset()
				secArrayBuf.WriteString(val)
				secArrayDepth = sc.bracketDelta
				continue
			}
			if isPoetrySourceSection(fullPath) {
				applyPoetrySourceArray(val, lineNum)
				continue
			}
			elems, err := parsePyProjectTOMLStringArray(val)
			if err != nil {
				addErr(lineNum, err.Error())
				continue
			}
			applySecArray(fullPath, elems, lineNum)
			continue
		}

		if strings.HasPrefix(val, "{") {
			_, _, _, isHatchCustom := isHatchCustomHookSection(fullPath)
			_, _, isHatchBuildHook := isHatchBuildHookSection(fullPath)
			isAllowedInline := isHatchCustom || isHatchBuildHook ||
				(len(fullPath) == 1 && fullPath[0] == "build-system") ||
				(len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "hatch" && fullPath[2] == "version") ||
				(len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "pdm" && (fullPath[2] == "build" || fullPath[2] == "version")) ||
				(len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "poetry" && fullPath[2] == "build") ||
				(len(fullPath) == 3 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "cmdclass") ||
				(len(fullPath) == 4 && fullPath[0] == "tool" && fullPath[1] == "setuptools" && fullPath[2] == "dynamic")
			if !isAllowedInline {
				addErr(lineNum, "inline table not supported for "+strings.Join(fullPath, "."))
				if !updateUnrelatedDepth(sc.bracketDelta, sc.braceDelta, lineNum) {
					return res
				}
				continue
			}
			if sc.braceDelta < 0 || sc.bracketDelta < 0 {
				addErr(lineNum, "unbalanced delimiters in security inline table")
				return res
			}
			if sc.braceDelta > 0 || sc.bracketDelta > 0 {
				// Valid TOML 1.0 permits newlines/comments inside `[...]` arrays nested in `{...}`.
				inSecInline = true
				secInlinePath = fullPath
				secInlineStartLine = lineNum
				secInlineBuf.Reset()
				secInlineBuf.WriteString(val)
				secInlineBraceDepth = sc.braceDelta
				secInlineBracketDepth = sc.bracketDelta
				continue
			}
			applySecScalar(fullPath, val, lineNum)
			continue
		}

		applySecScalar(fullPath, val, lineNum)
	}

	if inML != "" {
		addErr(mlStartLine, "unclosed triple-quoted TOML string")
	}
	if inSecInline {
		addErr(secInlineStartLine, "unclosed TOML inline table in security section")
	}
	if inSecArray {
		if bestEffortArrayKind != "" {
			recordBestEffortErr(bestEffortArrayKind, secArrayPath, "unclosed array")
		} else {
			addErr(secArrayStartLine, "unclosed TOML array in security section")
		}
	}
	if unrelatedBracketDepth != 0 || unrelatedBraceDepth != 0 {
		addErr(unrelatedOpenLine, "unclosed TOML array or inline table")
	}
	return res
}

// extractPEP508DirectURL parses a PEP 508 direct-reference requirement (`name [extras] @ REF [wsp+ ; marker]`)
// without truncating at `;` inside URI userinfo or path parameters, and classifies EVERY recognized
// direct reference (including Windows UNC shares `\\server\share\...` and unfamiliar schemes) so
// pip-accepted non-HTTP forms cannot slip past VLT004.
func extractPEP508DirectURL(req string) (string, bool) {
	i := 0
	n := len(req)
	for i < n && (req[i] == ' ' || req[i] == '\t') {
		i++
	}
	nameStart := i
	for i < n {
		c := req[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			i++
			continue
		}
		break
	}
	if i == nameStart {
		return "", false
	}
	for i < n && (req[i] == ' ' || req[i] == '\t') {
		i++
	}
	if i < n && req[i] == '[' {
		closeIdx := strings.IndexByte(req[i+1:], ']')
		if closeIdx < 0 {
			return "", false
		}
		if strings.Contains(req[i+1:i+1+closeIdx], ";") {
			return "", false
		}
		i += closeIdx + 2
		for i < n && (req[i] == ' ' || req[i] == '\t') {
			i++
		}
	}
	if i >= n || req[i] != '@' {
		return "", false
	}
	i++
	for i < n && (req[i] == ' ' || req[i] == '\t') {
		i++
	}
	if i >= n {
		return "", false
	}
	// PEP 508 terminates URI_reference at whitespace (never at `;` inside userinfo/path).
	end := strings.IndexAny(req[i:], " \t\r\n")
	rawRef := req[i:]
	if end >= 0 {
		rawRef = req[i : i+end]
	}
	if rawRef == "" {
		return "", false
	}
	return rawRef, true
}

type pep508ParsedURL struct {
	origin  string
	rawSrc  string
	noAllow bool
	reqHash string
}

func parsePEP508DirectURL(req string) (pep508ParsedURL, bool) {
	rawURL, ok := extractPEP508DirectURL(req)
	if !ok {
		return pep508ParsedURL{}, false
	}
	origin := lockfile.SourceOriginLabel(rawURL)
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "file:") {
		origin = "file:(local path)"
	}
	rawSrc := ""
	noAllow := true
	if isCleanAllowableRegistryURL(rawURL) {
		rawSrc = rawURL
		noAllow = false
	}
	return pep508ParsedURL{
		origin:  origin,
		rawSrc:  rawSrc,
		noAllow: noAllow,
		reqHash: sha256Hex(req),
	}, true
}

func appendParsedPEP508DirectURLFindings(out []finding.Finding, relPath, contextLabel, fpPrefix string, line int, sev finding.Severity, parsedURLs []pep508ParsedURL) []finding.Finding {
	for _, u := range parsedURLs {
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        sev,
			Title:           fmt.Sprintf("pyproject.toml %s pulls build dependency from direct URL", contextLabel),
			Detail:          fmt.Sprintf("%s -> %s (executed before package installation)", contextLabel, u.origin),
			File:            relPath,
			Line:            line,
			Ecosystem:       string(lockfile.EcosystemPyPI),
			Source:          u.origin,
			RawSource:       u.rawSrc,
			NoRegistryAllow: u.noAllow,
			Fingerprint:     fpPrefix + u.reqHash,
		})
	}
	return out
}

func appendPEP508DirectURLFindings(out []finding.Finding, relPath, contextLabel, fpPrefix string, line int, sev finding.Severity, reqs []string) []finding.Finding {
	for _, req := range reqs {
		u, ok := parsePEP508DirectURL(req)
		if !ok {
			continue
		}
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        sev,
			Title:           fmt.Sprintf("pyproject.toml %s pulls build dependency from direct URL", contextLabel),
			Detail:          fmt.Sprintf("%s -> %s (executed before package installation)", contextLabel, u.origin),
			File:            relPath,
			Line:            line,
			Ecosystem:       string(lockfile.EcosystemPyPI),
			Source:          u.origin,
			RawSource:       u.rawSrc,
			NoRegistryAllow: u.noAllow,
			Fingerprint:     fpPrefix + u.reqHash,
		})
	}
	return out
}

func scanPyProjectTOML(relPath string, data []byte) []finding.Finding {
	parsed := parsePyProjectTOML(relPath, data)
	out := append([]finding.Finding(nil), parsed.malformed...)
	effBackend := parsed.effectiveBuildBackend()

	// 1. PEP 517 [build-system] backend-path (executes repo-local Python backend during build).
	if len(parsed.backendPath) > 0 {
		bpJSON, _ := json.Marshal(parsed.backendPath)
		backendLabel := formatYarnSafeLabel(parsed.buildBackend, 80)
		if backendLabel == "" {
			backendLabel = "(unspecified build-backend)"
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    finding.SeverityHigh,
			Title:       "pyproject.toml configures local PEP 517 backend-path",
			Detail:      fmt.Sprintf("build-system.backend-path loads repo-local Python backend %q (executes on pip install / python -m build)", backendLabel),
			File:        relPath,
			Line:        parsed.backendLine,
			Hook:        "build-system.backend-path",
			Fingerprint: "pyproject:backend-path=" + sha256Hex(effBackend+"\x00"+string(bpJSON)),
		})
	}

	// 2. PEP 517 [build-system] requires with direct URL / VCS / file / UNC references.
	out = appendPEP508DirectURLFindings(out, relPath, "[build-system] requires", "pyproject:build-requires-url=", parsed.requiresLine, finding.SeverityHigh, parsed.requires)

	// 3. Hatchling build dependencies (global, target-scoped, hook-scoped, plus project
	// runtime dependencies and recursively expanded self-referencing extras selected by
	// require-runtime-dependencies / require-runtime-features) and custom build/metadata hooks.
	hatchActive := parsed.backendActive("hatch")

	allScopeKeys := make([]string, 0, len(parsed.hatchDepScopes))
	for k := range parsed.hatchDepScopes {
		allScopeKeys = append(allScopeKeys, k)
	}
	sort.Strings(allScopeKeys)
	var globalScopeKeys []string
	targetScopeKeys := map[string][]string{}
	for _, sk := range allScopeKeys {
		ds := parsed.hatchDepScopes[sk]
		if ds.targetName == "" {
			globalScopeKeys = append(globalScopeKeys, sk)
		} else {
			targetScopeKeys[ds.targetName] = append(targetScopeKeys[ds.targetName], sk)
		}
	}

	// Precompute project.dependencies digest and pre-parsed direct-URL subset once.
	projDepsJSON, _ := json.Marshal(parsed.projectDeps)
	projDepsDigest := sha256Hex(string(projDepsJSON))
	var projDepsURLs []pep508ParsedURL
	for _, req := range parsed.projectDeps {
		if u, ok := parsePEP508DirectURL(req); ok {
			projDepsURLs = append(projDepsURLs, u)
		}
	}

	// Precompute per-extra digest, pre-parsed direct-URL subset, and self-referenced child extras
	// ONCE across all [project.optional-dependencies] so shared descendants are never re-parsed,
	// re-hashed, or re-serialized across roots or scopes.
	type optExtraNode struct {
		digest   string
		children []string
		urlReqs  []pep508ParsedURL
		line     int
	}
	optNodes := make(map[string]optExtraNode, len(parsed.projectOptDeps))
	for ft, reqs := range parsed.projectOptDeps {
		ftJSON, _ := json.Marshal(reqs)
		node := optExtraNode{
			digest: sha256Hex(string(ftJSON)),
			line:   parsed.projectOptDepsLine[ft],
		}
		seenChild := map[string]bool{}
		for _, req := range reqs {
			if u, ok := parsePEP508DirectURL(req); ok {
				node.urlReqs = append(node.urlReqs, u)
			}
			for _, sub := range extractPEP508SelfExtras(req, parsed.projectName) {
				if !seenChild[sub] {
					seenChild[sub] = true
					node.children = append(node.children, sub)
				}
			}
		}
		optNodes[ft] = node
	}

	emittedHatchErrs := map[string]bool{}
	manifestHash := sha256Hex(string(data))
	emitHatchErr := func(msg string, bindManifest bool) {
		if !hatchActive || msg == "" || emittedHatchErrs[msg] {
			return
		}
		emittedHatchErrs[msg] = true
		fp := ""
		if bindManifest {
			// Bind manifest content hash so modifying an already-capped pyproject.toml
			// retains a head-side HIGH VLT014 warning in gitdiff instead of subtracting it.
			fp = "pyproject:hatch-cap:" + sha256Hex(msg+"\x00"+manifestHash)
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "pyproject.toml Hatch runtime dependency selection could not be parsed safely",
			Detail:      msg,
			File:        relPath,
			Fingerprint: fp,
		})
	}

	type extraURLSource struct {
		extra string
		line  int
		reqs  []pep508ParsedURL
	}
	type extraClosure struct {
		digest     string
		urlSources []extraURLSource
	}
	extraCache := map[string]extraClosure{}
	extraWorkSteps := 0
	const maxExtraWorkSteps = maxPyProjectEntries * 4
	extraBudgetExceeded := false

	getExtraClosure := func(rootExtra string) extraClosure {
		if c, ok := extraCache[rootExtra]; ok {
			return c
		}
		var c extraClosure
		if extraBudgetExceeded {
			return c
		}
		// Emit closure errors once when first computed for this root rather than re-walking per scope.
		if parsed.projectNameErr != "" {
			emitHatchErr("project.name: "+parsed.projectNameErr, false)
		}
		if parsed.projectOptDepsAllErr != "" {
			emitHatchErr("project.optional-dependencies: "+parsed.projectOptDepsAllErr, false)
		}
		visited := map[string]bool{}
		queue := []string{rootExtra}
		for len(queue) > 0 {
			extraWorkSteps++
			if extraWorkSteps > maxExtraWorkSteps {
				extraBudgetExceeded = true
				emitHatchErr("recursive optional-dependencies expansion exceeded safety budget", true)
				break
			}
			ft := queue[0]
			queue = queue[1:]
			if visited[ft] {
				continue
			}
			visited[ft] = true
			if e := parsed.projectOptDepsErr[ft]; e != "" {
				emitHatchErr("project.optional-dependencies."+ft+": "+e, false)
				continue
			}
			node, ok := optNodes[ft]
			if !ok {
				continue
			}
			for _, sub := range node.children {
				extraWorkSteps++
				if extraWorkSteps > maxExtraWorkSteps {
					extraBudgetExceeded = true
					emitHatchErr("recursive optional-dependencies expansion exceeded safety budget", true)
					break
				}
				if !visited[sub] {
					queue = append(queue, sub)
				}
			}
			if extraBudgetExceeded {
				break
			}
		}
		feats := make([]string, 0, len(visited))
		for ft := range visited {
			feats = append(feats, ft)
		}
		sort.Strings(feats)
		var dBuf strings.Builder
		for _, ft := range feats {
			extraWorkSteps++
			if extraWorkSteps > maxExtraWorkSteps {
				extraBudgetExceeded = true
				emitHatchErr("recursive optional-dependencies expansion exceeded safety budget", true)
				break
			}
			node, ok := optNodes[ft]
			if !ok {
				continue
			}
			fmt.Fprintf(&dBuf, "%s:%s\x00", ft, node.digest)
			if len(node.urlReqs) > 0 {
				c.urlSources = append(c.urlSources, extraURLSource{
					extra: ft,
					line:  node.line,
					reqs:  node.urlReqs,
				})
			}
		}
		c.digest = sha256Hex(dBuf.String())
		extraCache[rootExtra] = c
		return c
	}

	// Single linear pass over all Hatch dep scopes:
	// - builds a compact fixed-size per-scope digest (used O(1) for global + disjoint target hashes),
	// - emits per-scope VLT004/VLT014 findings so enabling a runtime feature on a second target/hook
	//   always yields a new HIGH VLT004 finding in gitdiff instead of colliding with another scope.
	scopeDigest := make(map[string]string, len(allScopeKeys))
	scopeHasDep := make(map[string]bool, len(allScopeKeys))
	hatchURLFindings := 0
	hatchURLCapped := false
	emitHatchURLs := func(label, fpPrefix string, line int, sev finding.Severity, reqs []string) {
		if !hatchActive || len(reqs) == 0 || hatchURLCapped {
			return
		}
		before := len(out)
		out = appendPEP508DirectURLFindings(out, relPath, label, fpPrefix, line, sev, reqs)
		hatchURLFindings += len(out) - before
		if hatchURLFindings > maxPyProjectEntries {
			hatchURLCapped = true
			emitHatchErr("Hatch build dependency URL finding count exceeded safety limit", true)
		}
	}
	emitHatchParsedURLs := func(label, fpPrefix string, line int, sev finding.Severity, parsedURLs []pep508ParsedURL) {
		if !hatchActive || len(parsedURLs) == 0 || hatchURLCapped {
			return
		}
		before := len(out)
		out = appendParsedPEP508DirectURLFindings(out, relPath, label, fpPrefix, line, sev, parsedURLs)
		hatchURLFindings += len(out) - before
		if hatchURLFindings > maxPyProjectEntries {
			hatchURLCapped = true
			emitHatchErr("Hatch build dependency URL finding count exceeded safety limit", true)
		}
	}

	var allScopeDigestBuf strings.Builder
	allHasDepCfg := false
	for _, sk := range allScopeKeys {
		ds := parsed.hatchDepScopes[sk]
		disabled := ds.isHook && ds.enableByDefault == "false"
		enableState := "enabled"
		sev := finding.SeverityHigh
		if disabled {
			enableState = "disabled"
			sev = finding.SeverityMedium
		}
		var sBuf strings.Builder
		hasDep := false
		if len(ds.dependencies) > 0 {
			hasDep = true
			depsJSON, _ := json.Marshal(ds.dependencies)
			fmt.Fprintf(&sBuf, "dep:%s:%s:%s\x00", sk, enableState, string(depsJSON))
			emitHatchURLs(
				"["+formatYarnSafeLabel(sk, 60)+"] dependencies",
				"pyproject:hatch-dep-url="+sk+":"+enableState+":",
				ds.line,
				sev,
				ds.dependencies,
			)
		}
		if ds.requireRuntimeDeps == "true" {
			hasDep = true
			fmt.Fprintf(&sBuf, "rt:%s:%s:%s\x00", sk, enableState, projDepsDigest)
			if parsed.projectDepsErr != "" {
				emitHatchErr("project.dependencies: "+parsed.projectDepsErr, false)
			} else if len(projDepsURLs) > 0 {
				emitHatchParsedURLs(
					"[project] dependencies (via ["+formatYarnSafeLabel(sk, 50)+"] require-runtime-dependencies)",
					"pyproject:hatch-dep-url="+sk+"->project.dependencies:"+enableState+":",
					parsed.projectDepsLine,
					sev,
					projDepsURLs,
				)
			}
		}
		if len(ds.requireRuntimeFeats) > 0 {
			hasDep = true
			seenFeat := map[string]bool{}
			normFeats := make([]string, 0, len(ds.requireRuntimeFeats))
			for _, ft := range ds.requireRuntimeFeats {
				nf := normalizePEP503Extra(ft)
				if nf != "" && !seenFeat[nf] {
					seenFeat[nf] = true
					normFeats = append(normFeats, nf)
				}
			}
			sort.Strings(normFeats)
			seenScopeExtra := map[string]bool{}
			for _, nf := range normFeats {
				if extraBudgetExceeded {
					emitHatchErr("recursive optional-dependencies expansion exceeded safety budget", true)
					break
				}
				cl := getExtraClosure(nf)
				fmt.Fprintf(&sBuf, "rf:%s:%s:%s:%s\x00", sk, enableState, nf, cl.digest)
				if !hatchURLCapped && !extraBudgetExceeded {
					for _, us := range cl.urlSources {
						extraWorkSteps++
						if extraWorkSteps > maxExtraWorkSteps {
							extraBudgetExceeded = true
							emitHatchErr("recursive optional-dependencies expansion exceeded safety budget", true)
							break
						}
						if hatchURLCapped {
							break
						}
						if seenScopeExtra[us.extra] {
							continue
						}
						seenScopeExtra[us.extra] = true
						emitHatchParsedURLs(
							"[project.optional-dependencies."+formatYarnSafeLabel(us.extra, 40)+"] (via ["+formatYarnSafeLabel(sk, 40)+"] require-runtime-features)",
							"pyproject:hatch-dep-url="+sk+"->project.optional-dependencies."+us.extra+":"+enableState+":",
							us.line,
							sev,
							us.reqs,
						)
					}
				}
				if extraBudgetExceeded {
					break
				}
			}
		}
		if hasDep {
			sd := sha256Hex(sBuf.String())
			scopeDigest[sk] = sd
			scopeHasDep[sk] = true
			allHasDepCfg = true
			fmt.Fprintf(&allScopeDigestBuf, "%s:%s\x00", sk, sd)
		}
	}
	allHatchDigest := sha256Hex(allScopeDigestBuf.String())

	// Combine global scopes ONCE, and each target's disjoint scopes ONCE (strictly O(scopes + targets)).
	digestScopeSubset := func(keys []string) (string, bool) {
		var b strings.Builder
		hasAny := false
		for _, sk := range keys {
			if scopeHasDep[sk] {
				hasAny = true
				fmt.Fprintf(&b, "%s:%s\x00", sk, scopeDigest[sk])
			}
		}
		return sha256Hex(b.String()), hasAny
	}
	globalHatchDigest, globalHasDepCfg := digestScopeSubset(globalScopeKeys)
	type targetDigestEntry struct {
		digest string
		hasDep bool
	}
	targetOnlyDigests := map[string]targetDigestEntry{}
	getHatchHookEffectiveDepDigest := func(targetName string) (string, bool) {
		if targetName == "" {
			return allHatchDigest, allHasDepCfg
		}
		te, ok := targetOnlyDigests[targetName]
		if !ok {
			d, has := digestScopeSubset(targetScopeKeys[targetName])
			te = targetDigestEntry{digest: d, hasDep: has}
			targetOnlyDigests[targetName] = te
		}
		return sha256Hex(globalHatchDigest + "\x00" + te.digest), globalHasDepCfg || te.hasDep
	}

	hatchKeys := make([]string, 0, len(parsed.hatchCustomHooks))
	for k := range parsed.hatchCustomHooks {
		hatchKeys = append(hatchKeys, k)
	}
	sort.Strings(hatchKeys)
	for _, hk := range hatchKeys {
		h := parsed.hatchCustomHooks[hk]
		sev := finding.SeverityHigh
		detail := fmt.Sprintf("[%s] executes %q during Python build", formatYarnSafeLabel(hk, 70), formatYarnSafeLabel(h.path, 100))
		if !hatchActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[%s] configures %q (dormant under build-backend %q)", formatYarnSafeLabel(hk, 70), formatYarnSafeLabel(h.path, 100), formatYarnSafeLabel(effBackend, 60))
		} else if !h.isMetadata && h.enableByDefault == "false" {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[%s] configures %q with enable-by-default=false (executes when enabled)", formatYarnSafeLabel(hk, 70), formatYarnSafeLabel(h.path, 100))
		}
		effDepsDigest := ""
		hasDepCfg := len(h.dependencies) > 0 || h.requireRuntimeDeps == "true" || len(h.requireRuntimeFeats) > 0
		if !h.isMetadata {
			var anyBuildDepCfg bool
			effDepsDigest, anyBuildDepCfg = getHatchHookEffectiveDepDigest(h.targetName)
			if anyBuildDepCfg {
				hasDepCfg = true
			}
		}
		ownDepsJSON, _ := json.Marshal(h.dependencies)
		ownFeatsJSON, _ := json.Marshal(h.requireRuntimeFeats)
		cmd := ""
		if hatchActive && !hasDepCfg {
			cmd = h.path
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml configures custom Hatchling build/metadata hook",
			Detail:      detail,
			File:        relPath,
			Line:        h.line,
			Hook:        hk,
			Command:     cmd,
			Fingerprint: "pyproject:hatch-hook=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", effBackend, hatchActive, hk, h.enableByDefault, h.path, h.requireRuntimeDeps, string(ownDepsJSON), string(ownFeatsJSON), effDepsDigest)),
		})
	}

	dynVerActive, dynVerState := parsed.dynamicVersionActive()

	// 4. Hatchling `[tool.hatch.version]` `source = "code"`.
	if strings.EqualFold(strings.TrimSpace(parsed.hatchVersionSrc), "code") {
		if hatchActive && parsed.projectDynamicErr != "" {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "pyproject.toml [project] dynamic could not be parsed safely for Hatch version check",
				Detail:   parsed.projectDynamicErr,
				File:     relPath,
			})
		}
		sev := finding.SeverityHigh
		detail := fmt.Sprintf("[tool.hatch.version] source=\"code\" executes %q during metadata/build", formatYarnSafeLabel(parsed.hatchVersionPath, 100))
		if !hatchActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.hatch.version] source=\"code\" configures %q (dormant under build-backend %q)", formatYarnSafeLabel(parsed.hatchVersionPath, 100), formatYarnSafeLabel(effBackend, 60))
		} else if !dynVerActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.hatch.version] source=\"code\" configures %q (dormant with static/excluded [project] version)", formatYarnSafeLabel(parsed.hatchVersionPath, 100))
		}
		spJSON, _ := json.Marshal(parsed.hatchVersionSearch)
		cmd := ""
		if hatchActive && dynVerActive && parsed.hatchVersionExpr == "" && len(parsed.hatchVersionSearch) == 0 {
			cmd = parsed.hatchVersionPath
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml executes Python code for Hatchling dynamic version",
			Detail:      detail,
			File:        relPath,
			Line:        parsed.hatchVersionLine,
			Hook:        "tool.hatch.version",
			Command:     cmd,
			Fingerprint: "pyproject:hatch-version-code=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s\x00%s\x00%s", effBackend, hatchActive, dynVerState, parsed.hatchVersionPath, parsed.hatchVersionExpr, string(spJSON))),
		})
	}

	// 5. PDM-backend `[tool.pdm.build]` custom-hook / run-setuptools and `[tool.pdm.version]` call / scm version_format.
	pdmActive := parsed.backendActive("pdm")
	if parsed.pdmCustomHook != "" {
		sev := finding.SeverityHigh
		detail := fmt.Sprintf("[tool.pdm.build] custom-hook executes %q during Python build", formatYarnSafeLabel(parsed.pdmCustomHook, 100))
		cmd := parsed.pdmCustomHook
		if !pdmActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.build] custom-hook configures %q (dormant under build-backend %q)", formatYarnSafeLabel(parsed.pdmCustomHook, 100), formatYarnSafeLabel(effBackend, 60))
			cmd = ""
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml configures custom PDM build hook",
			Detail:      detail,
			File:        relPath,
			Line:        parsed.pdmCustomHookLn,
			Hook:        "tool.pdm.build.custom-hook",
			Command:     cmd,
			Fingerprint: "pyproject:pdm-custom-hook=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s", effBackend, pdmActive, parsed.pdmCustomHook)),
		})
	}
	if parsed.pdmRunSetuptools {
		sev := finding.SeverityHigh
		detail := "[tool.pdm.build] run-setuptools executes root \"setup.py\" during build"
		if !pdmActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.build] run-setuptools configures root \"setup.py\" (dormant under build-backend %q)", formatYarnSafeLabel(effBackend, 60))
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml enables PDM setuptools build delegation",
			Detail:      detail,
			File:        relPath,
			Line:        parsed.pdmRunSetupLn,
			Hook:        "tool.pdm.build.run-setuptools",
			Fingerprint: "pyproject:pdm-run-setuptools=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00setup.py", effBackend, pdmActive)),
		})
	}
	pdmVerCall := strings.EqualFold(strings.TrimSpace(parsed.pdmVersionSrc), "call")
	pdmVerFmt := parsed.pdmVersionFormat != "" && (parsed.pdmVersionSrc == "" || strings.EqualFold(strings.TrimSpace(parsed.pdmVersionSrc), "scm"))
	if pdmActive && (pdmVerCall || pdmVerFmt) && parsed.projectDynamicErr != "" {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "pyproject.toml [project] dynamic could not be parsed safely for PDM version check",
			Detail:   parsed.projectDynamicErr,
			File:     relPath,
		})
	}
	if pdmVerCall {
		sev := finding.SeverityHigh
		safeGetter := formatYarnSafeLabel(stripPyCallableArgs(parsed.pdmVersionGetter), 100)
		detail := fmt.Sprintf("[tool.pdm.version] source=\"call\" invokes %q during metadata/build", safeGetter)
		if !pdmActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.version] source=\"call\" configures %q (dormant under build-backend %q)", safeGetter, formatYarnSafeLabel(effBackend, 60))
		} else if !dynVerActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.version] source=\"call\" configures %q (dormant with static/excluded [project] version)", safeGetter)
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml executes Python callable for PDM dynamic version",
			Detail:      detail,
			File:        relPath,
			Line:        parsed.pdmVersionLine,
			Hook:        "tool.pdm.version",
			Fingerprint: "pyproject:pdm-version-call=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s", effBackend, pdmActive, dynVerState, parsed.pdmVersionGetter)),
		})
	}
	if pdmVerFmt {
		sev := finding.SeverityHigh
		safeFmt := formatYarnSafeLabel(stripPyCallableArgs(parsed.pdmVersionFormat), 100)
		detail := fmt.Sprintf("[tool.pdm.version] version_format invokes %q during SCM version resolution", safeFmt)
		if !pdmActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.version] version_format configures %q (dormant under build-backend %q)", safeFmt, formatYarnSafeLabel(effBackend, 60))
		} else if !dynVerActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.pdm.version] version_format configures %q (dormant with static/excluded [project] version)", safeFmt)
		}
		ln := parsed.pdmVersionFmtLine
		if ln == 0 {
			ln = parsed.pdmVersionLine
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml executes Python callable for PDM SCM version_format",
			Detail:      detail,
			File:        relPath,
			Line:        ln,
			Hook:        "tool.pdm.version.version_format",
			Fingerprint: "pyproject:pdm-version-format=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s", effBackend, pdmActive, dynVerState, parsed.pdmVersionFormat)),
		})
	}

	// 6. Poetry `[tool.poetry]` `build` / `[tool.poetry.build]` `script`.
	poetryActive := parsed.backendActive("poetry")
	if parsed.poetryBuildScript != "" {
		sev := finding.SeverityHigh
		detail := fmt.Sprintf("[tool.poetry.build] executes %q during Python build", formatYarnSafeLabel(parsed.poetryBuildScript, 100))
		cmd := parsed.poetryBuildScript
		if !poetryActive {
			sev = finding.SeverityMedium
			detail = fmt.Sprintf("[tool.poetry.build] configures %q (dormant under build-backend %q)", formatYarnSafeLabel(parsed.poetryBuildScript, 100), formatYarnSafeLabel(effBackend, 60))
			cmd = ""
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       "pyproject.toml configures custom Poetry build script",
			Detail:      detail,
			File:        relPath,
			Line:        parsed.poetryBuildLine,
			Hook:        "tool.poetry.build",
			Command:     cmd,
			Fingerprint: "pyproject:poetry-build=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s", effBackend, poetryActive, parsed.poetryBuildScript)),
		})
	}

	// 6b. Poetry `[[tool.poetry.source]]` custom package sources (active for poetry lock/install
	// regardless of build-backend). Non-PyPI URLs emit HIGH VLT004, suppressible by allow_registries
	// when the URL is clean and unambiguous.
	for _, src := range parsed.poetrySources {
		rawURL := strings.TrimSpace(src.url)
		if rawURL == "" || isDefaultPyPISimpleURL(rawURL) {
			continue
		}
		origin := lockfile.SourceOriginLabel(rawURL)
		if strings.HasPrefix(strings.ToLower(rawURL), "file:") {
			origin = "file:(local path)"
		}
		rawSrc := ""
		noAllow := true
		if isCleanAllowableRegistryURL(rawURL) {
			rawSrc = rawURL
			noAllow = false
		}
		normName := strings.ToLower(strings.TrimSpace(src.name))
		safeName := FormatPoetrySourceName(src.name)
		title := "pyproject.toml configures custom Poetry package source"
		detail := fmt.Sprintf("[tool.poetry.source] -> %s", origin)
		if safeName != "" {
			title = fmt.Sprintf("pyproject.toml configures custom Poetry package source %q", safeName)
			detail = fmt.Sprintf("[tool.poetry.source] %q -> %s", safeName, origin)
		}
		normURL := strings.TrimRight(rawURL, "/")
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        finding.SeverityHigh,
			Title:           title,
			Detail:          detail,
			File:            relPath,
			Line:            src.line,
			Ecosystem:       string(lockfile.EcosystemPyPI),
			Source:          origin,
			RawSource:       rawSrc,
			NoRegistryAllow: noAllow,
			Fingerprint:     "pyproject:poetry-source=" + sha256Hex(normName+"\x00"+normURL),
		})
	}

	// 7. Setuptools `[tool.setuptools.cmdclass]`.
	setuptoolsActive := parsed.backendActive("setuptools")
	if setuptoolsActive && (len(parsed.setuptoolsCmdclass) > 0 || len(parsed.setuptoolsDynAttr) > 0) {
		if parsed.setuptoolsPkgDirErr != "" {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "pyproject.toml [tool.setuptools.package-dir] could not be parsed safely",
				Detail:   parsed.setuptoolsPkgDirErr,
				File:     relPath,
			})
		}
		if parsed.setuptoolsFindWhereErr != "" {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "pyproject.toml [tool.setuptools.packages.find] could not be parsed safely",
				Detail:   parsed.setuptoolsFindWhereErr,
				File:     relPath,
			})
		}
	}
	// Precompute fixed-size discovery digest once (avoid re-hashing package-dir per cmdclass/attr).
	pkgDirDigest := parsed.setuptoolsDiscoveryDigest()
	if len(parsed.setuptoolsCmdclass) > 0 {
		cmds := make([]string, 0, len(parsed.setuptoolsCmdclass))
		for k := range parsed.setuptoolsCmdclass {
			cmds = append(cmds, k)
		}
		sort.Strings(cmds)
		for _, cmdName := range cmds {
			target := parsed.setuptoolsCmdclass[cmdName]
			sev := finding.SeverityHigh
			detail := fmt.Sprintf("[tool.setuptools.cmdclass] %s -> %q (executes during Python build/install)", formatYarnSafeLabel(cmdName, 40), formatYarnSafeLabel(target, 100))
			if !setuptoolsActive {
				sev = finding.SeverityMedium
				detail = fmt.Sprintf("[tool.setuptools.cmdclass] %s -> %q (dormant under build-backend %q)", formatYarnSafeLabel(cmdName, 40), formatYarnSafeLabel(target, 100), formatYarnSafeLabel(effBackend, 60))
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    sev,
				Title:       "pyproject.toml overrides setuptools cmdclass build command",
				Detail:      detail,
				File:        relPath,
				Line:        parsed.setuptoolsCmdLine,
				Hook:        "tool.setuptools.cmdclass." + cmdName,
				Fingerprint: "pyproject:setuptools-cmdclass=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s\x00%s", effBackend, setuptoolsActive, cmdName, target, pkgDirDigest)),
			})
		}
	}

	// 8. Setuptools `[tool.setuptools.dynamic]` `attr = ...` (non-blocking MEDIUM notice).
	if len(parsed.setuptoolsDynAttr) > 0 {
		fields := make([]string, 0, len(parsed.setuptoolsDynAttr))
		for k := range parsed.setuptoolsDynAttr {
			fields = append(fields, k)
		}
		sort.Strings(fields)
		for _, fld := range fields {
			attr := parsed.setuptoolsDynAttr[fld]
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityMedium,
				Title:       "pyproject.toml loads dynamic setuptools attribute from Python module",
				Detail:      fmt.Sprintf("[tool.setuptools.dynamic.%s] attr=%q (may import repository module during metadata prep)", formatYarnSafeLabel(fld, 40), formatYarnSafeLabel(attr, 100)),
				File:        relPath,
				Line:        parsed.setuptoolsDynLine,
				Hook:        "tool.setuptools.dynamic." + fld,
				Fingerprint: "pyproject:setuptools-dynamic-attr=" + sha256Hex(fmt.Sprintf("%s\x00%v\x00%s\x00%s\x00%s", effBackend, setuptoolsActive, fld, attr, pkgDirDigest)),
			})
		}
	}

	return out
}

// PyProjectPoetrySource describes a parsed [[tool.poetry.source]] entry in pyproject.toml.
type PyProjectPoetrySource struct {
	Name      string
	URL       string
	IsDefault bool
}

// ExtractPyProjectPoetrySources extracts [[tool.poetry.source]] entries from pyproject.toml.
// Returns (nil, false) when pyproject.toml contains malformed security syntax.
func ExtractPyProjectPoetrySources(relPath string, data []byte) ([]PyProjectPoetrySource, bool) {
	parsed := parsePyProjectTOML(relPath, data)
	if len(parsed.malformed) > 0 {
		return nil, false
	}
	out := make([]PyProjectPoetrySource, 0, len(parsed.poetrySources))
	for _, s := range parsed.poetrySources {
		u := strings.TrimSpace(s.url)
		out = append(out, PyProjectPoetrySource{
			Name:      strings.TrimSpace(s.name),
			URL:       u,
			IsDefault: u == "" || isDefaultPyPISimpleURL(u),
		})
	}
	return out, true
}

// PyProjectActivationState summarizes backend-level execution activations in pyproject.toml
// so gitdiff can detect when modifying, adding, or deleting pyproject.toml activates a
// pre-existing sibling pdm_build.py or setup.py or redirects setuptools dynamic attributes
// via [tool.setuptools.package-dir] or [tool.setuptools.packages.find] where.
type PyProjectActivationState struct {
	OK                     bool
	PDMDefaultHookActive   bool
	SetupPyActive          bool
	SetuptoolsActive       bool
	SetuptoolsDynAttr      map[string]string
	SetuptoolsPkgDirDigest string
}

func ExtractPyProjectBackendActivations(relPath string, data []byte) PyProjectActivationState {
	parsed := parsePyProjectTOML(relPath, data)
	if len(parsed.malformed) > 0 {
		return PyProjectActivationState{OK: false}
	}
	if parsed.backendActive("setuptools") && (len(parsed.setuptoolsCmdclass) > 0 || len(parsed.setuptoolsDynAttr) > 0) &&
		(parsed.setuptoolsPkgDirErr != "" || parsed.setuptoolsFindWhereErr != "") {
		return PyProjectActivationState{OK: false}
	}
	pdmActive := parsed.isPDMBackend()
	setuptoolsActive := parsed.isSetuptoolsBackend()
	return PyProjectActivationState{
		OK:                     true,
		PDMDefaultHookActive:   pdmActive && parsed.pdmCustomHook == "",
		SetupPyActive:          setuptoolsActive || (pdmActive && parsed.pdmRunSetuptools),
		SetuptoolsActive:       parsed.backendActive("setuptools"),
		SetuptoolsDynAttr:      parsed.setuptoolsDynAttr,
		SetuptoolsPkgDirDigest: parsed.setuptoolsDiscoveryDigest(),
	}
}

// --- ExtractHookRefs for pyproject.toml ---

// resolvePythonRepoPath resolves a repository-relative Python hook path. When collapseDotDot
// is false (POSIX pathlib / OS open semantics), `..` components are preserved intact after
// verifying lexical non-escape so gitdiff resolves intervening symlinks before popping `..`.
// When collapseDotDot is true (Hatchling / PEP 517 os.path.normpath), `..` collapses lexically.
// When confineToBaseDir is true (PEP 517 backend-path), the final normalized destination must
// stay within baseDir (matching pip's vendored pyproject_hooks normpath + commonpath check).
func resolvePythonRepoPath(raw, baseDir string, windowsSep, collapseDotDot, confineToBaseDir bool) (string, bool, error) {
	if raw == "" {
		return "", false, nil
	}
	if len(raw)+len(baseDir)+1 > maxHookTargetBytes {
		return "", false, errHookPathLimitExceeded
	}
	if strings.ContainsAny(raw, "\x00\r\n") || strings.HasPrefix(raw, "/") {
		return "", false, nil
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return "", false, nil
	}
	s := raw
	if windowsSep {
		if strings.HasPrefix(s, `\`) {
			return "", false, nil
		}
		s = strings.ReplaceAll(s, `\`, "/")
	}
	if baseDir == "." {
		baseDir = ""
	}
	joined := s
	if baseDir != "" {
		if s == "" {
			joined = baseDir
		} else {
			joined = baseDir + "/" + s
		}
	}
	rawParts := strings.Split(joined, "/")
	if len(rawParts) > maxHookTargetComponents {
		return "", false, errHookPathLimitExceeded
	}
	depth := 0
	var preserved []string
	var collapsed []string
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if depth == 0 {
				return "", false, nil
			}
			depth--
			collapsed = collapsed[:len(collapsed)-1]
			preserved = append(preserved, "..")
			continue
		}
		depth++
		collapsed = append(collapsed, seg)
		preserved = append(preserved, seg)
	}
	normCollapsed := strings.Join(collapsed, "/")
	if confineToBaseDir && baseDir != "" {
		if normCollapsed != baseDir && !strings.HasPrefix(normCollapsed, baseDir+"/") {
			return "", false, nil
		}
	}
	if collapseDotDot {
		if normCollapsed == "" {
			return ".", true, nil
		}
		return normCollapsed, true, nil
	}
	if len(preserved) == 0 {
		return ".", true, nil
	}
	return strings.Join(preserved, "/"), true, nil
}

func extractPyProjectHookRefs(sink *vsCodeHookSink, data []byte, baseDir string) error {
	parsed := parsePyProjectTOML(sink.norm, data)
	if len(parsed.malformed) > 0 {
		return fmt.Errorf("parse %s: %s", sink.norm, parsed.malformed[0].Detail)
	}

	recordScript := func(trigger, hookName, rawPath string, collapseDotDot bool) {
		if rawPath == "" || sink.refCountExceeded() {
			if sink.refCountExceeded() {
				sink.setCoverageErr(errHookPathLimitExceeded)
			}
			return
		}
		pPOSIX, okP, limP := resolvePythonRepoPath(rawPath, baseDir, false, collapseDotDot, false)
		pWin, okW, limW := resolvePythonRepoPath(rawPath, baseDir, true, collapseDotDot, false)
		if limP != nil {
			sink.setCoverageErr(limP)
		}
		if limW != nil {
			sink.setCoverageErr(limW)
		}
		recorded := false
		if okP && pPOSIX != "." && sink.addDirectTarget != nil {
			sink.addDirectTarget("VLT008", trigger, hookName, pPOSIX, false)
			recorded = true
		}
		if okW && pWin != "." && sink.addDirectTarget != nil {
			sink.addDirectTarget("VLT008", trigger, hookName, pWin, true)
			recorded = true
		}
		if !recorded {
			sink.setCoverageErr(fmt.Errorf("Python build hook %s path could not be resolved within repository in %s", hookName, sink.norm))
		}
	}

	recordPyTarget := func(trigger, hookName, rawPath string, isModule, isPackageOnly, isSearchDir, isArchiveRoot, collapseDotDot, confineToBaseDir bool) bool {
		if sink.refCountExceeded() {
			sink.setCoverageErr(errHookPathLimitExceeded)
			return false
		}
		pPOSIX, okP, limP := resolvePythonRepoPath(rawPath, baseDir, false, collapseDotDot, confineToBaseDir)
		pWin, okW, limW := resolvePythonRepoPath(rawPath, baseDir, true, collapseDotDot, confineToBaseDir)
		if limP != nil {
			sink.setCoverageErr(limP)
		}
		if limW != nil {
			sink.setCoverageErr(limW)
		}
		recorded := false
		if okP && (pPOSIX != "." || isSearchDir || isArchiveRoot) && sink.addPythonTarget != nil {
			sink.addPythonTarget("VLT008", trigger, hookName, pPOSIX, isModule, isPackageOnly, isSearchDir, isArchiveRoot, false)
			recorded = true
		}
		if okW && (pWin != "." || isSearchDir || isArchiveRoot) && sink.addPythonTarget != nil {
			sink.addPythonTarget("VLT008", trigger, hookName, pWin, isModule, isPackageOnly, isSearchDir, isArchiveRoot, true)
			recorded = true
		}
		return recorded
	}

	recordModuleCandidates := func(trigger, hookName, modName string, searchRoots []string, requireAllRoots, normalizeRoots, watchArchiveRoots bool) {
		if len(modName) > maxHookTargetBytes || strings.Count(modName, ".")+1 > maxHookTargetComponents {
			sink.setCoverageErr(errHookPathLimitExceeded)
			return
		}
		if modName == "" || strings.TrimSpace(modName) != modName || strings.ContainsAny(modName, `/\()`) {
			sink.setCoverageErr(fmt.Errorf("Python build hook %s references unresolvable module %q in %s", hookName, formatYarnSafeLabel(stripPyCallableArgs(modName), 60), sink.norm))
			return
		}
		modSegs := strings.Split(modName, ".")
		for _, seg := range modSegs {
			if seg == "" || seg == ".." || seg == "." {
				sink.setCoverageErr(fmt.Errorf("Python build hook %s references invalid module %q in %s", hookName, formatYarnSafeLabel(stripPyCallableArgs(modName), 60), sink.norm))
				return
			}
		}
		recordedAny := false
		for _, root := range searchRoots {
			if sink.refCountExceeded() {
				sink.setCoverageErr(errHookPathLimitExceeded)
				return
			}
			rootRecorded := false
			if watchArchiveRoots {
				if recordPyTarget(trigger, hookName, root, false, false, false, true, normalizeRoots, normalizeRoots) {
					recordedAny = true
					rootRecorded = true
				}
			}
			var prefixBuf strings.Builder
			if root != "" && root != "." {
				prefixBuf.WriteString(root)
				prefixBuf.WriteByte('/')
			}
			for k := 0; k < len(modSegs)-1; k++ {
				if k > 0 {
					prefixBuf.WriteByte('/')
				}
				prefixBuf.WriteString(modSegs[k])
				if recordPyTarget(trigger, hookName, prefixBuf.String(), false, true, false, false, normalizeRoots, normalizeRoots) {
					recordedAny = true
					rootRecorded = true
				}
			}
			if len(modSegs) > 1 {
				prefixBuf.WriteByte('/')
			}
			prefixBuf.WriteString(modSegs[len(modSegs)-1])
			if recordPyTarget(trigger, hookName, prefixBuf.String(), true, false, false, false, normalizeRoots, normalizeRoots) {
				recordedAny = true
				rootRecorded = true
			}
			if requireAllRoots && !rootRecorded {
				sink.setCoverageErr(fmt.Errorf("Python build hook %s search root %q escapes repository in %s", hookName, formatYarnSafeLabel(root, 60), sink.norm))
			}
		}
		if !recordedAny {
			sink.setCoverageErr(fmt.Errorf("Python build hook %s could not resolve module targets in %s", hookName, sink.norm))
		}
	}

	// recordSetuptoolsModule applies Setuptools' longest-matching-prefix package-dir lookup
	// (matching setuptools/config/expand.py::_find_module) and [tool.setuptools.packages.find]
	// where roots to every parent package and the leaf module, keeping BOTH file-stem and
	// package-initializer candidates on exact matches.
	recordSetuptoolsModule := func(trigger, hookName, modName string) {
		if len(modName) > maxHookTargetBytes || strings.Count(modName, ".")+1 > maxHookTargetComponents {
			sink.setCoverageErr(errHookPathLimitExceeded)
			return
		}
		if modName == "" || strings.TrimSpace(modName) != modName || strings.ContainsAny(modName, `/\()`) {
			sink.setCoverageErr(fmt.Errorf("Python build hook %s references unresolvable module %q in %s", hookName, formatYarnSafeLabel(stripPyCallableArgs(modName), 60), sink.norm))
			return
		}
		modSegs := strings.Split(modName, ".")
		for _, seg := range modSegs {
			if seg == "" || seg == ".." || seg == "." {
				sink.setCoverageErr(fmt.Errorf("Python build hook %s references invalid module %q in %s", hookName, formatYarnSafeLabel(stripPyCallableArgs(modName), 60), sink.norm))
				return
			}
		}
		defaultRoots := make([]string, 0, len(parsed.setuptoolsFindWhere)+3)
		seenRoot := map[string]bool{}
		addRoot := func(r string) {
			if r == "" {
				r = "."
			}
			if !seenRoot[r] {
				seenRoot[r] = true
				defaultRoots = append(defaultRoots, r)
			}
		}
		if rootDir, ok := parsed.setuptoolsPkgDir[""]; ok && rootDir != "" {
			addRoot(rootDir)
		}
		for _, w := range parsed.setuptoolsFindWhere {
			addRoot(w)
		}
		addRoot(".")
		addRoot("src")

		resolveSegs := func(segs []string, packageOnly bool) {
			if sink.refCountExceeded() {
				sink.setCoverageErr(errHookPathLimitExceeded)
				return
			}
			for k := len(segs); k >= 1; k-- {
				pfx := strings.Join(segs[:k], ".")
				dir, ok := parsed.setuptoolsPkgDir[pfx]
				if !ok {
					continue
				}
				dirClean := dir
				if dirClean == "" {
					dirClean = "."
				}
				if k == len(segs) {
					var okRec bool
					if dirClean == "." {
						okRec = recordPyTarget(trigger, hookName, "__init__", true, false, false, false, false, false)
					} else {
						// Exact mapping in setuptools (expand.py:210-215): try BOTH file-stem
						// (`dirClean.<ext>`) and package initializer (`dirClean/__init__.<ext>`)
						// when resolving the leaf module; parent prefixes require `__init__`.
						okRec = recordPyTarget(trigger, hookName, dirClean, !packageOnly, packageOnly, false, false, false, false)
					}
					if !okRec {
						sink.setCoverageErr(fmt.Errorf("Python build hook %s package-dir %q escapes repository in %s", hookName, formatYarnSafeLabel(dir, 60), sink.norm))
					}
					return
				}
				remRel := strings.Join(segs[k:], "/")
				target := remRel
				if dirClean != "." {
					target = dirClean + "/" + remRel
				}
				if !recordPyTarget(trigger, hookName, target, !packageOnly, packageOnly, false, false, false, false) {
					sink.setCoverageErr(fmt.Errorf("Python build hook %s package-dir %q escapes repository in %s", hookName, formatYarnSafeLabel(dir, 60), sink.norm))
				}
				return
			}
			rel := strings.Join(segs, "/")
			for _, root := range defaultRoots {
				target := rel
				if root != "" && root != "." {
					target = root + "/" + rel
				}
				if !recordPyTarget(trigger, hookName, target, !packageOnly, packageOnly, false, false, false, false) {
					sink.setCoverageErr(fmt.Errorf("Python build hook %s discovery root %q escapes repository in %s", hookName, formatYarnSafeLabel(root, 60), sink.norm))
				}
			}
		}
		for m := 1; m < len(modSegs); m++ {
			resolveSegs(modSegs[:m], true)
		}
		resolveSegs(modSegs, false)
	}

	dynVerActive, _ := parsed.dynamicVersionActive()

	// 1. PEP 517 backend-path + build-backend (pip pyproject_hooks calls os.path.normpath,
	// confines backend-path to the project directory, and loads from directories or ZIP archives).
	if len(parsed.backendPath) > 0 {
		mod := parsed.buildBackend
		if colon := strings.IndexByte(mod, ':'); colon >= 0 {
			mod = mod[:colon]
		}
		effectiveMod := mod
		if mod == "" {
			// When build-backend is omitted, pip loads setuptools.build_meta:__legacy__ through backend-path.
			effectiveMod = "setuptools.build_meta"
			recordModuleCandidates("PEP 517 build backend", "build-system.backend-path", effectiveMod, parsed.backendPath, true, true, true)
			sink.setCoverageErr(fmt.Errorf("build-system.backend-path set without build-backend in %s", sink.norm))
		} else {
			recordModuleCandidates("PEP 517 build backend", "build-system.backend-path", effectiveMod, parsed.backendPath, true, true, true)
		}
		firstSeg := strings.TrimSpace(effectiveMod)
		if dot := strings.IndexByte(firstSeg, '.'); dot >= 0 {
			firstSeg = firstSeg[:dot]
		}
		validFirstSeg := firstSeg != "" && firstSeg != "." && firstSeg != ".." && !strings.ContainsAny(firstSeg, `/\:()`)
		// Watch dedicated non-root backend-path subdirectories (e.g. `_build`) as Python search
		// directories so adding a shadowed import like `_build/zipfile.py` surfaces in vetlo diff.
		// When backend-path points at the manifest directory (e.g. `["."]`), watch the backend's
		// own top-level package directory recursively (`<firstSeg>/`) so internal backend submodules
		// (e.g. `mybackend/core.py`, `setuptools/dist.py`, `flit_core/common.py`) are covered
		// without triggering false positives on unrelated source files like `src/app.py`.
		normBase := baseDir
		if normBase == "" {
			normBase = "."
		}
		recordedRootPkg := false
		for _, bp := range parsed.backendPath {
			isWhitespaceOnly := bp != "" && strings.TrimSpace(bp) == ""
			if bp == "" {
				bp = "."
			}
			pPOSIX, okP, _ := resolvePythonRepoPath(bp, baseDir, false, true, true)
			pWin, okW, _ := resolvePythonRepoPath(bp, baseDir, true, true, true)
			isDedicatedSubdir := (okP && pPOSIX != "." && pPOSIX != normBase) || (okW && pWin != "." && pWin != normBase)
			if isDedicatedSubdir {
				recordPyTarget("PEP 517 build backend search path", "build-system.backend-path", bp, false, false, true, false, true, true)
			}
			if validFirstSeg && !recordedRootPkg && (isWhitespaceOnly || (!isDedicatedSubdir && ((okP && (pPOSIX == "." || pPOSIX == normBase)) || (okW && (pWin == "." || pWin == normBase))))) {
				recordedRootPkg = true
				recordPyTarget("PEP 517 build backend package", "build-system.backend-path", firstSeg, false, false, true, false, true, true)
			}
		}
	}

	// 2. Hatchling custom build/metadata hooks & code version (only when Hatchling is active).
	if parsed.backendActive("hatch") {
		hatchKeys := make([]string, 0, len(parsed.hatchCustomHooks))
		for k := range parsed.hatchCustomHooks {
			hatchKeys = append(hatchKeys, k)
		}
		sort.Strings(hatchKeys)
		for _, hk := range hatchKeys {
			recordScript("Hatchling custom hook", hk, parsed.hatchCustomHooks[hk].path, true)
		}
		if strings.EqualFold(strings.TrimSpace(parsed.hatchVersionSrc), "code") {
			if parsed.projectDynamicErr != "" {
				sink.setCoverageErr(fmt.Errorf("project.dynamic could not be parsed in %s: %s", sink.norm, parsed.projectDynamicErr))
			} else if dynVerActive {
				if parsed.hatchVersionPath == "" {
					sink.setCoverageErr(fmt.Errorf("tool.hatch.version source=code missing path in %s", sink.norm))
				} else {
					recordScript("Hatchling code version", "tool.hatch.version", parsed.hatchVersionPath, true)
				}
				for _, sp := range parsed.hatchVersionSearch {
					if !recordPyTarget("Hatchling code version search-paths", "tool.hatch.version.search-paths", sp, false, false, true, false, true, false) {
						sink.setCoverageErr(fmt.Errorf("tool.hatch.version.search-paths entry %q escapes repository in %s", formatYarnSafeLabel(sp, 60), sink.norm))
					}
				}
			}
		}
	}

	// 3. PDM custom-hook (pathlib Path join -> collapseDotDot=false), default pdm_build.py,
	// run-setuptools (root setup.py), and version source="call" / SCM version_format.
	if parsed.backendActive("pdm") {
		pdmRoots := []string{".", "src"}
		if parsed.pdmPkgDir != "" {
			pdmRoots = append([]string{parsed.pdmPkgDir}, pdmRoots...)
		}
		if parsed.pdmCustomHook != "" {
			recordScript("PDM build hook", "tool.pdm.build.custom-hook", parsed.pdmCustomHook, false)
		} else if parsed.isPDMBackend() {
			recordScript("PDM default build hook", "tool.pdm.build.custom-hook", "pdm_build.py", false)
		}
		if parsed.pdmRunSetuptools {
			recordScript("PDM setuptools script", "tool.pdm.build.run-setuptools", "setup.py", false)
		}
		pdmVerCall := strings.EqualFold(strings.TrimSpace(parsed.pdmVersionSrc), "call")
		pdmVerFmt := parsed.pdmVersionFormat != "" && (parsed.pdmVersionSrc == "" || strings.EqualFold(strings.TrimSpace(parsed.pdmVersionSrc), "scm"))
		if (pdmVerCall || pdmVerFmt) && parsed.projectDynamicErr != "" {
			sink.setCoverageErr(fmt.Errorf("project.dynamic could not be parsed in %s: %s", sink.norm, parsed.projectDynamicErr))
		} else if dynVerActive {
			if pdmVerCall {
				getter := parsed.pdmVersionGetter
				if colon := strings.IndexByte(getter, ':'); colon >= 0 {
					getter = getter[:colon]
				}
				if getter == "" {
					sink.setCoverageErr(fmt.Errorf("tool.pdm.version source=call missing getter in %s", sink.norm))
				} else {
					recordModuleCandidates("PDM dynamic version", "tool.pdm.version", getter, pdmRoots, false, false, false)
				}
			}
			if pdmVerFmt {
				vfMod := parsed.pdmVersionFormat
				if colon := strings.IndexByte(vfMod, ':'); colon >= 0 {
					vfMod = vfMod[:colon]
				}
				if vfMod == "" {
					sink.setCoverageErr(fmt.Errorf("tool.pdm.version.version_format missing module in %s", sink.norm))
				} else {
					recordModuleCandidates("PDM SCM version_format", "tool.pdm.version.version_format", vfMod, pdmRoots, false, false, false)
				}
			}
		}
	}

	// 4. Poetry build script (os.path.join -> preserve .. for POSIX symlink resolution).
	if parsed.backendActive("poetry") && parsed.poetryBuildScript != "" {
		recordScript("Poetry build script", "tool.poetry.build", parsed.poetryBuildScript, false)
	}

	// 5. Setuptools cmdclass & dynamic attribute targets (only when Setuptools is active).
	if parsed.backendActive("setuptools") {
		if (len(parsed.setuptoolsCmdclass) > 0 || len(parsed.setuptoolsDynAttr) > 0) &&
			(parsed.setuptoolsPkgDirErr != "" || parsed.setuptoolsFindWhereErr != "") {
			msg := parsed.setuptoolsPkgDirErr
			if msg == "" {
				msg = parsed.setuptoolsFindWhereErr
			}
			sink.setCoverageErr(fmt.Errorf("tool.setuptools discovery config could not be parsed in %s: %s", sink.norm, msg))
		}
		if len(parsed.setuptoolsCmdclass) > 0 {
			cmds := make([]string, 0, len(parsed.setuptoolsCmdclass))
			for k := range parsed.setuptoolsCmdclass {
				cmds = append(cmds, k)
			}
			sort.Strings(cmds)
			for _, cmd := range cmds {
				target := parsed.setuptoolsCmdclass[cmd]
				mod := target
				if colon := strings.IndexByte(mod, ':'); colon >= 0 {
					mod = mod[:colon]
				} else if dot := strings.LastIndexByte(mod, '.'); dot > 0 {
					mod = mod[:dot]
				}
				recordSetuptoolsModule("setuptools cmdclass", "tool.setuptools.cmdclass."+cmd, mod)
			}
		}
		if len(parsed.setuptoolsDynAttr) > 0 {
			fields := make([]string, 0, len(parsed.setuptoolsDynAttr))
			for k := range parsed.setuptoolsDynAttr {
				fields = append(fields, k)
			}
			sort.Strings(fields)
			for _, fld := range fields {
				attr := strings.TrimSpace(parsed.setuptoolsDynAttr[fld])
				mod := attr
				if colon := strings.IndexByte(mod, ':'); colon >= 0 {
					mod = mod[:colon]
				} else if dot := strings.LastIndexByte(mod, '.'); dot > 0 {
					mod = mod[:dot]
				} else {
					mod = "__init__"
				}
				hookName := "tool.setuptools.dynamic." + fld
				recordSetuptoolsModule("setuptools dynamic attr", hookName, mod)
				if dot := strings.LastIndexByte(mod, '.'); dot > 0 && !strings.Contains(attr, ":") {
					recordSetuptoolsModule("setuptools dynamic attr", hookName, mod[:dot])
				}
			}
		}
	}

	return nil
}
