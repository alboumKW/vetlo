package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
)

type buildRule struct {
	needle string
	re     *regexp.Regexp
	reason string
}

func commandNewRegex(cmdName string) *regexp.Regexp {
	return regexp.MustCompile(`command\s*::\s*new\s*\(\s*(?:r#*)?"(?:[^"]*[/\\])?` + regexp.QuoteMeta(cmdName) + `(?:\.exe)?"`)
}

var buildRSRules = []buildRule{
	{needle: "reqwest::", reason: "uses reqwest HTTP client inside the build script"},
	{needle: "ureq::", reason: "uses ureq HTTP client inside the build script"},
	{needle: "tcpstream::connect", reason: "opens raw TCP network connection inside the build script"},
	{needle: `command::new("curl")`, re: commandNewRegex("curl"), reason: "invokes curl during cargo build"},
	{needle: `command::new("wget")`, re: commandNewRegex("wget"), reason: "invokes wget during cargo build"},
	{needle: `command::new("powershell")`, re: commandNewRegex("powershell"), reason: "invokes powershell during cargo build"},
	{needle: `command::new("pwsh")`, re: commandNewRegex("pwsh"), reason: "invokes pwsh during cargo build"},
	{needle: `command::new("bash")`, re: commandNewRegex("bash"), reason: "invokes bash shell during cargo build"},
	{needle: `command::new("sh")`, re: commandNewRegex("sh"), reason: "invokes sh shell during cargo build"},
	{needle: `command::new("zsh")`, re: commandNewRegex("zsh"), reason: "invokes zsh shell during cargo build"},
	{needle: `command::new("cmd")`, re: commandNewRegex("cmd"), reason: "invokes cmd.exe during cargo build"},
	{needle: ".ssh/", reason: "references SSH directory inside the build script"},
	{needle: ".aws/", reason: "references AWS credentials directory inside the build script"},
	{needle: ".npmrc", reason: "references .npmrc credentials inside the build script"},
	{needle: "github_token", reason: "reads GITHUB_TOKEN inside the build script"},
	{needle: "npm_token", reason: "reads NPM_TOKEN inside the build script"},
	{needle: "aws_secret", reason: "reads AWS secret env var inside the build script"},
	{needle: "anthropic_api_key", reason: "reads ANTHROPIC_API_KEY inside the build script"},
	{needle: "openai_api_key", reason: "reads OPENAI_API_KEY inside the build script"},
}

// scanBuildRS scans a file that is called build.rs.
func scanBuildRS(relPath string, data []byte) []finding.Finding {
	return scanBuildScript(relPath, data, true)
}

// scanBuildScript quotes the matching source line only if showSource is set. A build key can
// name any file, such as an untracked .env, and its secrets must not get into a report.
func scanBuildScript(relPath string, data []byte, showSource bool) []finding.Finding {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), maxScanFileBytes)

	var out []finding.Finding
	idxByRule := map[string]int{}
	fpByIdx := map[int]*strings.Builder{}
	lineNum := 0
	var stripper rustCommentStripper

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(stripper.stripLine(sc.Text()))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		for _, rule := range buildRSRules {
			matched := false
			if rule.re != nil {
				matched = rule.re.MatchString(lower)
			} else {
				matched = strings.Contains(lower, rule.needle)
			}
			if matched {
				if idx, exists := idxByRule[rule.needle]; exists {
					// Append subsequent matched lines into Fingerprint via strings.Builder
					// (linear time) so adding a second suspicious invocation in a PR always
					// produces a new diff finding without quadratic string concatenation.
					sb := fpByIdx[idx]
					if sb == nil {
						sb = &strings.Builder{}
						sb.WriteString(out[idx].Fingerprint)
						fpByIdx[idx] = sb
					}
					sb.WriteByte('\n')
					sb.WriteString(line)
					continue
				}
				idxByRule[rule.needle] = len(out)
				where := fmt.Sprintf("line %d; source text omitted", lineNum)
				if showSource {
					where = fmt.Sprintf("line %d: %s", lineNum, truncateText(line, 110))
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT009",
					Severity:    finding.SeverityHigh,
					Title:       "Suspicious behavior in Rust build script",
					Detail:      fmt.Sprintf("%s (%s)", rule.reason, where),
					File:        relPath,
					Line:        lineNum,
					Fingerprint: rule.needle + ":" + line,
				})
			}
		}
	}
	for idx, sb := range fpByIdx {
		out[idx].Fingerprint = sb.String()
	}
	if err := sc.Err(); err != nil {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Rust build script could not be completely scanned",
			Detail:   fmt.Sprintf("scanner error: %v", err),
			File:     relPath,
		})
	}
	return out
}

type rustCommentStripper struct {
	blockCommentDepth int
	inStr             bool
	inRawStr          bool
	rawHashes         int
}

func isRustIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

// matchRustRawStringOpener checks whether line[i:] starts a Rust raw string (`r"`, `r#"`,
// `br#"`, `cr#"`) at a non-identifier boundary, returning (endOfOpenerExclusive, hashCount, ok).
func matchRustRawStringOpener(line string, i int) (int, int, bool) {
	if i > 0 && isRustIdentByte(line[i-1]) {
		return 0, 0, false
	}
	pos := i
	if (line[pos] == 'b' || line[pos] == 'c') && pos+1 < len(line) && line[pos+1] == 'r' {
		pos += 2
	} else if line[pos] == 'r' {
		pos++
	} else {
		return 0, 0, false
	}
	hashes := 0
	for pos < len(line) && line[pos] == '#' {
		hashes++
		pos++
	}
	if pos < len(line) && line[pos] == '"' {
		return pos + 1, hashes, true
	}
	return 0, 0, false
}

// matchRustCharLiteral checks whether line[i:] (with line[i] == '\”) is a Rust character
// literal (e.g. '\"', '\”, '\n', '\x7f', '\u{1234}', or 'x') rather than a lifetime (`'a`),
// returning the exclusive end index when matched.
func matchRustCharLiteral(line string, i int) (int, bool) {
	if i >= len(line) || line[i] != '\'' || i+1 >= len(line) {
		return 0, false
	}
	if line[i+1] == '\\' {
		// Escaped char literal: consume '\' + escaped body until closing '\''.
		// Valid Rust char escapes (e.g. '\u{10FFFF}') are bounded well within 32 bytes.
		limit := len(line)
		if i+32 < limit {
			limit = i + 32
		}
		for j := i + 2; j < limit; j++ {
			if j == i+2 {
				continue
			}
			if line[j] == '\'' {
				return j + 1, true
			}
			if line[j] == '\n' || line[j] == '\r' {
				return 0, false
			}
		}
		return 0, false
	}
	if line[i+1] == '\'' || line[i+1] == '\n' || line[i+1] == '\r' {
		return 0, false
	}
	_, size := utf8.DecodeRuneInString(line[i+1:])
	end := i + 1 + size
	if end < len(line) && line[end] == '\'' {
		return end + 1, true
	}
	return 0, false
}

// stripLine strips Rust // line comments and nested /* ... */ block comments while
// respecting normal strings, raw strings (r#"..."#), and character literals ('\"').
func (s *rustCommentStripper) stripLine(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	escaped := false

	for i := 0; i < len(line); {
		if s.blockCommentDepth > 0 {
			if line[i] == '/' && i+1 < len(line) && line[i+1] == '*' {
				s.blockCommentDepth++
				i += 2
				continue
			}
			if line[i] == '*' && i+1 < len(line) && line[i+1] == '/' {
				s.blockCommentDepth--
				i += 2
				if s.blockCommentDepth == 0 {
					b.WriteByte(' ')
				}
				continue
			}
			i++
			continue
		}
		if s.inRawStr {
			c := line[i]
			b.WriteByte(c)
			if c == '"' {
				matched := true
				for h := 0; h < s.rawHashes; h++ {
					if i+1+h >= len(line) || line[i+1+h] != '#' {
						matched = false
						break
					}
				}
				if matched {
					for h := 0; h < s.rawHashes; h++ {
						b.WriteByte('#')
					}
					i += 1 + s.rawHashes
					s.inRawStr = false
					s.rawHashes = 0
					continue
				}
			}
			i++
			continue
		}
		if s.inStr {
			c := line[i]
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				s.inStr = false
			}
			i++
			continue
		}

		c := line[i]
		if c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				return b.String()
			}
			if line[i+1] == '*' {
				s.blockCommentDepth = 1
				i += 2
				continue
			}
		}
		if c == '\'' {
			if end, ok := matchRustCharLiteral(line, i); ok {
				b.WriteString(line[i:end])
				i = end
				continue
			}
		}
		if c == 'r' || c == 'b' || c == 'c' {
			if end, hashes, ok := matchRustRawStringOpener(line, i); ok {
				b.WriteString(line[i:end])
				s.inRawStr = true
				s.rawHashes = hashes
				i = end
				continue
			}
		}
		if c == '"' {
			b.WriteByte(c)
			s.inStr = true
			i++
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}
