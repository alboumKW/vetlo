package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
)

type buildRule struct {
	needle string
	reason string
}

var buildRSRules = []buildRule{
	{needle: "reqwest::", reason: "uses reqwest HTTP client inside build.rs"},
	{needle: "ureq::", reason: "uses ureq HTTP client inside build.rs"},
	{needle: "tcpstream::connect", reason: "opens raw TCP network connection inside build.rs"},
	{needle: `command::new("curl")`, reason: "invokes curl during cargo build"},
	{needle: `command::new("wget")`, reason: "invokes wget during cargo build"},
	{needle: `command::new("powershell")`, reason: "invokes powershell during cargo build"},
	{needle: `command::new("pwsh")`, reason: "invokes pwsh during cargo build"},
	{needle: `command::new("bash")`, reason: "invokes bash shell during cargo build"},
	{needle: `command::new("sh")`, reason: "invokes sh shell during cargo build"},
	{needle: `command::new("cmd")`, reason: "invokes cmd.exe during cargo build"},
	{needle: ".ssh/", reason: "references SSH directory inside build.rs"},
	{needle: ".aws/", reason: "references AWS credentials directory inside build.rs"},
	{needle: ".npmrc", reason: "references .npmrc credentials inside build.rs"},
	{needle: "github_token", reason: "reads GITHUB_TOKEN inside build.rs"},
	{needle: "npm_token", reason: "reads NPM_TOKEN inside build.rs"},
	{needle: "aws_secret", reason: "reads AWS secret env var inside build.rs"},
	{needle: "anthropic_api_key", reason: "reads ANTHROPIC_API_KEY inside build.rs"},
	{needle: "openai_api_key", reason: "reads OPENAI_API_KEY inside build.rs"},
}

func scanBuildRS(relPath string, data []byte) []finding.Finding {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), maxScanFileBytes)

	var out []finding.Finding
	idxByRule := map[string]int{}
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(stripRustLineComment(sc.Text()))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		for _, rule := range buildRSRules {
			if strings.Contains(lower, rule.needle) {
				if idx, exists := idxByRule[rule.needle]; exists {
					// Append subsequent matched lines into Fingerprint so adding a second
					// suspicious invocation in a PR always produces a new diff finding.
					out[idx].Fingerprint += "\n" + line
					continue
				}
				idxByRule[rule.needle] = len(out)
				out = append(out, finding.Finding{
					RuleID:      "VLT009",
					Severity:    finding.SeverityHigh,
					Title:       "Suspicious behavior in Rust build.rs script",
					Detail:      fmt.Sprintf("%s (line %d: %s)", rule.reason, lineNum, truncateText(line, 110)),
					File:        relPath,
					Line:        lineNum,
					Fingerprint: rule.needle + ":" + line,
				})
			}
		}
	}
	if err := sc.Err(); err != nil {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Rust build.rs could not be completely scanned",
			Detail:   fmt.Sprintf("scanner error: %v", err),
			File:     relPath,
		})
	}
	return out
}

// stripRustLineComment strips // comments while ignoring // inside quoted string literals.
func stripRustLineComment(line string) string {
	inStr := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inStr {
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
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}
