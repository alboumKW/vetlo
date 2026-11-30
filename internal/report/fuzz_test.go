package report

import (
	"bytes"
	"encoding/json"
	"testing"
	"unicode"

	"github.com/alboumKW/vetlo/internal/finding"
)

func FuzzRenderReports(f *testing.F) {
	f.Add("VLT005", "src/app.js", "Bidirectional \x1b[31moverride\u202e", "detail with `backticks` | <script> & \u2028newline", "https://example.com/ref")
	f.Add("VLT001", "..\\..\\evil\npath.json", "Malicious pkg", "detail\u009b31m", "javascript:alert(1)")
	f.Add("", "", "", "", "")

	f.Fuzz(func(t *testing.T, ruleID, file, title, detail, url string) {
		san := sanitizeTerminal(title + detail + file)
		for _, r := range san {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
				t.Fatalf("sanitizeTerminal leaked control/format rune U+%04X in %q", r, san)
			}
		}

		fd := finding.Finding{
			RuleID:   ruleID,
			Severity: finding.SeverityCritical,
			Title:    title,
			Detail:   detail,
			File:     file,
			Line:     1,
			HelpURL:  url,
		}
		sum := NewSummary(Summary{
			Tool:    "vetlo",
			Version: "test",
			Mode:    "check",
			Target:  ".",
			MinAge:  "7d",
			Passed:  false,
		}, []finding.Finding{fd}, []finding.Finding{fd})

		var buf bytes.Buffer
		if err := RenderText(&buf, sum, false); err != nil {
			t.Fatalf("RenderText failed: %v", err)
		}
		buf.Reset()
		if err := RenderMarkdown(&buf, sum); err != nil {
			t.Fatalf("RenderMarkdown failed: %v", err)
		}
		buf.Reset()
		if err := RenderJSON(&buf, sum); err != nil {
			t.Fatalf("RenderJSON failed: %v", err)
		}
		if !json.Valid(buf.Bytes()) {
			t.Fatalf("RenderJSON emitted invalid JSON: %s", buf.String())
		}
		buf.Reset()
		if err := RenderSARIF(&buf, sum); err != nil {
			t.Fatalf("RenderSARIF failed: %v", err)
		}
		if !json.Valid(buf.Bytes()) {
			t.Fatalf("RenderSARIF emitted invalid JSON: %s", buf.String())
		}
	})
}
