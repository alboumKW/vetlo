package finding

import (
	"strings"
	"testing"
)

func TestSeverityParseSortAndThreshold(t *testing.T) {
	sev, err := ParseSeverity("HIGH")
	if err != nil || sev != SeverityHigh {
		t.Fatalf("ParseSeverity(HIGH) = %q, %v", sev, err)
	}
	none, err := ParseSeverity("none")
	if err != nil || none != "" {
		t.Fatalf("ParseSeverity(none) = %q, %v", none, err)
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatalf("expected error for invalid severity")
	}

	items := []Finding{
		{RuleID: "VLT010", Severity: SeverityLow, Title: "low"},
		{RuleID: "VLT001", Severity: SeverityCritical, Title: "crit"},
		{RuleID: "VLT002", Severity: SeverityHigh, Title: "high"},
	}
	Sort(items)
	if items[0].Severity != SeverityCritical || items[1].Severity != SeverityHigh || items[2].Severity != SeverityLow {
		t.Fatalf("unexpected sort order: %+v", items)
	}
	if !ExceedsThreshold(items, SeverityHigh) {
		t.Errorf("expected ExceedsThreshold(high) == true")
	}
	if ExceedsThreshold(items[2:], SeverityHigh) {
		t.Errorf("expected ExceedsThreshold(high) == false for low-only slice")
	}
	if ExceedsThreshold(items, "") {
		t.Errorf("expected ExceedsThreshold(none) == false")
	}
}

func TestRuleCatalogSummaries(t *testing.T) {
	vlt004 := RuleCatalog["VLT004"].Summary
	if !strings.Contains(vlt004, "pnpm-workspace.yaml") || !strings.Contains(vlt004, ".gitmodules") {
		t.Errorf("VLT004 summary should mention pnpm-workspace.yaml and .gitmodules, got %q", vlt004)
	}
	vlt007 := RuleCatalog["VLT007"].Summary
	for _, want := range []string{"opencode.json", ".codex/config.toml", ".zed/settings.json"} {
		if !strings.Contains(vlt007, want) {
			t.Errorf("VLT007 summary should mention %s, got %q", want, vlt007)
		}
	}
	vlt011 := RuleCatalog["VLT011"].Summary
	if !strings.Contains(vlt011, ".husky/") {
		t.Errorf("VLT011 summary should mention .husky/, got %q", vlt011)
	}
	vlt013 := RuleCatalog["VLT013"].Summary
	if !strings.Contains(vlt013, "deleted") {
		t.Errorf("VLT013 summary should mention deleted, got %q", vlt013)
	}
}
