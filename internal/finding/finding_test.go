package finding

import "testing"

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
