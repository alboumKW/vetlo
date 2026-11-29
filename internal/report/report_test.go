package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alboumKW/vetlo/internal/finding"
)

func TestRenderFormatsAndEscaping(t *testing.T) {
	all := []finding.Finding{
		{
			RuleID:   "VLT002",
			Severity: finding.SeverityHigh,
			Title:    "Package \x1b[31mevil\x1b[0m@1.0.0 is newer than cooldown (7d)",
			Detail:   "<h2>injected</h2> [click](https://evil.example)",
			File:     "package-lock.json",
		},
	}
	sum := NewSummary(Summary{
		Tool:               "vetlo",
		Version:            "0.1.0",
		Mode:               "check",
		Target:             ".",
		Files:              12,
		Lockfiles:          1,
		SkippedDirs:        []string{"a/__pycache__", "b/__pycache__", "c/__pycache__", "d/__pycache__", "e/__pycache__", "f/__pycache__"},
		Packages:           42,
		MinAge:             "7d",
		Duration:           125 * time.Millisecond,
		SuppressedFindings: 1,
		Passed:             false,
	}, all, all)

	var txt bytes.Buffer
	if err := RenderText(&txt, sum, false); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	if strings.Contains(txt.String(), "\x1b") {
		t.Errorf("raw ANSI escape leaked into text output:\n%q", txt.String())
	}
	if !strings.Contains(txt.String(), "FAIL 1 finding(s)") || !strings.Contains(txt.String(), "1 suppressed by config") {
		t.Errorf("unexpected text output:\n%s", txt.String())
	}

	var md bytes.Buffer
	if err := RenderMarkdown(&md, sum); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	if strings.Contains(md.String(), "<h2>") || !strings.Contains(md.String(), "&lt;h2&gt;") {
		t.Errorf("HTML not escaped in markdown:\n%s", md.String())
	}
	if !strings.Contains(md.String(), "skipped dependency/cache dir(s)") || !strings.Contains(md.String(), "(+1 more)") {
		t.Errorf("expected capped SkippedDirs note in markdown:\n%s", md.String())
	}

	var sarif bytes.Buffer
	if err := RenderSARIF(&sarif, sum); err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var sarifDoc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID               string            `json:"id"`
						ShortDescription map[string]string `json:"shortDescription"`
						HelpURI          string            `json:"helpUri"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if sarifDoc.Version != "2.1.0" || len(sarifDoc.Runs[0].Tool.Driver.Rules) != 1 || sarifDoc.Runs[0].Tool.Driver.Rules[0].HelpURI == "" {
		t.Errorf("unexpected SARIF doc: %+v", sarifDoc)
	}
}

func TestHiddenFindingsNeverSayPass(t *testing.T) {
	all := []finding.Finding{
		{RuleID: "VLT002", Severity: finding.SeverityHigh, Title: "fresh pkg"},
	}
	// Displayed slice is empty because of --min-severity critical, yet Passed is false.
	sum := NewSummary(Summary{
		Tool:   "vetlo",
		Mode:   "check",
		Target: ".",
		MinAge: "7d",
		Passed: false,
	}, all, nil)

	var txt bytes.Buffer
	_ = RenderText(&txt, sum, false)
	if strings.Contains(txt.String(), "PASS") || !strings.Contains(txt.String(), "FAIL 1 finding(s)") || !strings.Contains(txt.String(), "1 hidden by --min-severity") {
		t.Errorf("text output contradicted verdict:\n%s", txt.String())
	}

	var md bytes.Buffer
	_ = RenderMarkdown(&md, sum)
	if strings.Contains(md.String(), "0 findings detected") || !strings.Contains(md.String(), "FAIL") {
		t.Errorf("markdown output contradicted verdict:\n%s", md.String())
	}

	var js bytes.Buffer
	_ = RenderJSON(&js, sum)
	var parsed Summary
	if err := json.Unmarshal(js.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Counts["high"] != 1 || parsed.HiddenFindings != 1 || parsed.Passed {
		t.Errorf("json counts contradicted verdict: %+v", parsed)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func TestRenderPropagatesWriteErrors(t *testing.T) {
	sum := NewSummary(Summary{
		Tool:   "vetlo",
		Mode:   "check",
		Target: ".",
		MinAge: "7d",
		Passed: true,
	}, nil, nil)

	if err := RenderText(failingWriter{}, sum, false); err == nil {
		t.Errorf("expected RenderText to propagate writer error")
	}
	if err := RenderMarkdown(failingWriter{}, sum); err == nil {
		t.Errorf("expected RenderMarkdown to propagate writer error")
	}
}

func TestPerCheckCoverageAcrossAllReportFormats(t *testing.T) {
	// 1. Offline scan with an unsupported lockfile must explicitly disclose skipped checks in
	// JSON, Markdown, Text, AND SARIF (invocations + run properties) even when results is empty.
	offlineSum := NewSummary(Summary{
		Tool:                 "vetlo",
		Version:              "0.1.1",
		Mode:                 "check",
		Target:               ".",
		Files:                4,
		Lockfiles:            0,
		UnsupportedLockfiles: []string{"yarn.lock"},
		MinAge:               "7d",
		Offline:              true,
		Passed:               true,
	}, nil, nil)

	var sarifBuf bytes.Buffer
	if err := RenderSARIF(&sarifBuf, offlineSum); err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	var sarifDoc struct {
		Runs []struct {
			Invocations []struct {
				ExecutionSuccessful        bool `json:"executionSuccessful"`
				ToolExecutionNotifications []struct {
					Descriptor struct {
						ID string `json:"id"`
					} `json:"descriptor"`
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
			Properties struct {
				Offline              bool                   `json:"offline"`
				UnsupportedLockfiles []string               `json:"unsupported_lockfiles"`
				Checks               map[string]CheckStatus `json:"checks"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarifDoc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Invocations) != 1 {
		t.Fatalf("expected 1 run and 1 invocation in SARIF, got %+v", sarifDoc)
	}
	props := sarifDoc.Runs[0].Properties
	if !props.Offline || len(props.UnsupportedLockfiles) != 1 || props.Checks["osv"].Status != "skipped" || props.Checks["cooldown"].Status != "skipped" || props.Checks["lockfiles"].Status != "skipped" {
		t.Fatalf("expected offline/lockfile skip metadata in SARIF properties, got %+v", props)
	}
	notifIDs := map[string]bool{}
	for _, n := range sarifDoc.Runs[0].Invocations[0].ToolExecutionNotifications {
		notifIDs[n.Descriptor.ID] = true
	}
	for _, want := range []string{"vetlo.coverage.lockfiles", "vetlo.coverage.cooldown", "vetlo.coverage.osv"} {
		if !notifIDs[want] {
			t.Errorf("expected SARIF toolExecutionNotification %q, got %+v", want, notifIDs)
		}
	}

	// 2. Online scan with --skip-osv must disclose skip_osv in JSON, Text, Markdown, and SARIF.
	skipOSVSum := NewSummary(Summary{
		Tool:      "vetlo",
		Version:   "0.1.1",
		Mode:      "check",
		Target:    ".",
		Files:     3,
		Lockfiles: 1,
		Packages:  10,
		MinAge:    "7d",
		SkipOSV:   true,
		Passed:    true,
	}, nil, nil)

	var jsBuf bytes.Buffer
	if err := RenderJSON(&jsBuf, skipOSVSum); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var parsed Summary
	if err := json.Unmarshal(jsBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if !parsed.SkipOSV || parsed.Checks["osv"].Status != "skipped" || parsed.Checks["cooldown"].Status != "ran" {
		t.Fatalf("expected skip_osv=true and checks.osv=skipped in JSON, got %+v", parsed)
	}

	var txtBuf, mdBuf bytes.Buffer
	_ = RenderText(&txtBuf, skipOSVSum, false)
	_ = RenderMarkdown(&mdBuf, skipOSVSum)
	if !strings.Contains(txtBuf.String(), "--skip-osv") {
		t.Errorf("expected --skip-osv note in text output:\n%s", txtBuf.String())
	}
	if !strings.Contains(mdBuf.String(), "--skip-osv") || !strings.Contains(mdBuf.String(), "osv=skipped") {
		t.Errorf("expected --skip-osv and coverage line in markdown output:\n%s", mdBuf.String())
	}
}
