package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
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

func TestNoEligiblePackagesCoverage(t *testing.T) {
	sum := NewSummary(Summary{Tool: "vetlo", Mode: "diff", MinAge: "7d", Passed: true}, nil, nil)
	for _, name := range []string{"cooldown", "osv"} {
		if st := sum.Checks[name]; st.Status != "skipped" || st.Reason != noEligiblePackages {
			t.Errorf("%s must describe an empty diff: %+v", name, st)
		}
	}
	var txt, md, sarif bytes.Buffer
	if err := RenderText(&txt, sum, false); err != nil {
		t.Fatal(err)
	}
	if err := RenderMarkdown(&md, sum); err != nil {
		t.Fatal(err)
	}
	if err := RenderSARIF(&sarif, sum); err != nil {
		t.Fatal(err)
	}
	for _, buf := range []*bytes.Buffer{&txt, &md, &sarif} {
		if !strings.Contains(buf.String(), noEligiblePackages) || strings.Contains(buf.String(), "incomplete coverage") {
			t.Errorf("expected informational skip for empty diff: %s", buf)
		}
	}
	if strings.Contains(sarif.String(), `"level": "warning"`) {
		t.Fatalf("empty diff should not raise a SARIF warning: %s", &sarif)
	}
}

func TestRecentReleaseInspectionCoverage(t *testing.T) {
	sum := Summary{MinAge: "7d", Packages: 1}
	f := finding.Finding{RuleID: "VLT002", Severity: finding.SeverityHigh}
	if status := BuildCheckCoverage(sum, []finding.Finding{f})["cooldown"]; status.Status != "ran" {
		t.Fatalf("a confirmed risk is a completed check: %+v", status)
	}
	f.CoverageCheck = "cooldown"
	checks := BuildCheckCoverage(sum, []finding.Finding{f})
	if checks["cooldown"].Status != "partial" || !strings.Contains(checks["cooldown"].Reason, "metadata") || checks["osv"].Status != "ran" {
		t.Fatalf("incomplete registry inspection: %+v", checks)
	}
}

func TestBuildCheckCoverageMinAgeVLT015AndVLT014(t *testing.T) {
	// All disabled min-age spellings must mark cooldown=skipped.
	for _, ma := range []string{"disabled", "DISABLED", "0", "0s", "0m", "0h", "0d", "0w"} {
		cov := BuildCheckCoverage(Summary{MinAge: ma}, nil)
		if cov["cooldown"].Status != "skipped" || cov["cooldown"].Reason != "disabled (--min-age 0)" {
			t.Errorf("MinAge=%q: cooldown=%+v, want skipped/disabled", ma, cov["cooldown"])
		}
	}

	// Disabled cooldown with 0 findings and !Offline must disclose in Text and Markdown.
	disabledSum := NewSummary(Summary{
		Tool:   "vetlo",
		Mode:   "check",
		Target: ".",
		MinAge: "disabled",
		Passed: true,
	}, nil, nil)
	var txt, md bytes.Buffer
	if err := RenderText(&txt, disabledSum, false); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	if err := RenderMarkdown(&md, disabledSum); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	if !strings.Contains(txt.String(), "cooldown disabled (--min-age 0)") {
		t.Errorf("expected disabled cooldown disclosure in text:\n%s", txt.String())
	}
	if !strings.Contains(md.String(), "cooldown disabled (`--min-age 0`)") {
		t.Errorf("expected disabled cooldown disclosure in markdown:\n%s", md.String())
	}

	// VLT015 classification: package name containing "osv" (e.g. osv-scanner) must NOT
	// mark checks.osv as failed; fingerprint takes precedence and prefix fallback is strict.
	online := Summary{MinAge: "7d", Packages: 1}
	covPkgOSV := BuildCheckCoverage(online, []finding.Finding{
		{RuleID: "VLT015", Title: "Could not verify release age for osv-scanner@1.0.0"},
	})
	if covPkgOSV["osv"].Status != "ran" || covPkgOSV["cooldown"].Status != "partial" {
		t.Errorf("osv-scanner age failure misclassified: %+v", covPkgOSV)
	}

	covFP := BuildCheckCoverage(online, []finding.Finding{
		{RuleID: "VLT015", Fingerprint: "vlt015:age", Title: "OSV-looking custom title"},
	})
	if covFP["osv"].Status != "ran" || covFP["cooldown"].Status != "partial" {
		t.Errorf("vlt015:age fingerprint should take precedence: %+v", covFP)
	}

	covOSVFP := BuildCheckCoverage(online, []finding.Finding{
		{RuleID: "VLT015", Fingerprint: "vlt015:osv", Title: "Advisory lookup failed"},
	})
	if covOSVFP["osv"].Status != "failed" || covOSVFP["cooldown"].Status != "ran" {
		t.Errorf("vlt015:osv fingerprint should mark osv failed: %+v", covOSVFP)
	}

	covOSVPrefix := BuildCheckCoverage(online, []finding.Finding{
		{RuleID: "VLT015", Title: "OSV malware and vulnerability verification failed"},
	})
	if covOSVPrefix["osv"].Status != "failed" || covOSVPrefix["cooldown"].Status != "ran" {
		t.Errorf("OSV prefix title should mark osv failed: %+v", covOSVPrefix)
	}

	// VLT014 lockfile parse/read/symlink findings degrade checks.lockfiles.
	covLockAllFailed := BuildCheckCoverage(Summary{Lockfiles: 1, Packages: 0, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: "package-lock.json", Title: "Lockfile could not be parsed"},
	})
	if covLockAllFailed["lockfiles"].Status != "failed" {
		t.Errorf("single corrupt lockfile must mark lockfiles=failed, got %+v", covLockAllFailed["lockfiles"])
	}

	covLockSymlinkFailed := BuildCheckCoverage(Summary{Lockfiles: 0, Packages: 0, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: filepath.Join("sub", "Cargo.lock"), Title: "Symlinked or junctioned security-relevant path skipped"},
	})
	if covLockSymlinkFailed["lockfiles"].Status != "failed" {
		t.Errorf("single symlinked lockfile must mark lockfiles=failed, got %+v", covLockSymlinkFailed["lockfiles"])
	}

	covLockPartialParse := BuildCheckCoverage(Summary{Lockfiles: 2, Packages: 5, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: "Cargo.lock", Title: "Lockfile could not be parsed"},
	})
	if covLockPartialParse["lockfiles"].Status != "partial" {
		t.Errorf("1 clean + 1 corrupt lockfile must mark lockfiles=partial, got %+v", covLockPartialParse["lockfiles"])
	}

	covLockPartialSymlink := BuildCheckCoverage(Summary{Lockfiles: 1, Packages: 0, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: "Cargo.lock", Title: "Symlinked or junctioned security-relevant path skipped"},
	})
	if covLockPartialSymlink["lockfiles"].Status != "partial" {
		t.Errorf("1 clean + 1 symlinked lockfile must mark lockfiles=partial, got %+v", covLockPartialSymlink["lockfiles"])
	}

	// Non-lockfile VLT014 must not degrade checks.lockfiles, and MUST degrade checks.static to partial.
	covNonLock := BuildCheckCoverage(Summary{Lockfiles: 1, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: ".vscode/tasks.json", Title: "Security-relevant file could not be read safely"},
	})
	if covNonLock["lockfiles"].Status != "ran" {
		t.Errorf("non-lockfile VLT014 must leave lockfiles=ran, got %+v", covNonLock["lockfiles"])
	}
	if covNonLock["static"].Status != "partial" || !strings.Contains(covNonLock["static"].Reason, "1 file(s)") {
		t.Errorf("non-lockfile VLT014 must mark static=partial with reason, got %+v", covNonLock["static"])
	}

	// Combining SkippedDirs and non-lockfile VLT014 must preserve both reasons in static=partial.
	covStaticBoth := BuildCheckCoverage(Summary{Lockfiles: 1, SkippedDirs: []string{"node_modules"}, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: ".vscode/tasks.json", Title: "Security-relevant file could not be parsed"},
		{RuleID: "VLT014", File: ".claude/settings.json", Title: "Security-relevant file could not be parsed"},
	})
	if covStaticBoth["static"].Status != "partial" ||
		!strings.Contains(covStaticBoth["static"].Reason, "--skip-installed-deps") ||
		!strings.Contains(covStaticBoth["static"].Reason, "2 file(s)") {
		t.Errorf("expected combined static=partial reason, got %+v", covStaticBoth["static"])
	}

	// Synthetic fail_on_unsupported_lockfile VLT014 keeps lockfiles=skipped when Lockfiles==0 and static=ran.
	covUnsup := BuildCheckCoverage(Summary{Lockfiles: 0, UnsupportedLockfiles: []string{"yarn.lock"}, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", Category: "coverage", File: "yarn.lock", Title: "Unsupported lockfile not inspected (fail_on_unsupported_lockfile enabled)"},
	})
	if covUnsup["lockfiles"].Status != "skipped" {
		t.Errorf("unsupported lockfile coverage finding should keep lockfiles=skipped, got %+v", covUnsup["lockfiles"])
	}
	if covUnsup["static"].Status != "ran" {
		t.Errorf("unsupported lockfile coverage finding should keep static=ran, got %+v", covUnsup["static"])
	}

	// Static VLT014 mentioning "lockfile" in Detail/Title (e.g. pnpm-workspace.yaml scope '@lockfile')
	// must NEVER be misattributed to lockfiles; must report static=partial and lockfiles=ran.
	covStaticWordLockfile := BuildCheckCoverage(Summary{Lockfiles: 0, MinAge: "7d"}, []finding.Finding{
		{
			RuleID: "VLT014",
			File:   "pnpm-workspace.yaml",
			Title:  "Could not parse pnpm-workspace.yaml",
			Detail: "scope '@lockfile' invalid",
		},
	})
	if covStaticWordLockfile["static"].Status != "partial" {
		t.Errorf("expected static=partial for pnpm-workspace.yaml VLT014 mentioning @lockfile, got %+v", covStaticWordLockfile["static"])
	}
	if covStaticWordLockfile["lockfiles"].Status != "ran" {
		t.Errorf("expected lockfiles=ran when no lockfiles failed, got %+v", covStaticWordLockfile["lockfiles"])
	}

	// Explicit CoverageCheck attribution takes precedence over file-name fallback.
	covExplicit := BuildCheckCoverage(Summary{Lockfiles: 1, Packages: 0, MinAge: "7d"}, []finding.Finding{
		{RuleID: "VLT014", File: "custom-lock-entry", Title: "Could not inspect entry", CoverageCheck: "lockfiles"},
		{RuleID: "VLT014", File: "package-lock.json", Title: "Static check override", CoverageCheck: "static"},
	})
	if covExplicit["lockfiles"].Status != "partial" || covExplicit["static"].Status != "partial" {
		t.Errorf("expected explicit CoverageCheck routing to update both lockfiles and static, got %+v", covExplicit)
	}
}

func TestSARIFFixesURINotificationsPropertiesAndHelpURL(t *testing.T) {
	raw := []finding.Finding{
		{
			RuleID:   "VLT001",
			Severity: finding.SeverityCritical,
			Title:    "Known malicious package bad@1.0.0",
			Detail:   "flagged in OSV",
			File:     filepath.Join("apps", "my app", "package#1 [v2].json"),
			Line:     4,
			HelpURL:  "https://osv.dev/vulnerability/MAL-2026-0001",
		},
		{
			RuleID:   "VLT003",
			Severity: finding.SeverityMedium,
			Title:    "Advisory with unsafe help URL",
			Detail:   "should omit javascript URL",
			File:     "package-lock.json",
			HelpURL:  "javascript:alert(1)",
		},
		{
			RuleID:      "VLT015",
			Severity:    finding.SeverityHigh,
			Title:       "OSV malware and vulnerability verification failed",
			Fingerprint: "vlt015:osv",
		},
		{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Lockfile could not be parsed",
			File:     "Cargo.lock",
		},
	}
	base := Summary{
		Tool:                   "vetlo",
		Version:                "1.0.0",
		Mode:                   "check",
		Target:                 ".",
		Files:                  5,
		Lockfiles:              1,
		Packages:               0,
		PrivatePackagesSkipped: 2,
		MinAge:                 "7d",
		SuppressedFindings:     3,
		Passed:                 false,
	}
	base.Checks = BuildCheckCoverage(base, raw)
	sum := NewSummary(base, raw, raw[:2]) // 2 hidden by min-severity

	var buf bytes.Buffer
	if err := RenderSARIF(&buf, sum); err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Notifications []struct {
						ID string `json:"id"`
					} `json:"notifications"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				ExecutionSuccessful        bool `json:"executionSuccessful"`
				ToolExecutionNotifications []struct {
					Descriptor struct {
						ID string `json:"id"`
					} `json:"descriptor"`
					Level      string         `json:"level"`
					Properties map[string]any `json:"properties"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
			Properties map[string]any `json:"properties"`
			Results    []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	run := doc.Runs[0]

	// URI normalization + RFC 3986 percent-encoding + safe HelpURL + vetlo_rule_id.
	var gotVLT001URI, gotVLT001Help, gotVLT001Base, gotVLT003Base string
	var gotVLT003HasHelpURL bool
	for _, r := range run.Results {
		if r.RuleID == "VLT001" {
			gotVLT001URI = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
			if v, ok := r.Properties["help_url"].(string); ok {
				gotVLT001Help = v
			}
			if v, ok := r.Properties["vetlo_rule_id"].(string); ok {
				gotVLT001Base = v
			}
		}
		if r.RuleID == "VLT003" {
			_, gotVLT003HasHelpURL = r.Properties["help_url"]
			if v, ok := r.Properties["vetlo_rule_id"].(string); ok {
				gotVLT003Base = v
			}
		}
	}
	wantURI := "apps/my%20app/package%231%20%5Bv2%5D.json"
	if gotVLT001URI != wantURI {
		t.Errorf("SARIF artifactLocation.uri = %q, want %q", gotVLT001URI, wantURI)
	}
	if gotVLT001Help != "https://osv.dev/vulnerability/MAL-2026-0001" {
		t.Errorf("SARIF VLT001 help_url = %q, want https://osv.dev/vulnerability/MAL-2026-0001", gotVLT001Help)
	}
	if gotVLT001Base != "VLT001" || gotVLT003Base != "VLT003" {
		t.Errorf("expected vetlo_rule_id properties VLT001/VLT003, got %q / %q", gotVLT001Base, gotVLT003Base)
	}
	if gotVLT003HasHelpURL {
		t.Errorf("unsafe javascript: HelpURL must be omitted from SARIF result properties")
	}

	// Notification descriptors declared in tool.driver.notifications, executionSuccessful=true,
	// level="warning" (never "error") even when osv/lockfiles status is "failed".
	declared := map[string]bool{}
	for _, d := range run.Tool.Driver.Notifications {
		declared[d.ID] = true
	}
	inv := run.Invocations[0]
	if !inv.ExecutionSuccessful {
		t.Errorf("SARIF invocations[0].executionSuccessful must remain true")
	}
	sawOSVFailed := false
	for _, n := range inv.ToolExecutionNotifications {
		if !declared[n.Descriptor.ID] {
			t.Errorf("emitted notification %q not declared in tool.driver.notifications", n.Descriptor.ID)
		}
		if n.Level == "error" {
			t.Errorf("notification %q must not use level=error when executionSuccessful=true", n.Descriptor.ID)
		}
		if n.Descriptor.ID == "vetlo.coverage.osv" {
			if n.Level != "warning" || n.Properties["check"] != "osv" || n.Properties["status"] != "failed" {
				t.Errorf("unexpected osv notification: %+v", n)
			}
			sawOSVFailed = true
		}
	}
	if !sawOSVFailed {
		t.Errorf("expected vetlo.coverage.osv notification in SARIF")
	}

	// runProps totals.
	if run.Properties["total_findings"] != float64(4) || run.Properties["hidden_findings"] != float64(2) || run.Properties["suppressed_findings"] != float64(3) {
		t.Errorf("unexpected SARIF runProps finding totals: %+v", run.Properties)
	}

	// Markdown finding cell must include safe https HelpURL and omit unsafe HelpURL.
	var md bytes.Buffer
	if err := RenderMarkdown(&md, sum); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	if !strings.Contains(md.String(), "[https://osv.dev/vulnerability/MAL-2026-0001](https://osv.dev/vulnerability/MAL-2026-0001)") {
		t.Errorf("expected safe HelpURL link in Markdown:\n%s", md.String())
	}
	if strings.Contains(md.String(), "javascript:alert") {
		t.Errorf("unsafe HelpURL leaked into Markdown:\n%s", md.String())
	}
}

func TestMarkdownEscapingCodeSpansBidiInfoCountsAndJSONDuration(t *testing.T) {
	// 1. escapeMarkdown escapes backslash before brackets so \[evil](url) cannot unescape [.
	escaped := escapeMarkdown(`\[evil](https://evil.example)`)
	if escaped != `\\\[evil\](https://evil.example)` {
		t.Errorf("escapeMarkdown backslash escape bypass: got %q", escaped)
	}

	// 2. markdownCodeSpan handles brackets, HTML entities, pipes, and backticks cleanly.
	if got := markdownCodeSpan("app/[slug]/page.tsx:10", true); got != "`app/[slug]/page.tsx:10`" {
		t.Errorf("markdownCodeSpan mangled brackets: %q", got)
	}
	if got := markdownCodeSpan("a&b<c>.json", true); got != "`a&b<c>.json`" {
		t.Errorf("markdownCodeSpan mangled HTML chars: %q", got)
	}
	if got := markdownCodeSpan("a|b.json", true); got != "`a\\|b.json`" {
		t.Errorf("markdownCodeSpan inTable pipe = %q", got)
	}
	if got := markdownCodeSpan("a|b.json", false); got != "`a|b.json`" {
		t.Errorf("markdownCodeSpan non-table pipe = %q", got)
	}
	if got := markdownCodeSpan("a`b.json", true); got != "``a`b.json``" {
		t.Errorf("markdownCodeSpan single backtick = %q", got)
	}
	if got := markdownCodeSpan("`a``b`", true); got != "``` `a``b` ```" {
		t.Errorf("markdownCodeSpan padded multi-backtick = %q", got)
	}

	// 3. sanitizeTerminal escapes Cf bidi/invisible/tag chars and U+2028/U+2029.
	bidiInput := "safe\u202eevil\u200b\u2028\u2029\U000e0041end"
	sanitized := sanitizeTerminal(bidiInput)
	for _, want := range []string{`\u202e`, `\u200b`, `\u2028`, `\u2029`, `\U000e0041`} {
		if !strings.Contains(sanitized, want) {
			t.Errorf("sanitizeTerminal missing %s in %q", want, sanitized)
		}
	}
	if strings.ContainsAny(sanitized, "\u202e\u200b\u2028\u2029") {
		t.Errorf("raw format/separator rune leaked in %q", sanitized)
	}

	// 4. Info finding counts appear in Text and Markdown when > 0.
	infoFindings := []finding.Finding{
		{RuleID: "VLT010", Severity: finding.SeverityInfo, Title: "Informational notice", File: "app/[slug]/page.tsx"},
	}
	infoSum := NewSummary(Summary{
		Tool:     "vetlo",
		Mode:     "check",
		Target:   ".",
		MinAge:   "7d",
		Duration: 250 * time.Millisecond,
		Passed:   true,
	}, infoFindings, infoFindings)
	var txt, md bytes.Buffer
	_ = RenderText(&txt, infoSum, false)
	_ = RenderMarkdown(&md, infoSum)
	if !strings.Contains(txt.String(), "0 low, 1 info") {
		t.Errorf("expected info count in RenderText:\n%s", txt.String())
	}
	if !strings.Contains(md.String(), "0 low, 1 info)") {
		t.Errorf("expected info count in RenderMarkdown:\n%s", md.String())
	}
	if !strings.Contains(md.String(), "`app/[slug]/page.tsx`") {
		t.Errorf("expected unmangled [slug] code span in Markdown table:\n%s", md.String())
	}

	// 5. RenderJSON must preserve existing DurationS when Duration is zero (e.g. re-encoded summary).
	var js bytes.Buffer
	preDur := infoSum
	preDur.Duration = 0
	preDur.DurationS = "250ms"
	if err := RenderJSON(&js, preDur); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var decoded Summary
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if decoded.DurationS != "250ms" {
		t.Errorf("RenderJSON overwrote pre-set DurationS: got %q, want 250ms", decoded.DurationS)
	}
}

func TestTextAndMarkdownDiscloseFailedAndPartialCoverage(t *testing.T) {
	// 1. Suppressed VLT015 (OSV failure) must NEVER render a bare PASS 0 findings detected.
	rawOSV := []finding.Finding{
		{RuleID: "VLT015", Severity: finding.SeverityHigh, Fingerprint: "vlt015:osv", Title: "OSV malware and vulnerability verification failed"},
	}
	baseOSV := Summary{
		Tool:               "vetlo",
		Mode:               "check",
		Target:             ".",
		Files:              5,
		Lockfiles:          1,
		Packages:           3,
		MinAge:             "7d",
		SuppressedFindings: 1,
		Passed:             true,
	}
	baseOSV.Checks = BuildCheckCoverage(baseOSV, rawOSV)
	sumOSV := NewSummary(baseOSV, nil, nil)

	var txtOSV, mdOSV bytes.Buffer
	if err := RenderText(&txtOSV, sumOSV, false); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	if err := RenderMarkdown(&mdOSV, sumOSV); err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	if !strings.Contains(txtOSV.String(), "Note: coverage osv=failed") {
		t.Errorf("expected explicit coverage Note for failed osv in text:\n%s", txtOSV.String())
	}
	if !strings.Contains(txtOSV.String(), "PASS 0 findings detected (incomplete coverage: osv=failed)") {
		t.Errorf("expected incomplete coverage disclosure in text PASS line:\n%s", txtOSV.String())
	}
	if !strings.Contains(mdOSV.String(), "0 findings detected (incomplete coverage: osv=failed).") {
		t.Errorf("expected incomplete coverage disclosure in markdown 0-findings line:\n%s", mdOSV.String())
	}

	// 2. Suppressed static VLT014 parse failure must mark static=partial and disclose in Text and Markdown.
	rawStatic := []finding.Finding{
		{RuleID: "VLT014", Severity: finding.SeverityHigh, File: ".vscode/tasks.json", Title: "Security-relevant file could not be parsed"},
	}
	baseStatic := Summary{
		Tool:               "vetlo",
		Mode:               "check",
		Target:             ".",
		Files:              4,
		MinAge:             "7d",
		SuppressedFindings: 1,
		Passed:             true,
	}
	baseStatic.Checks = BuildCheckCoverage(baseStatic, rawStatic)
	sumStatic := NewSummary(baseStatic, nil, nil)

	var txtStatic, mdStatic bytes.Buffer
	if err := RenderText(&txtStatic, sumStatic, false); err != nil {
		t.Fatalf("RenderText static: %v", err)
	}
	if err := RenderMarkdown(&mdStatic, sumStatic); err != nil {
		t.Fatalf("RenderMarkdown static: %v", err)
	}
	if !strings.Contains(txtStatic.String(), "Note: coverage static=partial") ||
		!strings.Contains(txtStatic.String(), "incomplete coverage: static=partial") {
		t.Errorf("expected static=partial note and PASS caveat in text:\n%s", txtStatic.String())
	}
	if !strings.Contains(mdStatic.String(), "`static=partial`") ||
		!strings.Contains(mdStatic.String(), "0 findings detected (incomplete coverage: static=partial).") {
		t.Errorf("expected static=partial disclosure in markdown:\n%s", mdStatic.String())
	}

	// 3. Offline scan with suppressed corrupt lockfile must still disclose lockfiles=failed.
	rawLock := []finding.Finding{
		{RuleID: "VLT014", Severity: finding.SeverityHigh, File: "package-lock.json", Title: "Lockfile could not be parsed"},
	}
	baseLock := Summary{
		Tool:               "vetlo",
		Mode:               "check",
		Target:             ".",
		Lockfiles:          1,
		MinAge:             "7d",
		Offline:            true,
		SuppressedFindings: 1,
		Passed:             true,
	}
	baseLock.Checks = BuildCheckCoverage(baseLock, rawLock)
	sumLock := NewSummary(baseLock, nil, nil)

	var txtLock, mdLock bytes.Buffer
	_ = RenderText(&txtLock, sumLock, false)
	_ = RenderMarkdown(&mdLock, sumLock)
	if !strings.Contains(txtLock.String(), "Note: coverage lockfiles=failed") ||
		!strings.Contains(txtLock.String(), "incomplete coverage: lockfiles=failed") {
		t.Errorf("expected offline lockfiles=failed disclosure in text:\n%s", txtLock.String())
	}
	if !strings.Contains(mdLock.String(), "incomplete coverage: lockfiles=failed") {
		t.Errorf("expected offline lockfiles=failed disclosure in markdown:\n%s", mdLock.String())
	}

	// 4. Unnoted skipped check in Checks must print a coverage Note and PASS caveat in RenderText.
	customSkipped := NewSummary(Summary{
		Tool:   "vetlo",
		Mode:   "check",
		Target: ".",
		MinAge: "7d",
		Passed: true,
		Checks: map[string]CheckStatus{
			"static":    {Status: "ran"},
			"lockfiles": {Status: "ran"},
			"cooldown":  {Status: "skipped", Reason: "disabled (--min-age 0)"},
			"osv":       {Status: "ran"},
		},
	}, nil, nil)
	var txtSkip bytes.Buffer
	_ = RenderText(&txtSkip, customSkipped, false)
	if !strings.Contains(txtSkip.String(), "Note: coverage cooldown=skipped (disabled (--min-age 0))") ||
		!strings.Contains(txtSkip.String(), "incomplete coverage: cooldown=skipped") {
		t.Errorf("expected unnoted skipped check disclosure in text:\n%s", txtSkip.String())
	}

	// 5. Clean online scan with all checks ran must still emit clean PASS 0 findings detected.
	cleanSum := NewSummary(Summary{
		Tool:   "vetlo",
		Mode:   "check",
		Target: ".",
		MinAge: "7d",
		Passed: true,
	}, nil, nil)
	var txtClean, mdClean bytes.Buffer
	_ = RenderText(&txtClean, cleanSum, false)
	_ = RenderMarkdown(&mdClean, cleanSum)
	if !strings.HasSuffix(txtClean.String(), "PASS 0 findings detected\n") {
		t.Errorf("clean online text output should end with bare PASS 0 findings detected:\n%s", txtClean.String())
	}
	if !strings.HasSuffix(mdClean.String(), "0 findings detected.\n") {
		t.Errorf("clean online markdown output should end with bare 0 findings detected:\n%s", mdClean.String())
	}
}

func TestSARIFRelativeSubdirPathsAndSeveritySpecificRuleDescriptors(t *testing.T) {
	// 1. Unit-test sarifArtifactURIForSummary and sarifArtifactURIWithSep across relative subdir,
	// matching-name nested subdir, Unix literal backslashes, Windows separators,
	// parent/absolute/Windows drive targets, dot/empty files, and diff mode.
	uriCases := []struct {
		name string
		sum  Summary
		file string
		sep  byte
		want string
	}{
		{"check relative subdir", Summary{Mode: "check", Target: "services/api"}, "package-lock.json", '/', "services/api/package-lock.json"},
		{"check clean subdir with spaces windows sep", Summary{Mode: "check", Target: "./services/my app/"}, `src\file#1 [v2].js`, '\\', "services/my%20app/src/file%231%20%5Bv2%5D.js"},
		{"nested dir matching target name", Summary{Mode: "check", Target: "app"}, "app/package.json", '/', "app/app/package.json"},
		{"nested multi-segment dir matching target", Summary{Mode: "check", Target: "services/api"}, "services/api/package.json", '/', "services/api/services/api/package.json"},
		{"similar prefix boundary", Summary{Mode: "check", Target: "services/api"}, "services/api-v2/package.json", '/', "services/api/services/api-v2/package.json"},
		{"unix literal backslash percent-encoded", Summary{Mode: "check", Target: "."}, `a\b.js`, '/', "a%5Cb.js"},
		{"unix literal backslash with subdir target", Summary{Mode: "check", Target: "app"}, `a\b.js`, '/', "app/a%5Cb.js"},
		{"dot file not prefixed", Summary{Mode: "check", Target: "services/api"}, ".", '/', "."},
		{"empty file not prefixed", Summary{Mode: "check", Target: "services/api"}, "", '/', "."},
		{"target dot", Summary{Mode: "check", Target: "."}, "package.json", '/', "package.json"},
		{"target parent escape", Summary{Mode: "check", Target: "../other"}, "package.json", '/', "package.json"},
		{"target dotdot", Summary{Mode: "check", Target: ".."}, "package.json", '/', "package.json"},
		{"target unix abs", Summary{Mode: "check", Target: "/tmp/repo"}, "package.json", '/', "package.json"},
		{"target windows drive", Summary{Mode: "check", Target: `C:\repo\sub`}, "package.json", '\\', "package.json"},
		{"target windows unc", Summary{Mode: "check", Target: `\\server\share\sub`}, "package.json", '\\', "package.json"},
		{"diff mode never prefixes", Summary{Mode: "diff", Target: "origin/main...HEAD"}, "services/api/package.json", '/', "services/api/package.json"},
	}
	for _, tc := range uriCases {
		if got := sarifArtifactURIWithSep(tc.sum, tc.file, tc.sep); got != tc.want {
			t.Errorf("%s: sarifArtifactURIWithSep(%+v, %q, %q) = %q, want %q", tc.name, tc.sum, tc.file, tc.sep, got, tc.want)
		}
	}
	if got := sarifArtifactURIForSummary(Summary{Mode: "check", Target: "app"}, "app/package.json"); got != "app/app/package.json" {
		t.Errorf("sarifArtifactURIForSummary(app, app/package.json) = %q, want app/app/package.json", got)
	}

	// 2. End-to-end RenderSARIF with subdir target + variable-severity rules.
	findings := []finding.Finding{
		{RuleID: "VLT003", Severity: finding.SeverityHigh, Title: "Escalated OSV critical vuln", File: "package-lock.json", Line: 10},
		{RuleID: "VLT003", Severity: finding.SeverityMedium, Title: "Default medium OSV vuln", File: "package-lock.json", Line: 20},
		{RuleID: "VLT002", Severity: finding.SeverityHigh, Title: "Escalated risky fresh package", File: "package-lock.json", Line: 30},
		{RuleID: "VLT002", Severity: finding.SeverityLow, Title: "Low notice fresh package", File: "package-lock.json", Line: 40},
		{RuleID: "VLT004", Severity: finding.SeverityCritical, Title: "Same-version URL swap", File: "package-lock.json", Line: 50},
		{RuleID: "VLT004", Severity: finding.SeverityMedium, Title: "Medium source notice", File: ".npmrc", Line: 1},
		{RuleID: "VLT010", Severity: finding.SeverityInfo, Title: "Informational workflow notice", File: ".github/workflows/ci.yml", Line: 5},
	}
	sum := NewSummary(Summary{
		Tool:    "vetlo",
		Version: "1.0.0",
		Mode:    "check",
		Target:  "./packages/web/",
		MinAge:  "7d",
		Passed:  false,
	}, findings, findings)

	var buf bytes.Buffer
	if err := RenderSARIF(&buf, sum); err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}

	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string            `json:"id"`
						Properties map[string]string `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	run := doc.Runs[0]

	ruleByID := map[string]map[string]string{}
	for _, r := range run.Tool.Driver.Rules {
		ruleByID[r.ID] = r.Properties
	}

	wantRules := map[string]struct {
		score  string
		baseID string
	}{
		"VLT003/high":     {score: "8.0", baseID: "VLT003"},
		"VLT003":          {score: "6.5", baseID: "VLT003"},
		"VLT002/high":     {score: "8.0", baseID: "VLT002"},
		"VLT002/low":      {score: "3.0", baseID: "VLT002"},
		"VLT004/critical": {score: "9.5", baseID: "VLT004"},
		"VLT004/medium":   {score: "5.5", baseID: "VLT004"},
		"VLT010/info":     {score: "1.0", baseID: "VLT010"},
	}
	if len(ruleByID) != len(wantRules) {
		t.Fatalf("got %d SARIF rule descriptors (%v), want %d", len(ruleByID), ruleByID, len(wantRules))
	}
	for id, want := range wantRules {
		props, ok := ruleByID[id]
		if !ok {
			t.Errorf("missing SARIF rule descriptor %q", id)
			continue
		}
		if props["security-severity"] != want.score {
			t.Errorf("rule %q security-severity = %q, want %q", id, props["security-severity"], want.score)
		}
		if props["vetlo_rule_id"] != want.baseID {
			t.Errorf("rule %q vetlo_rule_id = %q, want %q", id, props["vetlo_rule_id"], want.baseID)
		}
	}

	for _, res := range run.Results {
		if _, ok := ruleByID[res.RuleID]; !ok {
			t.Errorf("result ruleId %q has no matching tool.driver.rules descriptor", res.RuleID)
		}
		uri := res.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if !strings.HasPrefix(uri, "packages/web/") {
			t.Errorf("result %q artifactLocation.uri = %q, want packages/web/ prefix", res.RuleID, uri)
		}
		wantBase := wantRules[res.RuleID].baseID
		if res.Properties["vetlo_rule_id"] != wantBase {
			t.Errorf("result %q properties.vetlo_rule_id = %v, want %q", res.RuleID, res.Properties["vetlo_rule_id"], wantBase)
		}
	}
}

func TestCoveragePreservesDistinctUnixBackslashAndWhitespacePaths(t *testing.T) {
	if got := normalizeCoveragePathWithSep(`a\b/uv.lock`, '/'); got != `a\b/uv.lock` {
		t.Errorf("Unix coverage key rewrote literal backslash: %q", got)
	}
	if got := normalizeCoveragePathWithSep(" a/b/uv.lock ", '/'); got != " a/b/uv.lock " {
		t.Errorf("Unix coverage key trimmed significant whitespace: %q", got)
	}
	if got := normalizeCoveragePathWithSep(`a\b\uv.lock`, '\\'); got != `a/b/uv.lock` {
		t.Errorf("Windows coverage key did not normalize separators: %q", got)
	}

	// On Unix (or directly verifying distinct keys), two distinct failed lockfile paths with 0
	// clean parses must count as 2 failed lockfiles and report status "failed", not "partial".
	sum := Summary{
		Tool:      "vetlo",
		Mode:      "check",
		Target:    ".",
		Lockfiles: 2,
		MinAge:    "7d",
		Offline:   true,
	}
	raw := []finding.Finding{
		{RuleID: "VLT014", Severity: finding.SeverityHigh, CoverageCheck: "lockfiles", Title: "uv.lock could not be parsed", File: "a/b/uv.lock"},
		{RuleID: "VLT014", Severity: finding.SeverityHigh, CoverageCheck: "lockfiles", Title: "uv.lock could not be parsed", File: " a/b/uv.lock "},
	}
	checks := BuildCheckCoverage(sum, raw)
	if checks["lockfiles"].Status != "failed" || !strings.Contains(checks["lockfiles"].Reason, "2 lockfile(s)") {
		t.Errorf("expected failed status with 2 distinct failed lockfiles, got %+v", checks["lockfiles"])
	}
}
