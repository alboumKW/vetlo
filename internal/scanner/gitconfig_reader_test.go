package scanner

import (
	"strings"
	"testing"

	"github.com/alboumKW/vetlo/internal/finding"
)

// A backslash ends a line for git only inside a value. In a comment, or after another
// backslash, the next line is a line of its own, so a `url` key there is live.
func TestGitmodulesReadLikeGit(t *testing.T) {
	const evil = "http://evil.invalid/x.git"
	hidden := map[string]string{
		"comment line ending in backslash":      "[submodule \"x\"]\n\tpath = x\n# note \\\n\turl = " + evil + "\n",
		"semicolon comment ending in backslash": "[submodule \"x\"]\n\tpath = x\n; note \\\n\turl = " + evil + "\n",
		"inline comment ending in backslash":    "[submodule \"x\"]\n\tpath = x # c \\\n\turl = " + evil + "\n",
		"value ending in escaped backslash":     "[submodule \"x\"]\n\tpath = x\n\tbranch = a\\\\\n\turl = " + evil + "\n",
		"quoted value then escaped backslash":   "[submodule \"x\"]\n\tbranch = \"a\\\\\"\\\\\n\turl = " + evil + "\n",
		"CRLF comment ending in backslash":      "[submodule \"x\"]\r\n\tpath = x\r\n# note \\\r\n\turl = " + evil + "\r\n",
		"second url behind a comment":           "[submodule \"x\"]\n\turl = https://github.com/good/good.git\n# \\\n\turl = " + evil + "\n",
		"real continuation":                     "[submodule \"x\"]\n\turl = http:\\\n//evil.invalid/x.git\n",
		"inline quotes":                         "[submodule \"x\"]\n\turl = h\"tt\"p://evil.invalid/x.git\n",
		"header line":                           "[submodule \"x\"] url = " + evil + "\n",
		"old style header":                      "[submodule.x]\n\tURL = " + evil + "\n",
	}
	for name, doc := range hidden {
		var got bool
		for _, f := range ScanFile(".gitmodules", []byte(doc)) {
			if f.RuleID == "VLT004" && f.Severity == finding.SeverityHigh && f.RawSource == evil {
				got = true
			}
		}
		if !got {
			t.Errorf("%s: expected HIGH VLT004 for %s, got %+v", name, evil, ScanFile(".gitmodules", []byte(doc)))
		}
	}

	// A value that really continues swallows the next line: git reads no url there.
	swallowed := "[submodule \"x\"]\n\tbranch = a\\\n\turl = " + evil + "\n"
	for _, f := range ScanFile(".gitmodules", []byte(swallowed)) {
		if f.RuleID == "VLT004" || f.RuleID == "VLT014" {
			t.Errorf("continued value: git reads no url here, got %+v", f)
		}
	}

	// A file git rejects ("bad config line") fails closed.
	broken := map[string]string{
		"unclosed quote":     "[submodule \"x\"]\n\turl = \"" + evil + "\n",
		"unknown escape":     "[submodule \"x\"]\n\turl = " + evil + "\\q\n",
		"unclosed header":    "[submodule \"x\"\n\turl = " + evil + "\n",
		"stray text line":    "[submodule \"x\"]\n//evil.invalid/x.git\n",
		"key without equals": "[submodule \"x\"]\n\turl " + evil + "\n",
	}
	for name, doc := range broken {
		var got bool
		for _, f := range ScanFile(".gitmodules", []byte(doc)) {
			if f.RuleID == "VLT014" && f.Severity == finding.SeverityHigh {
				got = true
			}
		}
		if !got {
			t.Errorf("%s: expected HIGH VLT014, got %+v", name, ScanFile(".gitmodules", []byte(doc)))
		}
	}

	// An ordinary file stays a MEDIUM note with no fail-closed finding.
	plain := "[submodule \"vendor/lib\"]\n\tpath = vendor/lib\n\turl = https://github.com/org/lib.git\n\tbranch = main\n"
	fs := ScanFile(".gitmodules", []byte(plain))
	if len(fs) != 1 || fs[0].RuleID != "VLT004" || fs[0].Severity != finding.SeverityMedium || !strings.Contains(fs[0].Title, "vendor/lib") {
		t.Errorf("plain file: expected one MEDIUM VLT004 for vendor/lib, got %+v", fs)
	}
}

// A `repository:` line inside a block scalar (a here-document in a run script, a Markdown
// bullet in a github-script body) is not a checkout input. The direct PR-head forms still
// count there, and checkout inputs after the block are still read.
func TestWorkflowRepositoryInsideTextBlock(t *testing.T) {
	head := "on:\n  pull_request_target:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
	co := "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
	has012 := func(doc string) bool {
		for _, f := range ScanFile(".github/workflows/w.yml", []byte(doc)) {
			if f.RuleID == "VLT012" {
				return true
			}
		}
		return false
	}
	quiet := map[string]string{
		"JSON here-document":               head + co + "        with:\n          ref: main\n      - run: |\n          cat > /tmp/v.json <<EOF\n          {\n            \"repository\": \"${{ github.event.workflow_run.repository.full_name }}\",\n            \"id\": \"${{ github.run_id }}\"\n          }\n          EOF\n",
		"YAML here-document":               head + "      - name: write\n        run: |\n          cat > cfg.yml <<EOF\n          repository: ${{ github.repository_owner }}/docs\n          EOF\n",
		"Markdown bullet in a script body": head + "      - uses: actions/github-script@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          script: |\n            const comment = `\n            - Event type: ${{ github.event.workflow_run.event }}\n            - Repository: ${{ github.event.workflow_run.repository.full_name }}\n            `;\n",
	}
	for name, doc := range quiet {
		if has012(doc) {
			t.Errorf("%s: expected no VLT012", name)
		}
	}
	flagged := map[string]string{
		"head repo inside run script":    head + co + "      - run: |\n          cat > cfg.yml <<EOF\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n          EOF\n",
		"checkout input after script":    head + "      - run: |\n          echo hi\n" + co + "        with:\n          repository: ${{ env.REPO }}\n",
		"ref after script":               head + "      - run: |\n          echo hi\n" + co + "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
		"fake run line in a quoted name": head + "      - name: \"x\nrun: |\n  y\"\n        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
		"run input then repository":      head + "      - uses: some/action@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          run: |\n            echo hi\n          repository: ${{ env.REPO }}\n",
	}
	for name, doc := range flagged {
		if !has012(doc) {
			t.Errorf("%s: expected VLT012", name)
		}
	}
}
