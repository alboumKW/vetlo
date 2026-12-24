package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
)

func scanGitHubWorkflow(relPath string, data []byte) []finding.Finding {
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return []finding.Finding{{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "GitHub workflow uses unsupported bare-CR line endings (fail-closed)",
				Detail:   "inspect GitHub workflow manually",
				File:     relPath,
			}}
		}
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), maxScanFileBytes)

	var out []finding.Finding

	hasPullRequestTarget := false
	inOnBlock := false
	inExplicitOnKey := false
	rootIndent := -1
	var concurrency workflowConcurrency
	hasPossiblePRHeadCheckout := false
	hasDirectPRHeadCheckout := false
	recordCheckout := func(lower string) {
		hasPossiblePRHeadCheckout = true
		if hasPRHeadReference(lower) || strings.Contains(lower, "gh pr checkout") {
			hasDirectPRHeadCheckout = true
		}
	}
	hasPRHeadMention := false
	hasGitCheckoutVerb := false
	hasTarballDownload := false
	reusableCallIndent := -1
	multilineKeyKind := "" // "", "ref", "repository"
	multilineKeyIndent := -1
	explicitKeyKind := "" // "", "ref", "repository"
	explicitKeyIndent := -1
	inReusableWith := false
	textBlockIndent := -1
	reusableWithIndent := -1
	prTargetLine := 0
	lineNum := 0

	mutableTags := map[string]bool{}
	firstTagLine := 0

	for sc.Scan() {
		lineNum++
		raw := sc.Text()
		line := stripYAMLComment(raw)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == "---" || trimmed == "..." {
			rootIndent = -1
			inOnBlock = false
			inExplicitOnKey = false
			multilineKeyKind = ""
			multilineKeyIndent = -1
			explicitKeyKind = ""
			explicitKeyIndent = -1
			textBlockIndent = -1
			reusableCallIndent = -1
			inReusableWith = false
			reusableWithIndent = -1
			continue
		}

		lower := strings.ToLower(trimmed)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if rootIndent < 0 {
			rootIndent = indent
		}
		inConcurrency := concurrency.observe(lower, indent, rootIndent)

		// Lines indented deeper than a block scalar key (`run: |`, `script: |`) are text.
		// There a `repository:` line (a here-document, an API payload, a Markdown bullet)
		// is not a checkout input, so only the direct PR-head form counts.
		inTextBlock := false
		if textBlockIndent >= 0 {
			if indent > textBlockIndent {
				inTextBlock = true
			} else {
				textBlockIndent = -1
			}
		}

		if multilineKeyKind != "" {
			if indent > multilineKeyIndent {
				if isUnsafeCheckoutKeyValue(multilineKeyKind, trimmed) {
					recordCheckout(lower)
				}
				continue
			}
			multilineKeyKind = ""
			multilineKeyIndent = -1
		}

		if explicitKeyKind != "" {
			if indent >= explicitKeyIndent && strings.HasPrefix(trimmed, ":") {
				val := strings.TrimSpace(trimmed[1:])
				if val == "" || isYAMLBlockScalarHeader(val) {
					multilineKeyKind = explicitKeyKind
					multilineKeyIndent = indent
				} else if isUnsafeCheckoutKeyValue(explicitKeyKind, val) {
					recordCheckout(lower)
				}
				explicitKeyKind = ""
				explicitKeyIndent = -1
				continue
			}
			if indent <= explicitKeyIndent {
				explicitKeyKind = ""
				explicitKeyIndent = -1
			}
		}

		if inReusableWith {
			if indent > reusableWithIndent {
				if hasPRHeadReference(lower) || isUnsafeReusableInputLine(trimmed) {
					recordCheckout(lower)
				}
			} else {
				inReusableWith = false
				reusableWithIndent = -1
			}
		}

		if inExplicitOnKey {
			if indent >= rootIndent && strings.HasPrefix(trimmed, ":") {
				val := strings.TrimSpace(trimmed[1:])
				if strings.Contains(val, "pull_request_target") {
					hasPullRequestTarget = true
					if prTargetLine == 0 {
						prTargetLine = lineNum
					}
				}
				if isOnBlockContinuationValue(val) {
					inOnBlock = true
				}
				inExplicitOnKey = false
				continue
			}
			if indent <= rootIndent {
				inExplicitOnKey = false
			}
		}

		if inOnBlock && indent <= rootIndent && !strings.HasPrefix(trimmed, "-") {
			inOnBlock = false
		}
		if indent == rootIndent {
			if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, "pull_request_target") {
				hasPullRequestTarget = true
				if prTargetLine == 0 {
					prTargetLine = lineNum
				}
			} else if isExplicitOnKeyLine(trimmed) {
				inExplicitOnKey = true
				continue
			} else if isWorkflowOnKeyLine(trimmed) {
				colon := strings.IndexByte(trimmed, ':')
				val := ""
				if colon >= 0 {
					val = strings.TrimSpace(trimmed[colon+1:])
				}
				if strings.Contains(val, "pull_request_target") {
					hasPullRequestTarget = true
					if prTargetLine == 0 {
						prTargetLine = lineNum
					}
				}
				if isOnBlockContinuationValue(val) {
					inOnBlock = true
				}
			}
		} else if inOnBlock && strings.Contains(trimmed, "pull_request_target") {
			hasPullRequestTarget = true
			if prTargetLine == 0 {
				prTargetLine = lineNum
			}
		}
		if inOnBlock && indent == rootIndent && strings.HasPrefix(trimmed, "-") && strings.Contains(trimmed, "pull_request_target") {
			hasPullRequestTarget = true
			if prTargetLine == 0 {
				prTargetLine = lineNum
			}
		}
		if !inConcurrency && !strings.HasPrefix(lower, "if:") && hasPRHeadReference(lower) {
			hasPRHeadMention = true
		}
		if reusableCallIndent >= 0 && (indent < reusableCallIndent || (indent == reusableCallIndent && (strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t")))) {
			reusableCallIndent = -1
		}
		if !inTextBlock && isReusableWorkflowUsesLine(trimmed) {
			reusableCallIndent = indent
		} else if !inTextBlock && reusableCallIndent >= 0 && indent == reusableCallIndent && len(extractWorkflowUses(trimmed)) > 0 {
			reusableCallIndent = -1
		}
		if !inTextBlock && reusableCallIndent >= 0 && indent == reusableCallIndent && (lower == "with:" || strings.HasPrefix(lower, "with:")) {
			if hasPRHeadReference(lower) {
				recordCheckout(lower)
			} else {
				inReusableWith = true
				reusableWithIndent = indent
			}
		}
		if kind := explicitCheckoutKeyKind(trimmed); kind != "" && (!inTextBlock || kind == "ref") {
			explicitKeyKind = kind
			explicitKeyIndent = indent
			continue
		}
		if isPRHeadCheckoutLine(trimmed, inTextBlock) {
			recordCheckout(lower)
		}
		if kind := startsMultilineCheckoutKey(trimmed); kind != "" && (!inTextBlock || kind == "ref") {
			multilineKeyKind = kind
			multilineKeyIndent = indent
			continue
		}
		if !inTextBlock {
			if col, ok := blockScalarKeyColumn(line); ok {
				textBlockIndent = col
			}
		}
		if isGitCheckoutVerbLine(lower) {
			hasGitCheckoutVerb = true
		}
		if isArchiveDownloadLine(lower) {
			hasTarballDownload = true
		}

		if !inTextBlock {
			for _, ref := range extractWorkflowUses(trimmed) {
				if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../") || strings.HasPrefix(ref, "docker://") {
					continue
				}
				at := strings.LastIndexByte(ref, '@')
				if at <= 0 || at == len(ref)-1 {
					continue
				}
				action := ref[:at]
				version := ref[at+1:]
				if isFullCommitSHA(version) {
					continue
				}

				lowerVer := strings.ToLower(version)
				if lowerVer == "main" || lowerVer == "master" || lowerVer == "head" || lowerVer == "latest" {
					out = append(out, finding.Finding{
						RuleID:   "VLT010",
						Severity: finding.SeverityMedium,
						Title:    fmt.Sprintf("GitHub Action %s pinned to floating branch @%s", action, version),
						Detail:   fmt.Sprintf("uses: %s (pin to a 40-char commit SHA)", ref),
						File:     relPath,
						Line:     lineNum,
					})
					continue
				}

				mutableTags[ref] = true
				if firstTagLine == 0 {
					firstTagLine = lineNum
				}
			}
		}
	}

	if err := sc.Err(); err != nil {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "GitHub workflow could not be completely scanned",
			Detail:   fmt.Sprintf("scanner error: %v", err),
			File:     relPath,
		})
	}

	if len(mutableTags) > 0 {
		refs := make([]string, 0, len(mutableTags))
		for r := range mutableTags {
			refs = append(refs, r)
		}
		sort.Strings(refs)
		display := refs
		suffix := ""
		if len(display) > 4 {
			suffix = fmt.Sprintf(" (+%d more)", len(display)-4)
			display = display[:4]
		}
		out = append(out, finding.Finding{
			RuleID:   "VLT010",
			Severity: finding.SeverityLow,
			Title:    fmt.Sprintf("Workflow pins %d action(s) to mutable tags", len(refs)),
			Detail:   fmt.Sprintf("%s%s (pin to 40-char commit SHAs)", strings.Join(display, ", "), suffix),
			File:     relPath,
			Line:     firstTagLine,
		})
	}

	if hasPullRequestTarget && (hasPossiblePRHeadCheckout || (hasPRHeadMention && (hasGitCheckoutVerb || hasTarballDownload))) {
		title := "Possible PR head checkout in a pull_request_target workflow"
		if hasDirectPRHeadCheckout {
			title = "Workflow uses pull_request_target with PR head ref checkout"
		}
		out = append(out, finding.Finding{
			RuleID:   "VLT012",
			Severity: finding.SeverityHigh,
			Title:    title,
			Detail:   "checking out untrusted PR head code in a pull_request_target workflow can expose write tokens and secrets to fork PRs",
			File:     relPath,
			Line:     prTargetLine,
		})
	}

	return out
}

// Only workflow and job concurrency keys describe scheduling. A similarly named
// environment variable or action input can still supply a ref to a later command.
type workflowConcurrency struct {
	inJobs            bool
	jobIndent         int
	fieldIndent       int
	concurrencyIndent int
}

func (s *workflowConcurrency) observe(lower string, indent, rootIndent int) bool {
	if indent == rootIndent {
		*s = workflowConcurrency{inJobs: lower == "jobs:", concurrencyIndent: -1}
	} else if s.inJobs {
		if s.jobIndent == 0 || indent <= s.jobIndent {
			s.jobIndent, s.fieldIndent = indent, 0
		} else if s.fieldIndent == 0 {
			s.fieldIndent = indent
		}
	}
	if s.concurrencyIndent < 0 || indent <= s.concurrencyIndent {
		s.concurrencyIndent = -1
		if (indent != rootIndent && indent != s.fieldIndent) || !yamlIndicator(lower, "concurrency:") {
			return false
		}
		s.concurrencyIndent = indent
	}
	// A YAML anchor can share the value with a later command. Ignore the
	// logical AND operator in group expressions when checking for anchors.
	if strings.Contains(strings.ReplaceAll(lower, "&&", ""), "&") {
		s.concurrencyIndent = -1
		return false
	}
	return true
}

func isWorkflowOnKeyLine(trimmed string) bool {
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return false
	}
	if colon+1 < len(trimmed) && trimmed[colon+1] != ' ' && trimmed[colon+1] != '\t' {
		return false
	}
	key := stripYAMLTagPrefix(strings.TrimSpace(trimmed[:colon]))
	key = strings.Trim(key, `"'`)
	return strings.EqualFold(key, "on") || strings.EqualFold(key, "true")
}

func hasPRHeadReference(lower string) bool {
	return strings.Contains(lower, "github.event.pull_request.head") ||
		strings.Contains(lower, "github.head_ref") ||
		strings.Contains(lower, "refs/pull/") ||
		(strings.Contains(lower, "pull/") && (strings.Contains(lower, "/head") || strings.Contains(lower, "/merge"))) ||
		strings.Contains(lower, "merge_commit_sha")
}

func isReusableWorkflowUsesLine(trimmed string) bool {
	for _, ref := range extractWorkflowUses(trimmed) {
		lref := strings.ToLower(ref)
		if strings.Contains(lref, "/.github/workflows/") || strings.HasPrefix(lref, "./.github/workflows/") {
			return true
		}
	}
	return false
}

func stripYAMLTagPrefix(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "!") {
		return s
	}
	if sp := strings.IndexAny(s, " \t"); sp > 0 {
		return strings.TrimSpace(s[sp+1:])
	}
	return s
}

func isExplicitOnKeyLine(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "?") {
		return false
	}
	rest := strings.TrimSpace(trimmed[1:])
	rest = stripYAMLTagPrefix(rest)
	rest = strings.Trim(rest, `"'`)
	return strings.EqualFold(rest, "on") || strings.EqualFold(rest, "true")
}

func isOnBlockContinuationValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || isYAMLBlockScalarHeader(v) {
		return true
	}
	if strings.HasPrefix(v, "[") && !strings.Contains(v, "]") {
		return true
	}
	if strings.HasPrefix(v, "{") && !strings.Contains(v, "}") {
		return true
	}
	if strings.HasPrefix(v, "&") {
		return true
	}
	return false
}

func explicitCheckoutKeyKind(trimmed string) string {
	if !strings.HasPrefix(trimmed, "?") {
		return ""
	}
	rest := strings.TrimSpace(trimmed[1:])
	rest = stripYAMLTagPrefix(rest)
	rest = strings.Trim(rest, `"'`)
	if strings.EqualFold(rest, "ref") {
		return "ref"
	}
	if strings.EqualFold(rest, "repository") {
		return "repository"
	}
	return ""
}

func isUnsafeCheckoutKeyValue(kind, val string) bool {
	if kind == "repository" {
		return isUnsafeCheckoutRepoValue(val)
	}
	return isUnsafeCheckoutRefValue(val)
}

func isYAMLBlockScalarHeader(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) == 0 || (v[0] != '|' && v[0] != '>') {
		return false
	}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if c != '-' && c != '+' && (c < '1' || c > '9') {
			return false
		}
	}
	return true
}

// extractYAMLKeyValues splits a single-line YAML key/value pair supporting optional YAML
// tags (`!!str ref:`), quotes (`"ref":`, `'ref':`), spaces before `:` (`ref :`), leading
// sequence bullets (`- ` / `-\t`), and flow mappings (`{ "ref": ... }`, including an
// unclosed `{ "ref":` split across two lines). Values retain their original case.
func extractYAMLKeyValues(trimmed string, targetKey string) []string {
	var vals []string
	s := strings.TrimSpace(trimmed)
	for len(s) >= 2 && s[0] == '-' && (s[1] == ' ' || s[1] == '\t') {
		s = strings.TrimSpace(s[2:])
	}

	checkOne := func(seg string) {
		seg = strings.TrimSpace(seg)
		colon := strings.IndexByte(seg, ':')
		if colon <= 0 {
			return
		}
		key := stripYAMLTagPrefix(strings.TrimSpace(seg[:colon]))
		key = strings.Trim(key, `"'`)
		if !strings.EqualFold(key, targetKey) {
			return
		}
		val := strings.TrimSpace(seg[colon+1:])
		vals = append(vals, val)
	}

	if lb := strings.IndexByte(s, '{'); lb >= 0 {
		inner := s[lb+1:]
		if rb := strings.LastIndexByte(inner, '}'); rb >= 0 {
			inner = inner[:rb]
		}
		for _, part := range strings.Split(inner, ",") {
			checkOne(part)
		}
	}
	checkOne(s)
	return vals
}

func startsMultilineCheckoutKey(trimmed string) string {
	for _, key := range []string{"ref", "repository"} {
		for _, val := range extractYAMLKeyValues(trimmed, key) {
			v := strings.TrimSpace(val)
			if v == "" || isYAMLBlockScalarHeader(v) {
				return key
			}
			// A quoted scalar that does not close on this line continues on the next lines.
			if (v[0] == '"' || v[0] == '\'') && (len(v) < 2 || v[len(v)-1] != v[0]) {
				return key
			}
		}
	}
	return ""
}

// isUnsafeCheckoutRefValue returns true when a checkout `ref:` value is a YAML alias
// (`*pr`), a dynamic expression (`${{ ... }}`), `refs/pull/...`, or `merge_commit_sha`
// that is NOT purely an explicit safe base/default-branch ref.
func isUnsafeCheckoutRefValue(val string) bool {
	v := stripYAMLTagPrefix(strings.TrimSpace(strings.ToLower(val)))
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "*") {
		return true
	}
	if strings.Contains(v, "refs/pull/") || strings.Contains(v, "merge_commit_sha") || strings.Contains(v, "github.event.pull_request.head") || strings.Contains(v, "github.head_ref") {
		return true
	}
	if !strings.Contains(v, "${{") {
		return false
	}
	rest := v
	for {
		start := strings.Index(rest, "${{")
		if start < 0 {
			break
		}
		rest = rest[start+3:]
		end := strings.Index(rest, "}}")
		expr := strings.TrimSpace(rest)
		if end >= 0 {
			expr = strings.TrimSpace(rest[:end])
			rest = rest[end+2:]
		} else {
			rest = ""
		}
		switch expr {
		case "github.base_ref", "github.ref", "github.sha", "github.ref_name",
			"github.event.repository.default_branch",
			"github.event.pull_request.base.sha", "github.event.pull_request.base.ref":
			continue
		default:
			return true
		}
	}
	return false
}

// isPRHeadCheckoutLine detects direct and indirect PR head checkouts under
// `pull_request_target` (including `ref: ${{ needs.*.outputs.* }}`, `ref: ${{ env.* }}`,
// YAML aliases `ref: *pr`, quoted/spaced `"ref":`, flow mappings, `repository: ...head.repo`,
// `gh pr checkout`, and git checkout commands referencing PR head directly).
func isPRHeadCheckoutLine(trimmed string, inTextBlock bool) bool {
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "if:") {
		return false
	}
	if strings.Contains(lower, "gh pr checkout") {
		return true
	}
	for _, val := range extractYAMLKeyValues(trimmed, "ref") {
		if isUnsafeCheckoutRefValue(val) {
			return true
		}
	}
	for _, val := range extractYAMLKeyValues(trimmed, "repository") {
		if inTextBlock {
			if strings.Contains(strings.ToLower(val), "pull_request.head.repo") {
				return true
			}
			continue
		}
		if isUnsafeCheckoutRepoValue(val) {
			return true
		}
	}
	if hasPRHeadReference(lower) && isGitCheckoutVerbLine(lower) {
		return true
	}
	return false
}

// blockScalarKeyColumn reports the column of a key whose value is a block scalar
// (`run: |`, `- run: >-`, `script: |`). Lines indented deeper than that column are its text.
func blockScalarKeyColumn(line string) (int, bool) {
	col := len(line) - len(strings.TrimLeft(line, " \t"))
	rest := line[col:]
	for strings.HasPrefix(rest, "- ") {
		next := strings.TrimLeft(rest[2:], " ")
		col += len(rest) - len(next)
		rest = next
	}
	colon := strings.LastIndexByte(rest, ':')
	if colon <= 0 || !isYAMLBlockScalarHeader(rest[colon+1:]) {
		return 0, false
	}
	return col, true
}

func isUnsafeReusableInputLine(trimmed string) bool {
	for _, key := range []string{"ref", "sha", "commit", "head", "head_sha", "head-sha", "pr_sha", "pr-sha", "branch", "repository", "repo"} {
		for _, val := range extractYAMLKeyValues(trimmed, key) {
			if key == "repository" || key == "repo" {
				if isUnsafeCheckoutRepoValue(val) {
					return true
				}
			} else if isUnsafeCheckoutRefValue(val) {
				return true
			}
		}
	}
	return false
}

func isUnsafeCheckoutRepoValue(val string) bool {
	v := stripYAMLTagPrefix(strings.TrimSpace(strings.ToLower(val)))
	v = strings.TrimSpace(strings.Trim(v, `"'`))
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "*") {
		return true
	}
	if strings.Contains(v, "pull_request.head.repo") {
		return true
	}
	if !strings.Contains(v, "${{") {
		return false
	}
	rest := v
	for {
		start := strings.Index(rest, "${{")
		if start < 0 {
			break
		}
		rest = rest[start+3:]
		expr, remaining, closed := strings.Cut(rest, "}}")
		if !closed {
			return true
		}
		rest = remaining
		switch strings.TrimSpace(expr) {
		case "github.repository", "github.event.repository.full_name", "github.event.pull_request.base.repo.full_name",
			"github.repository_owner", "github.event.repository.owner.login", "github.event.pull_request.base.repo.owner.login":
			continue
		default:
			return true
		}
	}
	return false
}

func isGitCheckoutVerbLine(lower string) bool {
	s := strings.TrimSpace(strings.TrimPrefix(lower, "- "))
	if strings.HasPrefix(s, "name:") || strings.HasPrefix(s, "if:") {
		return false
	}
	if strings.HasPrefix(s, "run:") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "run:"))
		s = strings.Trim(s, `"'`)
	}
	if (strings.HasPrefix(s, "echo ") || strings.HasPrefix(s, "printf ")) &&
		!strings.ContainsAny(s, ";&|`") && !strings.Contains(s, "$(") {
		return false
	}
	// Match `git <verb>` as well as `git -c k=v <verb>` / `git -C dir <verb>` / `git --git-dir=... <verb>`.
	// Split on whitespace and on shell separators, so `a&&git checkout b`, `x=$(git checkout b)`,
	// `true|git checkout b` and a backquoted command all yield a `git` token.
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || strings.ContainsRune(";&|()`{}", r)
	})
	for i := 0; i < len(fields); i++ {
		tok := strings.TrimSuffix(strings.Trim(fields[i], "$\"'"), ".exe")
		if eq := strings.LastIndexByte(tok, '='); eq >= 0 {
			tok = strings.Trim(tok[eq+1:], "$\"'")
		}
		if tok != "git" && !strings.HasSuffix(tok, "/git") && !strings.HasSuffix(tok, `\git`) {
			continue
		}
		j := i + 1
		for j < len(fields) && strings.HasPrefix(fields[j], "-") {
			flag := fields[j]
			j++
			if (flag == "-c" || flag == "-C" || flag == "--git-dir" || flag == "--work-tree") && j < len(fields) {
				j++
			}
		}
		if j >= len(fields) {
			continue
		}
		verb := fields[j]
		switch verb {
		case "checkout":
			if j+1 < len(fields) {
				next := fields[j+1]
				if next == "main" || next == "master" || next == "head" || next == "--" {
					continue
				}
			}
			return true
		case "switch", "merge", "cherry-pick", "reset", "pull", "clone", "rebase":
			return true
		case "restore":
			for k := j + 1; k < len(fields); k++ {
				if strings.HasPrefix(fields[k], "--source") || fields[k] == "-s" {
					return true
				}
			}
		case "worktree":
			if j+1 < len(fields) && fields[j+1] == "add" {
				return true
			}
		}
	}
	if strings.Contains(s, "gh repo clone") {
		return true
	}
	return false
}

func isArchiveDownloadLine(lower string) bool {
	if strings.HasPrefix(lower, "if:") || strings.HasPrefix(lower, "name:") {
		return false
	}
	hasFetchTool := strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") || strings.Contains(lower, "gh api")
	if !hasFetchTool {
		return false
	}
	return strings.Contains(lower, "tarball") || strings.Contains(lower, "zipball") ||
		strings.Contains(lower, "/archive/") || strings.Contains(lower, ".tar") || strings.Contains(lower, ".zip") ||
		strings.Contains(lower, "| tar") || strings.Contains(lower, "|tar") || strings.Contains(lower, "| unzip")
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
}

func extractWorkflowUses(trimmed string) []string {
	rawVals := extractYAMLKeyValues(trimmed, "uses")
	if len(rawVals) == 0 {
		return nil
	}
	var refs []string
	for _, val := range rawVals {
		v := stripYAMLTagPrefix(strings.TrimSpace(val))
		v = strings.TrimSpace(strings.Trim(v, `"'`))
		if v != "" {
			refs = append(refs, v)
		}
	}
	return refs
}

func isFullCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
