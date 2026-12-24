package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

var devcontainerLifecycleKeys = []string{
	"initializeCommand",
	"onCreateCommand",
	"updateContentCommand",
	"postCreateCommand",
	"postStartCommand",
	"postAttachCommand",
}

var (
	quotedHTTPURLInCmdRE    = regexp.MustCompile(`(?i)(")(https?://(?:\\.|[^"])+)(")|(')(https?://[^']+)(')`)
	httpURLInCmdRE          = regexp.MustCompile(`(?i)https?://[^\s"'<>` + "`" + `;|&)\]}]+`)
	authSchemeSecretRE      = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+(?:"(?:\\.|[^"])*"|'[^']*'|\\.|[^\s"';&|])+`)
	quotedSensitiveHeaderRE = regexp.MustCompile(`(?i)(")((?:\\.|[^"])*?\b(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*:)((?:\\.|[^"])*)(")|(')([^']*?\b(?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*:)([^']*)(')`)
	headerSecretRE          = regexp.MustCompile(`(?i)\b(Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*:\s*(?:(?:Bearer|Basic|Token|Digest|ApiKey)\s+)?(?:"(?:\\.|[^"])*"|'[^']*'|\\.|[^\s"';&|])+`)
	envSecretAssignRE       = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|AUTH|CREDENTIAL|PRIVATE_?KEY|COOKIE)[A-Z0-9_]*)=(?:"(?:\\.|[^"])*"|'[^']*'|\\.|[^\s"';&|])+`)
	longFlagSecretValRE     = regexp.MustCompile(`(?i)(--(?:token|password|passwd|secret|api-?key|auth(?:orization)?|access-?token|user|proxy-user|cookie|oauth2-bearer|pass|otp))(\s+|=)(?:"(?:\\.|[^"])*"|'[^']*'|\\.|[^\s"';&|])+`)
	validEnvVarNameRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	validConfigKeyRE        = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	validHTTPHeaderNameRE   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	leadingHeaderNameRE     = regexp.MustCompile(`(?i)^\s*(Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*:`)
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var sensitiveArgFlags = map[string]bool{
	"--token":         true,
	"--password":      true,
	"--passwd":        true,
	"--secret":        true,
	"--api-key":       true,
	"--apikey":        true,
	"--auth":          true,
	"--authorization": true,
	"--access-token":  true,
	"--user":          true,
	"-u":              true,
	"--proxy-user":    true,
	"-U":              true,
	"--cookie":        true,
	"-b":              true,
	"--oauth2-bearer": true,
	"--pass":          true,
	"--otp":           true,
}

func isSensitiveEnvKey(k string) bool {
	u := strings.ToUpper(k)
	for _, kw := range []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "AUTH", "CREDENTIAL", "PRIVATE_KEY", "PRIVATEKEY", "COOKIE"} {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return false
}

func isSensitiveHeaderText(h string) bool {
	lower := strings.ToLower(h)
	return strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer") ||
		strings.Contains(lower, "basic") || strings.Contains(lower, "token") ||
		strings.Contains(lower, "api-key") || strings.Contains(lower, "cookie") ||
		strings.Contains(lower, "secret") || strings.Contains(lower, "session")
}

func isHeaderAssignmentValue(s string) bool {
	clean := strings.TrimLeft(strings.TrimSpace(s), `"'`)
	colon := strings.IndexByte(clean, ':')
	if colon <= 0 {
		return false
	}
	name := strings.TrimSpace(clean[:colon])
	return validHTTPHeaderNameRE.MatchString(name) && isSensitiveHeaderText(name)
}

func redactHeaderValue(h string) string {
	clean := strings.TrimLeft(strings.TrimSpace(h), `"'`)
	if colon := strings.IndexByte(clean, ':'); colon > 0 {
		name := strings.TrimSpace(clean[:colon])
		if validHTTPHeaderNameRE.MatchString(name) && isSensitiveHeaderText(name) {
			return name + ": REDACTED"
		}
	}
	return "REDACTED"
}

// redactArgvForDisplay redacts structured command argument slices BEFORE joining them
// for report display, preserving argv boundaries so signed URLs (including '&' query params),
// multi-word credentials, grouped/attached short curl options (-uuser:pass, -fsSu, -bsid=1),
// Cookie/Authorization headers, and inline `sh -c` bodies are redacted in full.
func redactArgvForDisplay(args []string) string {
	return redactArgvWithInitState(args, shellCmdState{})
}

func redactArgvWithInitState(args []string, init shellCmdState) string {
	redacted := make([]string, len(args))
	redactNext := init.redactNext
	redactNextHeader := init.redactNextHeader
	inShellCmd := init.inShellCmd
	expectInlineShell := init.expectInlineShell
	inDockerCmd := init.inDockerCmd
	inDockerLogin := init.inDockerLogin
	inNPMCmd := init.inNPMCmd
	inNPMConfig := init.inNPMConfig
	inNPMConfigSet := init.inNPMConfigSet
	for i, a := range args {
		if redactNext {
			redacted[i] = "REDACTED"
			redactNext = false
			continue
		}
		if redactNextHeader {
			redactNextHeader = false
			if isSensitiveHeaderText(a) {
				redacted[i] = redactHeaderValue(a)
				continue
			}
		}
		if expectInlineShell {
			expectInlineShell = false
			redacted[i] = redactCommandSecretsDepth(a, 1)
			continue
		}
		trimmed := strings.TrimSpace(a)
		lower := strings.ToLower(trimmed)
		if !inDockerCmd && isDockerCommandToken(trimmed) {
			inDockerCmd = true
		} else if inDockerCmd && !inDockerLogin && lower == "login" {
			inDockerLogin = true
		}
		if !inNPMCmd && isNPMPkgMgrToken(trimmed) {
			inNPMCmd = true
		} else if inNPMCmd && !inNPMConfigSet {
			if !inNPMConfig && (lower == "config" || lower == "c") {
				inNPMConfig = true
			} else if lower == "set" {
				inNPMConfigSet = true
			}
		}
		if inNPMConfigSet && !strings.HasPrefix(trimmed, "-") && !strings.Contains(trimmed, "=") && isNPMRCSecretKey(lower) {
			redacted[i] = a
			redactNext = true
			continue
		}
		if isShellCommandToken(trimmed) {
			inShellCmd = true
		} else if inShellCmd && isInlineShellFlag(trimmed) {
			redacted[i] = a
			expectInlineShell = true
			continue
		}
		if isHTTPURLString(trimmed) {
			redacted[i] = lockfile.SourceOriginLabel(trimmed)
			continue
		}
		if sensitiveArgFlags[trimmed] || sensitiveArgFlags[lower] {
			redacted[i] = a
			redactNext = true
			continue
		}
		// Grouped or attached short options: -uuser:pass, -fsSu, -fsSuadmin:pass,
		// -Uproxy:pass, -fsSb, -bsid=123, -H, -fsSH, -fsSHCookie:..., and docker login -p.
		if len(trimmed) >= 2 && trimmed[0] == '-' && trimmed[1] != '-' {
			if handled, red, nextCred, nextHdr := matchShortOptionGroup(trimmed, inDockerLogin); handled {
				redacted[i] = red
				redactNext = nextCred
				redactNextHeader = nextHdr
				continue
			}
		}
		if strings.HasPrefix(lower, "--header=") && isSensitiveHeaderText(trimmed[len("--header="):]) {
			redacted[i] = trimmed[:len("--header=")] + redactHeaderValue(trimmed[len("--header="):])
			continue
		}
		if lower == "--header" {
			redacted[i] = a
			redactNextHeader = true
			continue
		}
		if isDataURIString(a) {
			redacted[i] = "data:REDACTED"
			continue
		}
		if eq := strings.IndexByte(a, '='); eq > 0 {
			lhs := a[:eq]
			rhs := a[eq+1:]
			if sensitiveArgFlags[lhs] || sensitiveArgFlags[strings.ToLower(lhs)] || (validEnvVarNameRE.MatchString(lhs) && isSensitiveEnvKey(lhs)) || (inNPMConfigSet && isNPMRCSecretKey(strings.ToLower(lhs))) {
				redacted[i] = lhs + "=REDACTED"
				continue
			}
			// Config arguments embedding sensitive HTTP headers (e.g. git -c http.extraHeader=Authorization: Bearer ...).
			if validConfigKeyRE.MatchString(lhs) && isHeaderAssignmentValue(rhs) {
				redacted[i] = lhs + "=" + redactHeaderValue(rhs)
				continue
			}
			// Flag or env assignment whose complete value is an HTTP(S) URL (e.g. --url=https://...?a=1&sig=...).
			// Must run BEFORE any embedded `data:` check so URLs containing `metadata:` are reduced to origin-only.
			if isValidAssignmentLHS(lhs) && isHTTPURLString(strings.TrimSpace(rhs)) {
				redacted[i] = lhs + "=" + lockfile.SourceOriginLabel(strings.TrimSpace(rhs))
				continue
			}
			if isValidAssignmentLHS(lhs) && isDataURIString(rhs) {
				redacted[i] = lhs + "=data:REDACTED"
				continue
			}
			if isValidAssignmentLHS(lhs) && (dataURIInCmdRE.MatchString(rhs) || strings.ContainsAny(rhs, " \t\n\r`") || strings.Contains(rhs, "$(")) {
				redacted[i] = lhs + "=" + redactCommandSecretsDepth(rhs, 1)
				continue
			}
		}
		if leadingHeaderNameRE.MatchString(a) {
			redacted[i] = redactHeaderValue(a)
			continue
		}
		// Multi-word argv elements (such as SSH remote commands, docker/kubectl wrappers,
		// or embedded command strings) are redacted as shell text while single-token URLs
		// and flags above preserve exact argv boundaries.
		if strings.ContainsAny(a, " \t\n\r") {
			redacted[i] = redactCommandSecretsDepth(a, 1)
			continue
		}
		redacted[i] = redactCommandFallback(a)
	}
	return strings.Join(redacted, " ")
}

// redactCommandSecrets redacts HTTP(S) URLs to origin-only, strips non-HTTP URL userinfo,
// removes shell line continuations before tokenizing complete shell words left-to-right,
// and recursively redacts inline `sh -c` / quoted command bodies so grouped/attached curl
// short options, signed URLs, split-quote headers, and CLI auth flags never leak into reports.
func redactCommandSecrets(s string) string {
	out, _ := redactCommandSecretsDepthWithState(s, 0)
	return out
}

const omittedCommandPlaceholder = "[command omitted: contains credential redirection]"

func redactShellCommandAndArgs(cmd string, args []string) string {
	redCmd, endState := redactCommandSecretsDepthWithState(cmd, 0)
	if endState.omitted {
		return omittedCommandPlaceholder
	}
	if len(args) == 0 {
		return strings.TrimSpace(redCmd)
	}
	hasRedir := strings.ContainsAny(cmd, "<>")
	hasHereDocOrStr := strings.Contains(cmd, "<<")
	hasPwdStdin := strings.Contains(strings.ToLower(unquoteShellWord(cmd)), "--password-stdin") ||
		strings.Contains(strings.ToLower(cmd), "--password-stdin")
	hasPipe := strings.Contains(cmd, "|")
	hasShellSubOrCred := endState.redactNext || endState.redactNextHeader || endState.expectInlineShell ||
		endState.inDockerCmd || endState.inDockerLogin || endState.inNPMCmd || endState.inNPMConfigSet ||
		endState.inShellCmd || strings.Contains(cmd, "$(") || strings.Contains(cmd, "`")
	for _, a := range args {
		if strings.ContainsAny(a, "<>") {
			hasRedir = true
		}
		if strings.Contains(a, "<<") {
			hasHereDocOrStr = true
		}
		if strings.Contains(a, "|") {
			hasPipe = true
		}
		if strings.Contains(a, "$(") || strings.Contains(a, "`") {
			hasShellSubOrCred = true
		}
		trimmed := strings.TrimSpace(unquoteShellWord(a))
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "--password-stdin") || strings.Contains(strings.ToLower(a), "--password-stdin") {
			hasPwdStdin = true
		}
		if sensitiveArgFlags[trimmed] || sensitiveArgFlags[lower] || lower == "--header" ||
			strings.HasPrefix(lower, "--header=") || isDockerCommandToken(trimmed) ||
			isNPMPkgMgrToken(trimmed) || isShellCommandToken(trimmed) ||
			(len(trimmed) >= 2 && trimmed[0] == '-' && trimmed[1] != '-' && strings.ContainsAny(trimmed[1:], "uUHbp")) {
			hasShellSubOrCred = true
		}
	}
	if hasHereDocOrStr || (hasPwdStdin && (hasPipe || hasRedir)) || (hasRedir && hasShellSubOrCred) {
		return omittedCommandPlaceholder
	}
	if hasRedir {
		joined := cmd + " " + strings.Join(args, " ")
		if _, joinedState := redactCommandSecretsDepthWithState(joined, 0); joinedState.omitted {
			return omittedCommandPlaceholder
		}
	}
	return strings.TrimSpace(redCmd + " " + redactArgvWithInitState(args, endState))
}

func redactCommandSecretsDepth(s string, depth int) string {
	out, _ := redactCommandSecretsDepthWithState(s, depth)
	return out
}

type shellCmdState struct {
	redactNext        bool
	redactAfterSubst  bool
	redactInsideSubst bool
	redactNextHeader  bool
	inShellCmd        bool
	expectInlineShell bool
	inDockerCmd       bool
	inDockerLogin     bool
	inNPMCmd          bool
	inNPMConfig       bool
	inNPMConfigSet    bool
	skipRedirTarget   bool
	omitted           bool
}

func isAllASCIIUnsignedDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isBashFDVarPrefix(s string) bool {
	return len(s) >= 3 && s[0] == '{' && s[len(s)-1] == '}' && validEnvVarNameRE.MatchString(s[1:len(s)-1])
}

func isNPMPkgMgrToken(tok string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(tok, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	switch base {
	case "npm", "pnpm", "yarn", "bun":
		return true
	default:
		return false
	}
}

func isShellRedirectionAmp(seg string, charIdx int) bool {
	// Double `&&` is always a command-list separator, never a redirection.
	if (charIdx+1 < len(seg) && seg[charIdx+1] == '&') || (charIdx > 0 && seg[charIdx-1] == '&') {
		return false
	}
	// Bash `|&` (pipe stdout+stderr), `>&` / `<&` (fd duplication), and `&>` / `&>>`.
	if charIdx > 0 && (seg[charIdx-1] == '|' || seg[charIdx-1] == '>' || seg[charIdx-1] == '<') {
		return true
	}
	if charIdx+1 < len(seg) && seg[charIdx+1] == '>' {
		return true
	}
	return false
}

// computePasswordStdinMask performs a single O(n) pass over shell segments using a stack
// of pipeline frames so grouped producers (`(printf SECRET) | docker login --password-stdin`),
// grouped pipelines, newline continuations after `|`, redirections (`2>&1`, `|&`,
// `--password-stdin>/dev/null`), here-strings (`<<< SECRET`), and input process substitutions
// (`< <(printf SECRET)`) mark each upstream/stdin word index at most once.
func computePasswordStdinMask(segs []shellSegment) []bool {
	mask := make([]bool, len(segs))
	type pipeFrame struct {
		upstreamWordIdxs      []int
		curStageWordIdxs      []int
		groupWordIdxs         []int
		stdinRedirectWordIdxs []int
		stageIdx              int
		hasIncomingPipe       bool
		isInputProcSubst      bool
		afterPipe             bool
		nextWordIsHereString  bool
		sawDocker             bool
		sawLogin              bool
		sawPasswordStdin      bool
	}
	stack := []pipeFrame{{}}
	top := func() *pipeFrame { return &stack[len(stack)-1] }
	resetTop := func() {
		f := top()
		f.upstreamWordIdxs = f.upstreamWordIdxs[:0]
		f.curStageWordIdxs = f.curStageWordIdxs[:0]
		f.stdinRedirectWordIdxs = f.stdinRedirectWordIdxs[:0]
		f.stageIdx = 0
		f.afterPipe = false
		f.nextWordIsHereString = false
		f.sawDocker = false
		f.sawLogin = false
		f.sawPasswordStdin = false
	}

	for segIdx, seg := range segs {
		if !seg.isWord {
			for i := 0; i < len(seg.text); i++ {
				ch := seg.text[i]
				switch {
				case ch == ' ' || ch == '\t':
					// Whitespace does not clear afterPipe or nextWordIsHereString.
				case ch == '<' && i+2 < len(seg.text) && seg.text[i+1] == '<' && seg.text[i+2] == '<':
					top().nextWordIsHereString = true
					i += 2
				case ch == '(':
					if len(stack) < 32 {
						parent := top()
						inProcSubst := (i > 0 && seg.text[i-1] == '<') || parent.nextWordIsHereString
						parent.nextWordIsHereString = false
						// A group on the receiving side of a pipe (`printf SECRET | (docker login --password-stdin)`)
						// inherits the enclosing pipeline's stdin stream.
						stack = append(stack, pipeFrame{
							hasIncomingPipe:  !inProcSubst && (parent.stageIdx > 0 || parent.hasIncomingPipe),
							isInputProcSubst: inProcSubst,
						})
					}
				case ch == ')':
					if len(stack) > 1 {
						popped := stack[len(stack)-1]
						stack = stack[:len(stack)-1]
						parent := top()
						if popped.isInputProcSubst {
							for _, idx := range popped.groupWordIdxs {
								if !mask[idx] {
									if parent.sawPasswordStdin {
										mask[idx] = true
									} else {
										parent.stdinRedirectWordIdxs = append(parent.stdinRedirectWordIdxs, idx)
									}
									if len(stack) > 1 {
										parent.groupWordIdxs = append(parent.groupWordIdxs, idx)
									}
								}
							}
						} else {
							// Words emitted inside `(...)` that were not already consumed as
							// upstream password stdin inside the group can still flow out of
							// the group into an enclosing `| docker login --password-stdin`.
							for _, idx := range popped.groupWordIdxs {
								if !mask[idx] {
									parent.curStageWordIdxs = append(parent.curStageWordIdxs, idx)
									if len(stack) > 1 {
										parent.groupWordIdxs = append(parent.groupWordIdxs, idx)
									}
								}
							}
						}
					} else {
						resetTop()
					}
				case ch == '|' && i+1 < len(seg.text) && seg.text[i+1] == '|':
					resetTop()
					i++
				case ch == '|':
					f := top()
					f.upstreamWordIdxs = append(f.upstreamWordIdxs, f.curStageWordIdxs...)
					f.curStageWordIdxs = f.curStageWordIdxs[:0]
					f.stdinRedirectWordIdxs = f.stdinRedirectWordIdxs[:0]
					f.stageIdx++
					f.afterPipe = true
					f.nextWordIsHereString = false
					f.sawDocker = false
					f.sawLogin = false
					f.sawPasswordStdin = false
				case ch == '\n' || ch == '\r':
					if !top().afterPipe {
						resetTop()
					}
				case ch == '&':
					if isShellRedirectionAmp(seg.text, i) {
						continue
					}
					if i+1 < len(seg.text) && seg.text[i+1] == '&' {
						i++
					}
					resetTop()
				case ch == ';' || ch == '`':
					resetTop()
				}
			}
			continue
		}
		f := top()
		f.afterPipe = false
		if f.nextWordIsHereString {
			f.nextWordIsHereString = false
			if f.sawPasswordStdin {
				mask[segIdx] = true
			} else {
				f.stdinRedirectWordIdxs = append(f.stdinRedirectWordIdxs, segIdx)
			}
		}
		f.curStageWordIdxs = append(f.curStageWordIdxs, segIdx)
		if len(stack) > 1 {
			f.groupWordIdxs = append(f.groupWordIdxs, segIdx)
		}
		w := strings.ToLower(strings.TrimSpace(unquoteShellWord(seg.text)))
		if !f.sawDocker && isDockerCommandToken(w) {
			f.sawDocker = true
		} else if f.sawDocker && w == "login" {
			f.sawLogin = true
		} else if f.sawLogin && w == "--password-stdin" {
			f.sawPasswordStdin = true
			for _, idx := range f.stdinRedirectWordIdxs {
				mask[idx] = true
			}
			f.stdinRedirectWordIdxs = f.stdinRedirectWordIdxs[:0]
			if f.stageIdx > 0 || f.hasIncomingPipe {
				for _, idx := range f.upstreamWordIdxs {
					mask[idx] = true
				}
				f.upstreamWordIdxs = f.upstreamWordIdxs[:0]
				if f.hasIncomingPipe {
					// Mark upstream producers from enclosing incoming pipeline(s), even when
					// the receiving group contains intermediate stages (`tr ... | docker login`)
					// or preceding commands (`echo ok; docker login`), clearing each ancestor's
					// slice immediately so every word is marked at most once (O(n)).
					for p := len(stack) - 2; p >= 0; p-- {
						for _, idx := range stack[p].upstreamWordIdxs {
							mask[idx] = true
						}
						stack[p].upstreamWordIdxs = stack[p].upstreamWordIdxs[:0]
						if !stack[p].hasIncomingPipe {
							break
						}
					}
				}
			}
		}
	}
	return mask
}

func redactCommandSecretsDepthWithState(s string, depth int) (string, shellCmdState) {
	const maxShellRedactDepth = 4
	cleaned := stripShellLineContinuations(s)
	segs := scanShellSegments(cleaned)

	// Fail closed whenever a here-document/here-string (`<<`, `<<-`, `<<<`) is present,
	// unquoted shell redirections appear alongside `--password-stdin`, or a pipe feeds
	// an embedded `--password-stdin` inside a quoted inline shell body, omitting command
	// text from display output while preserving the finding and its fingerprint.
	hasUnquotedRedir := false
	hasHereDocOrStr := false
	hasPipe := false
	hasTopLevelPwdStdin := false
	hasEmbeddedPwdStdin := false
	for _, seg := range segs {
		if !seg.isWord {
			if strings.ContainsAny(seg.text, "<>") {
				hasUnquotedRedir = true
				if strings.Contains(seg.text, "<<") {
					hasHereDocOrStr = true
				}
			}
			if strings.Contains(seg.text, "|") {
				hasPipe = true
			}
			continue
		}
		w := strings.ToLower(strings.TrimSpace(unquoteShellWord(seg.text)))
		if w == "--password-stdin" {
			hasTopLevelPwdStdin = true
		} else if strings.Contains(w, "--password-stdin") || strings.Contains(strings.ToLower(seg.text), "--password-stdin") {
			hasEmbeddedPwdStdin = true
		}
	}
	if hasHereDocOrStr || ((hasTopLevelPwdStdin || hasEmbeddedPwdStdin) && hasUnquotedRedir) || (hasEmbeddedPwdStdin && hasPipe) {
		return omittedCommandPlaceholder, shellCmdState{omitted: true}
	}

	var b strings.Builder
	b.Grow(len(cleaned))
	var st shellCmdState
	var stateStack []shellCmdState
	inBacktick := false
	afterDataURI := false
	passwordStdinMask := computePasswordStdinMask(segs)

	pushState := func(isSubst bool) {
		saved := st
		// Entering a subshell, command substitution, or process substitution `>(...)`/`<(...)`
		// consumes any pending redirection target slot so popping never skips the next token.
		saved.skipRedirTarget = false
		inner := shellCmdState{}
		if isSubst {
			if !st.skipRedirTarget {
				if saved.redactNext || saved.redactInsideSubst {
					saved.redactAfterSubst = true
					inner.redactInsideSubst = true
				}
				saved.redactNext = false
				saved.redactNextHeader = false
				saved.expectInlineShell = false
			}
		} else if saved.redactInsideSubst {
			inner.redactInsideSubst = true
		}
		if len(stateStack) < 32 {
			stateStack = append(stateStack, saved)
		}
		st = inner
	}
	popState := func() {
		if len(stateStack) > 0 {
			st = stateStack[len(stateStack)-1]
			stateStack = stateStack[:len(stateStack)-1]
			return
		}
		st = shellCmdState{}
	}

	for segIdx, seg := range segs {
		if !seg.isWord {
			// Preserve data: URI continuity across unquoted `;base64,...` / `;charset=...`
			// parameters (valid unquoted in Windows cmd.exe) so base64 payloads never leak.
			if afterDataURI && seg.text == ";" {
				continue
			}
			afterDataURI = false
			for i := 0; i < len(seg.text); i++ {
				ch := seg.text[i]
				switch {
				case ch == ' ' || ch == '\t':
					st.redactAfterSubst = false
				case ch == '$' && i+1 < len(seg.text) && seg.text[i+1] == '(':
					if st.skipRedirTarget {
						return omittedCommandPlaceholder, shellCmdState{omitted: true}
					}
					pushState(true)
					i++
				case ch == '(':
					pushState(false)
				case ch == ')':
					popState()
				case ch == '`':
					if !inBacktick {
						if st.skipRedirTarget {
							return omittedCommandPlaceholder, shellCmdState{omitted: true}
						}
						inBacktick = true
						pushState(true)
					} else {
						inBacktick = false
						popState()
					}
				case ch == '>' || ch == '<':
					// Fail closed if any redirection operator occurs while a credential,
					// sensitive header, or inline shell argument is pending.
					if st.redactNext || st.redactNextHeader || st.expectInlineShell {
						return omittedCommandPlaceholder, shellCmdState{omitted: true}
					}
					if i+1 < len(seg.text) && seg.text[i+1] == '(' {
						// Process substitution `<(...)` / `>(...)` is handled by `(` next.
						continue
					}
					st.skipRedirTarget = true
				case ch == '&':
					if !isShellRedirectionAmp(seg.text, i) {
						st = shellCmdState{}
					}
				case ch == ';' || ch == '|' || ch == '\n' || ch == '\r':
					st = shellCmdState{}
				}
			}
			b.WriteString(seg.text)
			continue
		}
		if afterDataURI {
			continue
		}
		if passwordStdinMask[segIdx] || st.redactInsideSubst {
			st.skipRedirTarget = false
			b.WriteString("REDACTED")
			continue
		}
		word := seg.text
		if (st.redactNext || st.redactNextHeader || st.expectInlineShell) && segIdx+1 < len(segs) && !segs[segIdx+1].isWord && strings.ContainsAny(segs[segIdx+1].text, "<>") {
			// Fail closed when a pending credential/header/inline-shell token is followed by
			// any redirection operator (including fd>=3 like `3>/dev/null` or `{fd}>/dev/null`).
			return omittedCommandPlaceholder, shellCmdState{omitted: true}
		}
		if st.skipRedirTarget {
			st.skipRedirTarget = false
			if strings.Contains(word, "$(") || strings.Contains(word, "`") {
				return omittedCommandPlaceholder, shellCmdState{omitted: true}
			}
			b.WriteString(redactCommandFallback(word))
			continue
		}
		if (isAllASCIIUnsignedDigits(word) || isBashFDVarPrefix(word)) && segIdx+1 < len(segs) && !segs[segIdx+1].isWord && (strings.HasPrefix(segs[segIdx+1].text, ">") || strings.HasPrefix(segs[segIdx+1].text, "<")) {
			b.WriteString(word)
			continue
		}
		unq := unquoteShellWord(word)
		trimmed := strings.TrimSpace(unq)
		lower := strings.ToLower(trimmed)

		if st.redactNext || st.redactAfterSubst {
			b.WriteString("REDACTED")
			st.redactNext = false
			st.redactAfterSubst = false
			continue
		}
		if st.redactNextHeader {
			st.redactNextHeader = false
			if isSensitiveHeaderText(unq) {
				b.WriteString(`"` + redactHeaderValue(unq) + `"`)
				continue
			}
		}
		if st.expectInlineShell {
			st.expectInlineShell = false
			if depth >= maxShellRedactDepth {
				b.WriteString("REDACTED")
			} else {
				b.WriteString(`"` + redactCommandSecretsDepth(unq, depth+1) + `"`)
			}
			continue
		}
		if !st.inDockerCmd && isDockerCommandToken(trimmed) {
			st.inDockerCmd = true
		} else if st.inDockerCmd && !st.inDockerLogin && lower == "login" {
			st.inDockerLogin = true
		}
		if !st.inNPMCmd && isNPMPkgMgrToken(trimmed) {
			st.inNPMCmd = true
		} else if st.inNPMCmd && !st.inNPMConfigSet {
			if !st.inNPMConfig && (lower == "config" || lower == "c") {
				st.inNPMConfig = true
			} else if lower == "set" {
				st.inNPMConfigSet = true
			}
		}
		if st.inNPMConfigSet && !strings.HasPrefix(trimmed, "-") && !strings.Contains(trimmed, "=") && isNPMRCSecretKey(lower) {
			b.WriteString(word)
			st.redactNext = true
			continue
		}
		if isShellCommandToken(trimmed) {
			st.inShellCmd = true
		} else if st.inShellCmd && isInlineShellFlag(trimmed) {
			b.WriteString(word)
			st.expectInlineShell = true
			continue
		}
		if isHTTPURLString(trimmed) {
			b.WriteString(lockfile.SourceOriginLabel(trimmed))
			continue
		}
		if sensitiveArgFlags[trimmed] || sensitiveArgFlags[lower] {
			b.WriteString(word)
			st.redactNext = true
			continue
		}
		if lower == "--header" {
			b.WriteString(word)
			st.redactNextHeader = true
			continue
		}
		if strings.HasPrefix(lower, "--header=") && isSensitiveHeaderText(trimmed[len("--header="):]) {
			b.WriteString(trimmed[:len("--header=")] + `"` + redactHeaderValue(trimmed[len("--header="):]) + `"`)
			continue
		}
		if len(trimmed) >= 2 && trimmed[0] == '-' && trimmed[1] != '-' {
			if handled, red, nextCred, nextHdr := matchShortOptionGroup(trimmed, st.inDockerLogin); handled {
				b.WriteString(red)
				st.redactNext = nextCred
				st.redactNextHeader = nextHdr
				continue
			}
		}
		if isDataURIString(unq) {
			b.WriteString("data:REDACTED")
			afterDataURI = true
			continue
		}
		if eq := strings.IndexByte(unq, '='); eq > 0 {
			lhs := unq[:eq]
			rhs := unq[eq+1:]
			if sensitiveArgFlags[lhs] || sensitiveArgFlags[strings.ToLower(lhs)] || (validEnvVarNameRE.MatchString(lhs) && isSensitiveEnvKey(lhs)) || (st.inNPMConfigSet && isNPMRCSecretKey(strings.ToLower(lhs))) {
				b.WriteString(lhs + "=REDACTED")
				continue
			}
			// Complete shell word config argument embedding a sensitive HTTP header
			// (e.g. git -c http.extraHeader="Cookie: "'sid=SECRET').
			if validConfigKeyRE.MatchString(lhs) && isHeaderAssignmentValue(rhs) {
				b.WriteString(lhs + `="` + redactHeaderValue(rhs) + `"`)
				continue
			}
			if isValidAssignmentLHS(lhs) && isHTTPURLString(strings.TrimSpace(rhs)) {
				b.WriteString(lhs + "=" + lockfile.SourceOriginLabel(strings.TrimSpace(rhs)))
				continue
			}
			if isValidAssignmentLHS(lhs) && isDataURIString(rhs) {
				b.WriteString(lhs + "=data:REDACTED")
				afterDataURI = true
				continue
			}
			if isValidAssignmentLHS(lhs) && (dataURIInCmdRE.MatchString(rhs) || strings.ContainsAny(rhs, " \t\n\r`") || strings.Contains(rhs, "$(")) {
				if depth >= maxShellRedactDepth {
					b.WriteString(lhs + "=REDACTED")
				} else {
					b.WriteString(lhs + `="` + redactCommandSecretsDepth(rhs, depth+1) + `"`)
				}
				continue
			}
		}
		if leadingHeaderNameRE.MatchString(unq) {
			b.WriteString(`"` + redactHeaderValue(unq) + `"`)
			continue
		}
		// Quoted multi-word command bodies (e.g. ssh host "curl -u ...", sh -c '...',
		// or concatenated quoted substitutions) are recursively redacted up to maxShellRedactDepth.
		if strings.ContainsAny(word, `"'`) && (strings.ContainsAny(unq, " \t\n\r`") || strings.Contains(unq, "$(")) {
			if depth >= maxShellRedactDepth {
				b.WriteString("REDACTED")
			} else {
				b.WriteString(`"` + redactCommandSecretsDepth(unq, depth+1) + `"`)
			}
			continue
		}
		b.WriteString(redactCommandFallback(word))
	}
	return b.String(), st
}

func isHTTPURLString(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func isDataURIString(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "data:")
}

var (
	quotedDataURIInCmdRE = regexp.MustCompile(`(?i)("data:[^"]+"|'data:[^']+')`)
	dataURIInCmdRE       = regexp.MustCompile(`(?i)\bdata:[^\s"'` + "`" + `|&)]+`)
)

func isValidAssignmentLHS(lhs string) bool {
	if lhs == "" || strings.ContainsAny(lhs, " \t\n\r;&|\"'") {
		return false
	}
	return validConfigKeyRE.MatchString(lhs) || strings.HasPrefix(lhs, "-")
}

func isDockerCommandToken(tok string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(tok, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "docker", "podman", "nerdctl":
		return true
	default:
		return false
	}
}

func isShellCommandToken(tok string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(tok, `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "cmd", "pwsh", "powershell":
		return true
	default:
		return false
	}
}

func isInlineShellFlag(tok string) bool {
	lower := strings.ToLower(tok)
	if lower == "-c" || lower == "/c" || lower == "-command" {
		return true
	}
	// Combined POSIX shell short flags such as -lc, -ec, -xec.
	if len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
		hasC := false
		for i := 1; i < len(tok); i++ {
			c := tok[i]
			if c == 'c' {
				hasC = true
				continue
			}
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
		}
		return hasC
	}
	return false
}

// stripShellLineContinuations removes unquoted and double-quoted backslash-newline
// sequences (\LF and \CRLF) per POSIX/Bash rules before tokenizing shell words so a
// line continuation between an option and its credential never consumes redaction state.
func stripShellLineContinuations(s string) string {
	if !strings.Contains(s, "\\\n") && !strings.Contains(s, "\\\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inSingle && c == '\\' {
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
				continue
			}
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				i += 2
				continue
			}
			b.WriteByte(c)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		}
		b.WriteByte(c)
	}
	return b.String()
}

func redactCommandFallback(s string) string {
	out := quotedDataURIInCmdRE.ReplaceAllString(s, `"data:REDACTED"`)
	out = dataURIInCmdRE.ReplaceAllString(out, "data:REDACTED")
	out = redactHTTPURLsToOrigin(out)
	out = lockfile.RedactErrorText(out)
	out = quotedSensitiveHeaderRE.ReplaceAllStringFunc(out, func(match string) string {
		sub := quotedSensitiveHeaderRE.FindStringSubmatch(match)
		if len(sub) == 9 {
			if sub[1] != "" {
				return sub[1] + sub[2] + " REDACTED" + sub[4]
			}
			if sub[5] != "" {
				return sub[5] + sub[6] + " REDACTED" + sub[8]
			}
		}
		return match
	})
	out = authSchemeSecretRE.ReplaceAllString(out, "$1 REDACTED")
	out = headerSecretRE.ReplaceAllString(out, "$1: REDACTED")
	out = envSecretAssignRE.ReplaceAllString(out, "$1=REDACTED")
	out = longFlagSecretValRE.ReplaceAllString(out, "$1${2}REDACTED")
	return out
}

func redactHTTPURLsToOrigin(s string) string {
	out := quotedHTTPURLInCmdRE.ReplaceAllStringFunc(s, func(match string) string {
		sub := quotedHTTPURLInCmdRE.FindStringSubmatch(match)
		if len(sub) == 7 {
			if sub[1] != "" {
				return sub[1] + lockfile.SourceOriginLabel(sub[2]) + sub[3]
			}
			if sub[4] != "" {
				return sub[4] + lockfile.SourceOriginLabel(sub[5]) + sub[6]
			}
		}
		return match
	})
	return httpURLInCmdRE.ReplaceAllStringFunc(out, func(raw string) string {
		// Preserve trailing sentence punctuation that is not part of the URL itself.
		trimmed := strings.TrimRight(raw, ",.;")
		suffix := raw[len(trimmed):]
		return lockfile.SourceOriginLabel(trimmed) + suffix
	})
}

type shellSegment struct {
	text   string
	isWord bool
}

// scanShellSegments splits a shell command into alternating separator and complete shell-word
// segments, keeping adjacent single/double-quoted fragments together as one shell word while
// recognizing shell grouping and command substitution boundaries `(`, `)`, `$(`, and backticks.
func scanShellSegments(s string) []shellSegment {
	isSepByte := func(c byte) bool {
		return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '`' || c == '<' || c == '>'
	}
	var out []shellSegment
	i := 0
	for i < len(s) {
		c := s[i]
		if isSepByte(c) || (c == '$' && i+1 < len(s) && s[i+1] == '(') {
			start := i
			for i < len(s) {
				ch := s[i]
				if isSepByte(ch) {
					i++
					continue
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					i += 2
					continue
				}
				break
			}
			out = append(out, shellSegment{text: s[start:i], isWord: false})
			continue
		}
		start := i
		var quote byte
		for i < len(s) {
			ch := s[i]
			if quote != 0 {
				if quote == '"' && ch == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if ch == quote {
					quote = 0
				}
				i++
				continue
			}
			if ch == '\\' && i+1 < len(s) {
				i += 2
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				i++
				continue
			}
			if isSepByte(ch) || (ch == '$' && i+1 < len(s) && s[i+1] == '(') {
				break
			}
			i++
		}
		out = append(out, shellSegment{text: s[start:i], isWord: true})
	}
	return out
}

func unquoteShellWord(word string) string {
	var b strings.Builder
	b.Grow(len(word))
	var quote byte
	for i := 0; i < len(word); i++ {
		ch := word[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(word) {
				b.WriteByte(word[i+1])
				i++
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			b.WriteByte(ch)
			continue
		}
		if ch == '\\' && i+1 < len(word) {
			b.WriteByte(word[i+1])
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// matchShortOptionGroup parses single-dash short option clusters (matching curl's option
// parser and docker/podman/nerdctl login -p) so groups such as -fsSu, -fsSuadmin:pass,
// -fsSb, -fsSU, -fsSH, -fsSHCookie:..., and docker login -p/-p=/-pSECRET redact either
// the attached suffix or the following credential/header argument.
func matchShortOptionGroup(tok string, redactShortP bool) (handled bool, redacted string, redactNext, redactNextHeader bool) {
	for idx := 1; idx < len(tok); idx++ {
		c := tok[idx]
		if c == 'u' || c == 'U' || c == 'b' || (redactShortP && c == 'p') {
			if idx+1 == len(tok) {
				return true, tok, true, false
			}
			if tok[idx+1] == '=' {
				return true, tok[:idx+2] + "REDACTED", false, false
			}
			return true, tok[:idx+1] + "REDACTED", false, false
		}
		if c == 'H' {
			if idx+1 == len(tok) {
				return true, tok, false, true
			}
			rest := tok[idx+1:]
			if isSensitiveHeaderText(rest) {
				return true, tok[:idx+1] + redactHeaderValue(rest), false, false
			}
			return false, "", false, false
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#' || c == ':') {
			return false, "", false, false
		}
	}
	return false, "", false, false
}

func isDevcontainerPath(lower, base string) bool {
	if base == ".devcontainer.json" {
		return true
	}
	if base == "devcontainer.json" && (strings.HasPrefix(lower, ".devcontainer/") || strings.Contains(lower, "/.devcontainer/")) {
		return true
	}
	return false
}

func isCargoConfigPath(lower string) bool {
	return lower == ".cargo/config.toml" || lower == ".cargo/config" ||
		strings.HasSuffix(lower, "/.cargo/config.toml") || strings.HasSuffix(lower, "/.cargo/config")
}

func isNPMRCPath(base string) bool {
	return base == ".npmrc"
}

func isPNPMFilePath(base string) bool {
	return base == ".pnpmfile.cjs" || base == ".pnpmfile.mjs"
}

// scanDevcontainer inspects .devcontainer/devcontainer.json (and .devcontainer.json) for
// automatic lifecycle commands (initializeCommand runs on the host machine before container creation).
func scanDevcontainer(relPath string, data []byte) []finding.Finding {
	var raw map[string]any
	if err := decodeJSONC(data, &raw); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed devcontainer.json could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}

	ctxDigest, hasExecCtx := extractDevcontainerExecContextDigest(raw)

	const (
		maxDevcontainerCmdDepth = 2
		maxDevcontainerCmds     = 256
	)
	var out []finding.Finding
	truncatedDC := false
	for _, key := range devcontainerLifecycleKeys {
		val, ok := raw[key]
		if !ok || val == nil {
			continue
		}
		entries, trunc := extractDevcontainerCommandsBounded(key, val, maxDevcontainerCmdDepth, maxDevcontainerCmds)
		if trunc {
			truncatedDC = true
		}
		for _, entry := range entries {
			sev := finding.SeverityMedium
			trigger := "container lifecycle"
			if key == "initializeCommand" {
				sev = finding.SeverityHigh
				trigger = "host machine before container start"
			} else if isSuspiciousCommand(entry.displayCmd) {
				sev = finding.SeverityHigh
			}
			safeDisplay := entry.safeDisplay
			if safeDisplay == "" {
				safeDisplay = redactCommandSecrets(entry.displayCmd)
			}
			approvalCmd := entry.approvalCmd
			if hasExecCtx {
				approvalCmd = ""
			}
			fpMaterial := entry.rawIdentity
			if ctxDigest != "" {
				fpMaterial += "\x00ctx=" + ctxDigest
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT006",
				Severity:    sev,
				Title:       fmt.Sprintf("Devcontainer %s runs automatically (%s)", entry.label, trigger),
				Detail:      fmt.Sprintf("%s (%s) = %q", entry.label, entry.mode, truncateText(safeDisplay, 140)),
				File:        relPath,
				Hook:        entry.label,
				Command:     approvalCmd,
				Fingerprint: "devcontainer:" + entry.label + ":" + entry.mode + "=" + sha256Hex(fpMaterial),
			})
		}
	}
	if truncatedDC {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "Devcontainer lifecycle command nesting or count exceeded safety limit (fail-closed)",
			Detail:      "devcontainer.json lifecycle command exceeded supported depth or command count; inspect manually",
			File:        relPath,
			Fingerprint: "devcontainer-limit:" + relPath,
		})
	}
	return out
}

// extractDevcontainerExecContextDigest hashes execution-relevant devcontainer fields
// (containerEnv, remoteEnv, features, mounts, image/build, workspaceFolder/Mount, etc.)
// without ever placing environment values in reports, so changing any execution context
// invalidates diff subtraction and command-only allow_hooks approvals.
func extractDevcontainerExecContextDigest(raw map[string]any) (string, bool) {
	ctx := map[string]any{}
	for _, k := range []string{
		"containerEnv", "remoteEnv", "remoteUser", "containerUser",
		"workspaceFolder", "workspaceMount", "overrideCommand", "entrypoint",
		"runArgs", "mounts", "features", "image", "build", "dockerFile", "dockerComposeFile", "service",
	} {
		if v, exists := raw[k]; exists && v != nil {
			ctx[k] = v
		}
	}
	if len(ctx) == 0 {
		return "", false
	}
	b, _ := json.Marshal(ctx)
	return sha256Hex(string(b)), true
}

type devcontainerCmd struct {
	label       string
	mode        string   // "shell" (string) or "exec" (string array)
	displayCmd  string   // unredacted text for suspicious-command heuristics only
	safeDisplay string   // pre-redacted display text (argv-aware for exec arrays)
	approvalCmd string   // exact typed form: raw string for shell, JSON array for exec
	rawIdentity string   // unredacted typed identity for diffing
	args        []string // populated when mode == "exec"
}

func extractDevcontainerCommands(key string, val any) []devcontainerCmd {
	out, _ := extractDevcontainerCommandsBounded(key, val, 2, 256)
	return out
}

func extractDevcontainerCommandsBounded(key string, val any, maxDepth, maxCmds int) ([]devcontainerCmd, bool) {
	var out []devcontainerCmd
	truncated := false
	var walk func(label string, v any, depth int)
	walk = func(label string, v any, depth int) {
		if len(out) >= maxCmds {
			truncated = true
			return
		}
		switch x := v.(type) {
		case string:
			s := strings.TrimSpace(x)
			if s == "" {
				return
			}
			out = append(out, devcontainerCmd{
				label:       label,
				mode:        "shell",
				displayCmd:  s,
				safeDisplay: redactCommandSecrets(s),
				approvalCmd: "shell:" + s,
				rawIdentity: s,
			})
		case []any:
			if len(x) == 0 {
				return
			}
			rawJSON, _ := json.Marshal(x)
			args, allStrings := strictStringSlice(x)
			approvalCmd := ""
			display := string(rawJSON)
			safeDisp := redactCommandSecrets(display)
			if allStrings {
				approvalCmd = "exec:" + string(rawJSON)
				display = strings.Join(args, " ")
				safeDisp = redactArgvForDisplay(args)
			}
			out = append(out, devcontainerCmd{
				label:       label,
				mode:        "exec",
				displayCmd:  display,
				safeDisplay: safeDisp,
				approvalCmd: approvalCmd,
				rawIdentity: string(rawJSON),
				args:        args,
			})
		case map[string]any:
			if depth >= maxDepth {
				truncated = true
				return
			}
			names := make([]string, 0, len(x))
			for k := range x {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, name := range names {
				if len(out) >= maxCmds {
					truncated = true
					return
				}
				walk(label+"."+name, x[name], depth+1)
			}
		}
	}
	walk(key, val, 0)
	return out, truncated
}

// strictStringSlice converts a JSON array to []string ONLY when every element is a string,
// preserving empty strings "" so argument positions and boundaries can never collapse.
func strictStringSlice(in []any) ([]string, bool) {
	out := make([]string, 0, len(in))
	allStrings := true
	for _, item := range in {
		s, ok := item.(string)
		if !ok {
			allStrings = false
			continue
		}
		out = append(out, s)
	}
	return out, allStrings
}

type npmrcEntry struct {
	key     string
	val     string
	lineNum int
}

// parseNPMRC parses .npmrc key-value entries using npm/ini semantics (BOM stripping,
// CRLF/LF/bare-CR normalization, first-'=' splitting, unquoted comment handling, and
// fail-closed VLT014 findings on unsupported INI sections, escaping, or continuations).
func parseNPMRC(relPath string, data []byte) (map[string]npmrcEntry, []npmrcEntry, []finding.Finding) {
	trimmed := strings.TrimPrefix(string(data), "\xEF\xBB\xBF")
	normalized := strings.ReplaceAll(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")

	effectiveScalar := map[string]npmrcEntry{}
	var multiEntries []npmrcEntry
	var out []finding.Finding

	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Unsupported INI section header in .npmrc (fail-closed)",
				Detail:   fmt.Sprintf("line %d uses INI section syntax; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}
		// Split at the first '=' to match npm/ini (/^([^=]+)=(.*)$/) BEFORE quote/comment
		// handling so an unmatched quote inside a key comment (e.g. `registry#'=https://...`)
		// reaches the fail-closed key check instead of being silently skipped.
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			// npm expands ${VAR} / ${VAR?} inside .npmrc key names as well as values.
			// Fail closed before parsing so `ignore-${X?}scripts` cannot hide behavior.
			if strings.Contains(line, "${") {
				out = append(out, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Title:    ".npmrc key uses environment variable substitution (fail-closed)",
					Detail:   fmt.Sprintf("line %d contains ${...} in .npmrc key; inspect .npmrc manually", lineNum),
					File:     relPath,
					Line:     lineNum,
				})
				continue
			}
			// In npm/ini, a bare key without `=` evaluates to boolean true (e.g. `ignore-scripts`).
			bareClean := stripUnquotedINIComment(line)
			bareKey, bareErr := unquoteINIToken(bareClean)
			if bareErr != nil {
				if strings.Contains(strings.ToLower(bareClean), "ignore-scripts") {
					out = append(out, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Title:    "Unsupported escaped or malformed key syntax in .npmrc (fail-closed)",
						Detail:   fmt.Sprintf("line %d could not be parsed safely; inspect .npmrc manually", lineNum),
						File:     relPath,
						Line:     lineNum,
					})
				}
				continue
			}
			bareKey = strings.TrimSpace(bareKey)
			isBareArr := strings.HasSuffix(bareKey, "[]")
			if isBareArr {
				bareKey = strings.TrimSpace(strings.TrimSuffix(bareKey, "[]"))
			}
			if strings.EqualFold(bareKey, "ignore-scripts") {
				entry := npmrcEntry{key: bareKey, val: "true", lineNum: lineNum}
				if isBareArr {
					multiEntries = append(multiEntries, entry)
				} else {
					effectiveScalar[bareKey] = entry
				}
			}
			continue
		}
		if eq == 0 {
			continue
		}
		rawKey := strings.TrimSpace(line[:eq])
		rawVal := strings.TrimSpace(line[eq+1:])

		// npm substitutes ${VAR} / ${VAR?} inside .npmrc key names (e.g. `regi${X?}stry=`,
		// `scr${X?}ipt-shell=`, `node${X?}-options=`). Fail closed before any key-name check
		// and never print rawVal in case the line carries credentials.
		if strings.Contains(rawKey, "${") {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    ".npmrc key uses environment variable substitution (fail-closed)",
				Detail:   fmt.Sprintf("line %d contains ${...} in .npmrc key; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}

		// Check for ambiguous unquoted '#' or ';' in rawKey BEFORE credential-key
		// classification so a comment suffix like `registry#x:_authToken=...` cannot hide
		// an active registry or script-shell setting (rawVal is never printed in VLT014).
		if hasUnquotedINIComment(rawKey) {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Ambiguous inline comment delimiter in .npmrc key (fail-closed)",
				Detail:   fmt.Sprintf("line %d has an unquoted '#' or ';' in key; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}

		key, keyErr := unquoteINIToken(rawKey)
		if keyErr != nil || strings.ContainsAny(key, `'"\`) || strings.Contains(key, "${") || hasNonASCIIOrControl(rawKey) {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Unsupported quoted, escaped, or substituted key syntax in .npmrc (fail-closed)",
				Detail:   fmt.Sprintf("line %d could not be parsed safely; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}
		key = strings.TrimSpace(key)
		isArray := strings.HasSuffix(key, "[]")
		if isArray {
			key = strings.TrimSpace(strings.TrimSuffix(key, "[]"))
		}
		lowerKey := strings.ToLower(key)
		if isNPMRCSecretKey(lowerKey) {
			continue
		}
		if isKnownInertNPMRCKey(lowerKey) {
			continue
		}

		if strings.HasSuffix(rawVal, `\`) {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    fmt.Sprintf(".npmrc %s uses unsupported line continuation (fail-closed)", key),
				Detail:   fmt.Sprintf("line %d continues onto the next line; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}
		// Strip unquoted inline INI comments from values (matching npm/ini), while failing
		// closed if an unquoted '#' or ';' leaves an ambiguous value.
		cleanedVal := stripUnquotedINIComment(rawVal)
		val, valErr := unquoteINIToken(cleanedVal)
		if valErr != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    fmt.Sprintf(".npmrc %s uses unsupported quoted/escaped syntax (fail-closed)", key),
				Detail:   fmt.Sprintf("line %d could not be parsed safely; inspect .npmrc manually", lineNum),
				File:     relPath,
				Line:     lineNum,
			})
			continue
		}
		val = strings.TrimSpace(val)
		entry := npmrcEntry{key: key, val: val, lineNum: lineNum}
		if isArray {
			if val != "" {
				multiEntries = append(multiEntries, entry)
			}
			continue
		}
		// npm's ini parser preserves file-key case and keeps the last scalar assignment per exact key.
		effectiveScalar[key] = entry
	}
	return effectiveScalar, multiEntries, out
}

// ExtractNPMRCDefaultRegistry returns the effective unscoped `registry` URL configured
// in an .npmrc file BEFORE default-registry finding suppression, defaulting to
// "https://registry.npmjs.org/" when unset or empty. Returns uncertain=true when the file
// contains unparseable syntax or ambiguous array/case-variant registry assignments.
func ExtractNPMRCDefaultRegistry(data []byte) (string, bool) {
	if len(data) == 0 {
		return "https://registry.npmjs.org/", false
	}
	effectiveScalar, multiEntries, parseFindings := parseNPMRC(".npmrc", data)
	if len(parseFindings) > 0 {
		return "", true
	}
	for _, e := range multiEntries {
		if strings.EqualFold(e.key, "registry") {
			return "", true
		}
	}
	var exactVal string
	otherCase := false
	for k, e := range effectiveScalar {
		if !strings.EqualFold(k, "registry") || e.val == "" {
			continue
		}
		if k == "registry" {
			exactVal = e.val
		} else {
			otherCase = true
		}
	}
	if otherCase {
		return "", true
	}
	if exactVal != "" {
		return exactVal, false
	}
	return "https://registry.npmjs.org/", false
}

// ExtractNPMRCIgnoreScripts returns whether .npmrc disables install scripts via
// `ignore-scripts=true` (npm default is false). Returns uncertain=true when the file
// contains unparseable syntax, array/case-variant keys, or a non-boolean/dynamic value.
func ExtractNPMRCIgnoreScripts(data []byte) (bool, bool) {
	if len(data) == 0 {
		return false, false
	}
	effectiveScalar, multiEntries, parseFindings := parseNPMRC(".npmrc", data)
	if len(parseFindings) > 0 {
		return false, true
	}
	for _, e := range multiEntries {
		if strings.EqualFold(e.key, "ignore-scripts") {
			return false, true
		}
	}
	var exactVal string
	hasExact := false
	otherCase := false
	for k, e := range effectiveScalar {
		if !strings.EqualFold(k, "ignore-scripts") {
			continue
		}
		if k == "ignore-scripts" {
			exactVal = e.val
			hasExact = true
		} else {
			otherCase = true
		}
	}
	if otherCase {
		return false, true
	}
	if !hasExact {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(exactVal)) {
	case "true", "":
		// Both bare `ignore-scripts` and empty `ignore-scripts=` evaluate to true in npm.
		return true, false
	case "false":
		return false, false
	default:
		return false, true
	}
}

// ExtractNPMRCPNPMFile returns the effective `pnpmfile=` setting from .npmrc (or ""
// when unset). Returns uncertain=true when .npmrc has unparseable syntax or ambiguous
// array/case-variant pnpmfile assignments.
func ExtractNPMRCPNPMFile(data []byte) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	effectiveScalar, multiEntries, parseFindings := parseNPMRC(".npmrc", data)
	if len(parseFindings) > 0 {
		return "", true
	}
	for _, e := range multiEntries {
		if strings.EqualFold(e.key, "pnpmfile") {
			return "", true
		}
	}
	var exactVal string
	otherCase := false
	for k, e := range effectiveScalar {
		if !strings.EqualFold(k, "pnpmfile") || e.val == "" {
			continue
		}
		if k == "pnpmfile" {
			exactVal = e.val
		} else {
			otherCase = true
		}
	}
	if otherCase {
		return "", true
	}
	return exactVal, false
}

// scanNPMRC inspects repo-committed .npmrc for effective execution overrides (script-shell,
// onload-script) and non-default registry redirections without ever exposing auth tokens.
// Strips a single leading UTF-8 BOM, handles CRLF/LF/bare-CR line endings, and evaluates
// npm's final effective scalar assignment per key so removing a trailing default-registry
// override surfaces an activated earlier redirect in diffs.
func scanNPMRC(relPath string, data []byte) []finding.Finding {
	effectiveScalar, multiEntries, out := parseNPMRC(relPath, data)

	keys := make([]string, 0, len(effectiveScalar))
	for k := range effectiveScalar {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	emit := func(e npmrcEntry) {
		if e.val == "" {
			return
		}
		lowerKey := strings.ToLower(e.key)
		if lowerKey == "ignore-scripts" {
			return
		}
		if isNPMRCExecKey(lowerKey) {
			safeDisplay := redactCommandSecrets(e.val)
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf(".npmrc overrides %s execution setting", e.key),
				Detail:      fmt.Sprintf("%s = %q (line %d; executes automatically during npm/pnpm commands)", e.key, truncateText(safeDisplay, 120), e.lineNum),
				File:        relPath,
				Line:        e.lineNum,
				Hook:        e.key,
				Command:     e.val,
				Fingerprint: "npmrc:" + e.key + "=" + sha256Hex(e.val),
			})
			return
		}
		if lowerKey == "registry" || strings.HasSuffix(lowerKey, ":registry") {
			// Suppress the default npm registry ONLY for unscoped `registry=`. A scoped
			// `@scope:registry=https://registry.npmjs.org/` still reports VLT004 so switching
			// a private scope to the public registry (dependency confusion) surfaces in diffs.
			if lowerKey == "registry" && isDefaultNPMRegistryURL(e.val) {
				return
			}
			origin := lockfile.SourceOriginLabel(e.val)
			title := fmt.Sprintf(".npmrc redirects %s to non-default registry", e.key)
			if isDefaultNPMRegistryURL(e.val) {
				title = fmt.Sprintf(".npmrc binds scoped %s to public npm registry", e.key)
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       title,
				Detail:      fmt.Sprintf("%s -> %s (line %d)", e.key, origin, e.lineNum),
				File:        relPath,
				Line:        e.lineNum,
				Ecosystem:   string(lockfile.EcosystemNPM),
				Source:      origin,
				RawSource:   e.val,
				Fingerprint: "npmrc:" + e.key + "=" + sha256Hex(e.val),
			})
			return
		}
		// Mirror, proxy, disturl, TLS, or URL-bearing custom keys (npm exports every
		// unknown .npmrc key as npm_config_* to install scripts, e.g. electron_mirror,
		// sqlite3_binary_host_mirror, disturl, proxy, strict-ssl).
		if isNPMRCDownloadOrNetworkKey(lowerKey) || isHTTPURLString(strings.TrimSpace(e.val)) {
			if (lowerKey == "strict-ssl" || lowerKey == "strictssl") && strings.EqualFold(strings.TrimSpace(e.val), "true") {
				return
			}
			origin := lockfile.SourceOriginLabel(e.val)
			detailVal := origin
			if origin == "(unparsed source)" {
				detailVal = fmt.Sprintf("%q", truncateText(redactCommandSecrets(e.val), 120))
			}
			noRegAllow := isNPMRCNonRegistryNetworkKey(lowerKey)
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           fmt.Sprintf(".npmrc sets %s download/network override", e.key),
				Detail:          fmt.Sprintf("%s -> %s (line %d; exported as npm_config_* to install scripts)", e.key, detailVal, e.lineNum),
				File:            relPath,
				Line:            e.lineNum,
				Ecosystem:       string(lockfile.EcosystemNPM),
				Source:          origin,
				RawSource:       e.val,
				NoRegistryAllow: noRegAllow,
				Fingerprint:     "npmrc:" + e.key + "=" + sha256Hex(e.val),
			})
			return
		}
		// Any other non-inert key in .npmrc is exported as npm_config_* to install scripts.
		// Never print the value of an unknown key (which may hold custom tokens such as
		// github_token or npm_token); escalate to HIGH only if the value points to a repo-relative path.
		sev := finding.SeverityMedium
		valTrim := strings.TrimSpace(e.val)
		if strings.HasPrefix(valTrim, "./") || strings.HasPrefix(valTrim, "../") || strings.HasPrefix(valTrim, `.\`) || strings.HasPrefix(valTrim, `..\`) {
			sev = finding.SeverityHigh
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       fmt.Sprintf(".npmrc sets non-standard key %s (exported to install scripts)", e.key),
			Detail:      fmt.Sprintf("%s (line %d; npm exports unknown .npmrc keys as npm_config_*; value omitted)", e.key, e.lineNum),
			File:        relPath,
			Line:        e.lineNum,
			Hook:        e.key,
			Fingerprint: "npmrc:" + e.key + "=" + sha256Hex(e.val),
		})
	}

	for _, k := range keys {
		emit(effectiveScalar[k])
	}
	for _, e := range multiEntries {
		emit(e)
	}
	return out
}

func isNPMRCExecKey(lowerKey string) bool {
	switch lowerKey {
	case "script-shell", "scriptshell",
		"onload-script", "onloadscript",
		"node-options", "nodeoptions",
		"pnpmfile", "global-pnpmfile", "globalpnpmfile",
		"node-gyp", "node_gyp", "nodegyp",
		"python", "browser", "shell", "editor",
		"cache", "store-dir", "storedir",
		"virtual-store-dir", "virtualstoredir",
		"cache-dir", "cachedir",
		"modules-dir", "modulesdir",
		"git", "prefix", "userconfig", "globalconfig",
		"init-module", "initmodule", "tmp":
		return true
	default:
		return false
	}
}

func isNPMRCNonRegistryNetworkKey(lowerKey string) bool {
	switch lowerKey {
	case "proxy", "https-proxy", "httpsproxy", "http-proxy", "httpproxy",
		"cafile", "ca-file", "strict-ssl", "strictssl", "ca":
		return true
	}
	return false
}

func isNPMRCDownloadOrNetworkKey(lowerKey string) bool {
	if isNPMRCNonRegistryNetworkKey(lowerKey) {
		return true
	}
	switch lowerKey {
	case "disturl", "dist-url":
		return true
	}
	return strings.Contains(lowerKey, "mirror") ||
		strings.Contains(lowerKey, "binary_host") ||
		strings.Contains(lowerKey, "binary-host") ||
		strings.Contains(lowerKey, "binaryhost") ||
		strings.Contains(lowerKey, "binary_site") ||
		strings.Contains(lowerKey, "binary-site") ||
		strings.Contains(lowerKey, "binarysite") ||
		strings.Contains(lowerKey, "binary_url") ||
		strings.Contains(lowerKey, "binary-url") ||
		strings.Contains(lowerKey, "binaryurl") ||
		strings.HasSuffix(lowerKey, "_url") ||
		strings.HasSuffix(lowerKey, "-url")
}

// knownInertNPMRCKeys lists standard project-level npm/pnpm configuration options that
// do not override registries, download hosts, or executable hooks.
var knownInertNPMRCKeys = map[string]bool{
	"save-exact":                        true,
	"save-prefix":                       true,
	"engine-strict":                     true,
	"legacy-peer-deps":                  true,
	"strict-peer-dependencies":          true,
	"auto-install-peers":                true,
	"shamefully-hoist":                  true,
	"public-hoist-pattern":              true,
	"hoist":                             true,
	"hoist-pattern":                     true,
	"hoist-workspace-packages":          true,
	"node-linker":                       true,
	"package-lock":                      true,
	"lockfile":                          true,
	"prefer-frozen-lockfile":            true,
	"frozen-lockfile":                   true,
	"enable-pre-post-scripts":           true,
	"resolution-mode":                   true,
	"link-workspace-packages":           true,
	"shared-workspace-lockfile":         true,
	"save-workspace-protocol":           true,
	"prefer-workspace-packages":         true,
	"recursive-install":                 true,
	"dedupe-peer-dependents":            true,
	"resolve-peers-from-workspace-root": true,
	"use-node-version":                  true,
	"manage-package-manager-versions":   true,
	"minimum-release-age":               true,
	"min-release-age":                   true,
	"fund":                              true,
	"audit":                             true,
	"audit-level":                       true,
	"loglevel":                          true,
	"progress":                          true,
	"color":                             true,
	"unicode":                           true,
	"workspaces-update":                 true,
	"install-links":                     true,
	"omit":                              true,
	"include":                           true,
	"fetch-retries":                     true,
	"fetch-retry-mintimeout":            true,
	"fetch-retry-maxtimeout":            true,
	"fetch-timeout":                     true,
	"network-concurrency":               true,
	"child-concurrency":                 true,
	"side-effects-cache":                true,
	"exclude-links-from-lockfile":       true,
	"symlink":                           true,
	"package-import-method":             true,
	"tag":                               true,
	"access":                            true,
	"provenance":                        true,
	"git-tag-version":                   true,
	"sign-git-tag":                      true,
	"message":                           true,
	"init-author-name":                  true,
	"init-author-email":                 true,
	"init-license":                      true,
	"init-version":                      true,
	"optional":                          true,
	"dev":                               true,
	"production":                        true,
	"only":                              true,
	"also":                              true,
	"global-style":                      true,
	"prefer-offline":                    true,
	"prefer-online":                     true,
	"offline":                           true,
	"yes":                               true,
	"force":                             true,
	"dry-run":                           true,
	"json":                              true,
	"long":                              true,
	"parseable":                         true,
	"workspaces":                        true,
	"workspace":                         true,
	"all":                               true,
	"depth":                             true,
	"maxsockets":                        true,
	"always-auth":                       true,
	"username":                          true,
	"email":                             true,
	"shell-emulator":                    true,
	"catalog-mode":                      true,
	"cleanup-unused-catalogs":           true,
	"trust-policy":                      true,
	"ignore-workspace-root-check":       true,
	"git-checks":                        true,
	"publish-branch":                    true,
	"update-notifier":                   true,
	"verify-store-integrity":            true,
	"enable-modules-dir":                true,
	"inject-workspace-packages":         true,
	"sync-injected-deps-after-scripts":  true,
	"node-version":                      true,
	"npm-version":                       true,
	"package-manager-strict":            true,
	"package-manager-strict-version":    true,
	"dedupe-direct-deps":                true,
	"dedupe-injected-deps":              true,
	"prefer-symlinked-executables":      true,
	"save-exact-workspace":              true,
	"peers-suffix-max-length":           true,
	"lockfile-include-tarball-url":      true,
	"use-beta-cli":                      true,
	"enable-global-virtual-store":       true,
}

func isKnownInertNPMRCKey(lowerKey string) bool {
	if knownInertNPMRCKeys[lowerKey] {
		return true
	}
	// Per-registry auth metadata suffixes such as //registry.npmjs.org/:always-auth.
	if idx := strings.LastIndexByte(lowerKey, ':'); idx >= 0 {
		suffix := strings.TrimSpace(lowerKey[idx+1:])
		if suffix == "always-auth" || suffix == "username" || suffix == "email" {
			return true
		}
	}
	return false
}

func isNPMRCSecretKey(lowerKey string) bool {
	// Match exact credential keys or URI-scoped suffixes (e.g. //host/:_authToken),
	// never skipping legitimate scoped registry keys such as @keyfile:registry.
	if idx := strings.LastIndexByte(lowerKey, ':'); idx >= 0 {
		lowerKey = lowerKey[idx+1:]
	}
	lowerKey = strings.TrimSuffix(strings.TrimSpace(lowerKey), "[]")
	switch lowerKey {
	case "_auth", "_authtoken", "_password", "password", "keyfile", "certfile":
		return true
	default:
		return false
	}
}

func hasUnquotedINIComment(s string) bool {
	return indexOutsideINIQuotes(s, '#') >= 0 || indexOutsideINIQuotes(s, ';') >= 0
}

func stripUnquotedINIComment(s string) string {
	idx := -1
	if i := indexOutsideINIQuotes(s, '#'); i >= 0 {
		idx = i
	}
	if i := indexOutsideINIQuotes(s, ';'); i >= 0 && (idx < 0 || i < idx) {
		idx = i
	}
	if idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

func indexOutsideINIQuotes(s string, target byte) int {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == target {
			return i
		}
	}
	return -1
}

// unquoteINIToken unquotes plain or single/double-quoted INI tokens and rejects backslash
// escapes or mismatched quotes so callers can fail closed cleanly.
// hasNonASCIIOrControl reports a byte outside printable ASCII. npm's ini reader trims keys
// with JavaScript rules, which also drop U+FEFF, so such a key can name another setting there.
func hasNonASCIIOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return true
		}
	}
	return false
}

func unquoteINIToken(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		if len(s) < 2 || s[len(s)-1] != q {
			return "", fmt.Errorf("unclosed quote")
		}
		inner := s[1 : len(s)-1]
		if q == '"' && strings.ContainsRune(inner, '\\') {
			return "", fmt.Errorf("escaped string")
		}
		if strings.ContainsRune(inner, rune(q)) {
			return "", fmt.Errorf("embedded quote")
		}
		return inner, nil
	}
	if strings.ContainsRune(s, '\\') {
		return "", fmt.Errorf("backslash escape")
	}
	return s, nil
}

func isDefaultNPMRegistryURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, `\`) || strings.ContainsAny(s, "?#") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "registry.npmjs.org" || host == "registry.yarnpkg.com"
}

type cargoSetting struct {
	fullPath    []string
	line        int
	isArray     bool
	strVal      string
	arrVal      []string
	envRelative bool
}

var sensitiveCargoEnvKeys = map[string]bool{
	"LD_PRELOAD":              true,
	"DYLD_INSERT_LIBRARIES":   true,
	"LD_LIBRARY_PATH":         true,
	"PATH":                    true,
	"CC":                      true,
	"CXX":                     true,
	"RUSTC":                   true,
	"RUSTC_WRAPPER":           true,
	"RUSTC_WORKSPACE_WRAPPER": true,
	"RUSTFLAGS":               true,
	"CARGO_ENCODED_RUSTFLAGS": true,
	"HTTP_PROXY":              true,
	"HTTPS_PROXY":             true,
	"BASH_ENV":                true,
	"NODE_OPTIONS":            true,
}

func isBuiltinCargoCredentialProvider(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "cargo:token", "cargo:libsecret", "cargo:macos-keychain", "cargo:wincred":
		return true
	default:
		return false
	}
}

func isCargoCredentialProviderExec(st cargoSetting) bool {
	if st.isArray {
		if len(st.arrVal) == 0 {
			return false
		}
		last := st.fullPath[len(st.fullPath)-1]
		if last == "global-credential-providers" {
			for _, item := range st.arrVal {
				if strings.TrimSpace(item) != "" && !isBuiltinCargoCredentialProvider(item) {
					return true
				}
			}
			return false
		}
		return !isBuiltinCargoCredentialProvider(st.arrVal[0])
	}
	return strings.TrimSpace(st.strVal) != "" && !isBuiltinCargoCredentialProvider(st.strVal)
}

// scanCargoConfig inspects .cargo/config.toml and .cargo/config for arbitrary executable
// wrappers/runners/linkers and registry source replacements, supporting dotted keys, quoted
// TOML keys, and multiline arrays while failing closed on unsupported TOML syntax.
func scanCargoConfig(relPath string, data []byte) []finding.Finding {
	settings, parseFindings := parseCargoConfigSettings(relPath, data)
	out := append([]finding.Finding(nil), parseFindings...)

	// Pre-collect same-file replacement chains and destination URLs for
	// [source.<name>].replace-with / registry / git and [registries.<name>].index so a
	// direct replace-with finding carries ONLY the terminal destination URL.
	// Per Cargo sources/config.rs, [registries.<name>].index is consulted ONLY when an
	// explicit [source.<name>] definition (e.g. directory or local-registry) is absent.
	sameFileReplace := map[string]string{}
	sameFileExplicitSource := map[string]bool{}
	sameFileSourceURL := map[string]string{}
	sameFileRegIndex := map[string]string{}
	for _, st := range settings {
		if st.isArray || len(st.fullPath) < 3 || strings.TrimSpace(st.strVal) == "" {
			continue
		}
		// Match Cargo's exact case-sensitive TOML table and field names (`source`, `registries`,
		// `replace-with`, `registry`, `directory`, etc.) so an unused uppercase `[SOURCE.*]`
		// table can never supply an approved URL for a lowercase `[source.*]`.
		p0 := st.fullPath[0]
		last := st.fullPath[len(st.fullPath)-1]
		name := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
		switch {
		case p0 == "source" && last == "replace-with":
			sameFileReplace[name] = strings.TrimSpace(st.strVal)
		case p0 == "source" && (last == "registry" || last == "git"):
			sameFileExplicitSource[name] = true
			sameFileSourceURL[name] = strings.TrimSpace(st.strVal)
		case p0 == "source" && (last == "directory" || last == "local-registry" || last == "branch" || last == "tag" || last == "rev"):
			sameFileExplicitSource[name] = true
		case p0 == "registries" && last == "index":
			sameFileRegIndex[name] = strings.TrimSpace(st.strVal)
		}
	}
	// Memoize terminal resolution in O(N) across aliases (0=unvisited, 1=visiting, 2=done).
	termState := map[string]int{}
	termURL := map[string]string{}
	var resolveSameFileTerminalURL func(name string) string
	resolveSameFileTerminalURL = func(name string) string {
		cur := strings.TrimSpace(name)
		if cur == "" {
			return ""
		}
		if termState[cur] == 2 {
			return termURL[cur]
		}
		if termState[cur] == 1 {
			// Cycle detected: never attach an approval-matchable URL.
			return ""
		}
		termState[cur] = 1
		var res string
		if next, hasNext := sameFileReplace[cur]; hasNext && next != "" {
			res = resolveSameFileTerminalURL(next)
		} else if sameFileExplicitSource[cur] {
			res = sameFileSourceURL[cur]
		} else {
			res = sameFileRegIndex[cur]
		}
		termState[cur] = 2
		termURL[cur] = res
		return res
	}

	for _, st := range settings {
		if len(st.fullPath) == 0 {
			continue
		}
		if st.fullPath[0] == "include" {
			if len(st.fullPath) > 2 || (len(st.fullPath) == 2 && st.fullPath[1] != "path") {
				continue
			}
			var safeDisplay, rawIdentity string
			if st.isArray {
				arrJSON, _ := json.Marshal(st.arrVal)
				safeDisplay = redactArgvForDisplay(st.arrVal)
				rawIdentity = "exec:" + string(arrJSON)
			} else {
				safeDisplay = redactCommandSecrets(st.strVal)
				rawIdentity = "str:" + st.strVal
			}
			hookKey := strings.Join(st.fullPath, ".")
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Cargo config uses include directive (fail-closed)",
				Detail:      fmt.Sprintf("%s = %q (line %d; included Cargo configs can define wrappers, runners, or registry redirects)", hookKey, truncateText(safeDisplay, 120), st.line),
				File:        relPath,
				Line:        st.line,
				Fingerprint: "cargo:" + hookKey + "=" + sha256Hex(rawIdentity),
			})
			continue
		}
		if len(st.fullPath) < 2 {
			continue
		}
		p0 := st.fullPath[0]
		last := st.fullPath[len(st.fullPath)-1]

		var displayVal, safeDisplay, approvalVal, rawIdentity string
		if st.isArray {
			arrJSON, _ := json.Marshal(st.arrVal)
			displayVal = strings.Join(st.arrVal, " ")
			safeDisplay = redactArgvForDisplay(st.arrVal)
			approvalVal = "exec:" + string(arrJSON)
			rawIdentity = "exec:" + string(arrJSON)
		} else {
			displayVal = st.strVal
			safeDisplay = redactCommandSecrets(st.strVal)
			approvalVal = "str:" + st.strVal
			rawIdentity = "str:" + st.strVal
		}
		if strings.TrimSpace(displayVal) == "" {
			continue
		}
		hookID := strings.Join(st.fullPath, ".")

		switch {
		case p0 == "build" && len(st.fullPath) == 2 && (last == "rustc-wrapper" || last == "rustc-workspace-wrapper" || last == "rustc" || last == "rustdoc"):
			out = append(out, finding.Finding{
				RuleID:      "VLT009",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config overrides [build].%s executable", last),
				Detail:      fmt.Sprintf("[build] %s = %q (line %d; executes on cargo check/build/test)", last, truncateText(safeDisplay, 120), st.line),
				File:        relPath,
				Line:        st.line,
				Hook:        hookID,
				Command:     approvalVal,
				Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
			})
		case ((p0 == "build" && len(st.fullPath) == 2) || (p0 == "target" && len(st.fullPath) >= 3)) && (last == "rustflags" || last == "rustdocflags"):
			if linkers := extractCargoRustflagsLinkers(st); len(linkers) > 0 {
				sectionLabel := "[" + strings.Join(st.fullPath[:len(st.fullPath)-1], ".") + "]"
				out = append(out, finding.Finding{
					RuleID:      "VLT009",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Cargo config %s.%s overrides linker executable", sectionLabel, last),
					Detail:      fmt.Sprintf("%s %s = %q (line %d; executes during cargo build/test)", sectionLabel, last, truncateText(safeDisplay, 120), st.line),
					File:        relPath,
					Line:        st.line,
					Hook:        hookID,
					Command:     approvalVal,
					Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
				})
			}
		case p0 == "target" && len(st.fullPath) >= 3 && (last == "runner" || last == "linker"):
			targetSpec := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
			out = append(out, finding.Finding{
				RuleID:      "VLT009",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config sets [target.%s].%s executable", targetSpec, last),
				Detail:      fmt.Sprintf("[target.%s] %s = %q (line %d; executes during cargo build/test/run)", targetSpec, last, truncateText(safeDisplay, 120), st.line),
				File:        relPath,
				Line:        st.line,
				Hook:        hookID,
				Command:     approvalVal,
				Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
			})
		case p0 == "source" && len(st.fullPath) >= 3 && (last == "replace-with" || last == "registry" || last == "directory" || last == "local-registry" || last == "git" || last == "branch" || last == "tag" || last == "rev"):
			sourceName := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
			if last == "registry" && !st.isArray && isDefaultCargoRegistryURL(st.strVal) {
				continue
			}
			pubSource := ""
			rawSource := ""
			detailVal := fmt.Sprintf("%q", truncateText(safeDisplay, 140))
			if last == "registry" || last == "git" {
				pubSource = lockfile.SourceOriginLabel(displayVal)
				rawSource = displayVal
				detailVal = pubSource
			} else if last == "replace-with" && !st.isArray {
				// Attach Source/RawSource ONLY for a confirmed terminal registry/git URL so a
				// Cargo source alias or local directory named like an approved URL can never
				// bypass allow_registries policy filtering (keep the alias display-only in Detail).
				if destURL := resolveSameFileTerminalURL(st.strVal); destURL != "" {
					pubSource = lockfile.SourceOriginLabel(destURL)
					rawSource = destURL
				}
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config overrides [source.%s].%s crate source", sourceName, last),
				Detail:      fmt.Sprintf("[source.%s] %s = %s (line %d)", sourceName, last, detailVal, st.line),
				File:        relPath,
				Line:        st.line,
				Ecosystem:   string(lockfile.EcosystemCargo),
				Source:      pubSource,
				RawSource:   rawSource,
				Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
			})
		case p0 == "env" && (len(st.fullPath) == 2 || (len(st.fullPath) == 3 && last == "value")):
			envKey := st.fullPath[1]
			if sensitiveCargoEnvKeys[strings.ToUpper(envKey)] {
				envHookID := "env." + envKey
				out = append(out, finding.Finding{
					RuleID:      "VLT009",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Cargo config sets sensitive [env].%s variable", envKey),
					Detail:      fmt.Sprintf("[env] %s = %q (line %d; affects cargo builds and build scripts)", envKey, truncateText(safeDisplay, 120), st.line),
					File:        relPath,
					Line:        st.line,
					Hook:        envHookID,
					Command:     approvalVal,
					Fingerprint: "cargo:" + envHookID + "=" + sha256Hex(rawIdentity),
				})
			}
		case (p0 == "registry" && len(st.fullPath) == 2 && (last == "credential-provider" || last == "global-credential-providers")) ||
			(p0 == "registries" && len(st.fullPath) >= 3 && last == "credential-provider"):
			if isCargoCredentialProviderExec(st) {
				sectionLabel := "[" + strings.Join(st.fullPath[:len(st.fullPath)-1], ".") + "]"
				out = append(out, finding.Finding{
					RuleID:      "VLT009",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Cargo config %s.%s executes external credential provider", sectionLabel, last),
					Detail:      fmt.Sprintf("%s %s = %q (line %d; executes during cargo registry operations)", sectionLabel, last, truncateText(safeDisplay, 120), st.line),
					File:        relPath,
					Line:        st.line,
					Hook:        hookID,
					Command:     approvalVal,
					Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
				})
			}
		case p0 == "registries" && len(st.fullPath) >= 3 && last == "index":
			regName := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
			// Only suppress crates.io index URL for crates-io itself; switching a named
			// private registry to crates.io must still emit VLT004 so diffs catch redirects.
			if strings.EqualFold(regName, "crates-io") && !st.isArray && isDefaultCargoRegistryURL(st.strVal) {
				continue
			}
			pubSource := lockfile.SourceOriginLabel(displayVal)
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Cargo config sets [registries.%s].index registry URL", regName),
				Detail:      fmt.Sprintf("[registries.%s] index = %s (line %d)", regName, pubSource, st.line),
				File:        relPath,
				Line:        st.line,
				Ecosystem:   string(lockfile.EcosystemCargo),
				Source:      pubSource,
				RawSource:   displayVal,
				Fingerprint: "cargo:" + hookID + "=" + sha256Hex(rawIdentity),
			})
		}
	}
	return out
}

// CargoConfigSources captures parsed [source.*] and [registries.*] attributes from a
// single Cargo config file, with config-relative directory/local-registry paths resolved
// relative to the parent of the .cargo directory (matching Cargo's config-relative rules).
type CargoConfigSources struct {
	ReplaceWith map[string]finding.Finding   // sourceName -> VLT004 replace-with finding
	SourceAttrs map[string]map[string]string // sourceName -> attr -> resolved value
	Registries  map[string]string            // registryName -> [registries.<name>].index URL
}

func resolveCargoConfigRelativePath(cfgPath, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "/") || (len(s) >= 2 && s[1] == ':') || strings.HasPrefix(s, `\\`) {
		return s
	}
	norm := strings.ReplaceAll(s, `\`, "/")
	cfgNorm := strings.TrimPrefix(strings.ReplaceAll(cfgPath, `\`, "/"), "./")
	// Cargo resolves config-relative paths relative to the parent directory of `.cargo/`.
	cargoDir := path.Dir(cfgNorm)
	baseDir := path.Dir(cargoDir)
	if baseDir == "." || baseDir == "" {
		return path.Clean(norm)
	}
	return path.Clean(baseDir + "/" + norm)
}

// ExtractCargoConfigSources parses a Cargo config file and returns its effective
// [source.*] and [registries.*] definitions plus any VLT014 parse findings.
func ExtractCargoConfigSources(relPath string, data []byte) (CargoConfigSources, []finding.Finding) {
	settings, parseFindings := parseCargoConfigSettings(relPath, data)
	res := CargoConfigSources{
		ReplaceWith: map[string]finding.Finding{},
		SourceAttrs: map[string]map[string]string{},
		Registries:  map[string]string{},
	}
	if len(parseFindings) > 0 {
		return res, parseFindings
	}
	for _, st := range settings {
		if len(st.fullPath) < 3 {
			continue
		}
		p0 := st.fullPath[0]
		last := st.fullPath[len(st.fullPath)-1]
		val := strings.TrimSpace(st.strVal)
		if st.isArray || val == "" {
			continue
		}
		switch p0 {
		case "source":
			sourceName := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
			switch last {
			case "replace-with":
				hookID := strings.Join(st.fullPath, ".")
				safeDisplay := redactCommandSecrets(st.strVal)
				res.ReplaceWith[sourceName] = finding.Finding{
					RuleID:      "VLT004",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Cargo config overrides [source.%s].replace-with crate source", sourceName),
					Detail:      fmt.Sprintf("[source.%s] replace-with = %q (line %d)", sourceName, truncateText(safeDisplay, 140), st.line),
					File:        relPath,
					Line:        st.line,
					Ecosystem:   string(lockfile.EcosystemCargo),
					Source:      safeDisplay,
					RawSource:   st.strVal,
					Fingerprint: "cargo:" + hookID + "=" + sha256Hex("str:"+st.strVal),
				}
			case "registry", "directory", "local-registry", "git", "branch", "tag", "rev":
				if res.SourceAttrs[sourceName] == nil {
					res.SourceAttrs[sourceName] = map[string]string{}
				}
				resolved := val
				if last == "directory" || last == "local-registry" {
					resolved = resolveCargoConfigRelativePath(relPath, val)
				}
				res.SourceAttrs[sourceName][last] = resolved
			}
		case "registries":
			if last == "index" {
				regName := strings.Join(st.fullPath[1:len(st.fullPath)-1], ".")
				res.Registries[regName] = val
			}
		}
	}
	return res, nil
}

func parseCargoConfigSettings(relPath string, data []byte) ([]cargoSetting, []finding.Finding) {
	// Fail closed on bare CR line endings.
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, []finding.Finding{{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Cargo config uses unsupported bare-CR line endings (fail-closed)",
				Detail:   "inspect Cargo configuration manually",
				File:     relPath,
			}}
		}
	}

	trimmedText := strings.TrimPrefix(string(data), "\xEF\xBB\xBF")
	rawLines := strings.Split(strings.ReplaceAll(trimmedText, "\r\n", "\n"), "\n")
	var settings []cargoSetting
	var errFindings []finding.Finding
	var sectionParts []string

	// Multiline array accumulator
	inArray := false
	var arrPath []string
	arrStartLine := 0
	var arrBuf strings.Builder
	arrDepth := 0

	// Multiline triple-quoted string accumulator (permitted in non-security sections
	// such as [alias], fail-closed in build/target/source/registries/include).
	inTripleQuote := ""
	tripleStartLine := 0

	isSectionRelevant := func(parts []string) bool {
		return len(parts) > 0 && (parts[0] == "build" || parts[0] == "target" || parts[0] == "source" || parts[0] == "registries" || parts[0] == "registry" || parts[0] == "env" || parts[0] == "include")
	}

	failClosed := func(lineNum int, msg string) {
		errFindings = append(errFindings, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Cargo config uses unsupported TOML syntax (fail-closed)",
			Detail:   fmt.Sprintf("line %d: %s", lineNum, msg),
			File:     relPath,
			Line:     lineNum,
		})
	}

	for idx, rawLine := range rawLines {
		lineNum := idx + 1
		// Walk the line with TOML's own string rules (one model for comments, escapes and
		// multi-line strings), so vetlo and Cargo always agree on where a string ends.
		wasInML := inTripleQuote != ""
		sc := scanTOMLLine(rawLine, inTripleQuote)
		if sc.err != "" {
			failClosed(lineNum, sc.err)
			return settings, errFindings
		}
		inTripleQuote = sc.mlOpen
		if wasInML {
			if sc.closedML && sc.trailing {
				failClosed(lineNum, "unexpected trailing content after closing triple-quoted TOML string")
				return settings, errFindings
			}
			continue
		}
		line := strings.TrimSpace(sc.code)
		if sc.openedML {
			if isSectionRelevant(sectionParts) || inArray {
				failClosed(lineNum, "triple-quoted TOML strings are not supported in security-relevant sections")
				return settings, errFindings
			}
			pre := strings.TrimSpace(sc.beforeOpen)
			if !strings.HasSuffix(pre, "=") {
				failClosed(lineNum, "triple-quoted TOML string must appear directly as scalar value")
				return settings, errFindings
			}
			keyText := strings.TrimSpace(strings.TrimSuffix(pre, "="))
			if keyText == "" || indexOutsideTOMLQuotes(keyText, '=') >= 0 {
				failClosed(lineNum, "triple-quoted TOML string outside plain key assignment")
				return settings, errFindings
			}
			kp, err := splitTOMLKeyPath(keyText)
			if err != nil || isSectionRelevant(kp) {
				failClosed(lineNum, "triple-quoted TOML strings are not supported in security-relevant sections")
				return settings, errFindings
			}
			if sc.closedML && sc.trailing {
				failClosed(lineNum, "unexpected trailing content after single-line triple-quoted TOML string")
				return settings, errFindings
			}
			if !sc.closedML {
				tripleStartLine = lineNum
			}
			continue
		}
		if line == "" {
			continue
		}

		if inArray {
			arrBuf.WriteByte(' ')
			arrBuf.WriteString(line)
			arrDepth += countBracketDeltaOutsideTOMLQuotes(line)
			if arrDepth < 0 {
				failClosed(lineNum, "unbalanced array brackets")
				return settings, errFindings
			}
			if arrDepth == 0 {
				elems, err := parseTOMLStringArray(arrBuf.String())
				if err != nil {
					failClosed(arrStartLine, err.Error())
				} else {
					settings = append(settings, cargoSetting{
						fullPath: arrPath,
						line:     arrStartLine,
						isArray:  true,
						arrVal:   elems,
					})
				}
				inArray = false
				arrPath = nil
				arrBuf.Reset()
			}
			continue
		}

		if strings.HasPrefix(line, "[") {
			inner := ""
			if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
				inner = strings.TrimSpace(line[2 : len(line)-2])
			} else if strings.HasSuffix(line, "]") {
				inner = strings.TrimSpace(line[1 : len(line)-1])
			} else {
				failClosed(lineNum, "malformed TOML table header")
				return settings, errFindings
			}
			parts, err := splitTOMLKeyPath(inner)
			if err != nil {
				failClosed(lineNum, "unsupported TOML table header: "+err.Error())
				return settings, errFindings
			}
			sectionParts = parts
			if strings.HasPrefix(line, "[[") && len(parts) == 1 && parts[0] == "include" {
				settings = append(settings, cargoSetting{
					fullPath: []string{"include"},
					line:     lineNum,
				})
			}
			continue
		}

		eq := indexOutsideTOMLQuotes(line, '=')
		if eq <= 0 {
			continue
		}
		keyParts, err := splitTOMLKeyPath(strings.TrimSpace(line[:eq]))
		if err != nil {
			failClosed(lineNum, "unsupported TOML key: "+err.Error())
			continue
		}
		fullPath := make([]string, 0, len(sectionParts)+len(keyParts))
		fullPath = append(fullPath, sectionParts...)
		fullPath = append(fullPath, keyParts...)

		val := strings.TrimSpace(line[eq+1:])
		if val == "" {
			continue
		}

		isRelevantRoot := isSectionRelevant(fullPath)

		if strings.HasPrefix(val, "{") {
			if fullPath[0] == "env" && len(fullPath) == 2 {
				envVal, hasVal, rel, err := parseCargoEnvInlineTable(val)
				if err != nil {
					failClosed(lineNum, "unsupported [env] inline TOML table: "+err.Error())
				} else if hasVal {
					settings = append(settings, cargoSetting{
						fullPath:    fullPath,
						line:        lineNum,
						strVal:      envVal,
						envRelative: rel,
					})
				}
				continue
			}
			if isRelevantRoot {
				failClosed(lineNum, "inline TOML table in build/target/source/registries/registry/env section is not supported")
			}
			continue
		}
		if strings.HasPrefix(val, "[") {
			d := countBracketDeltaOutsideTOMLQuotes(val)
			if d < 0 {
				failClosed(lineNum, "unbalanced array brackets")
				return settings, errFindings
			}
			if d > 0 {
				inArray = true
				arrPath = fullPath
				arrStartLine = lineNum
				arrBuf.Reset()
				arrBuf.WriteString(val)
				arrDepth = d
				continue
			}
			if isRelevantRoot {
				elems, err := parseTOMLStringArray(val)
				if err != nil {
					failClosed(lineNum, err.Error())
				} else {
					settings = append(settings, cargoSetting{
						fullPath: fullPath,
						line:     lineNum,
						isArray:  true,
						arrVal:   elems,
					})
				}
			}
			continue
		}
		if isRelevantRoot {
			s, err := unquoteTOMLScalar(val)
			if err != nil {
				failClosed(lineNum, err.Error())
				continue
			}
			settings = append(settings, cargoSetting{
				fullPath: fullPath,
				line:     lineNum,
				strVal:   s,
			})
		}
	}

	if inTripleQuote != "" {
		failClosed(tripleStartLine, "unclosed triple-quoted TOML string")
	}
	if inArray {
		failClosed(arrStartLine, "unclosed TOML array")
	}
	return settings, errFindings
}

// parseCargoEnvInlineTable parses Cargo's documented [env] inline table form
// (`{ value = "...", relative = true, force = true }`) strictly, failing closed on
// nested structures, unknown keys, or invalid scalars.
func parseCargoEnvInlineTable(raw string) (string, bool, bool, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return "", false, false, fmt.Errorf("expected single-line inline TOML table")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return "", false, false, nil
	}
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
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
		if c == '{' || c == '}' || c == '[' || c == ']' {
			return "", false, false, fmt.Errorf("nested tables or arrays are not supported in [env] inline table")
		}
		if c == ',' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return "", false, false, fmt.Errorf("unclosed quote in [env] inline table")
	}
	if strings.TrimSpace(cur.String()) != "" {
		parts = append(parts, cur.String())
	}
	seen := map[string]bool{}
	var envVal string
	hasVal := false
	relative := false
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		eq := indexOutsideTOMLQuotes(p, '=')
		if eq <= 0 {
			return "", false, false, fmt.Errorf("invalid entry %q", p)
		}
		kParts, err := splitTOMLKeyPath(strings.TrimSpace(p[:eq]))
		if err != nil || len(kParts) != 1 {
			return "", false, false, fmt.Errorf("invalid key in [env] inline table")
		}
		k := kParts[0]
		if seen[k] {
			return "", false, false, fmt.Errorf("duplicate key %q in [env] inline table", k)
		}
		seen[k] = true
		vRaw := strings.TrimSpace(p[eq+1:])
		switch k {
		case "value":
			v, err := unquoteTOMLScalar(vRaw)
			if err != nil {
				return "", false, false, err
			}
			envVal = v
			hasVal = true
		case "relative":
			if vRaw != "true" && vRaw != "false" {
				return "", false, false, fmt.Errorf("invalid boolean for relative")
			}
			relative = vRaw == "true"
		case "force":
			if vRaw != "true" && vRaw != "false" {
				return "", false, false, fmt.Errorf("invalid boolean for force")
			}
		default:
			return "", false, false, fmt.Errorf("unexpected key %q in [env] inline table", k)
		}
	}
	return envVal, hasVal, relative, nil
}

// splitCargoFlagsString splits a Cargo string-valued rustflags/rustdocflags value on
// whitespace outside single/double quotes and strips quotes without eating Windows backslashes.
func splitCargoFlagsString(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

func stripFlagQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

// extractCargoRustflagsLinkers inspects Cargo rustflags/rustdocflags tokens and returns
// any linker executables or response files configured via `-C linker=...`, `-Clinker=...`,
// `--codegen linker=...`, `--codegen=linker=...`, `@file`, or linker args via `link-arg=`
// and `link-args=` (`-fuse-ld=<path>`, `--ld-path=...`, `-B<dir>`, `@file`).
func extractCargoRustflagsLinkers(st cargoSetting) []string {
	var toks []string
	if st.isArray {
		toks = st.arrVal
	} else {
		toks = splitCargoFlagsString(st.strVal)
	}
	var linkers []string
	var linkArgs []string
	for i := 0; i < len(toks); i++ {
		t := stripFlagQuotes(toks[i])
		if strings.HasPrefix(t, "@") && len(t) > 1 {
			if val := stripFlagQuotes(t[1:]); val != "" {
				linkers = append(linkers, val)
			}
			continue
		}
		var cgArg string
		switch {
		case (t == "-C" || t == "--codegen") && i+1 < len(toks):
			cgArg = stripFlagQuotes(toks[i+1])
			i++
		case strings.HasPrefix(t, "-C") && len(t) > 2:
			cgArg = stripFlagQuotes(strings.TrimPrefix(t[2:], "="))
		case strings.HasPrefix(t, "--codegen="):
			cgArg = stripFlagQuotes(t[len("--codegen="):])
		default:
			continue
		}
		if strings.HasPrefix(cgArg, "linker=") {
			if val := stripFlagQuotes(cgArg[len("linker="):]); val != "" {
				linkers = append(linkers, val)
			}
			continue
		}
		if strings.HasPrefix(cgArg, "link-arg=") {
			if val := stripFlagQuotes(cgArg[len("link-arg="):]); val != "" {
				linkArgs = append(linkArgs, val)
			}
			continue
		}
		if strings.HasPrefix(cgArg, "link-args=") {
			rawArgs := stripFlagQuotes(cgArg[len("link-args="):])
			linkArgs = append(linkArgs, splitCargoFlagsString(rawArgs)...)
		}
	}
	for i := 0; i < len(linkArgs); i++ {
		a := stripFlagQuotes(linkArgs[i])
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "@") && len(a) > 1 {
			if val := stripFlagQuotes(a[1:]); val != "" {
				linkers = append(linkers, val)
			}
			continue
		}
		if strings.HasPrefix(a, "-fuse-ld=") {
			val := stripFlagQuotes(a[len("-fuse-ld="):])
			if val != "" && strings.ContainsAny(val, `/\.`) {
				linkers = append(linkers, val)
			}
			continue
		}
		if strings.HasPrefix(a, "--ld-path=") {
			if val := stripFlagQuotes(a[len("--ld-path="):]); val != "" {
				linkers = append(linkers, val)
			}
			continue
		}
		if a == "--ld-path" && i+1 < len(linkArgs) {
			if val := stripFlagQuotes(linkArgs[i+1]); val != "" {
				linkers = append(linkers, val)
			}
			i++
			continue
		}
		if a == "-B" && i+1 < len(linkArgs) {
			if val := stripFlagQuotes(linkArgs[i+1]); val != "" {
				linkers = append(linkers, val)
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-B") && len(a) > 2 {
			if val := stripFlagQuotes(a[2:]); val != "" {
				linkers = append(linkers, val)
			}
			continue
		}
	}
	return linkers
}

func indexOutsideTOMLQuotes(s string, target byte) int {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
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
			continue
		}
		if c == target {
			return i
		}
	}
	return -1
}

func splitTOMLKeyPath(raw string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	var quote byte
	escaped := false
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
			seg, err := unquoteTOMLScalar(cur.String())
			if err != nil || seg == "" {
				return nil, fmt.Errorf("invalid key segment")
			}
			parts = append(parts, seg)
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed quote in key")
	}
	seg, err := unquoteTOMLScalar(cur.String())
	if err != nil || seg == "" {
		return nil, fmt.Errorf("invalid key segment")
	}
	parts = append(parts, seg)
	return parts, nil
}

func unquoteTOMLScalar(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", fmt.Errorf("unclosed literal TOML string")
		}
		return s[1 : len(s)-1], nil
	}
	if s[0] == '"' {
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", fmt.Errorf("unclosed basic TOML string")
		}
		inner := s[1 : len(s)-1]
		// Reject unicode/control escapes that can obfuscate keys or paths; allow plain paths and standard JSON string unescape.
		if strings.Contains(inner, `\u`) || strings.Contains(inner, `\U`) || strings.Contains(inner, `\x`) {
			return "", fmt.Errorf("escaped TOML string not supported")
		}
		var out string
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return "", fmt.Errorf("invalid TOML basic string")
		}
		return out, nil
	}
	return s, nil
}

func countBracketDeltaOutsideTOMLQuotes(s string) int {
	delta := 0
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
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
			continue
		}
		if c == '[' {
			delta++
		} else if c == ']' {
			delta--
		}
	}
	return delta
}

func parseTOMLStringArray(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected TOML array")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	var quote byte
	escaped := false
	flush := func() error {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		if tok == "" {
			return nil
		}
		v, err := unquoteTOMLScalar(tok)
		if err != nil {
			return err
		}
		out = append(out, v)
		return nil
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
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
		if c == ',' {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed quote in TOML array")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func isDefaultCargoRegistryURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, `\`) || strings.ContainsAny(s, "?#") {
		return false
	}
	for _, p := range []string{"sparse+", "registry+", "git+"} {
		if strings.HasPrefix(strings.ToLower(s), p) {
			s = s[len(p):]
			break
		}
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" || u.Host == "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	lowerEsc := strings.ToLower(u.EscapedPath())
	if strings.Contains(lowerEsc, "%2e") || strings.Contains(lowerEsc, "%2f") || strings.Contains(lowerEsc, "//") {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	host := strings.ToLower(u.Hostname())
	if host == "index.crates.io" || host == "crates.io" {
		return u.Path == "" || u.Path == "/"
	}
	if host == "github.com" {
		p := strings.TrimSuffix(strings.ToLower(strings.Trim(u.Path, "/")), ".git")
		return p == "rust-lang/crates.io-index"
	}
	return false
}

// tomlLineScan is the result of walking one physical line with TOML string rules.
type tomlLineScan struct {
	code       string // text outside comments (text before the opener when a multi-line string starts)
	beforeOpen string // text before a multi-line string opener found on this line
	openedML   bool   // a multi-line string started on this line
	closedML   bool   // a multi-line string (carried in or started here) closed on this line
	trailing   bool   // non-comment content follows that close
	mlOpen     string // delimiter of the multi-line string still open at end of line
	err        string
}

// scanTOMLLine tokenises one line the way a TOML parser does: a comment starts only outside
// strings, basic strings honour backslash escapes, and a multi-line string ends at the first
// unescaped run of three to five delimiter quotes. ml is the delimiter of a multi-line string
// that is already open when the line starts ("" if none).
func scanTOMLLine(line string, ml string) tomlLineScan {
	var r tomlLineScan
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
			n := 1
			for j+n < len(line) && line[j+n] == q {
				n++
			}
			if n < 3 {
				j += n - 1
				continue
			}
			if n > 5 {
				return -1, "ambiguous run of quotes in triple-quoted TOML string"
			}
			return j + n, ""
		}
		return -1, ""
	}
	checkTrailing := func(from int) {
		rest := strings.TrimSpace(line[from:])
		if rest != "" && rest[0] != '#' {
			r.trailing = true
		}
	}
	if ml != "" {
		end, e := closeML(ml, 0)
		if e != "" {
			r.err = e
			return r
		}
		if end < 0 {
			r.mlOpen = ml
			return r
		}
		r.closedML = true
		checkTrailing(end)
		return r
	}
	for i := 0; i < len(line); {
		c := line[i]
		if c == '#' {
			r.code = line[:i]
			return r
		}
		if c != '"' && c != '\'' {
			i++
			continue
		}
		delim := strings.Repeat(string(c), 3)
		if strings.HasPrefix(line[i:], delim) {
			r.openedML = true
			r.beforeOpen = line[:i]
			r.code = line[:i]
			end, e := closeML(delim, i+3)
			if e != "" {
				r.err = e
				return r
			}
			if end < 0 {
				r.mlOpen = delim
				return r
			}
			r.closedML = true
			checkTrailing(end)
			return r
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
	}
	r.code = line
	return r
}

func stripTOMLComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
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
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

// scanPNPMFile flags repo-committed .pnpmfile.cjs / pnpmfile.cjs, which pnpm executes
// automatically during dependency resolution and install.
func scanPNPMFile(relPath string, data []byte) []finding.Finding {
	sum := sha256.Sum256(data)
	return []finding.Finding{{
		RuleID:      "VLT008",
		Severity:    finding.SeverityHigh,
		Title:       fmt.Sprintf("%s executes automatically during pnpm install", filepath.Base(relPath)),
		Detail:      "pnpm loads and executes pnpmfile hooks while resolving packages; inspect before running pnpm install",
		File:        relPath,
		Fingerprint: "pnpmfile=" + hex.EncodeToString(sum[:]),
	}}
}

// scanPNPMWorkspace inspects pnpm-workspace.yaml / pnpm-workspace.yml (honored by pnpm
// 10, 11, and 12) for execution hooks (`pnpmfile`, `globalPnpmfile`, `scriptShell`,
// `nodeOptions`, `onloadScript`, `storeDir`, `virtualStoreDir`, `cacheDir`, `modulesDir`)
// and non-default registry redirections. Fails closed with HIGH VLT014 on non-canonical
// YAML forms (flow/JSON roots, indented roots, explicit `?` keys, YAML tags/anchors/aliases,
// escaped keys, or multiline security values) so ordinary YAML tricks cannot bypass auditing.
func scanPNPMWorkspace(relPath string, data []byte) []finding.Finding {
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return []finding.Finding{{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "pnpm-workspace.yaml uses unsupported bare-CR line endings (fail-closed)",
				Detail:   "inspect pnpm-workspace.yaml manually",
				File:     relPath,
			}}
		}
	}
	text := strings.TrimPrefix(string(data), "\xEF\xBB\xBF")
	if strings.Contains(text, "\xEF\xBB\xBF") {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "pnpm-workspace.yaml contains unexpected extra UTF-8 BOM (fail-closed)",
			Detail:   "inspect pnpm-workspace.yaml manually",
			File:     relPath,
		}}
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []finding.Finding
	seenTopKey := false
	inRegistries := false
	allowAlignedList := false

	failClosed := func(lineNum int, reason string) {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "pnpm-workspace.yaml uses unsupported YAML syntax (fail-closed)",
			Detail:   fmt.Sprintf("line %d: %s; inspect pnpm-workspace.yaml manually", lineNum, reason),
			File:     relPath,
			Line:     lineNum,
		})
	}

	for idx, rawLine := range lines {
		lineNum := idx + 1
		clean := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}
		if trimmed == "---" || trimmed == "..." {
			inRegistries = false
			seenTopKey = false
			allowAlignedList = false
			continue
		}
		if strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") {
			failClosed(lineNum, "inline document marker payload is not supported")
			return out
		}
		if strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "&") || strings.HasPrefix(trimmed, "*") {
			failClosed(lineNum, "YAML tags, anchors, and aliases are not supported")
			return out
		}

		isTopLevel := rawLine[0] != ' ' && rawLine[0] != '\t'
		// YAML permits list items at the same indentation as their mapping key.
		// Only consecutive scalar items can continue an empty list-valued key.
		if isTopLevel && allowAlignedList && yamlIndicator(trimmed, "-") && pnpmWorkspaceListScalar(strings.TrimSpace(trimmed[1:])) {
			continue
		}
		allowAlignedList = false
		if !isTopLevel && !seenTopKey {
			failClosed(lineNum, "indented root mapping is not supported")
			return out
		}
		if isTopLevel {
			inRegistries = false
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") ||
				strings.HasPrefix(trimmed, "?") || strings.HasPrefix(trimmed, ":") ||
				strings.HasPrefix(trimmed, "-") {
				failClosed(lineNum, "non-canonical top-level YAML syntax is not supported")
				return out
			}
			colon := findYAMLMappingColon(trimmed)
			if colon <= 0 {
				failClosed(lineNum, "unexpected or non-canonical top-level YAML mapping")
				return out
			}
			seenTopKey = true
			rawKey := strings.TrimSpace(trimmed[:colon])
			rawVal := strings.TrimSpace(trimmed[colon+1:])
			if strings.Contains(rawKey, `\`) || strings.HasPrefix(rawKey, "!") || strings.ContainsAny(rawKey, "&*") {
				failClosed(lineNum, "escaped, tagged, or anchored top-level key is not supported")
				return out
			}
			key := strings.Trim(rawKey, `"'`)
			if key == "" || key == "<<" || strings.ContainsAny(key, `'"`) {
				failClosed(lineNum, "unsupported top-level key syntax")
				return out
			}
			lowerKey := strings.ToLower(key)
			if rawVal == "" {
				switch key {
				case "packages", "onlyBuiltDependencies", "ignoredBuiltDependencies", "neverBuiltDependencies",
					"ignoredOptionalDependencies", "minimumReleaseAgeExclude", "trustPolicyExclude",
					"hoistPattern", "publicHoistPattern", "syncInjectedDepsAfterScripts",
					"gitShallowHosts", "changedFilesIgnorePattern":
					allowAlignedList = true
				}
			}

			if strings.HasPrefix(rawVal, "*") || strings.HasPrefix(rawVal, "&") || strings.HasPrefix(rawVal, "!") {
				failClosed(lineNum, "YAML alias, anchor, or tag value is not supported")
				return out
			}

			if isNPMRCExecKey(lowerKey) || isNPMRCDownloadOrNetworkKey(lowerKey) || lowerKey == "registry" || strings.HasSuffix(lowerKey, ":registry") {
				if rawVal == "" || strings.HasPrefix(rawVal, "|") || strings.HasPrefix(rawVal, ">") ||
					strings.HasPrefix(rawVal, "{") || strings.HasPrefix(rawVal, "[") || strings.Contains(rawVal, `\`) {
					failClosed(lineNum, fmt.Sprintf("multiline, flow, or escaped value for %s is not supported", key))
					continue
				}
			}
			if lowerKey == "registries" {
				if rawVal != "" && rawVal != "{}" && rawVal != "null" && rawVal != "~" {
					failClosed(lineNum, "inline/flow registries mapping is not supported")
					continue
				}
				if rawVal == "" {
					inRegistries = true
				}
				continue
			}

			// A quoted scalar is a string even when it spells false, null or ~, and a value made
			// only of quote characters is not empty: pnpm loads a file with that literal name.
			val, quoted, scalarOK := pnpmWorkspaceScalar(rawVal)
			if !scalarOK {
				if isNPMRCExecKey(lowerKey) || isNPMRCDownloadOrNetworkKey(lowerKey) || lowerKey == "registry" || strings.HasSuffix(lowerKey, ":registry") {
					failClosed(lineNum, fmt.Sprintf("multi-line or nested-quote value for %s is not supported", key))
				}
				continue
			}
			switch {
			case lowerKey == "pnpmfile" || lowerKey == "globalpnpmfile" || lowerKey == "global-pnpmfile":
				if val != "" && (quoted || (val != "false" && val != "null" && val != "~")) {
					safeDisplay := redactCommandSecrets(val)
					out = append(out, finding.Finding{
						RuleID:      "VLT008",
						Severity:    finding.SeverityHigh,
						Title:       fmt.Sprintf("pnpm-workspace.yaml configures %s hook", key),
						Detail:      fmt.Sprintf("%s: %q (line %d; executes during pnpm install even with --ignore-scripts)", key, truncateText(safeDisplay, 120), lineNum),
						File:        relPath,
						Line:        lineNum,
						Hook:        key,
						Command:     val,
						Fingerprint: "pnpm-workspace:" + key + "=" + sha256Hex(val),
					})
				}
			case isNPMRCExecKey(lowerKey):
				if val != "" && (quoted || (val != "null" && val != "~")) {
					safeDisplay := redactCommandSecrets(val)
					out = append(out, finding.Finding{
						RuleID:      "VLT008",
						Severity:    finding.SeverityHigh,
						Title:       fmt.Sprintf("pnpm-workspace.yaml overrides %s setting", key),
						Detail:      fmt.Sprintf("%s: %q (line %d; affects execution or package store during pnpm commands)", key, truncateText(safeDisplay, 120), lineNum),
						File:        relPath,
						Line:        lineNum,
						Hook:        key,
						Command:     val,
						Fingerprint: "pnpm-workspace:" + key + "=" + sha256Hex(val),
					})
				}
			case lowerKey == "registry" || strings.HasSuffix(lowerKey, ":registry"):
				if val != "" && !(lowerKey == "registry" && isDefaultNPMRegistryURL(val)) {
					origin := lockfile.SourceOriginLabel(val)
					out = append(out, finding.Finding{
						RuleID:      "VLT004",
						Severity:    finding.SeverityHigh,
						Title:       fmt.Sprintf("pnpm-workspace.yaml sets %s registry override", key),
						Detail:      fmt.Sprintf("%s -> %s (line %d)", key, origin, lineNum),
						File:        relPath,
						Line:        lineNum,
						Ecosystem:   string(lockfile.EcosystemNPM),
						Source:      origin,
						RawSource:   val,
						Fingerprint: "pnpm-workspace:" + key + "=" + sha256Hex(val),
					})
				}
			case isNPMRCDownloadOrNetworkKey(lowerKey):
				if val != "" && (quoted || (val != "null" && val != "~")) {
					if (lowerKey == "strict-ssl" || lowerKey == "strictssl") && strings.EqualFold(val, "true") {
						continue
					}
					origin := lockfile.SourceOriginLabel(val)
					detailVal := origin
					if origin == "(unparsed source)" {
						detailVal = fmt.Sprintf("%q", truncateText(redactCommandSecrets(val), 120))
					}
					out = append(out, finding.Finding{
						RuleID:          "VLT004",
						Severity:        finding.SeverityHigh,
						Title:           fmt.Sprintf("pnpm-workspace.yaml sets %s download/network override", key),
						Detail:          fmt.Sprintf("%s -> %s (line %d)", key, detailVal, lineNum),
						File:            relPath,
						Line:            lineNum,
						Ecosystem:       string(lockfile.EcosystemNPM),
						Source:          origin,
						RawSource:       val,
						NoRegistryAllow: isNPMRCNonRegistryNetworkKey(lowerKey),
						Fingerprint:     "pnpm-workspace:" + key + "=" + sha256Hex(val),
					})
				}
			}
			continue
		}
		if inRegistries {
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "?") || strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "&") {
				failClosed(lineNum, "non-canonical registries entry is not supported")
				continue
			}
			colon := findYAMLMappingColon(trimmed)
			if colon <= 0 {
				failClosed(lineNum, "unparseable registries entry")
				continue
			}
			rawScope := strings.TrimSpace(trimmed[:colon])
			rawVal := strings.TrimSpace(trimmed[colon+1:])
			if strings.Contains(rawScope, `\`) || strings.Contains(rawVal, `\`) {
				failClosed(lineNum, "escaped registries entry is not supported")
				continue
			}
			scopeKey := strings.Trim(rawScope, `"'`)
			if rawVal == "" || strings.HasPrefix(rawVal, "|") || strings.HasPrefix(rawVal, ">") || strings.HasPrefix(rawVal, "*") || strings.HasPrefix(rawVal, "!") {
				failClosed(lineNum, fmt.Sprintf("multiline or aliased registries.%s value is not supported", scopeKey))
				continue
			}
			val := strings.TrimSpace(strings.Trim(rawVal, `"'`))
			if val == "" || (scopeKey == "default" && isDefaultNPMRegistryURL(val)) {
				continue
			}
			origin := lockfile.SourceOriginLabel(val)
			out = append(out, finding.Finding{
				RuleID:      "VLT004",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("pnpm-workspace.yaml registries.%s sets registry override", scopeKey),
				Detail:      fmt.Sprintf("registries.%s -> %s (line %d)", scopeKey, origin, lineNum),
				File:        relPath,
				Line:        lineNum,
				Ecosystem:   string(lockfile.EcosystemNPM),
				Source:      origin,
				RawSource:   val,
				Fingerprint: "pnpm-workspace:registries." + scopeKey + "=" + sha256Hex(val),
			})
		}
	}
	return out
}

func pnpmWorkspaceListScalar(item string) bool {
	if strings.HasPrefix(item, "'") || strings.HasPrefix(item, `"`) {
		_, err := unquoteYAMLScalar(item)
		return err == nil
	}
	return yamlPlainStart(item) && findYAMLMappingColon(item) < 0
}

// pnpmWorkspaceScalar reads a single-line YAML scalar value. quoted reports that the scalar was
// written in quotes, so it is a string even when it spells false, null or ~. ok is false for a
// quoted scalar that does not close on the same line (a multi-line quoted scalar), has content
// after the closing quote, or holds another quote character or a backslash.
func pnpmWorkspaceScalar(rawVal string) (val string, quoted bool, ok bool) {
	v := strings.TrimSpace(rawVal)
	if v == "" {
		return "", false, true
	}
	if v[0] != '"' && v[0] != '\'' {
		return v, false, true
	}
	q := v[0]
	if len(v) < 2 || v[len(v)-1] != q {
		return "", true, false
	}
	inner := v[1 : len(v)-1]
	if strings.ContainsAny(inner, "\"'\\") {
		return "", true, false
	}
	return inner, true, true
}

// findYAMLMappingColon returns the index of the YAML key-value mapping colon (`:` followed
// by end-of-line, space, or tab) outside single/double quotes, or -1 if none exists.
func findYAMLMappingColon(s string) int {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inDouble {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return i
			}
		}
	}
	return -1
}

// scanGitmodules inspects .gitmodules for submodule URLs. The file is read with the same
// rules as git's own config reader (parseGitConfig), so header-line assignments
// (`[submodule "x"] url = ...`), inline quoting (`h"tt"p://`), backslash continuations and
// comments mean here what they mean to git. Risky protocols are HIGH, every URL carries a
// content-hash fingerprint so URL swaps surface in diffs, and a file git would reject is
// reported fail-closed.
func scanGitmodules(relPath string, data []byte) []finding.Finding {
	entries, errLine := parseGitConfig(string(data))
	var out []finding.Finding
	for _, e := range entries {
		if e.key != "url" {
			continue
		}
		rawURL := strings.TrimSpace(e.value)
		if rawURL == "" {
			continue
		}
		lowerURL := strings.ToLower(rawURL)
		sev := finding.SeverityMedium
		title := fmt.Sprintf("Git submodule %q points to external URL", e.section)
		if isRiskyGitmoduleURL(rawURL, lowerURL) {
			sev = finding.SeverityHigh
			title = fmt.Sprintf("Git submodule %q uses risky protocol/URL", e.section)
		}
		safeOrigin := lockfile.SourceOriginLabel(rawURL)
		if safeOrigin == "(unparsed source)" {
			safeOrigin = redactCommandSecrets(rawURL)
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT004",
			Severity:    sev,
			Title:       title,
			Detail:      fmt.Sprintf("submodule %q url -> %s (line %d)", e.section, truncateText(safeOrigin, 120), e.line),
			File:        relPath,
			Line:        e.line,
			Source:      safeOrigin,
			RawSource:   rawURL,
			Fingerprint: "gitmodules:" + e.section + "=" + sha256Hex(rawURL),
		})
	}
	if errLine > 0 {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Title:       "Unparseable .gitmodules (fail-closed)",
			Detail:      fmt.Sprintf("line %d is not valid git config syntax; inspect .gitmodules manually", errLine),
			File:        relPath,
			Line:        errLine,
			Fingerprint: "gitmodules-unparseable:" + sha256Hex(string(data)),
		})
	}
	return out
}

func isRiskyGitmoduleURL(rawURL, lowerURL string) bool {
	if hasGitRemoteHelperScheme(lowerURL) ||
		strings.HasPrefix(lowerURL, "file:") ||
		strings.HasPrefix(lowerURL, "http://") ||
		strings.HasPrefix(lowerURL, "git://") ||
		strings.HasPrefix(lowerURL, "-") {
		return true
	}
	if strings.HasPrefix(lowerURL, "ssh://") ||
		strings.HasPrefix(lowerURL, "git+ssh://") ||
		strings.HasPrefix(lowerURL, "ssh+git://") {
		u, err := url.Parse(rawURL)
		if err != nil || strings.HasPrefix(u.Hostname(), "-") {
			return true
		}
	}
	return false
}

func hasGitRemoteHelperScheme(s string) bool {
	idx := strings.Index(s, "::")
	if idx <= 0 {
		return false
	}
	if !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		return false
	}
	for i := 1; i < idx; i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

type gitConfigEntry struct {
	section string // subsection name when the header has one, else the section name
	key     string // lower-cased
	value   string
	line    int
}

// gitConfigReader hands out bytes the way git's get_next_char does: CRLF is one newline
// and the end of the file reads as a newline with eof set.
type gitConfigReader struct {
	s    string
	pos  int
	line int
	eof  bool
}

func (r *gitConfigReader) next() byte {
	if r.pos >= len(r.s) {
		r.eof = true
		return '\n'
	}
	c := r.s[r.pos]
	r.pos++
	if c == '\r' && r.pos < len(r.s) && r.s[r.pos] == '\n' {
		r.pos++
		c = '\n'
	}
	if c == '\n' {
		r.line++
	}
	return c
}

func isGitConfigSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isGitConfigKeyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
}

func gitConfigLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// parseGitConfig follows git's config.c (git_parse_source, get_base_var,
// get_extended_base_var, get_value, parse_value). It returns the keys git reads and, when
// git would stop with "bad config line", the line of that error (0 when the file is valid).
// Keys read before the error are still returned.
func parseGitConfig(text string) ([]gitConfigEntry, int) {
	r := &gitConfigReader{s: strings.TrimPrefix(text, "\xEF\xBB\xBF"), line: 1}
	var entries []gitConfigEntry
	section := "(root)"
	comment := false
	for {
		c := r.next()
		if c == '\n' {
			if r.eof {
				return entries, 0
			}
			comment = false
			continue
		}
		if comment || isGitConfigSpace(c) {
			continue
		}
		if c == '#' || c == ';' {
			comment = true
			continue
		}
		startLine := r.line
		if c == '[' {
			name, ok := r.sectionHeader()
			if !ok {
				return entries, startLine
			}
			section = name
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return entries, startLine
		}
		key := []byte{gitConfigLower(c)}
		for {
			c = r.next()
			if r.eof || !isGitConfigKeyChar(c) {
				break
			}
			key = append(key, gitConfigLower(c))
		}
		for c == ' ' || c == '\t' {
			c = r.next()
		}
		e := gitConfigEntry{section: section, key: string(key), line: startLine}
		if c != '\n' {
			if c != '=' {
				return entries, startLine
			}
			v, ok := r.value()
			if !ok {
				return entries, startLine
			}
			e.value = v
		}
		entries = append(entries, e)
	}
}

// sectionHeader reads the rest of `[section]` or `[section "subsection"]` after the `[`.
func (r *gitConfigReader) sectionHeader() (string, bool) {
	var base []byte
	for {
		c := r.next()
		if r.eof {
			return "", false
		}
		if c == ']' {
			return string(base), len(base) > 0
		}
		if isGitConfigSpace(c) {
			for {
				if c == '\n' {
					return "", false
				}
				c = r.next()
				if !isGitConfigSpace(c) {
					break
				}
			}
			if c != '"' {
				return "", false
			}
			var sub []byte
			for {
				c = r.next()
				if c == '\n' {
					return "", false
				}
				if c == '"' {
					break
				}
				if c == '\\' {
					c = r.next()
					if c == '\n' {
						return "", false
					}
				}
				sub = append(sub, c)
			}
			if r.next() != ']' {
				return "", false
			}
			return string(sub), true
		}
		if !isGitConfigKeyChar(c) && c != '.' {
			return "", false
		}
		base = append(base, gitConfigLower(c))
	}
}

// value reads a value up to the end of its last line: quotes toggle, `#` and `;` outside
// quotes start a comment that runs to the newline (a backslash inside it is plain text),
// and a backslash before a newline joins the next line.
func (r *gitConfigReader) value() (string, bool) {
	var b []byte
	quote := false
	comment := false
	trimLen := 0
	for {
		c := r.next()
		if c == '\n' {
			if quote {
				return "", false
			}
			if trimLen > 0 {
				b = b[:trimLen]
			}
			return string(b), true
		}
		if comment {
			continue
		}
		if isGitConfigSpace(c) && !quote {
			if trimLen == 0 {
				trimLen = len(b)
			}
			if len(b) > 0 {
				b = append(b, c)
			}
			continue
		}
		if !quote && (c == ';' || c == '#') {
			comment = true
			continue
		}
		trimLen = 0
		if c == '\\' {
			c = r.next()
			switch c {
			case '\n':
				continue
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'n':
				c = '\n'
			case '\\', '"':
			default:
				return "", false
			}
			b = append(b, c)
			continue
		}
		if c == '"' {
			quote = !quote
			continue
		}
		b = append(b, c)
	}
}
