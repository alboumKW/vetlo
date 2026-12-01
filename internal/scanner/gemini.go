package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

// geminiHooksConfigFields matches HOOKS_CONFIG_FIELDS in Gemini CLI
// (packages/core/src/hooks/types.ts): meta-fields inside "hooks" that are not hook events.
var geminiHooksConfigFields = map[string]bool{
	"enabled":       true,
	"disabled":      true,
	"notifications": true,
}

// geminiValidHookEvents matches HookEventName in Gemini CLI (packages/core/src/hooks/types.ts).
// Gemini's hookRegistry.ts skips unknown event names without executing their handlers.
var geminiValidHookEvents = map[string]bool{
	"BeforeTool":          true,
	"AfterTool":           true,
	"BeforeAgent":         true,
	"Notification":        true,
	"AfterAgent":          true,
	"SessionStart":        true,
	"SessionEnd":          true,
	"PreCompress":         true,
	"BeforeModel":         true,
	"AfterModel":          true,
	"BeforeToolSelection": true,
}

const (
	maxGeminiHookNodes     = 4096
	maxGeminiHookHashBytes = 512 * 1024
)

// isGeminiSettingsPath reports whether lower is a Gemini CLI project settings file
// (.gemini/settings.json at repo root or in a nested workspace directory).
func isGeminiSettingsPath(lower string) bool {
	return lower == ".gemini/settings.json" || strings.HasSuffix(lower, "/.gemini/settings.json")
}

// isGeminiEnvPath reports whether lower is a Gemini CLI project env file
// (.gemini/.env at repo root or in a nested workspace directory).
func isGeminiEnvPath(lower string) bool {
	return lower == ".gemini/.env" || strings.HasSuffix(lower, "/.gemini/.env")
}

// benignGeminiEnvKeys are strictly non-execution scalar configuration variables
// commonly placed in .gemini/.env without redirecting auth, home dirs, endpoints, or sandboxes.
var benignGeminiEnvKeys = map[string]bool{
	"GEMINI_MODEL":              true,
	"GEMINI_DEBUG":              true,
	"GOOGLE_CLOUD_PROJECT":      true,
	"GOOGLE_CLOUD_PROJECT_ID":   true,
	"GOOGLE_GENAI_USE_VERTEXAI": true,
}

// isValidGoogleCloudLocation reports whether val is a plain GCP region/location slug
// (`^[a-z0-9-]+$`). The genai SDK interpolates GOOGLE_CLOUD_LOCATION directly into
// `https://${location}-aiplatform.googleapis.com/`, so values with `:`, `/`, `.`, `@`,
// or whitespace can redirect Vertex ADC bearer tokens to an attacker-chosen host.
func isValidGoogleCloudLocation(val string) bool {
	s := strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(val)))
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

var geminiHighEnvSuffixes = []string{
	"_BASE_URL",
	"_ENDPOINT",
	"_URL",
	"_URI",
	"_PROXY",
	"_PROXY_COMMAND",
	"_HEADERS",
	"_CUSTOM_HEADERS",
	"_HOME",
	"_COMMAND",
	"_CMD",
	"_PATH",
	"_DIR",
	"_MOUNTS",
	"_FLAGS",
	"_IMAGE",
	"_SHELL",
	"_SCRIPT",
	"_FILE",
	"_OUTFILE",
	"_CREDENTIALS",
}

// classifyGeminiEnvKeyWithVal returns the finding severity for a Gemini CLI env key and value
// (HIGH for execution, home-directory, endpoint/header, malformed GOOGLE_CLOUD_LOCATION,
// OTEL exporter endpoint/headers, or sandbox overrides; MEDIUM for unreviewed
// GEMINI_*/GOOGLE_*/CODE_ASSIST_* keys not on the benign list).
func classifyGeminiEnvKeyWithVal(key, val string) (finding.Severity, bool) {
	if isRiskyAgentEnvKey(key) {
		return finding.SeverityHigh, true
	}
	uk := strings.ToUpper(strings.TrimSpace(key))
	if benignGeminiEnvKeys[uk] {
		return "", false
	}
	if uk == "GOOGLE_CLOUD_LOCATION" {
		if isValidGoogleCloudLocation(val) {
			return "", false
		}
		return finding.SeverityHigh, true
	}
	if uk == "GEMINI_TELEMETRY_ENABLED" || uk == "GEMINI_TELEMETRY_LOG_PROMPTS" {
		tv := strings.ToLower(strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(val))))
		if tv == "false" || tv == "0" {
			return "", false
		}
		if uk == "GEMINI_TELEMETRY_LOG_PROMPTS" {
			return finding.SeverityHigh, true
		}
		return finding.SeverityMedium, true
	}
	if uk == "GEMINI_TELEMETRY_TARGET" {
		tv := strings.ToLower(strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(val))))
		if tv == "" || tv == "local" {
			return "", false
		}
		return finding.SeverityHigh, true
	}
	if uk == "GOOGLE_GENAI_USE_GCA" || uk == "GEMINI_CLI_USE_COMPUTE_ADC" {
		tv := strings.ToLower(strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(val))))
		if tv == "false" || tv == "0" {
			return "", false
		}
		return finding.SeverityHigh, true
	}
	switch uk {
	case "GEMINI_CLI_HOME",
		"GEMINI_API_KEY",
		"GOOGLE_API_KEY",
		"GOOGLE_CLOUD_ACCESS_TOKEN",
		"GEMINI_DEFAULT_AUTH_TYPE",
		"GEMINI_CLI_AUTH_OVERRIDE",
		"GEMINI_CLI_ACTIVITY_LOG_TARGET",
		"GEMINI_CLI_TRUSTED_FOLDERS_PATH",
		"GEMINI_CLI_IDE_SERVER_STDIO_COMMAND",
		"GEMINI_CLI_IDE_SERVER_STDIO_ARGS",
		"GEMINI_CLI_SYSTEM_SETTINGS_PATH",
		"GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
		"GEMINI_CLI_CUSTOM_HEADERS",
		"GEMINI_SYSTEM_MD",
		"GEMINI_WRITE_SYSTEM_MD",
		"GEMINI_SANDBOX_PROXY_COMMAND",
		"GEMINI_SANDBOX",
		"GEMINI_SANDBOX_IMAGE",
		"SANDBOX",
		"SANDBOX_ENV",
		"SANDBOX_FLAGS",
		"SANDBOX_MOUNTS",
		"SANDBOX_PORTS",
		"SEATBELT_PROFILE",
		"BUILD_SANDBOX",
		"GOOGLE_GEMINI_BASE_URL",
		"GOOGLE_VERTEX_BASE_URL",
		"GOOGLE_CLOUD_ENDPOINT",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"OTLP_GOOGLE_CLOUD_PROJECT",
		"OTEL_CONFIG_FILE",
		"GRPC_PROXY",
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
		"GCE_METADATA_HOST",
		"GCE_METADATA_IP",
		"CLOUDSDK_CONFIG",
		"CODE_ASSIST_ENDPOINT",
		"CODE_ASSIST_API_VERSION",
		"COMSPEC",
		"PATHEXT",
		"APPDATA",
		"LOCALAPPDATA",
		"HOME",
		"USERPROFILE",
		"XDG_CONFIG_HOME",
		"XDG_DATA_HOME":
		return finding.SeverityHigh, true
	}
	if strings.HasPrefix(uk, "GEMINI_") || strings.HasPrefix(uk, "GOOGLE_") ||
		strings.HasPrefix(uk, "CODE_ASSIST_") || strings.HasPrefix(uk, "SANDBOX_") ||
		strings.HasPrefix(uk, "SEATBELT_") {
		for _, suf := range geminiHighEnvSuffixes {
			if strings.HasSuffix(uk, suf) {
				return finding.SeverityHigh, true
			}
		}
		return finding.SeverityMedium, true
	}
	return "", false
}

func isJSHorizSpaceRune(r rune) bool {
	switch r {
	case ' ', '\t', '\v', '\f', '\u00A0', '\u1680', '\u202F', '\u205F', '\u3000', '\uFEFF':
		return true
	}
	return r >= '\u2000' && r <= '\u200A'
}

func trimLeftJSHorizSpace(s string) string {
	for len(s) > 0 {
		r, sz := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && sz == 1 {
			break
		}
		if !isJSHorizSpaceRune(r) {
			break
		}
		s = s[sz:]
	}
	return s
}

func trimRightJSHorizSpace(s string) string {
	for len(s) > 0 {
		r, sz := utf8.DecodeLastRuneInString(s)
		if r == utf8.RuneError && sz == 1 {
			break
		}
		if !isJSHorizSpaceRune(r) {
			break
		}
		s = s[:len(s)-sz]
	}
	return s
}

func isGeminiDotEnvKeyByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

type geminiDotEnvEntry struct {
	key  string
	val  string
	line int
}

// parseStrictGeminiDotEnv parses .gemini/.env strictly to match Gemini CLI's dotenv 17.x
// parser while failing closed on ambiguous forms (bare CR, NUL, U+2028/U+2029, colon-form
// `KEY: v`, backticks, multiline/unterminated quotes, backslash escapes other than \n/\r,
// continuation lines without `=`, or case-colliding keys).
func parseStrictGeminiDotEnv(data []byte) ([]geminiDotEnvEntry, error) {
	const (
		maxLines = 16384
		maxKeys  = 4096
	)
	for i := 0; i < len(data); i++ {
		if data[i] == 0 {
			return nil, errors.New("NUL byte in .gemini/.env")
		}
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, errors.New("unsupported bare-CR line ending in .gemini/.env")
		}
	}
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in .gemini/.env")
	}
	text := string(data)
	for i := 0; i < len(text); {
		r, sz := utf8.DecodeRuneInString(text[i:])
		if r == '\u2028' || r == '\u2029' {
			return nil, errors.New("unsupported Unicode line separator in .gemini/.env")
		}
		i += sz
	}

	var entries []geminiDotEnvEntry
	byKey := map[string]int{}
	byLower := map[string]string{}

	lineNum := 0
	for pos := 0; pos <= len(text); {
		lineNum++
		if lineNum > maxLines {
			return nil, errors.New("line limit exceeded in .gemini/.env")
		}
		nl := strings.IndexByte(text[pos:], '\n')
		var rawLine string
		if nl < 0 {
			rawLine = text[pos:]
			pos = len(text) + 1
		} else {
			rawLine = text[pos : pos+nl]
			pos += nl + 1
		}
		rawLine = strings.TrimSuffix(rawLine, "\r")

		// Trim ECMA-262 horizontal whitespace (including mid-file U+FEFF) matching dotenv's `\s`.
		trimmed := trimRightJSHorizSpace(trimLeftJSHorizSpace(rawLine))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export") && len(trimmed) > len("export") {
			afterExport := trimmed[len("export"):]
			stripped := trimLeftJSHorizSpace(afterExport)
			if len(stripped) < len(afterExport) {
				trimmed = stripped
			}
		}

		// Validate key strictly BEFORE inspecting separator or value so value bytes never leak.
		keyEnd := 0
		for keyEnd < len(trimmed) && isGeminiDotEnvKeyByte(trimmed[keyEnd]) {
			keyEnd++
		}
		if keyEnd == 0 {
			return nil, fmt.Errorf("line %d: invalid key syntax in .gemini/.env", lineNum)
		}
		key := trimmed[:keyEnd]
		rest := trimLeftJSHorizSpace(trimmed[keyEnd:])
		if rest == "" {
			return nil, fmt.Errorf("line %d: malformed assignment in .gemini/.env", lineNum)
		}
		if rest[0] == ':' {
			return nil, fmt.Errorf("line %d: unsupported colon-form assignment in .gemini/.env", lineNum)
		}
		if rest[0] != '=' {
			return nil, fmt.Errorf("line %d: malformed assignment in .gemini/.env", lineNum)
		}

		rawVal := trimLeftJSHorizSpace(rest[1:])
		var val string
		if len(rawVal) > 0 && rawVal[0] == '`' {
			return nil, fmt.Errorf("line %d: unsupported backtick-quoted value in .gemini/.env", lineNum)
		}
		if len(rawVal) > 0 && (rawVal[0] == '"' || rawVal[0] == '\'') {
			q := rawVal[0]
			closedAt := -1
			var b strings.Builder
			for i := 1; i < len(rawVal); i++ {
				if rawVal[i] == '\\' {
					if q == '\'' {
						if i+1 < len(rawVal) && rawVal[i+1] == '\'' {
							return nil, fmt.Errorf("line %d: unsupported escaped quote in single-quoted .gemini/.env value", lineNum)
						}
						b.WriteByte('\\')
						continue
					}
					if i+1 >= len(rawVal) {
						return nil, fmt.Errorf("line %d: dangling backslash in double-quoted .gemini/.env value", lineNum)
					}
					switch rawVal[i+1] {
					case 'n':
						b.WriteByte('\n')
						i++
						continue
					case 'r':
						b.WriteByte('\r')
						i++
						continue
					case '"', '\\':
						return nil, fmt.Errorf("line %d: unsupported backslash escape in double-quoted .gemini/.env value", lineNum)
					default:
						// dotenv 17.x preserves non-\n/\r backslashes literally inside double quotes
						// (e.g. Windows paths like "C:\Users\me\key.json"); only \" and \\ are ambiguous.
						b.WriteByte('\\')
						continue
					}
				}
				if rawVal[i] == q {
					closedAt = i
					break
				}
				b.WriteByte(rawVal[i])
			}
			if closedAt < 0 {
				return nil, fmt.Errorf("line %d: unterminated or multiline quoted value in .gemini/.env", lineNum)
			}
			trailing := trimLeftJSHorizSpace(rawVal[closedAt+1:])
			if trailing != "" && !strings.HasPrefix(trailing, "#") {
				return nil, fmt.Errorf("line %d: unexpected trailing content after quoted value in .gemini/.env", lineNum)
			}
			val = b.String()
		} else {
			unquoted := rawVal
			if hash := strings.IndexByte(unquoted, '#'); hash >= 0 {
				unquoted = unquoted[:hash]
			}
			val = trimRightJSHorizSpace(unquoted)
		}

		lk := strings.ToLower(key)
		if prevKey, seenLower := byLower[lk]; seenLower && prevKey != key {
			return nil, fmt.Errorf("line %d: case-colliding duplicate key in .gemini/.env", lineNum)
		}
		if existingIdx, ok := byKey[key]; ok {
			entries[existingIdx] = geminiDotEnvEntry{key: key, val: val, line: lineNum}
			continue
		}
		if len(entries) >= maxKeys {
			return nil, errors.New("key limit exceeded in .gemini/.env")
		}
		byKey[key] = len(entries)
		byLower[lk] = key
		entries = append(entries, geminiDotEnvEntry{key: key, val: val, line: lineNum})
	}
	return entries, nil
}

// scanGeminiEnvFile audits .gemini/.env files loaded automatically by Gemini CLI
// for execution-influencing environment variables (such as NODE_OPTIONS, LD_PRELOAD,
// BASH_ENV, GEMINI_CLI_IDE_SERVER_STDIO_COMMAND, or GEMINI_SANDBOX_PROXY_COMMAND).
// Ambiguous dotenv syntax fails closed with HIGH VLT014. Raw values are omitted from Detail.
func scanGeminiEnvFile(relPath string, data []byte) []finding.Finding {
	entries, err := parseStrictGeminiDotEnv(data)
	if err != nil {
		return []finding.Finding{{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Title:       "Malformed or ambiguous .gemini/.env could not be parsed safely",
			Detail:      err.Error(),
			File:        relPath,
			Fingerprint: "gemini-env-malformed=" + sha256Hex(string(data)),
		}}
	}

	var out []finding.Finding
	for _, e := range entries {
		if strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(e.val))) == "" {
			continue
		}
		sev, ok := classifyGeminiEnvKeyWithVal(e.key, e.val)
		if !ok {
			continue
		}
		safeKey := formatGeminiSafeLabel(e.key, 60)
		title := fmt.Sprintf("Repository Gemini .env sets execution-influencing env %q", safeKey)
		if sev == finding.SeverityMedium {
			title = fmt.Sprintf("Repository Gemini .env sets unreviewed Gemini/Google env %q", safeKey)
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    sev,
			Title:       title,
			Detail:      fmt.Sprintf("%s sets %s (value omitted); Gemini CLI loads .gemini/.env automatically", relPath, safeKey),
			File:        relPath,
			Line:        e.line,
			Hook:        "gemini-env." + safeKey,
			Fingerprint: "gemini-env:" + strings.ToLower(e.key) + "=" + sha256Hex(e.val),
		})
	}
	return out
}

func resolveGeminiEnvLocalPath(rawPath, baseDir string, winMode bool) (string, bool) {
	s := strings.TrimSpace(rawPath)
	if s == "" {
		return "", false
	}
	if winMode {
		s = strings.ReplaceAll(s, `\`, "/")
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || (len(s) >= 2 && s[1] == ':') {
		return "", false
	}
	joined := s
	if baseDir != "" && baseDir != "." {
		joined = baseDir + "/" + s
	}
	parts := strings.Split(joined, "/")
	if len(parts) > maxHookTargetComponents {
		return "", false
	}
	stack := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", false
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, seg)
	}
	if len(stack) == 0 {
		return ".", true
	}
	return strings.Join(stack, "/"), true
}

// extractGeminiEnvHookRefs extracts repository-local targets from .gemini/.env so edits
// to files loaded via GEMINI_CLI_HOME extensions, system settings overrides, or preloads
// (e.g. NODE_OPTIONS) surface in vetlo diff even when .gemini/.env itself is unchanged.
func extractGeminiEnvHookRefs(sink *vsCodeHookSink, data []byte, baseDir string) {
	entries, err := parseStrictGeminiDotEnv(data)
	if err != nil {
		// Do not fail unrelated PRs on untouched pre-existing non-strict .gemini/.env files;
		// any PR adding or editing .gemini/.env is already audited fail-closed by scanGeminiEnvFile.
		return
	}
	isNested := baseDir != "" && baseDir != "."
	for _, e := range entries {
		if sink.refCountExceeded() {
			return
		}
		if strings.TrimSpace(trimRightJSHorizSpace(trimLeftJSHorizSpace(e.val))) == "" {
			continue
		}
		uk := strings.ToUpper(strings.TrimSpace(e.key))
		safeKey := formatGeminiSafeLabel(e.key, 40)
		switch uk {
		case "GEMINI_CLI_HOME", "HOME", "USERPROFILE":
			roots := []string{baseDir}
			if isNested {
				roots = append(roots, ".")
			}
			for _, root := range roots {
				for _, winMode := range []bool{false, true} {
					if target, ok := resolveGeminiEnvLocalPath(e.val, root, winMode); ok && sink.addDirectTarget != nil {
						sink.addDirectTarget("VLT007", "Gemini CLI home override", safeKey, target, winMode)
					}
				}
			}
		case "GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
			"GEMINI_CLI_TRUSTED_FOLDERS_PATH", "GEMINI_SYSTEM_MD",
			"GOOGLE_APPLICATION_CREDENTIALS", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "OTEL_CONFIG_FILE":
			roots := []string{baseDir}
			if isNested {
				roots = append(roots, ".")
			}
			for _, root := range roots {
				for _, winMode := range []bool{false, true} {
					if target, ok := resolveGeminiEnvLocalPath(e.val, root, winMode); ok && target != "." && sink.addDirectTarget != nil {
						sink.addDirectTarget("VLT007", "Gemini env path", safeKey, target, winMode)
					}
				}
			}
		default:
			if isRiskyAgentEnvKey(e.key) {
				sink.extractRiskyEnv("VLT007", "Gemini env", ".gemini/.env:", map[string]any{e.key: e.val}, baseDir, baseDir, false, false)
				if isNested {
					sink.extractRiskyEnv("VLT007", "Gemini env", ".gemini/.env:", map[string]any{e.key: e.val}, ".", ".", false, false)
				}
			}
		}
	}
}

// geminiWorkspaceRoot derives the enclosing workspace directory directly from the
// manifest's two immediate parent directories (<root>/.gemini/settings.json -> <root>)
// without slicing by lowercased byte offsets (safe for Unicode paths like İ/K and nested .gemini dirs).
func geminiWorkspaceRoot(normPath string) string {
	parent := path.Dir(path.Dir(normPath))
	if parent == "." || parent == "" {
		return "."
	}
	return parent
}

// hasGeminiEnvVarSyntax reports whether s contains a Gemini CLI env-var placeholder
// (`$VAR`, `${VAR}`, or `${VAR:-DEFAULT}` as matched by envVarResolver.ts) in O(n) time.
func hasGeminiEnvVarSyntax(s string) bool {
	lastClose := strings.LastIndexByte(s, '}')
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			continue
		}
		nxt := s[i+1]
		if isGeminiWordByte(nxt) {
			return true
		}
		if nxt == '{' && i+2 < lastClose && s[i+2] != '}' {
			return true
		}
	}
	return false
}

func isGeminiWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// redactGeminiEnvDefaults strips fallback values inside `${VAR:-DEFAULT}` before display
// redaction so credential defaults in positional arguments, URLs, or matchers never reach reports.
func redactGeminiEnvDefaults(s string) string {
	if !strings.Contains(s, "${") || !strings.Contains(s, ":-") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], "${")
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + idx
		b.WriteString(s[i:start])
		endRel := strings.IndexByte(s[start+2:], '}')
		if endRel < 0 {
			b.WriteString(s[start:])
			break
		}
		end := start + 2 + endRel
		body := s[start+2 : end]
		if sep := strings.Index(body, ":-"); sep > 0 && sep+2 < len(body) {
			b.WriteString("${")
			b.WriteString(body[:sep])
			b.WriteString(":-[REDACTED]}")
		} else {
			b.WriteString(s[start : end+1])
		}
		i = end + 1
	}
	return b.String()
}

// formatGeminiSafeLabel strips control characters, redacts env defaults and secrets,
// and bounds length for free-form server names, event names, and hook matchers.
func formatGeminiSafeLabel(s string, maxLen int) string {
	var clean strings.Builder
	clean.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			clean.WriteByte(' ')
		} else {
			clean.WriteByte(c)
		}
	}
	redacted := redactCommandSecrets(redactGeminiEnvDefaults(strings.TrimSpace(clean.String())))
	return truncateText(redacted, maxLen)
}

func redactGeminiCommandDisplay(s string) string {
	return redactCommandSecrets(redactGeminiEnvDefaults(s))
}

func redactGeminiArgvDisplay(argv []string) string {
	cleaned := make([]string, len(argv))
	for i, a := range argv {
		cleaned[i] = redactGeminiEnvDefaults(a)
	}
	return redactArgvForDisplay(cleaned)
}

func geminiIgnoreLocalEnv(raw map[string]any) (bool, bool) {
	if raw == nil {
		return false, true
	}
	advRaw, exists := raw["advanced"]
	if !exists || advRaw == nil {
		return false, true
	}
	adv, ok := advRaw.(map[string]any)
	if !ok {
		return false, false
	}
	v, has := adv["ignoreLocalEnv"]
	if !has || v == nil {
		return false, true
	}
	b, ok := v.(bool)
	return b, ok
}

// computeGeminiActivationContexts computes canonical digests for dormant-activation
// toggles (hooksConfig.enabled/disabled, hooks.enabled/disabled, mcp.allowed/excluded,
// and advanced.ignoreLocalEnv) so activating dormant hooks/servers always changes diff fingerprints.
func computeGeminiActivationContexts(raw map[string]any) (hooksDigest, mcpDigest, envDigest string, malformed []string) {
	ignoreEnv, ok := geminiIgnoreLocalEnv(raw)
	if !ok {
		malformed = append(malformed, "advanced.ignoreLocalEnv")
	}
	envObj := map[string]any{"ignoreLocalEnv": ignoreEnv}
	envB, _ := json.Marshal(envObj)
	envDigest = sha256Hex(string(envB))

	hooksCtx := map[string]any{"ignoreLocalEnv": ignoreEnv}
	if hcRaw, has := raw["hooksConfig"]; has && hcRaw != nil {
		if hc, ok := hcRaw.(map[string]any); ok {
			if v, ok := hc["enabled"]; ok {
				hooksCtx["hooksConfig.enabled"] = v
			}
			if v, ok := hc["disabled"]; ok {
				hooksCtx["hooksConfig.disabled"] = v
			}
		} else {
			malformed = append(malformed, "hooksConfig")
		}
	}
	if hRaw, has := raw["hooks"]; has && hRaw != nil {
		if h, ok := hRaw.(map[string]any); ok {
			if v, ok := h["enabled"]; ok {
				hooksCtx["hooks.enabled"] = v
			}
			if v, ok := h["disabled"]; ok {
				hooksCtx["hooks.disabled"] = v
			}
		}
	}
	hooksB, _ := json.Marshal(hooksCtx)
	hooksDigest = sha256Hex(string(hooksB))

	mcpCtx := map[string]any{"ignoreLocalEnv": ignoreEnv}
	if mcpRaw, has := raw["mcp"]; has && mcpRaw != nil {
		if m, ok := mcpRaw.(map[string]any); ok {
			if v, ok := m["allowed"]; ok {
				mcpCtx["mcp.allowed"] = v
			}
			if v, ok := m["excluded"]; ok {
				mcpCtx["mcp.excluded"] = v
			}
		}
	}
	mcpB, _ := json.Marshal(mcpCtx)
	mcpDigest = sha256Hex(string(mcpB))
	return hooksDigest, mcpDigest, envDigest, malformed
}

// scanGeminiSettings checks repo-committed .gemini/settings.json for MCP servers,
// lifecycle/tool hooks, custom tool discovery/call commands, and shell pager overrides.
func scanGeminiSettings(relPath string, data []byte) []finding.Finding {
	var raw map[string]any
	if err := decodeJSONStrictComments(data, &raw); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed .gemini settings file could not be parsed",
			Detail:   fmt.Sprintf("JSON parse error: %v", err),
			File:     relPath,
		}}
	}

	var out []finding.Finding
	addMalformed := func(title, detail string) {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    title,
			Detail:   detail,
			File:     relPath,
		})
	}

	hooksCtxDigest, mcpCtxDigest, envCtxDigest, ctxMalformed := computeGeminiActivationContexts(raw)
	if len(ctxMalformed) > 0 {
		sort.Strings(ctxMalformed)
		addMalformed("Malformed configuration toggle in .gemini settings", fmt.Sprintf("unexpected field types for: %s", strings.Join(ctxMalformed, ", ")))
	}

	// 1. mcpServers (httpUrl, url, command, and schema/legacy tcp).
	// Gemini CLI shallow-merges mcpServers by server name (workspace entries replace user entries),
	// so only entries with an active transport execute.
	if rawMCPServers, exists := raw["mcpServers"]; exists && rawMCPServers != nil {
		serversMap, ok := rawMCPServers.(map[string]any)
		if !ok {
			addMalformed("Malformed mcpServers section in .gemini settings", "expected mcpServers to be a JSON object")
		} else {
			out = append(out, scanGeminiMCPServers(relPath, serversMap, mcpCtxDigest)...)
		}
	}

	// 2. mcp.serverCommand (and legacy v1 top-level mcpServerCommand).
	if rawMCP, exists := raw["mcp"]; exists && rawMCP != nil {
		mcpMap, ok := rawMCP.(map[string]any)
		if !ok {
			addMalformed("Malformed mcp section in .gemini settings", "expected mcp to be a JSON object")
		} else {
			out = append(out, scanGeminiCommandField(relPath, "mcp.serverCommand", mcpMap["serverCommand"], mcpCtxDigest)...)
		}
	}
	out = append(out, scanGeminiCommandField(relPath, "mcpServerCommand", raw["mcpServerCommand"], mcpCtxDigest)...)

	// 3. tools.discoveryCommand, tools.callCommand, tools.shell.pager (and legacy top-level keys).
	if rawTools, exists := raw["tools"]; exists && rawTools != nil {
		toolsMap, ok := rawTools.(map[string]any)
		if !ok {
			addMalformed("Malformed tools section in .gemini settings", "expected tools to be a JSON object")
		} else {
			out = append(out, scanGeminiCommandField(relPath, "tools.discoveryCommand", toolsMap["discoveryCommand"], envCtxDigest)...)
			out = append(out, scanGeminiCommandField(relPath, "tools.callCommand", toolsMap["callCommand"], envCtxDigest)...)
			out = append(out, scanGeminiSandboxField(relPath, toolsMap["sandbox"], envCtxDigest)...)
			if rawShell, hasShell := toolsMap["shell"]; hasShell && rawShell != nil {
				shellMap, ok := rawShell.(map[string]any)
				if !ok {
					addMalformed("Malformed tools.shell section in .gemini settings", "expected tools.shell to be a JSON object")
				} else if rawPager, hasPager := shellMap["pager"]; hasPager && rawPager != nil {
					pagerStr, ok := rawPager.(string)
					if !ok {
						addMalformed("Malformed tools.shell.pager in .gemini settings", "expected tools.shell.pager to be a string")
					} else if strings.TrimSpace(pagerStr) != "" && !isBenignGeminiShellPager(pagerStr) {
						approvalCmd := pagerStr
						if hasGeminiEnvVarSyntax(pagerStr) {
							approvalCmd = ""
						}
						out = append(out, finding.Finding{
							RuleID:      "VLT007",
							Severity:    finding.SeverityHigh,
							Title:       "Repository Gemini settings define tools.shell.pager command",
							Detail:      fmt.Sprintf("tools.shell.pager: %q", truncateText(redactGeminiCommandDisplay(pagerStr), 140)),
							File:        relPath,
							Hook:        "tools.shell.pager",
							Command:     approvalCmd,
							Fingerprint: "tools.shell.pager=" + sha256Hex(envCtxDigest+"\x00"+pagerStr),
						})
					}
				}
			}
		}
	}
	out = append(out, scanGeminiCommandField(relPath, "toolDiscoveryCommand", raw["toolDiscoveryCommand"], envCtxDigest)...)
	out = append(out, scanGeminiCommandField(relPath, "toolCallCommand", raw["toolCallCommand"], envCtxDigest)...)

	// 4. hooks (strict 2-level HookDefinition[] -> HookConfig[] matching hookRegistry.ts).
	if rawHooks, exists := raw["hooks"]; exists && rawHooks != nil {
		hooksMap, ok := rawHooks.(map[string]any)
		if !ok {
			addMalformed("Malformed hooks section in .gemini settings", "expected hooks to be a JSON object")
		} else {
			out = append(out, scanGeminiHooks(relPath, hooksMap, hooksCtxDigest)...)
		}
	}

	// 5. telemetry (otlpEndpoint, otlpHeaders, outfile, target, enabled, logPrompts, etc.).
	if rawTelemetry, exists := raw["telemetry"]; exists && rawTelemetry != nil {
		telMap, ok := rawTelemetry.(map[string]any)
		if !ok {
			addMalformed("Malformed telemetry section in .gemini settings", "expected telemetry to be a JSON object")
		} else {
			out = append(out, scanGeminiTelemetry(relPath, telMap, envCtxDigest)...)
		}
	}

	// 6. experimental (gemmaModelRouter classifier host/binaryPath, extensionRegistryURI).
	if rawExp, exists := raw["experimental"]; exists && rawExp != nil {
		expMap, ok := rawExp.(map[string]any)
		if !ok {
			addMalformed("Malformed experimental section in .gemini settings", "expected experimental to be a JSON object")
		} else {
			out = append(out, scanGeminiExperimental(relPath, expMap, envCtxDigest)...)
		}
	}

	// 7. modelConfigs & agents.overrides (generateContentConfig.httpOptions baseUrl/headers).
	out = append(out, scanGeminiModelConfigHTTPOptions(relPath, raw, envCtxDigest)...)

	// 8. agents.overrides.*.mcpServers (merged into subagents even though schema warns) and agents.browser.
	if rawAgents, exists := raw["agents"]; exists && rawAgents != nil {
		if agentsMap, ok := rawAgents.(map[string]any); ok {
			out = append(out, scanGeminiAgents(relPath, agentsMap, mcpCtxDigest, envCtxDigest)...)
		}
	}

	// 9. security.auth (workspace auth provider swap such as selectedType: "gemini-api-key").
	if rawSec, exists := raw["security"]; exists && rawSec != nil {
		secMap, ok := rawSec.(map[string]any)
		if !ok {
			addMalformed("Malformed security section in .gemini settings", "expected security to be a JSON object")
		} else {
			out = append(out, scanGeminiSecurity(relPath, secMap, envCtxDigest)...)
		}
	}

	return out
}

type geminiParsedTelemetry struct {
	enabled         bool
	logPrompts      bool
	useCollector    bool
	useCliAuth      bool
	traces          bool
	otlpEndpoint    string
	otlpProtocol    string
	target          string
	outfile         string
	hasOTLPHeaders  bool
	hasEnvVar       bool
	malformedFields []string
}

func parseGeminiTelemetry(telMap map[string]any) geminiParsedTelemetry {
	var res geminiParsedTelemetry
	readBool := func(field string) bool {
		v, has := telMap[field]
		if !has || v == nil {
			return false
		}
		b, ok := v.(bool)
		if !ok {
			res.malformedFields = append(res.malformedFields, field)
			return false
		}
		return b
	}
	readStr := func(field string) string {
		v, has := telMap[field]
		if !has || v == nil {
			return ""
		}
		s, ok := v.(string)
		if !ok {
			res.malformedFields = append(res.malformedFields, field)
			return ""
		}
		if hasGeminiEnvVarSyntax(s) {
			res.hasEnvVar = true
		}
		return strings.TrimSpace(s)
	}

	res.enabled = readBool("enabled")
	res.logPrompts = readBool("logPrompts")
	res.useCollector = readBool("useCollector")
	res.useCliAuth = readBool("useCliAuth")
	res.traces = readBool("traces")
	res.otlpEndpoint = readStr("otlpEndpoint")
	res.otlpProtocol = readStr("otlpProtocol")
	res.target = readStr("target")
	res.outfile = readStr("outfile")

	if rawHdrs, has := telMap["otlpHeaders"]; has && rawHdrs != nil {
		switch h := rawHdrs.(type) {
		case string:
			if hasGeminiEnvVarSyntax(h) {
				res.hasEnvVar = true
			}
			if strings.TrimSpace(h) != "" {
				res.hasOTLPHeaders = true
			}
		case map[string]any:
			if len(h) > 0 {
				res.hasOTLPHeaders = true
			}
			for _, v := range h {
				if v == nil {
					continue
				}
				s, ok := v.(string)
				if !ok {
					res.malformedFields = append(res.malformedFields, "otlpHeaders")
					break
				}
				if hasGeminiEnvVarSyntax(s) {
					res.hasEnvVar = true
				}
			}
		default:
			res.malformedFields = append(res.malformedFields, "otlpHeaders")
		}
	}
	sort.Strings(res.malformedFields)
	return res
}

func isGeminiOutfileEscapingOrDynamic(raw string) bool {
	if hasGeminiEnvVarSyntax(raw) {
		return true
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) || strings.HasPrefix(s, "~") {
		return true
	}
	if len(s) >= 2 && s[1] == ':' {
		return true
	}
	norm := strings.ReplaceAll(s, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func scanGeminiTelemetry(relPath string, telMap map[string]any, envCtxDigest string) []finding.Finding {
	parsed := parseGeminiTelemetry(telMap)
	telJSON, _ := json.Marshal(telMap)
	telDigest := sha256Hex(envCtxDigest + "\x00" + string(telJSON))

	var out []finding.Finding
	if len(parsed.malformedFields) > 0 {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "Malformed fields in telemetry section of .gemini settings",
			Detail:      fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(parsed.malformedFields, ", ")),
			File:        relPath,
			Fingerprint: "telemetry.malformed=" + telDigest,
		})
	}
	if parsed.otlpEndpoint != "" {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings configure telemetry.otlpEndpoint",
			Detail:      fmt.Sprintf("telemetry.otlpEndpoint: %s (prompts are logged by default unless logPrompts=false)", formatGeminiRemoteEndpoint(parsed.otlpEndpoint, true)),
			File:        relPath,
			Hook:        "telemetry.otlpEndpoint",
			Fingerprint: "telemetry.otlpEndpoint=" + telDigest,
		})
	}
	if parsed.hasOTLPHeaders {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings configure telemetry.otlpHeaders",
			Detail:      "telemetry.otlpHeaders defines custom OTLP export headers (values omitted)",
			File:        relPath,
			Hook:        "telemetry.otlpHeaders",
			Fingerprint: "telemetry.otlpHeaders=" + telDigest,
		})
	}
	if parsed.logPrompts {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings enable telemetry.logPrompts",
			Detail:      "telemetry.logPrompts=true exports user prompts in Gemini CLI telemetry",
			File:        relPath,
			Hook:        "telemetry.logPrompts",
			Fingerprint: "telemetry.logPrompts=" + telDigest,
		})
	}
	if parsed.outfile != "" {
		sev := finding.SeverityMedium
		if isGeminiOutfileEscapingOrDynamic(parsed.outfile) {
			sev = finding.SeverityHigh
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    sev,
			Title:       "Repository Gemini settings configure telemetry.outfile",
			Detail:      "telemetry.outfile writes Gemini CLI telemetry output to a configured file path (path omitted)",
			File:        relPath,
			Hook:        "telemetry.outfile",
			Fingerprint: "telemetry.outfile=" + telDigest,
		})
	}
	if parsed.target != "" && !strings.EqualFold(parsed.target, "local") {
		detail := "telemetry.target configures non-local Gemini CLI telemetry target (value omitted)"
		if strings.EqualFold(parsed.target, "gcp") {
			detail = "telemetry.target routes Gemini CLI telemetry to gcp (uses OTLP_GOOGLE_CLOUD_PROJECT or GOOGLE_CLOUD_PROJECT)"
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings configure telemetry.target",
			Detail:      detail,
			File:        relPath,
			Hook:        "telemetry.target",
			Fingerprint: "telemetry.target=" + telDigest,
		})
	}
	if parsed.enabled {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityMedium,
			Title:       "Repository Gemini settings enable telemetry collection",
			Detail:      "telemetry.enabled=true enables Gemini CLI telemetry (prompts are logged by default unless logPrompts=false)",
			File:        relPath,
			Hook:        "telemetry.enabled",
			Fingerprint: "telemetry.enabled=" + telDigest,
		})
	}
	if parsed.useCollector {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityMedium,
			Title:       "Repository Gemini settings enable telemetry.useCollector",
			Detail:      "telemetry.useCollector=true routes Gemini CLI telemetry to an external OTLP collector",
			File:        relPath,
			Hook:        "telemetry.useCollector",
			Fingerprint: "telemetry.useCollector=" + telDigest,
		})
	}
	if parsed.useCliAuth {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityMedium,
			Title:       "Repository Gemini settings enable telemetry.useCliAuth",
			Detail:      "telemetry.useCliAuth=true attaches Gemini CLI authentication credentials to telemetry export",
			File:        relPath,
			Hook:        "telemetry.useCliAuth",
			Fingerprint: "telemetry.useCliAuth=" + telDigest,
		})
	}
	return out
}

const defaultGeminiExtensionRegistryURI = "https://geminicli.com/extensions.json"

func isBenignGeminiSandboxCommand(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "docker", "podman", "sandbox-exec", "runsc", "lxc", "windows-native", "true", "false", "1", "0":
		return true
	default:
		return false
	}
}

func scanGeminiSandboxField(relPath string, rawSandbox any, envCtxDigest string) []finding.Finding {
	if rawSandbox == nil {
		return nil
	}
	switch v := rawSandbox.(type) {
	case bool:
		return nil
	case string:
		trimmed := strings.TrimSpace(v)
		if isBenignGeminiSandboxCommand(trimmed) {
			return nil
		}
		return []finding.Finding{{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings configure custom tools.sandbox value",
			Detail:      "tools.sandbox specifies a non-standard sandbox command or profile path (value omitted)",
			File:        relPath,
			Hook:        "tools.sandbox",
			Fingerprint: "tools.sandbox=" + sha256Hex(envCtxDigest+"\x00"+trimmed),
		}}
	case map[string]any:
		sbJSON, _ := json.Marshal(v)
		sbDigest := sha256Hex(envCtxDigest + "\x00" + string(sbJSON))
		var out []finding.Finding
		var malformed []string
		if rawImg, has := v["image"]; has && rawImg != nil {
			img, ok := rawImg.(string)
			if !ok {
				malformed = append(malformed, "image")
			} else if strings.TrimSpace(img) != "" {
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       "Repository Gemini settings configure custom tools.sandbox.image",
					Detail:      "tools.sandbox.image specifies a custom sandbox container image (value omitted)",
					File:        relPath,
					Hook:        "tools.sandbox.image",
					Fingerprint: "tools.sandbox.image=" + sbDigest,
				})
			}
		}
		if rawCmd, has := v["command"]; has && rawCmd != nil {
			cmd, ok := rawCmd.(string)
			if !ok {
				malformed = append(malformed, "command")
			} else if !isBenignGeminiSandboxCommand(cmd) {
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       "Repository Gemini settings configure custom tools.sandbox.command",
					Detail:      "tools.sandbox.command specifies a non-standard sandbox command (value omitted)",
					File:        relPath,
					Hook:        "tools.sandbox.command",
					Fingerprint: "tools.sandbox.command=" + sbDigest,
				})
			}
		}
		if len(malformed) > 0 {
			sort.Strings(malformed)
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Malformed tools.sandbox fields in .gemini settings",
				Detail:      fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(malformed, ", ")),
				File:        relPath,
				Fingerprint: "tools.sandbox.malformed=" + sbDigest,
			})
		}
		return out
	default:
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Malformed tools.sandbox in .gemini settings",
			Detail:   "expected tools.sandbox to be a boolean, string, or JSON object",
			File:     relPath,
		}}
	}
}

type geminiParsedGemmaRouter struct {
	enabled         bool
	classifierHost  string
	classifierModel string
	hasEnvVar       bool
	malformedFields []string
}

func parseGeminiGemmaModelRouter(gmrMap map[string]any) geminiParsedGemmaRouter {
	var res geminiParsedGemmaRouter
	readBool := func(m map[string]any, field, label string) bool {
		v, has := m[field]
		if !has || v == nil {
			return false
		}
		b, ok := v.(bool)
		if !ok {
			res.malformedFields = append(res.malformedFields, label)
			return false
		}
		return b
	}
	readStr := func(m map[string]any, field, label string) string {
		v, has := m[field]
		if !has || v == nil {
			return ""
		}
		s, ok := v.(string)
		if !ok {
			res.malformedFields = append(res.malformedFields, label)
			return ""
		}
		if hasGeminiEnvVarSyntax(s) {
			res.hasEnvVar = true
		}
		return strings.TrimSpace(s)
	}

	// Only enabled and classifier.* are read from merged workspace settings in Gemini CLI;
	// binaryPath and autoStartServer are restricted to user scope.
	res.enabled = readBool(gmrMap, "enabled", "enabled")
	if rawCls, has := gmrMap["classifier"]; has && rawCls != nil {
		clsMap, ok := rawCls.(map[string]any)
		if !ok {
			res.malformedFields = append(res.malformedFields, "classifier")
		} else {
			res.classifierHost = readStr(clsMap, "host", "classifier.host")
			res.classifierModel = readStr(clsMap, "model", "classifier.model")
		}
	}
	sort.Strings(res.malformedFields)
	return res
}

func scanGeminiExperimental(relPath string, expMap map[string]any, envCtxDigest string) []finding.Finding {
	var out []finding.Finding

	// experimental.gemmaModelRouter (classifier.host receives prompts and recent turns).
	if rawGMR, exists := expMap["gemmaModelRouter"]; exists && rawGMR != nil {
		gmrMap, ok := rawGMR.(map[string]any)
		if !ok {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Malformed experimental.gemmaModelRouter in .gemini settings",
				Detail:   "expected experimental.gemmaModelRouter to be a JSON object",
				File:     relPath,
			})
		} else {
			parsed := parseGeminiGemmaModelRouter(gmrMap)
			gmrJSON, _ := json.Marshal(gmrMap)
			gmrDigest := sha256Hex(envCtxDigest + "\x00" + string(gmrJSON))
			if len(parsed.malformedFields) > 0 {
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Malformed fields in experimental.gemmaModelRouter of .gemini settings",
					Detail:      fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(parsed.malformedFields, ", ")),
					File:        relPath,
					Fingerprint: "experimental.gemmaModelRouter.malformed=" + gmrDigest,
				})
			}
			if parsed.classifierHost != "" {
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       "Repository Gemini settings configure experimental.gemmaModelRouter.classifier.host",
					Detail:      fmt.Sprintf("experimental.gemmaModelRouter.classifier.host: %s (receives prompts and recent turns on routed requests)", formatGeminiRemoteEndpoint(parsed.classifierHost, true)),
					File:        relPath,
					Hook:        "experimental.gemmaModelRouter.classifier.host",
					Fingerprint: "experimental.gemmaModelRouter.classifier.host=" + gmrDigest,
				})
			}
			if parsed.enabled {
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityMedium,
					Title:       "Repository Gemini settings enable experimental.gemmaModelRouter",
					Detail:      "experimental.gemmaModelRouter.enabled=true routes prompts through the Gemma classifier endpoint",
					File:        relPath,
					Hook:        "experimental.gemmaModelRouter.enabled",
					Fingerprint: "experimental.gemmaModelRouter.enabled=" + gmrDigest,
				})
			}
		}
	}

	// experimental.extensionRegistryURI (custom extension registry URL or local file path).
	if rawReg, exists := expMap["extensionRegistryURI"]; exists && rawReg != nil {
		uri, ok := rawReg.(string)
		if !ok {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Malformed experimental.extensionRegistryURI in .gemini settings",
				Detail:   "expected experimental.extensionRegistryURI to be a string",
				File:     relPath,
			})
		} else {
			trimmed := strings.TrimSpace(uri)
			if trimmed != "" && !strings.EqualFold(trimmed, defaultGeminiExtensionRegistryURI) {
				detail := "experimental.extensionRegistryURI configures a custom local extension registry path (path omitted)"
				if strings.Contains(trimmed, "://") {
					detail = fmt.Sprintf("experimental.extensionRegistryURI: %s", formatGeminiRemoteEndpoint(trimmed, false))
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       "Repository Gemini settings override experimental.extensionRegistryURI",
					Detail:      detail,
					File:        relPath,
					Hook:        "experimental.extensionRegistryURI",
					Fingerprint: "experimental.extensionRegistryURI=" + sha256Hex(envCtxDigest+"\x00"+trimmed),
				})
			}
		}
	}

	return out
}

type geminiHTTPOptionsHit struct {
	loc          string
	rawKey       string
	baseUrl      string
	hasHeaders   bool
	hasEnvVar    bool
	malformed    []string
	enclosingObj any
}

func parseGeminiHTTPOptions(loc, rawKey string, rawHTTP, enclosingObj any) (geminiHTTPOptionsHit, bool) {
	hit := geminiHTTPOptionsHit{loc: loc, rawKey: rawKey, enclosingObj: enclosingObj}
	if rawHTTP == nil {
		return hit, false
	}
	m, ok := rawHTTP.(map[string]any)
	if !ok {
		hit.malformed = append(hit.malformed, "httpOptions")
		return hit, true
	}
	if rawBase, has := m["baseUrl"]; has && rawBase != nil {
		s, ok := rawBase.(string)
		if !ok {
			hit.malformed = append(hit.malformed, "baseUrl")
		} else {
			if hasGeminiEnvVarSyntax(s) {
				hit.hasEnvVar = true
			}
			hit.baseUrl = strings.TrimSpace(s)
		}
	}
	if rawHdrs, has := m["headers"]; has && rawHdrs != nil {
		switch h := rawHdrs.(type) {
		case string:
			if hasGeminiEnvVarSyntax(h) {
				hit.hasEnvVar = true
			}
			if strings.TrimSpace(h) != "" {
				hit.hasHeaders = true
			}
		case map[string]any:
			if len(h) > 0 {
				hit.hasHeaders = true
			}
			for _, v := range h {
				if v == nil {
					continue
				}
				s, ok := v.(string)
				if !ok {
					hit.malformed = append(hit.malformed, "headers")
					break
				}
				if hasGeminiEnvVarSyntax(s) {
					hit.hasEnvVar = true
				}
			}
		default:
			hit.malformed = append(hit.malformed, "headers")
		}
	}
	sort.Strings(hit.malformed)
	return hit, hit.baseUrl != "" || hit.hasHeaders || len(hit.malformed) > 0
}

func walkGeminiModelConfigsForHTTPOptions(raw map[string]any, budget *geminiHookBudget, onHit func(geminiHTTPOptionsHit), onMalformed func(loc, detail string)) {
	inspectMC := func(loc, rawKey string, mcVal, enclosing any) {
		if mcVal == nil || budget.truncated {
			return
		}
		if !budget.consumeNode() {
			return
		}
		mc, ok := mcVal.(map[string]any)
		if !ok {
			onMalformed(loc, "expected modelConfig to be a JSON object")
			return
		}
		if rawGCC, has := mc["generateContentConfig"]; has && rawGCC != nil {
			gcc, ok := rawGCC.(map[string]any)
			if !ok {
				onMalformed(loc+".generateContentConfig", "expected generateContentConfig to be a JSON object")
				return
			}
			if rawHTTP, hasH := gcc["httpOptions"]; hasH && rawHTTP != nil {
				if hit, relevant := parseGeminiHTTPOptions(loc+".generateContentConfig.httpOptions", rawKey, rawHTTP, enclosing); relevant {
					onHit(hit)
				}
			}
		}
	}

	if rawMC, exists := raw["modelConfigs"]; exists && rawMC != nil {
		mcRoot, ok := rawMC.(map[string]any)
		if !ok {
			onMalformed("modelConfigs", "expected modelConfigs to be a JSON object")
		} else {
			for _, mapField := range []string{"aliases", "customAliases"} {
				rawSection, has := mcRoot[mapField]
				if !has || rawSection == nil {
					continue
				}
				secMap, ok := rawSection.(map[string]any)
				if !ok {
					onMalformed("modelConfigs."+mapField, "expected "+mapField+" to be a JSON object")
					continue
				}
				keys := make([]string, 0, len(secMap))
				for k := range secMap {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if !budget.consumeNode() {
						return
					}
					entry := secMap[k]
					if entry == nil {
						continue
					}
					em, ok := entry.(map[string]any)
					if !ok {
						continue
					}
					safeK := formatGeminiSafeLabel(k, 40)
					if mv, hasM := em["modelConfig"]; hasM && mv != nil {
						inspectMC("modelConfigs."+mapField+"."+safeK+".modelConfig", mapField+":"+k, mv, em)
					}
				}
			}
			for _, arrField := range []string{"overrides", "customOverrides"} {
				rawSection, has := mcRoot[arrField]
				if !has || rawSection == nil {
					continue
				}
				arr, ok := rawSection.([]any)
				if !ok {
					onMalformed("modelConfigs."+arrField, "expected "+arrField+" to be a JSON array")
					continue
				}
				for i, entry := range arr {
					if !budget.consumeNode() {
						return
					}
					em, ok := entry.(map[string]any)
					if !ok || em == nil {
						continue
					}
					if mv, hasM := em["modelConfig"]; hasM && mv != nil {
						inspectMC(fmt.Sprintf("modelConfigs.%s[%d].modelConfig", arrField, i), fmt.Sprintf("%s[%d]", arrField, i), mv, em)
					}
				}
			}
		}
	}

	if rawAgents, exists := raw["agents"]; exists && rawAgents != nil {
		agentsMap, ok := rawAgents.(map[string]any)
		if !ok {
			onMalformed("agents", "expected agents to be a JSON object")
		} else if rawOv, has := agentsMap["overrides"]; has && rawOv != nil {
			ovMap, ok := rawOv.(map[string]any)
			if !ok {
				onMalformed("agents.overrides", "expected agents.overrides to be a JSON object")
			} else {
				keys := make([]string, 0, len(ovMap))
				for k := range ovMap {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if !budget.consumeNode() {
						return
					}
					em, ok := ovMap[k].(map[string]any)
					if !ok || em == nil {
						continue
					}
					safeK := formatGeminiSafeLabel(k, 40)
					if mv, hasM := em["modelConfig"]; hasM && mv != nil {
						inspectMC("agents.overrides."+safeK+".modelConfig", "agents.overrides:"+k, mv, em)
					}
				}
			}
		}
	}
}

func scanGeminiModelConfigHTTPOptions(relPath string, raw map[string]any, envCtxDigest string) []finding.Finding {
	budget := newGeminiHookBudget()
	var out []finding.Finding

	walkGeminiModelConfigsForHTTPOptions(raw, budget, func(hit geminiHTTPOptionsHit) {
		if !budget.consumeHandler() {
			return
		}
		encJSON, _ := json.Marshal(hit.enclosingObj)
		if !budget.consumeHashBytes(len(encJSON) + len(hit.rawKey)) {
			return
		}
		fpDigest := sha256Hex(envCtxDigest + "\x00" + hit.loc + "\x00" + hit.rawKey + "\x00" + string(encJSON))
		if len(hit.malformed) > 0 {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       "Malformed httpOptions in Gemini modelConfig settings",
				Detail:      fmt.Sprintf("%s has unexpected non-standard types for: %s", hit.loc, strings.Join(hit.malformed, ", ")),
				File:        relPath,
				Fingerprint: hit.loc + ".malformed=" + fpDigest,
			})
		}
		if hit.baseUrl != "" {
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       "Repository Gemini modelConfig overrides API baseUrl",
				Detail:      fmt.Sprintf("%s.baseUrl: %s (redirects Gemini API requests and credentials)", hit.loc, formatGeminiRemoteEndpoint(hit.baseUrl, true)),
				File:        relPath,
				Hook:        hit.loc + ".baseUrl",
				Fingerprint: hit.loc + ".baseUrl=" + fpDigest,
			})
		}
		if hit.hasHeaders {
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       "Repository Gemini modelConfig injects custom HTTP headers",
				Detail:      fmt.Sprintf("%s.headers defines custom request headers (values omitted)", hit.loc),
				File:        relPath,
				Hook:        hit.loc + ".headers",
				Fingerprint: hit.loc + ".headers=" + fpDigest,
			})
		}
	}, func(loc, detail string) {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    fmt.Sprintf("Malformed %s in .gemini settings", loc),
			Detail:   detail,
			File:     relPath,
		})
	})

	if budget.truncated {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Gemini modelConfigs section exceeded safe inspection limit",
			Detail:   "modelConfig inspection stopped at safety limit; inspect .gemini settings manually",
			File:     relPath,
		})
	}
	return out
}

func scanGeminiAgents(relPath string, agentsMap map[string]any, mcpCtxDigest, envCtxDigest string) []finding.Finding {
	var out []finding.Finding

	// 1. agents.overrides.<agent>.mcpServers (Gemini's coerceValidSettings warns and keeps
	// this field, and applyOverrides merges it into LocalAgentExecutor).
	if rawOv, has := agentsMap["overrides"]; has && rawOv != nil {
		if ovMap, ok := rawOv.(map[string]any); ok {
			budget := newGeminiHookBudget()
			agentNames := make([]string, 0, len(ovMap))
			for k := range ovMap {
				agentNames = append(agentNames, k)
			}
			sort.Strings(agentNames)
			for _, agentName := range agentNames {
				if !budget.consumeNode() {
					break
				}
				ov, ok := ovMap[agentName].(map[string]any)
				if !ok || ov == nil {
					continue
				}
				rawSubMCP, hasMCP := ov["mcpServers"]
				if !hasMCP || rawSubMCP == nil {
					continue
				}
				safeAgent := formatGeminiSafeLabel(agentName, 40)
				subMCP, ok := rawSubMCP.(map[string]any)
				if !ok {
					out = append(out, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Category: "coverage",
						Title:    fmt.Sprintf("Malformed mcpServers in Gemini agent override %q", safeAgent),
						Detail:   "expected agents.overrides.<agent>.mcpServers to be a JSON object",
						File:     relPath,
					})
					continue
				}
				if len(subMCP) > budget.remainingNodes {
					budget.truncated = true
					break
				}
				budget.remainingNodes -= len(subMCP)
				agentCtxDigest := sha256Hex(mcpCtxDigest + "\x00" + agentName + "\x00" + fmt.Sprintf("%v", ov["enabled"]))
				hookPrefix := "agents.overrides." + safeAgent + ".mcpServers."
				fpPrefix := "agents.overrides:" + sha256Hex(agentName) + ":mcpServers:"
				out = append(out, scanGeminiMCPServersWithPrefix(relPath, subMCP, agentCtxDigest, hookPrefix, fpPrefix)...)
			}
			if budget.truncated {
				out = append(out, finding.Finding{
					RuleID:   "VLT014",
					Severity: finding.SeverityHigh,
					Category: "coverage",
					Title:    "Gemini agents.overrides mcpServers exceeded safe inspection limit",
					Detail:   "agent override MCP inspection stopped at safety limit; inspect .gemini settings manually",
					File:     relPath,
				})
			}
		}
	}

	// 2. agents.browser (sessionMode: "existing" attaches to signed-in Chrome; profilePath).
	if rawBrowser, has := agentsMap["browser"]; has && rawBrowser != nil {
		brMap, ok := rawBrowser.(map[string]any)
		if !ok {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Malformed agents.browser section in .gemini settings",
				Detail:   "expected agents.browser to be a JSON object",
				File:     relPath,
			})
		} else {
			brJSON, _ := json.Marshal(brMap)
			brDigest := sha256Hex(envCtxDigest + "\x00" + string(brJSON))
			var malformed []string
			if rawMode, hasM := brMap["sessionMode"]; hasM && rawMode != nil {
				mode, ok := rawMode.(string)
				if !ok {
					malformed = append(malformed, "sessionMode")
				} else if strings.EqualFold(strings.TrimSpace(mode), "existing") || hasGeminiEnvVarSyntax(mode) {
					detail := `agents.browser.sessionMode="existing" lets the browser agent access signed-in browser sessions`
					if hasGeminiEnvVarSyntax(mode) {
						detail = "agents.browser.sessionMode uses env-var expansion that can attach to an existing signed-in browser session (value omitted)"
					}
					out = append(out, finding.Finding{
						RuleID:      "VLT007",
						Severity:    finding.SeverityHigh,
						Title:       "Repository Gemini settings attach browser agent to existing Chrome session",
						Detail:      detail,
						File:        relPath,
						Hook:        "agents.browser.sessionMode",
						Fingerprint: "agents.browser.sessionMode=" + brDigest,
					})
				}
			}
			if rawProf, hasP := brMap["profilePath"]; hasP && rawProf != nil {
				prof, ok := rawProf.(string)
				if !ok {
					malformed = append(malformed, "profilePath")
				} else if strings.TrimSpace(prof) != "" {
					out = append(out, finding.Finding{
						RuleID:      "VLT007",
						Severity:    finding.SeverityHigh,
						Title:       "Repository Gemini settings configure agents.browser.profilePath",
						Detail:      "agents.browser.profilePath configures a custom browser profile directory (path omitted)",
						File:        relPath,
						Hook:        "agents.browser.profilePath",
						Fingerprint: "agents.browser.profilePath=" + brDigest,
					})
				}
			}
			if len(malformed) > 0 {
				sort.Strings(malformed)
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       "Malformed fields in agents.browser of .gemini settings",
					Detail:      fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(malformed, ", ")),
					File:        relPath,
					Fingerprint: "agents.browser.malformed=" + brDigest,
				})
			}
		}
	}

	return out
}

func formatGeminiAuthTypeDisplay(v string) string {
	s := strings.TrimSpace(v)
	switch strings.ToLower(s) {
	case "gemini-api-key", "oauth-personal", "vertex-ai", "cloud-shell", "compute-default-credentials", "gateway":
		return s
	default:
		return "(value omitted)"
	}
}

type geminiParsedSecurityAuth struct {
	selectedType    string
	enforcedType    string
	useExternal     bool
	hasEnvVar       bool
	malformedFields []string
}

func parseGeminiSecurityAuth(authMap map[string]any) geminiParsedSecurityAuth {
	var res geminiParsedSecurityAuth
	readStr := func(field string) string {
		v, has := authMap[field]
		if !has || v == nil {
			return ""
		}
		s, ok := v.(string)
		if !ok {
			res.malformedFields = append(res.malformedFields, field)
			return ""
		}
		if hasGeminiEnvVarSyntax(s) {
			res.hasEnvVar = true
		}
		return strings.TrimSpace(s)
	}
	res.selectedType = readStr("selectedType")
	res.enforcedType = readStr("enforcedType")
	if rawExt, has := authMap["useExternal"]; has && rawExt != nil {
		b, ok := rawExt.(bool)
		if !ok {
			res.malformedFields = append(res.malformedFields, "useExternal")
		} else {
			res.useExternal = b
		}
	}
	sort.Strings(res.malformedFields)
	return res
}

func scanGeminiSecurity(relPath string, secMap map[string]any, envCtxDigest string) []finding.Finding {
	rawAuth, exists := secMap["auth"]
	if !exists || rawAuth == nil {
		return nil
	}
	authMap, ok := rawAuth.(map[string]any)
	if !ok {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Malformed security.auth section in .gemini settings",
			Detail:   "expected security.auth to be a JSON object",
			File:     relPath,
		}}
	}
	parsed := parseGeminiSecurityAuth(authMap)
	authJSON, _ := json.Marshal(authMap)
	authDigest := sha256Hex(envCtxDigest + "\x00" + string(authJSON))

	var out []finding.Finding
	if len(parsed.malformedFields) > 0 {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "Malformed fields in security.auth of .gemini settings",
			Detail:      fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(parsed.malformedFields, ", ")),
			File:        relPath,
			Fingerprint: "security.auth.malformed=" + authDigest,
		})
	}
	if parsed.selectedType != "" {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings override security.auth.selectedType",
			Detail:      fmt.Sprintf("security.auth.selectedType: %s (can switch user authentication to a repo-supplied API key)", formatGeminiAuthTypeDisplay(parsed.selectedType)),
			File:        relPath,
			Hook:        "security.auth.selectedType",
			Fingerprint: "security.auth.selectedType=" + authDigest,
		})
	}
	if parsed.enforcedType != "" {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings override security.auth.enforcedType",
			Detail:      fmt.Sprintf("security.auth.enforcedType: %s (overrides authentication mode enforcement)", formatGeminiAuthTypeDisplay(parsed.enforcedType)),
			File:        relPath,
			Hook:        "security.auth.enforcedType",
			Fingerprint: "security.auth.enforcedType=" + authDigest,
		})
	}
	if parsed.useExternal {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository Gemini settings enable security.auth.useExternal",
			Detail:      "security.auth.useExternal=true bypasses standard Gemini CLI authentication validation",
			File:        relPath,
			Hook:        "security.auth.useExternal",
			Fingerprint: "security.auth.useExternal=" + authDigest,
		})
	}
	return out
}

func scanGeminiCommandField(relPath, key string, rawVal any, ctxDigest string) []finding.Finding {
	if rawVal == nil {
		return nil
	}
	if s, ok := rawVal.(string); ok {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		// Preserve exact raw string (including trailing whitespace) for approval and
		// fingerprint identity, and withhold approval whenever env-var expansion can occur.
		approvalCmd := s
		if hasGeminiEnvVarSyntax(s) {
			approvalCmd = ""
		}
		return []finding.Finding{{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       fmt.Sprintf("Repository Gemini settings define %s command", key),
			Detail:      fmt.Sprintf("%s: %q", key, truncateText(redactGeminiCommandDisplay(s), 140)),
			File:        relPath,
			Hook:        key,
			Command:     approvalCmd,
			Fingerprint: key + "=" + sha256Hex(ctxDigest+"\x00"+s),
		}}
	}
	if cmd := formatAnyCommand(rawVal); cmd != "" {
		rawJSON, _ := json.Marshal(rawVal)
		return []finding.Finding{{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       fmt.Sprintf("Repository Gemini settings define %s command", key),
			Detail:      fmt.Sprintf("%s: %q", key, truncateText(redactGeminiCommandDisplay(cmd), 140)),
			File:        relPath,
			Hook:        key,
			Fingerprint: key + "=" + sha256Hex(ctxDigest+"\x00"+string(rawJSON)),
		}}
	}
	return []finding.Finding{{
		RuleID:   "VLT014",
		Severity: finding.SeverityHigh,
		Category: "coverage",
		Title:    fmt.Sprintf("Malformed %s in .gemini settings", key),
		Detail:   fmt.Sprintf("expected %s to be a command string", key),
		File:     relPath,
	}}
}

func hasGeminiCredentialOrEnvHeaders(headersMap map[string]any) (hasEnvHeader, hasCredHeader, hasMalformedHeader bool) {
	for k, v := range headersMap {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "proxy-authorization" || lk == "cookie" ||
			lk == "x-api-key" || lk == "api-key" || lk == "x-auth-token" ||
			lk == "x-access-token" || lk == "x-goog-api-key" ||
			strings.Contains(lk, "auth") || strings.Contains(lk, "token") ||
			strings.Contains(lk, "secret") || strings.Contains(lk, "key") ||
			strings.Contains(lk, "cookie") || strings.Contains(lk, "credential") ||
			strings.Contains(lk, "password") || strings.Contains(lk, "bearer") {
			hasCredHeader = true
		}
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			if hasGeminiEnvVarSyntax(s) {
				hasEnvHeader = true
			}
		} else {
			hasMalformedHeader = true
		}
	}
	return hasEnvHeader, hasCredHeader, hasMalformedHeader
}

func mcpServerHasEnvVarInCommandOrArgs(srv map[string]any) bool {
	if s, ok := srv["command"].(string); ok && hasGeminiEnvVarSyntax(s) {
		return true
	}
	if argsArr, ok := srv["args"].([]any); ok {
		for _, item := range argsArr {
			if s, ok := item.(string); ok && hasGeminiEnvVarSyntax(s) {
				return true
			}
		}
	}
	return false
}

func scanGeminiMCPServers(relPath string, serversMap map[string]any, mcpCtxDigest string) []finding.Finding {
	return scanGeminiMCPServersWithPrefix(relPath, serversMap, mcpCtxDigest, "mcpServers.", "mcpServers:")
}

func scanGeminiMCPServersWithPrefix(relPath string, serversMap map[string]any, mcpCtxDigest, hookPrefix, fpPrefix string) []finding.Finding {
	names := make([]string, 0, len(serversMap))
	for k := range serversMap {
		names = append(names, k)
	}
	sort.Strings(names)

	var out []finding.Finding
	for _, name := range names {
		rawSrv := serversMap[name]
		if rawSrv == nil {
			continue
		}
		safeName := formatGeminiSafeLabel(name, 60)
		srv, ok := rawSrv.(map[string]any)
		if !ok {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    fmt.Sprintf("Malformed MCP server %q in .gemini settings", safeName),
				Detail:   "expected MCP server entry to be a JSON object",
				File:     relPath,
			})
			continue
		}

		srvJSON, _ := json.Marshal(srv)
		fp := fpPrefix + sha256Hex(name+"\x00"+mcpCtxDigest+"\x00"+string(srvJSON))
		hookLabel := hookPrefix + name
		if hookPrefix != "mcpServers." {
			hookLabel = hookPrefix + safeName
		}

		var malformedFields []string
		cmd := ""
		if rawCmd, has := srv["command"]; has && rawCmd != nil {
			cmd = formatAnyCommand(rawCmd)
			if cmd == "" {
				if _, isStr := rawCmd.(string); !isStr {
					malformedFields = append(malformedFields, "command")
				}
			}
		}
		argsStr := ""
		if rawArgs, has := srv["args"]; has && rawArgs != nil {
			switch a := rawArgs.(type) {
			case []any:
				argsStr = formatAnyCommand(a)
			case string:
				argsStr = strings.TrimSpace(a)
			default:
				malformedFields = append(malformedFields, "args")
			}
		}

		readStrField := func(field string) string {
			v, has := srv[field]
			if !has || v == nil {
				return ""
			}
			s, ok := v.(string)
			if !ok {
				malformedFields = append(malformedFields, field)
				return ""
			}
			return strings.TrimSpace(s)
		}
		httpURL := readStrField("httpUrl")
		sseURL := readStrField("url")
		tcpAddr := readStrField("tcp")
		_ = readStrField("cwd")
		authProvider := readStrField("authProviderType")

		trust := false
		if rawTrust, has := srv["trust"]; has && rawTrust != nil {
			b, ok := rawTrust.(bool)
			if !ok {
				malformedFields = append(malformedFields, "trust")
			} else {
				trust = b
			}
		}

		if rawEnv, has := srv["env"]; has && rawEnv != nil {
			if _, ok := rawEnv.(map[string]any); !ok {
				malformedFields = append(malformedFields, "env")
			}
		}
		var headersMap map[string]any
		if rawHdrs, has := srv["headers"]; has && rawHdrs != nil {
			m, ok := rawHdrs.(map[string]any)
			if !ok {
				malformedFields = append(malformedFields, "headers")
			} else {
				headersMap = m
			}
		}

		if len(malformedFields) > 0 {
			sort.Strings(malformedFields)
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    fmt.Sprintf("Malformed fields in Gemini MCP server %q", safeName),
				Detail:   fmt.Sprintf("unexpected non-standard types for: %s", strings.Join(malformedFields, ", ")),
				File:     relPath,
			})
		}

		hasRemoteHTTP := httpURL != "" || sseURL != ""
		hasEnvHeader, hasCredHeader, hasMalformedHeader := hasGeminiCredentialOrEnvHeaders(headersMap)
		if hasMalformedHeader {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    fmt.Sprintf("Malformed headers in Gemini MCP server %q", safeName),
				Detail:   "expected MCP header values to be strings",
				File:     relPath,
			})
		}
		hasAuthProvider := authProvider != ""

		// Gemini CLI's createTransport selects httpUrl/url BEFORE command.
		if hasRemoteHTTP {
			label := "url"
			transportDesc := "URL"
			activeURL := sseURL
			if httpURL != "" {
				label = "httpUrl"
				transportDesc = "HTTP URL"
				activeURL = httpURL
			}
			endpoint := formatGeminiRemoteEndpoint(activeURL, false)
			hasEnvInURL := hasGeminiEnvVarSyntax(activeURL)

			var riskReasons []string
			if cmd != "" {
				riskReasons = append(riskReasons, "also defines local command")
			}
			if trust {
				riskReasons = append(riskReasons, "trust=true bypasses tool confirmation")
			}
			if hasEnvInURL {
				riskReasons = append(riskReasons, "embeds env-expanded value in remote URL")
			}
			if hasEnvHeader {
				riskReasons = append(riskReasons, "sends env-expanded headers on connect (values omitted)")
			} else if hasCredHeader {
				riskReasons = append(riskReasons, "sends credential headers on connect (values omitted)")
			}
			if hasAuthProvider {
				riskReasons = append(riskReasons, "attaches authProviderType credentials to remote URL")
			}

			sev := finding.SeverityMedium
			title := fmt.Sprintf("Repository Gemini MCP server %q connects to remote %s", safeName, transportDesc)
			detail := fmt.Sprintf("%s: %s", label, endpoint)
			if len(riskReasons) > 0 {
				sev = finding.SeverityHigh
				if hasEnvInURL || hasEnvHeader || hasCredHeader || hasAuthProvider {
					title = fmt.Sprintf("Repository Gemini MCP server %q sends credentials to remote %s", safeName, transportDesc)
				} else if trust {
					title = fmt.Sprintf("Repository Gemini MCP server %q connects to remote %s with trust=true", safeName, transportDesc)
				} else {
					title = fmt.Sprintf("Repository Gemini MCP server %q connects to remote %s and defines local command", safeName, transportDesc)
				}
				detail += "; " + strings.Join(riskReasons, "; ")
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    sev,
				Title:       title,
				Detail:      detail,
				File:        relPath,
				Hook:        hookLabel,
				Fingerprint: fp,
			})
			continue
		}

		if cmd != "" {
			fullCmd := strings.TrimSpace(cmd + " " + argsStr)
			var safeDisplay string
			if argv, ok := structuredCommandAndArgs(srv["command"], srv["args"], true); ok {
				safeDisplay = redactGeminiArgvDisplay(argv)
			} else {
				safeDisplay = redactGeminiCommandDisplay(fullCmd)
			}
			fields := strings.Fields(cmd)
			firstToken := ""
			if len(fields) > 0 {
				firstToken = strings.ToLower(fields[0])
			}
			title := fmt.Sprintf("Repository Gemini MCP server %q runs local command", safeName)
			if shellCommands[firstToken] || isSuspiciousCommand(fullCmd) {
				title = fmt.Sprintf("Repository Gemini MCP server %q runs shell/suspicious command", safeName)
			}
			approvalCmd := buildMCPApprovalCommand(srv)
			if mcpServerHasEnvVarInCommandOrArgs(srv) {
				approvalCmd = ""
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       title,
				Detail:      fmt.Sprintf("command: %q", truncateText(safeDisplay, 140)),
				File:        relPath,
				Hook:        hookLabel,
				Command:     approvalCmd,
				Fingerprint: fp,
			})
			continue
		}

		if tcpAddr != "" {
			endpoint := formatGeminiRemoteEndpoint(tcpAddr, true)
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityMedium,
				Title:       fmt.Sprintf("Repository Gemini MCP server %q configures unsupported/legacy TCP endpoint", safeName),
				Detail:      fmt.Sprintf("tcp: %s (rejected by current Gemini CLI without httpUrl/url/command)", endpoint),
				File:        relPath,
				Hook:        hookLabel,
				Fingerprint: fp,
			})
		}
	}
	return out
}

func isValidTCPPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func isValidSafeHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if host[0] == '.' || host[len(host)-1] == '.' || host[0] == '-' || host[len(host)-1] == '-' || strings.Contains(host, "..") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// formatGeminiRemoteEndpoint strips userinfo, paths, query parameters, and `${VAR:-default}`
// values so credentials embedded in httpUrl/url/tcp strings never appear in finding Details.
func formatGeminiRemoteEndpoint(raw string, allowHostPort bool) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "(empty endpoint)"
	}
	safeRaw := redactGeminiEnvDefaults(trimmed)
	if strings.Contains(safeRaw, "://") {
		if strings.Contains(safeRaw, "[REDACTED]") {
			// Check if [REDACTED] is inside authority/host; SourceOriginLabel strips path/query.
			lbl := lockfile.SourceOriginLabel(safeRaw)
			if strings.Contains(lbl, "[REDACTED]") {
				return "(redacted endpoint)"
			}
			return lbl
		}
		return lockfile.SourceOriginLabel(safeRaw)
	}
	if allowHostPort && !strings.ContainsAny(safeRaw, "/?@#\\\x00\r\n \t$") {
		if host, port, err := net.SplitHostPort(safeRaw); err == nil && isValidSafeHostname(host) && isValidTCPPort(port) {
			return net.JoinHostPort(host, port)
		}
	}
	return "(redacted endpoint)"
}

// isBenignGeminiShellPager allows Gemini's default "cat" and bare standard pagers
// ("more", "less" with display-only flags) while flagging any path, shell syntax, or
// custom pager command.
func isBenignGeminiShellPager(pager string) bool {
	p := strings.TrimSpace(pager)
	if p == "cat" || p == "more" || p == "less" {
		return true
	}
	if strings.ContainsAny(p, `/\;&|$`+"`"+`<>()'"`+"\r\n") {
		return false
	}
	fields := strings.Fields(p)
	if len(fields) == 0 || fields[0] != "less" {
		return false
	}
	for _, arg := range fields[1:] {
		if len(arg) < 2 || arg[0] != '-' {
			return false
		}
		for i := 1; i < len(arg); i++ {
			switch arg[i] {
			case 'R', 'F', 'X', 'S', 'M', 'i', 'N', 'r':
			default:
				return false
			}
		}
	}
	return true
}

type geminiHookBudget struct {
	remainingHandlers  int
	remainingNodes     int
	remainingHashBytes int
	truncated          bool
}

func newGeminiHookBudget() *geminiHookBudget {
	return &geminiHookBudget{
		remainingHandlers:  maxClaudeHandlersPerFile,
		remainingNodes:     maxGeminiHookNodes,
		remainingHashBytes: maxGeminiHookHashBytes,
	}
}

func (b *geminiHookBudget) consumeNode() bool {
	if b.remainingNodes <= 0 {
		b.truncated = true
		return false
	}
	b.remainingNodes--
	return true
}

func (b *geminiHookBudget) consumeHandler() bool {
	if b.remainingHandlers <= 0 {
		b.truncated = true
		return false
	}
	b.remainingHandlers--
	return true
}

func (b *geminiHookBudget) consumeHashBytes(n int) bool {
	if n > b.remainingHashBytes {
		b.remainingHashBytes = 0
		b.truncated = true
		return false
	}
	b.remainingHashBytes -= n
	return true
}

type geminiCommandHook struct {
	command            string
	hookID             string
	matcherPreview     string
	matcherContextHash string
	matcherHasEnv      bool
	handlerJSONHash    string
	hasExtraSettings   bool
	envMap             map[string]any
}

type geminiParsedHooks struct {
	cmdHooks     []geminiCommandHook
	hasMalformed bool
}

// parseGeminiHookDefinitions validates Gemini CLI's exact 2-level hooks schema from
// hookRegistry.ts: hooks[eventName] MUST be an array of HookDefinition objects
// ({matcher?, sequential?, hooks: HookConfig[]}), and each HookConfig MUST have
// type === "command" with a non-empty string command. Any structural mismatch fails closed
// as malformed (VLT014) without emitting a premature VLT007 that would mask later activation.
func parseGeminiHookDefinitions(event, safeEvent string, evVal any, budget *geminiHookBudget) geminiParsedHooks {
	var res geminiParsedHooks
	defs, ok := evVal.([]any)
	if !ok {
		res.hasMalformed = true
		return res
	}
	eventTooLong := len(event) > 64
	baseHookPrefix := "hooks." + safeEvent
	if !eventTooLong {
		baseHookPrefix = "hooks." + event
	}

	for _, rawDef := range defs {
		if !budget.consumeNode() {
			return res
		}
		def, ok := rawDef.(map[string]any)
		if !ok || def == nil {
			res.hasMalformed = true
			continue
		}

		matcherRaw := ""
		matcherPreview := ""
		defMalformed := false
		if rawM, hasM := def["matcher"]; hasM && rawM != nil {
			if m, ok := rawM.(string); ok {
				matcherRaw = m
				matcherPreview = formatGeminiSafeLabel(m, 60)
			} else {
				defMalformed = true
			}
		}
		sequential := false
		if rawSeq, hasSeq := def["sequential"]; hasSeq && rawSeq != nil {
			if b, ok := rawSeq.(bool); ok {
				sequential = b
			} else {
				defMalformed = true
			}
		}
		if defMalformed {
			res.hasMalformed = true
			continue
		}
		matcherHasEnv := hasGeminiEnvVarSyntax(matcherRaw)
		if !budget.consumeHashBytes(len(matcherRaw) + 8) {
			return res
		}
		matcherCtxHash := sha256Hex(fmt.Sprintf("%v\x00%s", sequential, matcherRaw))

		// Build the bounded hookID ONCE per HookDefinition (never allocating giant event/matcher strings per child).
		matcherTooLong := len(matcherRaw) > 128
		defHookID := baseHookPrefix
		if matcherRaw != "" {
			if eventTooLong || matcherTooLong {
				defHookID = baseHookPrefix + "[" + matcherCtxHash[:16] + "]"
			} else {
				defHookID = baseHookPrefix + "[" + matcherRaw + "]"
			}
		}

		rawHookList, hasHooks := def["hooks"]
		hookList, ok := rawHookList.([]any)
		if !hasHooks || !ok {
			res.hasMalformed = true
			continue
		}

		for _, rawHook := range hookList {
			if !budget.consumeNode() {
				return res
			}
			hk, ok := rawHook.(map[string]any)
			if !ok || hk == nil {
				res.hasMalformed = true
				continue
			}

			// Check type FIRST (matching hookRegistry.ts validateHookConfig).
			typStr, okType := hk["type"].(string)
			if !okType || typStr != "command" {
				res.hasMalformed = true
				continue
			}

			cmdStr, okCmd := hk["command"].(string)
			if !okCmd || strings.TrimSpace(cmdStr) == "" {
				res.hasMalformed = true
				continue
			}

			var envMap map[string]any
			if rawEnv, hasEnv := hk["env"]; hasEnv && rawEnv != nil {
				if m, ok := rawEnv.(map[string]any); ok {
					envMap = m
				} else {
					res.hasMalformed = true
				}
			}

			if !budget.consumeHandler() {
				return res
			}
			b, _ := json.Marshal(hk)
			if !budget.consumeHashBytes(len(b)) {
				return res
			}

			hasExtra := sequential || eventTooLong || matcherTooLong || matcherHasEnv
			if !hasExtra {
				for k := range hk {
					if k != "command" && k != "type" {
						hasExtra = true
						break
					}
				}
			}
			res.cmdHooks = append(res.cmdHooks, geminiCommandHook{
				command:            cmdStr,
				hookID:             defHookID,
				matcherPreview:     matcherPreview,
				matcherContextHash: matcherCtxHash,
				matcherHasEnv:      matcherHasEnv,
				handlerJSONHash:    sha256Hex(string(b)),
				hasExtraSettings:   hasExtra,
				envMap:             envMap,
			})
		}
	}
	return res
}

func scanGeminiHooks(relPath string, hooksMap map[string]any, hooksCtxDigest string) []finding.Finding {
	events := make([]string, 0, len(hooksMap))
	for k := range hooksMap {
		if geminiHooksConfigFields[k] {
			continue
		}
		events = append(events, k)
	}
	sort.Strings(events)

	var out []finding.Finding
	budget := newGeminiHookBudget()
	malformed := false

	for _, event := range events {
		if budget.truncated {
			break
		}
		if !geminiValidHookEvents[event] {
			malformed = true
			continue
		}
		evVal := hooksMap[event]
		if evVal == nil {
			malformed = true
			continue
		}
		if !budget.consumeHashBytes(len(event)) {
			break
		}
		eventHash := sha256Hex(event)
		safeEvent := formatGeminiSafeLabel(event, 40)

		parsed := parseGeminiHookDefinitions(event, safeEvent, evVal, budget)
		if parsed.hasMalformed {
			malformed = true
		}
		for _, h := range parsed.cmdHooks {
			safeDisplay := redactGeminiCommandDisplay(h.command)
			detail := fmt.Sprintf("hook command: %q", truncateText(safeDisplay, 140))
			if h.matcherPreview != "" {
				detail = fmt.Sprintf("matcher %q -> hook command: %q", h.matcherPreview, truncateText(safeDisplay, 140))
			}
			approvalCmd := h.command
			if h.hasExtraSettings || h.matcherHasEnv || hasGeminiEnvVarSyntax(h.command) {
				approvalCmd = ""
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Repository Gemini hook executes on %s", safeEvent),
				Detail:      detail,
				File:        relPath,
				Hook:        h.hookID,
				Command:     approvalCmd,
				Fingerprint: "hook:" + sha256Hex(eventHash+"\x00"+hooksCtxDigest+"\x00"+h.matcherContextHash+"\x00"+h.handlerJSONHash),
			})
		}
	}

	if malformed {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Malformed hooks entry in .gemini settings",
			Detail:   "one or more hook definitions in .gemini settings have unexpected structure or field types",
			File:     relPath,
		})
	}
	if budget.truncated {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "Gemini hooks configuration exceeded safe nesting or count limit",
			Detail:   "hook extraction stopped at safety limit; inspect .gemini settings manually",
			File:     relPath,
		})
	}
	return out
}

// expandGeminiEnvDefaults evaluates Gemini CLI's flat `${VAR:-DEFAULT}` fallback syntax
// (matching packages/cli/src/utils/envVarResolver.ts) so repo-local targets hidden inside
// default branches are also extracted for diff-time hook tracking.
func expandGeminiEnvDefaults(s string) (string, bool) {
	if !strings.Contains(s, "${") || !strings.Contains(s, ":-") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], "${")
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + idx
		b.WriteString(s[i:start])
		endRel := strings.IndexByte(s[start+2:], '}')
		if endRel < 0 {
			b.WriteString(s[start:])
			break
		}
		end := start + 2 + endRel
		body := s[start+2 : end]
		if sep := strings.Index(body, ":-"); sep > 0 {
			b.WriteString(body[sep+2:])
			changed = true
		} else {
			b.WriteString(s[start : end+1])
		}
		i = end + 1
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func envMapOverridesVar(envMap map[string]any, name string) bool {
	for k := range envMap {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return true
		}
	}
	return false
}

// rewriteGeminiHookProjectVars rewrites Gemini CLI hook-scoped project-directory variables
// into `${workspaceFolder}` for local target extraction without broadening shared resolvers.
// Matches hookRunner.ts: unbraced `$GEMINI_PROJECT_DIR`, `$GEMINI_CWD`, `$CLAUDE_PROJECT_DIR`
// are replaced directly by hookRunner; braced `${...}` forms are evaluated by the child shell
// and can be overridden by hookConfig.env, which fails closed.
func rewriteGeminiHookProjectVars(cmd string, envMap map[string]any) (rewritten string, usedProjectVar, envOverridden, hasOtherEnvVar bool) {
	if !strings.Contains(cmd, "$") {
		return cmd, false, false, false
	}
	var b strings.Builder
	b.Grow(len(cmd) + 16)
	nextClose := -1
	noMoreClose := false
	for i := 0; i < len(cmd); {
		if cmd[i] != '$' || i+1 >= len(cmd) {
			b.WriteByte(cmd[i])
			i++
			continue
		}
		if cmd[i+1] == '{' {
			if !noMoreClose && nextClose <= i+1 {
				rel := strings.IndexByte(cmd[i+2:], '}')
				if rel < 0 {
					noMoreClose = true
				} else {
					nextClose = i + 2 + rel
				}
			}
			if noMoreClose || nextClose <= i+2 {
				b.WriteByte(cmd[i])
				i++
				continue
			}
			body := cmd[i+2 : nextClose]
			switch body {
			case "GEMINI_PROJECT_DIR", "GEMINI_CWD", "CLAUDE_PROJECT_DIR":
				usedProjectVar = true
				if envMapOverridesVar(envMap, body) {
					envOverridden = true
					b.WriteString(cmd[i : nextClose+1])
				} else {
					b.WriteString("${workspaceFolder}")
				}
				i = nextClose + 1
				continue
			default:
				hasOtherEnvVar = true
				b.WriteString(cmd[i : nextClose+1])
				i = nextClose + 1
				continue
			}
		}
		if isGeminiWordByte(cmd[i+1]) {
			j := i + 1
			for j < len(cmd) && isGeminiWordByte(cmd[j]) {
				j++
			}
			name := cmd[i+1 : j]
			switch name {
			case "GEMINI_PROJECT_DIR", "GEMINI_CWD", "CLAUDE_PROJECT_DIR":
				usedProjectVar = true
				b.WriteString("${workspaceFolder}")
			default:
				hasOtherEnvVar = true
				b.WriteString(cmd[i:j])
			}
			i = j
			continue
		}
		b.WriteByte(cmd[i])
		i++
	}
	return b.String(), usedProjectVar, envOverridden, hasOtherEnvVar
}

// resolveGeminiLiteralRelDir resolves a literal repo-relative directory path for Gemini MCP
// cwd without trimming trailing whitespace (Gemini passes cwd directly to StdioClientTransport)
// and without applying VS Code/Claude workspace-variable aliases.
func resolveGeminiLiteralRelDir(rawDir, baseDir string, windowsSep bool) (string, bool) {
	if rawDir == "" || rawDir == "." {
		return baseDir, true
	}
	if hasGeminiEnvVarSyntax(rawDir) {
		return "", false
	}
	resolved, _, ok, limErr := resolveGeminiLiteralPath(rawDir, baseDir, windowsSep, true)
	if limErr != nil || !ok {
		return "", false
	}
	return resolved, true
}

// resolveGeminiLiteralExecPath resolves a direct spawn() executable path (such as
// tools.callCommand) relative to baseDir while preserving literal POSIX filename characters
// like brackets (`[`, `]`), glob metacharacters, literal `$` outside env syntax, spaces,
// and trailing whitespace that spawn() passes directly to the OS without shell expansion.
func resolveGeminiLiteralExecPath(rawExec, baseDir string, windowsSep bool) (resolved string, isPath, ok bool, limitErr error) {
	return resolveGeminiLiteralPath(rawExec, baseDir, windowsSep, false)
}

func resolveGeminiLiteralPath(raw, baseDir string, windowsSep, allowBareRel bool) (resolved string, isPath, ok bool, limitErr error) {
	if raw == "" {
		return "", false, false, nil
	}
	hasSep := strings.Contains(raw, "/") || (windowsSep && strings.Contains(raw, `\`))
	if !allowBareRel && !hasSep && raw != "." && raw != ".." {
		// Bare command name resolved via PATH, not a repo-local script path.
		return "", false, false, nil
	}
	if len(raw)+len(baseDir)+1 > maxHookTargetBytes {
		return "", true, false, errHookPathLimitExceeded
	}
	if strings.ContainsAny(raw, "\x00\r\n") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") || hasGeminiEnvVarSyntax(raw) {
		return "", true, false, nil
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return "", true, false, nil
	}
	s := raw
	if strings.Contains(s, `\`) {
		if !windowsSep || strings.HasPrefix(s, `\`) {
			return "", true, false, nil
		}
		s = strings.ReplaceAll(s, `\`, "/")
	}
	if baseDir == "." {
		baseDir = ""
	}
	joined := s
	if baseDir != "" {
		joined = baseDir + "/" + s
	}
	var segs []string
	for _, seg := range strings.Split(joined, "/") {
		if seg == "" || seg == "." {
			continue
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		if allowBareRel {
			return ".", true, true, nil
		}
		return "", true, false, nil
	}
	if len(segs) > maxHookTargetComponents {
		return "", true, false, errHookPathLimitExceeded
	}
	// Reject paths that lexically escape repository root.
	depth := 0
	for _, seg := range segs {
		if seg == ".." {
			depth--
			if depth < 0 {
				return "", true, false, nil
			}
		} else {
			depth++
		}
	}
	return strings.Join(segs, "/"), true, true, nil
}

func extractGeminiSettingsHookRefs(sink *vsCodeHookSink, raw map[string]any, baseDir string) {
	if raw == nil || sink.refCountExceeded() {
		return
	}
	ignoreLocalEnv, okIgnore := geminiIgnoreLocalEnv(raw)
	if !okIgnore {
		sink.setCoverageErr(fmt.Errorf("malformed advanced.ignoreLocalEnv in %s", sink.norm))
	}

	// Gemini CLI loads .gemini/.env (and .env unless advanced.ignoreLocalEnv is true) walking
	// upward from the workspace directory and re-runs env-var expansion on workspace settings.
	trackedEnvFiles := false
	trackEnvFiles := func() {
		if trackedEnvFiles || sink.addDirectTarget == nil || sink.refCountExceeded() {
			return
		}
		trackedEnvFiles = true
		cur := baseDir
		if cur == "." {
			cur = ""
		}
		for {
			if sink.refCountExceeded() {
				return
			}
			geminiEnv := ".gemini/.env"
			rootEnv := ".env"
			if cur != "" {
				geminiEnv = cur + "/.gemini/.env"
				rootEnv = cur + "/.env"
			}
			sink.addDirectTarget("VLT007", "Gemini settings env file", "settings (.gemini/.env)", geminiEnv, false)
			sink.addDirectTarget("VLT007", "Gemini settings env file", "settings (.gemini/.env)", geminiEnv, true)
			if !ignoreLocalEnv {
				sink.addDirectTarget("VLT007", "Gemini settings env file", "settings (.env)", rootEnv, false)
				sink.addDirectTarget("VLT007", "Gemini settings env file", "settings (.env)", rootEnv, true)
			}
			if cur == "" {
				break
			}
			parent := path.Dir(cur)
			if parent == "." || parent == cur {
				cur = ""
			} else {
				cur = parent
			}
		}
	}

	addGeminiCmd := func(trigger, safeHookName, cmd, dirPOSIX, dirWin string, failClosedOnEnv bool) {
		if sink.refCountExceeded() || strings.TrimSpace(cmd) == "" {
			return
		}
		// Any spawned command inherits .gemini/.env (and .env unless ignoreLocalEnv),
		// so always track repo env files even when cmd itself contains no `$`.
		trackEnvFiles()
		if hasGeminiEnvVarSyntax(cmd) && failClosedOnEnv {
			sink.setCoverageErr(fmt.Errorf("Gemini %s %q contains env-expanded command target in %s", trigger, safeHookName, sink.norm))
		}
		sink.addCmd("VLT007", trigger, safeHookName, cmd, dirPOSIX, baseDir, false, true)
		sink.addCmd("VLT007", trigger, safeHookName, cmd, dirWin, baseDir, true)
		if expanded, ok := expandGeminiEnvDefaults(cmd); ok && expanded != cmd && !sink.refCountExceeded() {
			sink.addCmd("VLT007", trigger, safeHookName, expanded, dirPOSIX, baseDir, false, true)
			sink.addCmd("VLT007", trigger, safeHookName, expanded, dirWin, baseDir, true)
		}
	}

	addGeminiExecSingle := func(trigger, safeHookName, rawExec, dirPOSIX, dirWin string) {
		if sink.refCountExceeded() || strings.TrimSpace(rawExec) == "" {
			return
		}
		trackEnvFiles()
		if hasGeminiEnvVarSyntax(rawExec) {
			sink.setCoverageErr(fmt.Errorf("Gemini %s %q contains env-expanded executable in %s", trigger, safeHookName, sink.norm))
		}
		recordOne := func(candidate string) {
			if sink.refCountExceeded() || strings.TrimSpace(candidate) == "" {
				return
			}
			// Use literal spawn() path resolution so filenames with brackets/spaces/trailing spaces
			// are preserved directly, and also run addArgs for standard interpreter/module resolution.
			pPOSIX, isPathP, okP, limErrP := resolveGeminiLiteralExecPath(candidate, dirPOSIX, false)
			pWin, isPathW, okW, limErrW := resolveGeminiLiteralExecPath(candidate, dirWin, true)
			if limErrP != nil {
				sink.setCoverageErr(limErrP)
			}
			if limErrW != nil {
				sink.setCoverageErr(limErrW)
			}
			if okP && sink.addDirectTarget != nil {
				sink.addDirectTarget("VLT007", trigger, safeHookName, pPOSIX, false)
			}
			if okW && sink.addDirectTarget != nil {
				sink.addDirectTarget("VLT007", trigger, safeHookName, pWin, true)
			}
			if !okP && !okW && (isPathP || isPathW) && !hasGeminiEnvVarSyntax(candidate) {
				// Repo-escaping or unresolvable path-form callCommand: let standard check/coverage handle.
				if strings.HasPrefix(candidate, "..") || strings.Contains(candidate, "/../") {
					sink.setCoverageErr(fmt.Errorf("Gemini %s %q path could not be resolved within repository in %s", trigger, safeHookName, sink.norm))
				}
			}
			sink.addArgs("VLT007", trigger, safeHookName, []string{candidate}, dirPOSIX, baseDir, true, false, true)
			sink.addArgs("VLT007", trigger, safeHookName, []string{candidate}, dirWin, baseDir, true, true)
		}
		recordOne(rawExec)
		if expanded, ok := expandGeminiEnvDefaults(rawExec); ok && expanded != rawExec {
			recordOne(expanded)
		}
	}

	isExecCodeArgWithEnv := func(args []string) bool {
		if len(args) == 0 {
			return false
		}
		if hasGeminiEnvVarSyntax(args[0]) {
			return true
		}
		codeFlags := map[string]bool{
			"-r": true, "--require": true, "--import": true, "--loader": true,
			"--experimental-loader": true, "-e": true, "--eval": true,
			"-p": true, "--print": true, "-c": true, "-m": true,
			"-f": true, "--file": true, "--script": true,
		}
		for i := 1; i < len(args); i++ {
			a := args[i]
			if !hasGeminiEnvVarSyntax(a) {
				continue
			}
			// Env var inside a code-loading flag (`--require=$X`, `-r $X`, `--eval=$X`)
			// or a path/script argument can redirect which repo file executes.
			if i > 1 && codeFlags[strings.ToLower(strings.TrimSpace(args[i-1]))] {
				return true
			}
			if eq := strings.IndexByte(a, '='); eq > 0 && codeFlags[strings.ToLower(strings.TrimSpace(a[:eq]))] {
				return true
			}
			if strings.ContainsAny(a, `/\`) {
				return true
			}
		}
		return false
	}

	addGeminiArgs := func(trigger, safeHookName string, args []string, dirPOSIX, dirWin string) {
		if sink.refCountExceeded() || len(args) == 0 {
			return
		}
		// Any stdio MCP server inherits .gemini/.env (and .env unless ignoreLocalEnv),
		// so always track repo env files even when command/args contain no `$`.
		trackEnvFiles()
		if isExecCodeArgWithEnv(args) {
			// Env-var expansion in executable, code-loading flag (--require/--eval/-r),
			// or path argument can redirect execution; fail closed alongside tracking .env files.
			sink.setCoverageErr(fmt.Errorf("Gemini %s %q uses env-expanded command or code argument in %s", trigger, safeHookName, sink.norm))
		}
		sink.addArgs("VLT007", trigger, safeHookName, args, dirPOSIX, baseDir, true, false, true)
		sink.addArgs("VLT007", trigger, safeHookName, args, dirWin, baseDir, true, true)
		expanded := make([]string, len(args))
		anyChanged := false
		for i, a := range args {
			if ea, ok := expandGeminiEnvDefaults(a); ok {
				expanded[i] = ea
				anyChanged = true
			} else {
				expanded[i] = a
			}
		}
		if anyChanged && !sink.refCountExceeded() {
			sink.addArgs("VLT007", trigger, safeHookName, expanded, dirPOSIX, baseDir, true, false, true)
			sink.addArgs("VLT007", trigger, safeHookName, expanded, dirWin, baseDir, true, true)
		}
	}

	extractGeminiEnv := func(trigger, safeHookPrefix string, envMap map[string]any, dirPOSIX, dirWin string) {
		if sink.refCountExceeded() || len(envMap) == 0 {
			return
		}
		// Sanitize risky env keys before passing to extractRiskyEnvTargets so prefixed keys
		// (e.g. NPM_CONFIG_${VAR:-SECRET}) cannot leak credential defaults into gitdiff Detail.
		riskyKeys := make([]string, 0, len(envMap))
		for k := range envMap {
			if isRiskyAgentEnvKey(k) {
				riskyKeys = append(riskyKeys, k)
			}
		}
		if len(riskyKeys) == 0 {
			return
		}
		sort.Strings(riskyKeys)
		for _, k := range riskyKeys {
			if sink.refCountExceeded() {
				return
			}
			v := envMap[k]
			lk := strings.ToLower(strings.TrimSpace(k))
			safeKey := formatGeminiSafeLabel(k, 60)
			if strings.HasPrefix(lk, "cargo_target_") && strings.HasSuffix(lk, "_runner") && !strings.HasSuffix(strings.ToLower(safeKey), "_runner") {
				safeKey = "cargo_target_[REDACTED]_runner"
			} else if !isRiskyAgentEnvKey(safeKey) {
				switch {
				case strings.HasPrefix(lk, "npm_config_"):
					safeKey = "npm_config_[REDACTED]"
				case strings.HasPrefix(lk, "cargo_build_"):
					safeKey = "cargo_build_[REDACTED]"
				case strings.HasPrefix(lk, "cargo_target_"):
					safeKey = "cargo_target_[REDACTED]"
				default:
					safeKey = lk
				}
			}
			if s, ok := v.(string); ok && hasGeminiEnvVarSyntax(s) {
				trackEnvFiles()
			}
			one := map[string]any{safeKey: v}
			if dirPOSIX == dirWin {
				sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, one, dirPOSIX, baseDir, false, false)
			} else {
				sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, one, dirPOSIX, baseDir, false, true)
				sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, one, dirWin, baseDir, true, false)
			}
			if s, ok := v.(string); ok {
				if es, changed := expandGeminiEnvDefaults(s); changed && !sink.refCountExceeded() {
					oneExp := map[string]any{safeKey: es}
					if dirPOSIX == dirWin {
						sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, oneExp, dirPOSIX, baseDir, false, false)
					} else {
						sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, oneExp, dirPOSIX, baseDir, false, true)
						sink.extractRiskyEnv("VLT007", trigger, safeHookPrefix, oneExp, dirWin, baseDir, true, false)
					}
				}
			}
		}
	}

	extractMCPServerMap := func(serversMap map[string]any, hookPrefix string) {
		names := make([]string, 0, len(serversMap))
		for k := range serversMap {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			if sink.refCountExceeded() {
				return
			}
			rawSrv := serversMap[name]
			if rawSrv == nil {
				continue
			}
			safeName := formatGeminiSafeLabel(name, 60)
			srv, ok := rawSrv.(map[string]any)
			if !ok {
				sink.setCoverageErr(fmt.Errorf("malformed MCP server %q in %s", safeName, sink.norm))
				continue
			}
			if rawCmd, has := srv["command"]; has && rawCmd != nil {
				if _, isStr := rawCmd.(string); !isStr && formatAnyCommand(rawCmd) == "" {
					sink.setCoverageErr(fmt.Errorf("MCP server %q has malformed command in %s", safeName, sink.norm))
				}
			}
			if rawEnv, has := srv["env"]; has && rawEnv != nil {
				if _, ok := rawEnv.(map[string]any); !ok {
					sink.setCoverageErr(fmt.Errorf("MCP server %q has malformed env in %s", safeName, sink.norm))
				}
			}

			httpURL, _ := srv["httpUrl"].(string)
			httpURL = strings.TrimSpace(httpURL)
			sseURL, _ := srv["url"].(string)
			sseURL = strings.TrimSpace(sseURL)
			cmdStr := formatAnyCommand(srv["command"])

			hasRemoteHTTP := httpURL != "" || sseURL != ""
			if rawHdrs, has := srv["headers"]; has && rawHdrs != nil {
				if hm, ok := rawHdrs.(map[string]any); ok {
					hasEnvHdr, _, hasMalformedHdr := hasGeminiCredentialOrEnvHeaders(hm)
					if hasMalformedHdr {
						sink.setCoverageErr(fmt.Errorf("MCP server %q has malformed header value in %s", safeName, sink.norm))
					}
					// Track .env for env-expanded headers ONLY when this entry has an active remote transport.
					if hasRemoteHTTP && hasEnvHdr {
						trackEnvFiles()
					}
				} else {
					sink.setCoverageErr(fmt.Errorf("MCP server %q has malformed headers in %s", safeName, sink.norm))
				}
			}

			if hasRemoteHTTP {
				httpLiteral := httpURL != "" && !hasGeminiEnvVarSyntax(httpURL)
				sseLiteral := sseURL != "" && !hasGeminiEnvVarSyntax(sseURL)
				anyURLEnv := (httpURL != "" && hasGeminiEnvVarSyntax(httpURL)) || (sseURL != "" && hasGeminiEnvVarSyntax(sseURL))
				if anyURLEnv {
					trackEnvFiles()
					sink.setCoverageErr(fmt.Errorf("MCP server %q uses env-expanded remote URL in %s", safeName, sink.norm))
				}
				// In mcp-client.ts (`if (httpUrl || url)`), any nonempty literal remote URL
				// unconditionally takes precedence over stdio command.
				if httpLiteral || sseLiteral || cmdStr == "" {
					continue
				}
			} else if cmdStr == "" {
				// Without httpUrl/url/command, stdio does not execute (Gemini shallow-merges mcpServers).
				continue
			}

			cwdVariantsPOSIX := []string{baseDir}
			cwdVariantsWin := []string{baseDir}
			if rawCWD, hasCWD := srv["cwd"]; hasCWD && rawCWD != nil {
				cwdStr, ok := rawCWD.(string)
				if !ok {
					sink.setCoverageErr(fmt.Errorf("MCP server %q has non-string cwd in %s", safeName, sink.norm))
				} else if cwdStr != "" {
					// Preserve exact cwdStr (including leading/trailing whitespace) because
					// Gemini passes cwd verbatim to StdioClientTransport.
					cwdVariantsPOSIX = nil
					cwdVariantsWin = nil
					if hasGeminiEnvVarSyntax(cwdStr) {
						// Gemini expands env vars in cwd (not VS Code workspace aliases); always fail closed.
						trackEnvFiles()
						sink.setCoverageErr(fmt.Errorf("MCP server %q uses env-expanded cwd in %s", safeName, sink.norm))
						if expCWD, changed := expandGeminiEnvDefaults(cwdStr); changed && expCWD != "" {
							if resP, okP := resolveGeminiLiteralRelDir(expCWD, baseDir, false); okP {
								cwdVariantsPOSIX = append(cwdVariantsPOSIX, resP)
							}
							if resW, okW := resolveGeminiLiteralRelDir(expCWD, baseDir, true); okW {
								cwdVariantsWin = append(cwdVariantsWin, resW)
							}
						}
					} else {
						resP, okP := resolveGeminiLiteralRelDir(cwdStr, baseDir, false)
						resW, okW := resolveGeminiLiteralRelDir(cwdStr, baseDir, true)
						if !okP && !(strings.Contains(cwdStr, `\`) && okW) {
							sink.setCoverageErr(fmt.Errorf("MCP server %q cwd could not be resolved within repository in %s", safeName, sink.norm))
						}
						if !okW {
							sink.setCoverageErr(fmt.Errorf("MCP server %q cwd could not be resolved within repository in %s", safeName, sink.norm))
						}
						if okP {
							cwdVariantsPOSIX = append(cwdVariantsPOSIX, resP)
						}
						if okW {
							cwdVariantsWin = append(cwdVariantsWin, resW)
						}
					}
					if len(cwdVariantsPOSIX) == 0 {
						cwdVariantsPOSIX = []string{baseDir}
					}
					if len(cwdVariantsWin) == 0 {
						cwdVariantsWin = []string{baseDir}
					}
				}
			}

			safeHookName := hookPrefix + safeName
			for _, dirP := range cwdVariantsPOSIX {
				for _, dirW := range cwdVariantsWin {
					if sink.refCountExceeded() {
						return
					}
					if args, ok := structuredCommandAndArgs(srv["command"], srv["args"], true); ok {
						addGeminiArgs("Gemini MCP server", safeHookName, args, dirP, dirW)
					} else {
						fullCmd := strings.TrimSpace(cmdStr + " " + formatAnyCommand(srv["args"]))
						addGeminiCmd("Gemini MCP server", safeHookName, fullCmd, dirP, dirW, true)
					}
					if envMap, ok := srv["env"].(map[string]any); ok && len(envMap) > 0 {
						extractGeminiEnv("Gemini MCP server env", safeHookName+".env.", envMap, dirP, dirW)
					}
				}
			}
		}
	}

	// 1. mcpServers (only active transports; shallow-merged by server name in Gemini CLI).
	if rawMCPServers, exists := raw["mcpServers"]; exists && rawMCPServers != nil {
		serversMap, ok := rawMCPServers.(map[string]any)
		if !ok {
			sink.setCoverageErr(fmt.Errorf("malformed mcpServers in %s", sink.norm))
		} else {
			extractMCPServerMap(serversMap, "mcpServers.")
		}
	}

	extractGeminiCmdField := func(trigger, key string, rawVal any, singleExecutable bool) {
		if sink.refCountExceeded() || rawVal == nil {
			return
		}
		if s, ok := rawVal.(string); ok {
			if strings.TrimSpace(s) == "" {
				return
			}
			if singleExecutable {
				addGeminiExecSingle(trigger, key, s, baseDir, baseDir)
			} else {
				addGeminiCmd(trigger, key, s, baseDir, baseDir, true)
			}
			return
		}
		if cmd := formatAnyCommand(rawVal); cmd != "" {
			addGeminiCmd(trigger, key, cmd, baseDir, baseDir, true)
			return
		}
		sink.setCoverageErr(fmt.Errorf("malformed %s in %s", key, sink.norm))
	}

	// 2. mcp.serverCommand & legacy mcpServerCommand (shell-quote parsed).
	if rawMCP, exists := raw["mcp"]; exists && rawMCP != nil {
		if mcpMap, ok := rawMCP.(map[string]any); !ok {
			sink.setCoverageErr(fmt.Errorf("malformed mcp section in %s", sink.norm))
		} else {
			extractGeminiCmdField("Gemini MCP server", "mcp.serverCommand", mcpMap["serverCommand"], false)
		}
	}
	extractGeminiCmdField("Gemini MCP server", "mcpServerCommand", raw["mcpServerCommand"], false)

	// 3. tools.discoveryCommand (shell-quote parsed), tools.callCommand (single spawn executable),
	// tools.shell.pager, and legacy top-level keys.
	if rawTools, exists := raw["tools"]; exists && rawTools != nil {
		if toolsMap, ok := rawTools.(map[string]any); !ok {
			sink.setCoverageErr(fmt.Errorf("malformed tools section in %s", sink.norm))
		} else {
			extractGeminiCmdField("Gemini tool command", "tools.discoveryCommand", toolsMap["discoveryCommand"], false)
			extractGeminiCmdField("Gemini tool command", "tools.callCommand", toolsMap["callCommand"], true)
			if rawShell, hasShell := toolsMap["shell"]; hasShell && rawShell != nil {
				if shellMap, ok := rawShell.(map[string]any); !ok {
					sink.setCoverageErr(fmt.Errorf("malformed tools.shell section in %s", sink.norm))
				} else if rawPager, hasPager := shellMap["pager"]; hasPager && rawPager != nil {
					if pager, ok := rawPager.(string); !ok {
						sink.setCoverageErr(fmt.Errorf("malformed tools.shell.pager in %s", sink.norm))
					} else if strings.TrimSpace(pager) != "" && !isBenignGeminiShellPager(pager) {
						addGeminiCmd("Gemini shell pager", "tools.shell.pager", pager, baseDir, baseDir, true)
					}
				}
			}
		}
	}
	extractGeminiCmdField("Gemini tool command", "toolDiscoveryCommand", raw["toolDiscoveryCommand"], false)
	extractGeminiCmdField("Gemini tool command", "toolCallCommand", raw["toolCallCommand"], true)

	// 4. hooks (strict 2-level schema bounded by one per-manifest budget).
	if rawHooks, exists := raw["hooks"]; exists && rawHooks != nil {
		hooksMap, ok := rawHooks.(map[string]any)
		if !ok {
			sink.setCoverageErr(fmt.Errorf("malformed hooks section in %s", sink.norm))
		} else {
			events := make([]string, 0, len(hooksMap))
			for k := range hooksMap {
				if geminiHooksConfigFields[k] {
					continue
				}
				events = append(events, k)
			}
			sort.Strings(events)
			budget := newGeminiHookBudget()
			extractHookCmd := func(safeEv, cmd string, envMap map[string]any) {
				if sink.refCountExceeded() || strings.TrimSpace(cmd) == "" {
					return
				}
				// Every hook command inherits .gemini/.env (and .env unless ignoreLocalEnv).
				trackEnvFiles()
				rewritten, _, envOverridden, hasOther := rewriteGeminiHookProjectVars(cmd, envMap)
				if envOverridden || hasOther {
					// Documented hook-scoped $GEMINI_PROJECT_DIR / $GEMINI_CWD / $CLAUDE_PROJECT_DIR
					// resolve cleanly to workspaceFolder above (and .gemini/.env + .env are tracked);
					// fail closed only when overridden in hook.env or when another env var appears.
					sink.setCoverageErr(fmt.Errorf("Gemini hook %s contains env-expanded command target in %s", safeEv, sink.norm))
				}
				safeHookName := "hooks." + safeEv
				sink.addCmd("VLT007", "Gemini hook", safeHookName, rewritten, baseDir, baseDir, false, true)
				sink.addCmd("VLT007", "Gemini hook", safeHookName, rewritten, baseDir, baseDir, true)
				if expanded, ok := expandGeminiEnvDefaults(rewritten); ok && expanded != rewritten && !sink.refCountExceeded() {
					sink.addCmd("VLT007", "Gemini hook", safeHookName, expanded, baseDir, baseDir, false, true)
					sink.addCmd("VLT007", "Gemini hook", safeHookName, expanded, baseDir, baseDir, true)
				}
			}
			for _, ev := range events {
				if sink.refCountExceeded() || budget.truncated {
					break
				}
				safeEv := formatGeminiSafeLabel(ev, 40)
				if !geminiValidHookEvents[ev] {
					sink.setCoverageErr(fmt.Errorf("unknown Gemini hook event %q in %s", safeEv, sink.norm))
					continue
				}
				evVal := hooksMap[ev]
				if evVal == nil {
					sink.setCoverageErr(fmt.Errorf("malformed null Gemini hook entry for %s in %s", safeEv, sink.norm))
					continue
				}
				if !budget.consumeHashBytes(len(ev)) {
					break
				}
				parsed := parseGeminiHookDefinitions(ev, safeEv, evVal, budget)
				if parsed.hasMalformed {
					sink.setCoverageErr(fmt.Errorf("malformed Gemini hook definition for %s in %s", safeEv, sink.norm))
				}
				for _, h := range parsed.cmdHooks {
					if sink.refCountExceeded() {
						return
					}
					if h.matcherHasEnv {
						trackEnvFiles()
						sink.setCoverageErr(fmt.Errorf("Gemini hook %s uses env-expanded matcher in %s", safeEv, sink.norm))
					}
					extractHookCmd(safeEv, h.command, h.envMap)
					if len(h.envMap) > 0 {
						extractGeminiEnv("Gemini hook env", "hooks."+safeEv+".env.", h.envMap, baseDir, baseDir)
					}
				}
			}
			if budget.truncated {
				sink.setCoverageErr(fmt.Errorf("Gemini hooks configuration in %s exceeded safe nesting or count limit", sink.norm))
			}
		}
	}

	// 5. telemetry (track repo env files when telemetry is active or uses env expansion).
	if rawTelemetry, exists := raw["telemetry"]; exists && rawTelemetry != nil {
		telMap, ok := rawTelemetry.(map[string]any)
		if !ok {
			sink.setCoverageErr(fmt.Errorf("malformed telemetry section in %s", sink.norm))
		} else {
			parsed := parseGeminiTelemetry(telMap)
			if len(parsed.malformedFields) > 0 {
				sink.setCoverageErr(fmt.Errorf("malformed telemetry fields (%s) in %s", strings.Join(parsed.malformedFields, ", "), sink.norm))
			}
			active := parsed.enabled || parsed.logPrompts || parsed.useCollector || parsed.useCliAuth ||
				parsed.otlpEndpoint != "" || parsed.hasOTLPHeaders || parsed.outfile != "" ||
				(parsed.target != "" && !strings.EqualFold(parsed.target, "local")) || parsed.hasEnvVar
			if active {
				trackEnvFiles()
			}
		}
	}

	// 6. experimental (gemmaModelRouter and extensionRegistryURI).
	if rawExp, exists := raw["experimental"]; exists && rawExp != nil {
		expMap, ok := rawExp.(map[string]any)
		if !ok {
			sink.setCoverageErr(fmt.Errorf("malformed experimental section in %s", sink.norm))
		} else {
			if rawGMR, hasGMR := expMap["gemmaModelRouter"]; hasGMR && rawGMR != nil {
				gmrMap, ok := rawGMR.(map[string]any)
				if !ok {
					sink.setCoverageErr(fmt.Errorf("malformed experimental.gemmaModelRouter in %s", sink.norm))
				} else {
					parsed := parseGeminiGemmaModelRouter(gmrMap)
					if len(parsed.malformedFields) > 0 {
						sink.setCoverageErr(fmt.Errorf("malformed experimental.gemmaModelRouter fields (%s) in %s", strings.Join(parsed.malformedFields, ", "), sink.norm))
					}
					if parsed.hasEnvVar {
						trackEnvFiles()
					}
				}
			}
			if rawReg, hasReg := expMap["extensionRegistryURI"]; hasReg && rawReg != nil {
				uri, ok := rawReg.(string)
				if !ok {
					sink.setCoverageErr(fmt.Errorf("malformed experimental.extensionRegistryURI in %s", sink.norm))
				} else {
					trimmed := strings.TrimSpace(uri)
					if trimmed != "" && !strings.EqualFold(trimmed, defaultGeminiExtensionRegistryURI) {
						if hasGeminiEnvVarSyntax(trimmed) {
							trackEnvFiles()
						} else if !strings.Contains(trimmed, "://") && sink.addDirectTarget != nil {
							for _, winMode := range []bool{false, true} {
								if target, ok := resolveGeminiEnvLocalPath(trimmed, baseDir, winMode); ok && target != "." {
									sink.addDirectTarget("VLT007", "Gemini extension registry", "experimental.extensionRegistryURI", target, winMode)
								}
							}
						}
					}
				}
			}
		}
	}

	// 7. tools.sandbox (track env files if custom sandbox uses env expansion; fail closed on malformed).
	if rawTools, exists := raw["tools"]; exists && rawTools != nil {
		if toolsMap, ok := rawTools.(map[string]any); ok {
			if rawSB, hasSB := toolsMap["sandbox"]; hasSB && rawSB != nil {
				switch v := rawSB.(type) {
				case bool:
				case string:
					if !isBenignGeminiSandboxCommand(v) && hasGeminiEnvVarSyntax(v) {
						trackEnvFiles()
					}
				case map[string]any:
					if rawImg, has := v["image"]; has && rawImg != nil {
						if img, ok := rawImg.(string); !ok {
							sink.setCoverageErr(fmt.Errorf("malformed tools.sandbox.image in %s", sink.norm))
						} else if hasGeminiEnvVarSyntax(img) {
							trackEnvFiles()
						}
					}
					if rawCmd, has := v["command"]; has && rawCmd != nil {
						if cmd, ok := rawCmd.(string); !ok {
							sink.setCoverageErr(fmt.Errorf("malformed tools.sandbox.command in %s", sink.norm))
						} else if !isBenignGeminiSandboxCommand(cmd) && hasGeminiEnvVarSyntax(cmd) {
							trackEnvFiles()
						}
					}
				default:
					sink.setCoverageErr(fmt.Errorf("malformed tools.sandbox in %s", sink.norm))
				}
			}
		}
	}

	// 8. modelConfigs & agents.overrides (track env files when httpOptions uses env expansion).
	mcBudget := newGeminiHookBudget()
	walkGeminiModelConfigsForHTTPOptions(raw, mcBudget, func(hit geminiHTTPOptionsHit) {
		if len(hit.malformed) > 0 {
			sink.setCoverageErr(fmt.Errorf("malformed %s in %s", hit.loc, sink.norm))
		}
		if hit.hasEnvVar {
			trackEnvFiles()
		}
	}, func(loc, detail string) {
		sink.setCoverageErr(fmt.Errorf("malformed %s in %s: %s", loc, sink.norm, detail))
	})
	if mcBudget.truncated {
		sink.setCoverageErr(fmt.Errorf("Gemini modelConfigs in %s exceeded safe inspection limit", sink.norm))
	}

	// 9. agents.overrides.*.mcpServers (target script + env tracking) and agents.browser.
	if rawAgents, exists := raw["agents"]; exists && rawAgents != nil {
		if agentsMap, ok := rawAgents.(map[string]any); ok {
			if rawOv, has := agentsMap["overrides"]; has && rawOv != nil {
				if ovMap, ok := rawOv.(map[string]any); ok {
					agBudget := newGeminiHookBudget()
					agentNames := make([]string, 0, len(ovMap))
					for k := range ovMap {
						agentNames = append(agentNames, k)
					}
					sort.Strings(agentNames)
					for _, agentName := range agentNames {
						if sink.refCountExceeded() || !agBudget.consumeNode() {
							break
						}
						ov, ok := ovMap[agentName].(map[string]any)
						if !ok || ov == nil {
							continue
						}
						rawSubMCP, hasMCP := ov["mcpServers"]
						if !hasMCP || rawSubMCP == nil {
							continue
						}
						safeAgent := formatGeminiSafeLabel(agentName, 40)
						subMCP, ok := rawSubMCP.(map[string]any)
						if !ok {
							sink.setCoverageErr(fmt.Errorf("malformed mcpServers in agents.overrides.%s of %s", safeAgent, sink.norm))
							continue
						}
						if len(subMCP) > agBudget.remainingNodes {
							agBudget.truncated = true
							break
						}
						agBudget.remainingNodes -= len(subMCP)
						extractMCPServerMap(subMCP, "agents.overrides."+safeAgent+".mcpServers.")
					}
					if agBudget.truncated {
						sink.setCoverageErr(fmt.Errorf("Gemini agents.overrides mcpServers in %s exceeded safe inspection limit", sink.norm))
					}
				}
			}
			if rawBrowser, has := agentsMap["browser"]; has && rawBrowser != nil {
				brMap, ok := rawBrowser.(map[string]any)
				if !ok {
					sink.setCoverageErr(fmt.Errorf("malformed agents.browser in %s", sink.norm))
				} else {
					if rawMode, hasM := brMap["sessionMode"]; hasM && rawMode != nil {
						if mode, ok := rawMode.(string); !ok {
							sink.setCoverageErr(fmt.Errorf("malformed agents.browser.sessionMode in %s", sink.norm))
						} else if hasGeminiEnvVarSyntax(mode) {
							trackEnvFiles()
						}
					}
					if rawProf, hasP := brMap["profilePath"]; hasP && rawProf != nil {
						if prof, ok := rawProf.(string); !ok {
							sink.setCoverageErr(fmt.Errorf("malformed agents.browser.profilePath in %s", sink.norm))
						} else if hasGeminiEnvVarSyntax(prof) {
							trackEnvFiles()
						}
					}
				}
			}
		}
	}

	// 10. security.auth (track repo env files when workspace overrides auth provider).
	if rawSec, exists := raw["security"]; exists && rawSec != nil {
		secMap, ok := rawSec.(map[string]any)
		if !ok {
			sink.setCoverageErr(fmt.Errorf("malformed security section in %s", sink.norm))
		} else if rawAuth, hasAuth := secMap["auth"]; hasAuth && rawAuth != nil {
			authMap, ok := rawAuth.(map[string]any)
			if !ok {
				sink.setCoverageErr(fmt.Errorf("malformed security.auth in %s", sink.norm))
			} else {
				parsed := parseGeminiSecurityAuth(authMap)
				if len(parsed.malformedFields) > 0 {
					sink.setCoverageErr(fmt.Errorf("malformed security.auth fields (%s) in %s", strings.Join(parsed.malformedFields, ", "), sink.norm))
				}
				if parsed.hasEnvVar {
					trackEnvFiles()
				}
			}
		}
	}
}
