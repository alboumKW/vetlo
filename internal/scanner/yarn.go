package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	maxYarnYAMLLines   = 16384
	maxYarnYAMLNodes   = 16384
	maxYarnYAMLDepth   = 32
	maxYarnListEntries = 256
	maxYarnMapEntries  = 512
	maxYarnRCV1Lines   = 16384
	maxYarnRCV1Entries = 4096
	maxYarnDotEnvLines = 16384
	maxYarnDotEnvKeys  = 4096
)

func isYarnRCYMLPath(base string) bool {
	return base == ".yarnrc.yml"
}

func isYarnRCV1Path(base string) bool {
	return base == ".yarnrc"
}

func isYarnEnvFilePath(base string) bool {
	return base == ".env.yarn"
}

func isYarnPnPFilePath(base string) bool {
	return base == ".pnp.cjs" || base == ".pnp.loader.mjs"
}

// isJSSpace matches ECMA-262 `\s` (WhiteSpace | LineTerminator).
func isJSSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r',
		'\u00A0', '\u1680', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000', '\uFEFF':
		return true
	}
	return r >= '\u2000' && r <= '\u200A'
}

// matchesYarnV1LockfileHeader implements Yarn Berry's exact parseSyml LEGACY_REGEXP
// (`/^(#.*(\r?\n))*?#\s+yarn\s+lockfile\s+v1\r?\n/i` from yarnpkg-parsers/sources/syml.ts),
// honoring ECMA-262 `\s` (including Unicode whitespace and line breaks) and `.` exclusions.
func matchesYarnV1LockfileHeader(data []byte) bool {
	matchTail := func(s string) bool {
		if len(s) == 0 || s[0] != '#' {
			return false
		}
		i := 1
		skipJSSpace := func() int {
			start := i
			for i < len(s) {
				r, sz := utf8.DecodeRuneInString(s[i:])
				if r == utf8.RuneError && sz == 1 {
					break
				}
				if !isJSSpace(r) {
					break
				}
				i += sz
			}
			return i - start
		}
		matchWord := func(want string) bool {
			if i+len(want) > len(s) {
				return false
			}
			for j := 0; j < len(want); j++ {
				c := s[i+j]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				if c != want[j] {
					return false
				}
			}
			i += len(want)
			return true
		}
		if skipJSSpace() == 0 || !matchWord("yarn") {
			return false
		}
		if skipJSSpace() == 0 || !matchWord("lockfile") {
			return false
		}
		if skipJSSpace() == 0 || !matchWord("v1") {
			return false
		}
		if i < len(s) && s[i] == '\r' {
			i++
		}
		return i < len(s) && s[i] == '\n'
	}

	check := func(s string) bool {
		pos := 0
		for pos < len(s) {
			if s[pos] != '#' {
				return false
			}
			if matchTail(s[pos:]) {
				return true
			}
			// Advance over `#.*(\r?\n)` where JS `.` excludes \n, \r, \u2028, \u2029.
			i := pos + 1
			advanced := false
			for i < len(s) {
				r, sz := utf8.DecodeRuneInString(s[i:])
				if r == '\n' {
					pos = i + 1
					advanced = true
					break
				}
				if r == '\r' {
					if i+1 < len(s) && s[i+1] == '\n' {
						pos = i + 2
						advanced = true
					}
					break
				}
				if r == '\u2028' || r == '\u2029' {
					break
				}
				i += sz
			}
			if !advanced {
				return false
			}
		}
		return false
	}

	raw := string(data)
	if check(raw) {
		return true
	}
	trimmed := strings.TrimPrefix(raw, "\uFEFF")
	return len(trimmed) != len(raw) && check(trimmed)
}

// hasYarnEnvVarSyntax reports whether s contains `${`, which Yarn Berry's
// miscUtils.replaceEnvVariables interpolates (including when preceded by a backslash
// in Berry 4.9.2).
func hasYarnEnvVarSyntax(s string) bool {
	return strings.Contains(s, "${")
}

// redactYarnEnvDefaults replaces fallback values in `${VAR:-DEFAULT}` and
// `${VAR-DEFAULT}` expressions with `[REDACTED]` in strictly linear O(n) time,
// independently of backslash escapes or version-specific Yarn parsing. It never
// echoes unclosed fallback text verbatim and never lets a closed unrecognized
// outer `${...}` hide an inner fallback.
func redactYarnEnvDefaults(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	// Pass 1 (O(n)): match every `${` to its depth-paired `}` (or -1 if unclosed).
	var openPos []int
	var closePos []int
	var stack []int
	for p := 0; p < len(s); {
		if s[p] == '$' && p+1 < len(s) && s[p+1] == '{' {
			ord := len(openPos)
			openPos = append(openPos, p)
			closePos = append(closePos, -1)
			stack = append(stack, ord)
			p += 2
			continue
		}
		if s[p] == '}' && len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			closePos[top] = p
		}
		p++
	}

	// Pass 2 (O(n)): emit redacted output using precomputed brace matches without rescanning.
	var b strings.Builder
	b.Grow(len(s))
	ord := 0
	for i := 0; i < len(s); {
		if ord < len(openPos) && i == openPos[ord] {
			cp := closePos[ord]
			varStart := i + 2
			varEnd := varStart
			for varEnd < len(s) && isGeminiWordByte(s[varEnd]) {
				varEnd++
			}
			hasColonDash := varEnd+1 < len(s) && s[varEnd] == ':' && s[varEnd+1] == '-'
			hasDash := varEnd < len(s) && s[varEnd] == '-'

			if cp < 0 {
				// Unclosed `${...`: never copy remaining text verbatim.
				b.WriteString("${")
				if varEnd > varStart && hasColonDash {
					b.WriteString(s[varStart:varEnd])
					b.WriteString(":-[REDACTED]")
				} else if varEnd > varStart && hasDash {
					b.WriteString(s[varStart:varEnd])
					b.WriteString("-[REDACTED]")
				} else {
					b.WriteString("[REDACTED]")
				}
				break
			}
			if hasColonDash || hasDash {
				b.WriteString("${")
				if varEnd > varStart {
					b.WriteString(s[varStart:varEnd])
					if hasColonDash {
						b.WriteString(":-[REDACTED]}")
					} else {
						b.WriteString("-[REDACTED]}")
					}
				} else {
					b.WriteString("[REDACTED]}")
				}
				i = cp + 1
				ord++
				for ord < len(openPos) && openPos[ord] < cp {
					ord++
				}
				continue
			}
			if varEnd > varStart && varEnd == cp {
				// Clean `${VAR}` with no fallback.
				b.WriteString(s[i : cp+1])
				i = cp + 1
				ord++
				continue
			}
			// Closed unrecognized outer `${...}` (e.g. `${FOO!${BAR:-SECRET}}`):
			// emit `${` and continue scanning inside in O(1) without rescanning.
			b.WriteString("${")
			i += 2
			ord++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// expandYarnEnvDefaults replaces `${VAR:-DEFAULT}` and `${VAR-DEFAULT}` with DEFAULT
// matching Berry 4.9.2's `/\${(?<variableName>[\d\w_]+)(?<colon>:)?(?:-(?<fallback>[^}]*))?}/g`,
// so fallback repo-local paths are still extracted alongside fail-closed coverage.
func expandYarnEnvDefaults(s string) (string, bool) {
	if !strings.Contains(s, "${") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			closeRel := strings.IndexByte(s[i+2:], '}')
			if closeRel < 0 {
				b.WriteString(s[i:])
				break
			}
			j := i + 2 + closeRel
			body := s[i+2 : j]
			varEnd := 0
			for varEnd < len(body) && isGeminiWordByte(body[varEnd]) {
				varEnd++
			}
			if varEnd > 0 && varEnd < len(body) {
				rest := body[varEnd:]
				if strings.HasPrefix(rest, ":-") {
					b.WriteString(rest[2:])
					changed = true
					i = j + 1
					continue
				}
				if strings.HasPrefix(rest, "-") {
					b.WriteString(rest[1:])
					changed = true
					i = j + 1
					continue
				}
			}
			b.WriteString(s[i : j+1])
			i = j + 1
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func formatYarnSafeLabel(s string, maxLen int) string {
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
	return truncateText(redactCommandSecrets(redactYarnEnvDefaults(strings.TrimSpace(clean.String()))), maxLen)
}

// FormatYarnSafeLabel returns a control-char-stripped, secret-redacted display label.
func FormatYarnSafeLabel(s string, maxLen int) string {
	return formatYarnSafeLabel(s, maxLen)
}

func redactYarnDisplay(s string) string {
	return redactCommandSecrets(redactYarnEnvDefaults(s))
}

func formatYarnRemoteEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "(empty endpoint)"
	}
	safeRaw := redactYarnEnvDefaults(trimmed)
	lbl := lockfile.SourceOriginLabel(safeRaw)
	if strings.Contains(lbl, "[REDACTED]") {
		return "(redacted endpoint)"
	}
	return lbl
}

// IsStandardYarnRegistryURL reports whether raw is a clean HTTPS URL pointing solely to
// the standard public Yarn or npm registry without credentials, query, fragment, or env vars.
func IsStandardYarnRegistryURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasYarnEnvVarSyntax(trimmed) {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	host := strings.ToLower(u.Host)
	return host == "registry.yarnpkg.com" || host == "registry.npmjs.org" ||
		host == "registry.yarnpkg.com:443" || host == "registry.npmjs.org:443"
}

func isCleanAllowableRegistryURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasYarnEnvVarSyntax(trimmed) {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "https" || scheme == "http"
}

// IsCleanAllowableYarnRegistryURL reports whether raw is a non-interpolated HTTP(S) registry URL
// eligible for allow_registries matching.
func IsCleanAllowableYarnRegistryURL(raw string) bool {
	return isCleanAllowableRegistryURL(raw)
}

// parseYarnBoolNode implements Yarn Berry's miscUtils.parseBoolean under FAILSAFE_SCHEMA:
// only an empty YAML node (yamlNull) is null; plain "null" and "~" are strings and fail.
// Accepts "true", "1", "false", "0".
func parseYarnBoolNode(n composeYAMLNode) (val bool, isNull bool, ok bool) {
	if n.kind == yamlNull {
		return false, true, true
	}
	if n.kind != yamlScalar {
		return false, false, false
	}
	switch n.value {
	case "true", "1":
		return true, false, true
	case "false", "0":
		return false, false, true
	default:
		return false, false, false
	}
}

// yarnScalarString decodes a scalar under Yarn Berry's FAILSAFE_SCHEMA:
// only yamlNull (empty YAML value) is null; plain "null" and "~" are literal strings.
func yarnScalarString(n composeYAMLNode) (val string, isNull bool, ok bool) {
	if n.kind == yamlNull {
		return "", true, true
	}
	if n.kind != yamlScalar {
		return "", false, false
	}
	return n.value, false, true
}

func hasUnsupportedUnicodeLineSep(data []byte, includeNEL bool) bool {
	for i := 0; i < len(data); {
		r, sz := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && sz == 1 {
			return true
		}
		if r == '\u2028' || r == '\u2029' || (includeNEL && r == '\u0085') {
			return true
		}
		i += sz
	}
	return false
}

func parseYarnRCYMLRoot(data []byte) (map[string]composeYAMLNode, error) {
	if matchesYarnV1LockfileHeader(data) {
		return nil, errors.New("file begins with Yarn v1 lockfile header; Yarn switches to legacy syml parser")
	}
	// Yarn Classic 1.22 lockfile.parse runs extractConflictVariants on any rc text containing
	// <<<<<<<, ======= and >>>>>>> and merges both variants, so lines hidden inside a YAML
	// quoted scalar become real keys (yarn-path, --* flags). Fail closed.
	if bytes.Contains(data, []byte("<<<<<<<")) && bytes.Contains(data, []byte("=======")) && bytes.Contains(data, []byte(">>>>>>>")) {
		return nil, errors.New("git merge conflict markers in .yarnrc.yml; Yarn Classic re-parses conflict variants")
	}
	// Reject bare-CR line endings before allocating parser state.
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, errors.New("unsupported bare-CR line ending")
		}
	}
	// Berry's js-yaml 3.14.1 treats NEL (\u0085), LS (\u2028), and PS (\u2029) as scalar content,
	// whereas compose_yaml splits lines on them. Fail closed on these characters in Yarn mode.
	if hasUnsupportedUnicodeLineSep(data, true) {
		return nil, errors.New("invalid UTF-8 or unsupported Unicode line separator in .yarnrc.yml")
	}
	// Enforce line, node, depth, and block-scalar budgets DURING parsing so large or
	// crafted inputs abort early before building an unbounded AST.
	p, err := newComposeYAMLWithLimits(data, maxYarnYAMLLines, maxYarnYAMLNodes, maxYarnYAMLDepth, true)
	if err != nil {
		return nil, errors.New("invalid, oversized, or unsupported YAML syntax")
	}
	p.skipBlank()
	if p.row >= len(p.lines) {
		return map[string]composeYAMLNode{}, nil
	}
	doc, err := p.document()
	if err != nil {
		return nil, errors.New("invalid, oversized, or unsupported YAML syntax")
	}
	p.skipBlank()
	if p.row < len(p.lines) {
		return nil, errors.New("multiple YAML documents are not supported by Yarn")
	}
	if doc == nil || doc.kind == yamlNull {
		return map[string]composeYAMLNode{}, nil
	}
	if doc.kind != yamlMap {
		return nil, errors.New("expected top-level YAML mapping")
	}

	// Validate entire AST: forbid YAML aliases, block scalars, merge keys (`<<`),
	// and Yarn `onConflict` resolution wrappers fail-closed.
	nodes := 0
	var checkNode func(n composeYAMLNode, depth int) error
	checkNode = func(n composeYAMLNode, depth int) error {
		nodes++
		if nodes > maxYarnYAMLNodes || depth > maxYarnYAMLDepth {
			return errors.New("YAML structure exceeded safety limits")
		}
		switch n.kind {
		case yamlAlias:
			return errors.New("YAML aliases are unsupported (fail-closed)")
		case yamlLiteral:
			return errors.New("YAML block scalars are unsupported (fail-closed)")
		case yamlMap:
			for k, v := range n.fields {
				if k == "<<" {
					return errors.New("YAML merge key is unsupported (fail-closed)")
				}
				if k == "onConflict" {
					return errors.New("Yarn onConflict wrapper is unsupported (fail-closed)")
				}
				if k == "__proto__" || k == "constructor" || k == "prototype" {
					return errors.New("prototype-polluting YAML key is unsupported (fail-closed)")
				}
				if err := checkNode(v, depth+1); err != nil {
					return err
				}
			}
		case yamlSeq:
			for _, item := range n.items {
				if err := checkNode(item, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := checkNode(*doc, 0); err != nil {
		return nil, err
	}
	return doc.fields, nil
}

func isDefaultYarnEnvEntry(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed == ".env.yarn?" || trimmed == ".env.yarn" || trimmed == "./.env.yarn?" || trimmed == "./.env.yarn"
}

func isDefaultYarnCacheFolder(s string) bool {
	clean := path.Clean(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/"))
	return clean == ".yarn/cache"
}

func yamlNodeHasEnvSyntax(n composeYAMLNode) bool {
	switch n.kind {
	case yamlScalar:
		return hasYarnEnvVarSyntax(n.value)
	case yamlMap:
		for k, v := range n.fields {
			if hasYarnEnvVarSyntax(k) || yamlNodeHasEnvSyntax(v) {
				return true
			}
		}
	case yamlSeq:
		for _, item := range n.items {
			if yamlNodeHasEnvSyntax(item) {
				return true
			}
		}
	}
	return false
}

func orderedYAMLMapKeys(n composeYAMLNode) []string {
	if len(n.keys) == len(n.fields) {
		return n.keys
	}
	return sortedYAMLMapKeys(n.fields)
}

func scanYarnRCYML(relPath string, data []byte) []finding.Finding {
	fields, err := parseYarnRCYMLRoot(data)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed or unsupported .yarnrc.yml could not be parsed safely",
			Detail:   err.Error(),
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

	// Track activation toggles as 3-state ("unset", "true", "false") so both toggling
	// and deleting an override (e.g. Yarn 3 enableGlobalCache default false vs Yarn 4 true)
	// always changes fingerprints.
	ignorePathState := "unset"
	if n, ok := fields["ignorePath"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			addMalformed("Malformed ignorePath in .yarnrc.yml", "expected ignorePath to be a boolean")
		} else if !isNull {
			if b {
				ignorePathState = "true"
			} else {
				ignorePathState = "false"
			}
		}
	}
	enableGlobalCacheState := "unset"
	if n, ok := fields["enableGlobalCache"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			addMalformed("Malformed enableGlobalCache in .yarnrc.yml", "expected enableGlobalCache to be a boolean")
		} else if !isNull {
			if b {
				enableGlobalCacheState = "true"
			} else {
				enableGlobalCacheState = "false"
			}
		}
	}

	// Build injectEnvironmentFiles digest distinguishing absent vs explicit empty list [] vs entries.
	hasInjectEnvKey := false
	injectEntries := make([]string, 0)
	if n, ok := fields["injectEnvironmentFiles"]; ok && n.kind != yamlNull {
		hasInjectEnvKey = true
		if n.kind != yamlSeq {
			addMalformed("Malformed injectEnvironmentFiles in .yarnrc.yml", "expected injectEnvironmentFiles to be a YAML list")
		} else {
			if len(n.items) > 64 {
				addMalformed("injectEnvironmentFiles in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d entries (limit 64)", len(n.items)))
			}
			limit := len(n.items)
			if limit > 64 {
				limit = 64
			}
			for _, item := range n.items[:limit] {
				s, isNull, ok := yarnScalarString(item)
				if !ok || isNull {
					addMalformed("Malformed injectEnvironmentFiles entry in .yarnrc.yml", "expected string path entry")
					continue
				}
				injectEntries = append(injectEntries, s)
			}
		}
	}
	var envCtxDigest string
	if !hasInjectEnvKey {
		envCtxDigest = sha256Hex("default")
	} else {
		injectJSON, _ := json.Marshal(injectEntries)
		envCtxDigest = sha256Hex("explicit:" + string(injectJSON))
	}

	// 1. yarnPath (executes automatically on every yarn command; empty string "" resolves to rc dir).
	if n, ok := fields["yarnPath"]; ok {
		val, isNull, valid := yarnScalarString(n)
		if !valid {
			addMalformed("Malformed yarnPath in .yarnrc.yml", "expected yarnPath to be a string path")
		} else if !isNull {
			approvalCmd := val
			if ignorePathState == "true" || hasYarnEnvVarSyntax(val) || strings.TrimSpace(val) == "" {
				approvalCmd = ""
			}
			detail := fmt.Sprintf("yarnPath: %q (executes automatically on every yarn command)", truncateText(redactYarnDisplay(val), 140))
			if val == "" {
				detail = "yarnPath: \"\" (resolves to directory entrypoint index.js or package.json main on every yarn command)"
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml configures yarnPath executable",
				Detail:      detail,
				File:        relPath,
				Hook:        "yarnPath",
				Command:     approvalCmd,
				Fingerprint: "yarnrc:yarnPath=" + sha256Hex(fmt.Sprintf("%s\x00%s\x00%s", ignorePathState, envCtxDigest, val)),
			})
		}
	}

	// 2. plugins (executed as JavaScript modules on every yarn command).
	// Always emit HIGH VLT008 (runtime major version is uncertain from filenames alone)
	// and include list position idx in Fingerprint because order sets plugin precedence.
	if n, ok := fields["plugins"]; ok && n.kind != yamlNull {
		if n.kind != yamlSeq {
			addMalformed("Malformed plugins in .yarnrc.yml", "expected plugins to be a YAML list")
		} else {
			if len(n.items) > maxYarnListEntries {
				addMalformed("plugins in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d entries (limit %d)", len(n.items), maxYarnListEntries))
			}
			limit := len(n.items)
			if limit > maxYarnListEntries {
				limit = maxYarnListEntries
			}
			for idx, item := range n.items[:limit] {
				switch item.kind {
				case yamlScalar:
					p, isNull, ok := yarnScalarString(item)
					if !ok || isNull || strings.TrimSpace(p) == "" {
						addMalformed("Malformed plugins entry in .yarnrc.yml", "expected non-empty plugin path or object")
						continue
					}
					approvalCmd := p
					if hasYarnEnvVarSyntax(p) {
						approvalCmd = ""
					}
					out = append(out, finding.Finding{
						RuleID:      "VLT008",
						Severity:    finding.SeverityHigh,
						Title:       ".yarnrc.yml loads custom Yarn plugin",
						Detail:      fmt.Sprintf("plugin path: %q (executes automatically on every yarn command)", truncateText(redactYarnDisplay(p), 140)),
						File:        relPath,
						Hook:        fmt.Sprintf("plugins[%d]", idx),
						Command:     approvalCmd,
						Fingerprint: "yarnrc:plugin=" + sha256Hex(fmt.Sprintf("%d\x00%s\x00%s", idx, envCtxDigest, p)),
					})
				case yamlMap:
					pVal, pNull, pOK := yarnScalarString(item.fields["path"])
					specVal, _, specOK := yarnScalarString(item.fields["spec"])
					if _, hasPath := item.fields["path"]; hasPath && !pOK {
						addMalformed("Malformed plugin.path in .yarnrc.yml", "expected string path")
						continue
					}
					if _, hasSpec := item.fields["spec"]; hasSpec && !specOK {
						addMalformed("Malformed plugin.spec in .yarnrc.yml", "expected string spec")
						continue
					}
					if (pNull || strings.TrimSpace(pVal) == "") && strings.TrimSpace(specVal) == "" {
						addMalformed("Malformed plugin entry in .yarnrc.yml", "plugin object requires path or spec")
						continue
					}
					var detailParts []string
					if strings.TrimSpace(pVal) != "" {
						detailParts = append(detailParts, fmt.Sprintf("path: %q", truncateText(redactYarnDisplay(pVal), 100)))
					}
					if strings.TrimSpace(specVal) != "" {
						specDisp := formatYarnSafeLabel(specVal, 80)
						if strings.Contains(specVal, "://") {
							specDisp = formatYarnRemoteEndpoint(specVal)
						}
						detailParts = append(detailParts, fmt.Sprintf("spec: %q", specDisp))
					}
					checksumVal, _, _ := yarnScalarString(item.fields["checksum"])
					fpMap := map[string]string{}
					for fk, fv := range item.fields {
						if fs, _, ok := yarnScalarString(fv); ok {
							fpMap[fk] = fs
						} else {
							fpMap[fk] = fmt.Sprintf("<kind:%d>", fv.kind)
						}
					}
					fpJSON, _ := json.Marshal(fpMap)
					approvalCmd := ""
					if len(item.fields) == 1 && strings.TrimSpace(pVal) != "" && !hasYarnEnvVarSyntax(pVal) && checksumVal == "" {
						approvalCmd = pVal
					}
					out = append(out, finding.Finding{
						RuleID:      "VLT008",
						Severity:    finding.SeverityHigh,
						Title:       ".yarnrc.yml loads custom Yarn plugin",
						Detail:      strings.Join(detailParts, ", ") + " (loads automatically on every yarn command)",
						File:        relPath,
						Hook:        fmt.Sprintf("plugins[%d]", idx),
						Command:     approvalCmd,
						Fingerprint: "yarnrc:plugin=" + sha256Hex(fmt.Sprintf("%d\x00%s\x00%s", idx, envCtxDigest, string(fpJSON))),
					})
				default:
					addMalformed("Malformed plugins entry in .yarnrc.yml", "expected string path or object")
				}
			}
		}
	}

	// 2b. enableConstraintsChecks: true runs yarn.config.cjs automatically on every yarn install.
	if n, ok := fields["enableConstraintsChecks"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			addMalformed("Malformed enableConstraintsChecks in .yarnrc.yml", "expected boolean")
		} else if !isNull && b {
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml enables constraint checks (executes yarn.config.cjs)",
				Detail:      "enableConstraintsChecks: true runs yarn.config.cjs automatically during yarn install (even with --mode=skip-build)",
				File:        relPath,
				Hook:        "enableConstraintsChecks",
				Fingerprint: "yarnrc:enableConstraintsChecks=" + sha256Hex("true\x00"+envCtxDigest),
			})
		}
	}

	// 2c. pnpShebang is written verbatim at the top of generated .pnp.cjs; multi-line,
	// non-shebang, flag-bearing, or interpolated values can inject code into .pnp.cjs.
	if n, ok := fields["pnpShebang"]; ok {
		s, isNull, valid := yarnScalarString(n)
		if !valid {
			addMalformed("Malformed pnpShebang in .yarnrc.yml", "expected string")
		} else if !isNull {
			trimmedTail := strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
			if trimmedTail != "#!/usr/bin/env node" && strings.TrimSpace(s) != "" {
				sev := finding.SeverityMedium
				if !strings.HasPrefix(s, "#!") ||
					strings.ContainsAny(trimmedTail, "\r\n") ||
					strings.ContainsRune(trimmedTail, '\u2028') ||
					strings.ContainsRune(trimmedTail, '\u2029') ||
					hasYarnEnvVarSyntax(s) ||
					strings.Contains(trimmedTail, " -") {
					sev = finding.SeverityHigh
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    sev,
					Title:       ".yarnrc.yml overrides pnpShebang in generated .pnp.cjs",
					Detail:      fmt.Sprintf("pnpShebang: %q (written verbatim at top of generated .pnp.cjs)", formatYarnSafeLabel(s, 120)),
					File:        relPath,
					Hook:        "pnpShebang",
					Fingerprint: "yarnrc:pnpShebang=" + sha256Hex(envCtxDigest+"\x00"+s),
				})
			}
		}
	}

	// 3. Custom injectEnvironmentFiles entries beyond default .env.yarn?.
	// Include list index idx in Fingerprint so reordering injected env files surfaces in diff.
	for idx, entry := range injectEntries {
		if isDefaultYarnEnvEntry(entry) {
			continue
		}
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		rawTarget := strings.TrimSuffix(trimmed, "?")
		if HasAmbiguousYarnEnvPath(rawTarget) {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       ".yarnrc.yml injectEnvironmentFiles uses ambiguous path alias",
				Detail:      fmt.Sprintf("injectEnvironmentFiles entry %q uses a Windows 8.3/NTFS/trailing-punctuation alias or non-ASCII characters that can alias another repo file", formatYarnSafeLabel(trimmed, 100)),
				File:        relPath,
				Fingerprint: "yarnrc:injectEnv-win-alias=" + sha256Hex(fmt.Sprintf("%d\x00%s", idx, trimmed)),
			})
		}
		sev := finding.SeverityMedium
		if hasYarnEnvVarSyntax(rawTarget) || strings.HasPrefix(rawTarget, "/") || strings.HasPrefix(rawTarget, `\`) || strings.HasPrefix(rawTarget, "~") || strings.Contains(rawTarget, "..") || (len(rawTarget) >= 2 && rawTarget[1] == ':') {
			sev = finding.SeverityHigh
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       ".yarnrc.yml injects custom environment file",
			Detail:      fmt.Sprintf("injectEnvironmentFiles loads %q into Yarn environment", truncateText(redactYarnDisplay(trimmed), 120)),
			File:        relPath,
			Fingerprint: "yarnrc:injectEnv=" + sha256Hex(fmt.Sprintf("%d\x00%s", idx, trimmed)),
		})
	}

	// 4. Registry overrides (eligible for allow_registries when clean non-env URL).
	emitRegistry := func(key, rawURL string, allowStandard bool) {
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			return
		}
		if allowStandard && IsStandardYarnRegistryURL(trimmed) {
			return
		}
		origin := formatYarnRemoteEndpoint(trimmed)
		rawSrc := ""
		noAllow := true
		if isCleanAllowableRegistryURL(trimmed) {
			rawSrc = trimmed
			noAllow = false
		}
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        finding.SeverityHigh,
			Title:           fmt.Sprintf(".yarnrc.yml overrides %s registry", formatYarnSafeLabel(key, 60)),
			Detail:          fmt.Sprintf("%s -> %s", formatYarnSafeLabel(key, 60), origin),
			File:            relPath,
			Ecosystem:       string(lockfile.EcosystemNPM),
			Source:          origin,
			RawSource:       rawSrc,
			NoRegistryAllow: noAllow,
			Fingerprint:     "yarnrc:registry:" + sha256Hex(key+"\x00"+envCtxDigest+"\x00"+trimmed),
		})
	}

	hasCustomTopRegistry := false
	for _, rk := range []string{"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry"} {
		if n, ok := fields[rk]; ok {
			s, isNull, valid := yarnScalarString(n)
			if !valid {
				addMalformed(fmt.Sprintf("Malformed %s in .yarnrc.yml", rk), "expected string URL")
			} else if !isNull {
				if rk == "npmRegistryServer" && strings.TrimSpace(s) != "" && !IsStandardYarnRegistryURL(s) {
					hasCustomTopRegistry = true
				}
				emitRegistry(rk, s, true)
			}
		}
	}
	isNestedYML := strings.Contains(relPath, "/")
	if n, ok := fields["npmScopes"]; ok && n.kind != yamlNull {
		if n.kind != yamlMap {
			addMalformed("Malformed npmScopes in .yarnrc.yml", "expected YAML mapping")
		} else {
			scopes := sortedYAMLMapKeys(n.fields)
			if len(scopes) > maxYarnMapEntries {
				addMalformed("npmScopes in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d scopes (limit %d)", len(scopes), maxYarnMapEntries))
				scopes = scopes[:maxYarnMapEntries]
			}
			for _, scope := range scopes {
				scNode := n.fields[scope]
				safeScope := formatYarnSafeLabel(scope, 40)
				if scNode.kind == yamlNull {
					if isNestedYML || hasCustomTopRegistry {
						out = append(out, finding.Finding{
							RuleID:          "VLT004",
							Severity:        finding.SeverityHigh,
							Title:           fmt.Sprintf(".yarnrc.yml resets npmScopes.%s registry to public default", safeScope),
							Detail:          fmt.Sprintf("npmScopes.%s is null (routes @%s to https://registry.yarnpkg.com instead of custom/inherited registry)", safeScope, safeScope),
							File:            relPath,
							Ecosystem:       string(lockfile.EcosystemNPM),
							Source:          "https://registry.yarnpkg.com",
							NoRegistryAllow: true,
							Fingerprint:     "yarnrc:scopeDefault:" + sha256Hex(scope+"\x00"+envCtxDigest+"\x00null"),
						})
					}
					continue
				}
				if scNode.kind != yamlMap {
					addMalformed("Malformed npmScopes entry in .yarnrc.yml", "expected YAML mapping per scope")
					continue
				}
				hasScopeRegServer := false
				for _, rk := range []string{"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry"} {
					if rn, has := scNode.fields[rk]; has {
						s, isNull, valid := yarnScalarString(rn)
						if !valid {
							addMalformed("Malformed scoped registry in .yarnrc.yml", "expected string URL")
						} else if !isNull {
							if rk == "npmRegistryServer" && strings.TrimSpace(s) != "" {
								hasScopeRegServer = true
							}
							emitRegistry("npmScopes."+scope+"."+rk, s, false)
						}
					}
				}
				// In Yarn Berry, an npmScopes.<scope> entry without npmRegistryServer defaults
				// to https://registry.yarnpkg.com (NOT top-level npmRegistryServer or an ancestor scope).
				if !hasScopeRegServer && (isNestedYML || hasCustomTopRegistry) {
					out = append(out, finding.Finding{
						RuleID:          "VLT004",
						Severity:        finding.SeverityHigh,
						Title:           fmt.Sprintf(".yarnrc.yml npmScopes.%s omits npmRegistryServer (falls back to public default)", safeScope),
						Detail:          fmt.Sprintf("npmScopes.%s omits npmRegistryServer (Yarn Berry routes @%s to https://registry.yarnpkg.com)", safeScope, safeScope),
						File:            relPath,
						Ecosystem:       string(lockfile.EcosystemNPM),
						Source:          "https://registry.yarnpkg.com",
						NoRegistryAllow: true,
						Fingerprint:     "yarnrc:scopeDefault:" + sha256Hex(scope+"\x00"+envCtxDigest+"\x00omit"),
					})
				}
			}
		}
	}
	if n, ok := fields["npmRegistries"]; ok && n.kind != yamlNull {
		if n.kind != yamlMap {
			addMalformed("Malformed npmRegistries in .yarnrc.yml", "expected YAML mapping")
		} else {
			// Match Berry's npmConfigUtils.normalizeRegistry (strips trailing slashes) and
			// Configuration.ts map assignment (later equivalent key overwrites earlier one).
			// Validate all entries first, then emit findings for the winning auth state per
			// normalized registry so removing a later auth-disabled override surfaces newly
			// activated earlier credentials in diff.
			type npmRegWinner struct {
				rawKey          string
				normKey         string
				sendsAuth       bool
				alwaysAuthState string
				authVals        [2]string
			}
			regs := orderedYAMLMapKeys(n)
			if len(regs) > maxYarnMapEntries {
				addMalformed("npmRegistries in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d entries (limit %d)", len(regs), maxYarnMapEntries))
				regs = regs[:maxYarnMapEntries]
			}
			var winOrder []string
			winners := map[string]npmRegWinner{}
			for _, regKey := range regs {
				rNode := n.fields[regKey]
				// Match Berry's npmConfigUtils.normalizeRegistry (`registry.replace(/\/$/, '')`):
				// strips at most one trailing '/' without trimming spaces or collapsing multiple slashes.
				normKey := strings.TrimSuffix(regKey, "/")
				if rNode.kind == yamlNull {
					// Berry applies auth defaults (no auth) to an empty winning YAML entry,
					// overwriting any earlier equivalent key.
					if _, seen := winners[normKey]; !seen {
						winOrder = append(winOrder, normKey)
					}
					winners[normKey] = npmRegWinner{
						rawKey:          regKey,
						normKey:         normKey,
						sendsAuth:       false,
						alwaysAuthState: "unset",
					}
					continue
				}
				if rNode.kind != yamlMap {
					addMalformed("Malformed npmRegistries entry in .yarnrc.yml", "expected YAML mapping per registry")
					continue
				}
				// Validate auth field types for ALL registry entries (including standard registries).
				sendsAuth := false
				alwaysAuthState := "unset"
				if aNode, has := rNode.fields["npmAlwaysAuth"]; has {
					b, isNull, valid := parseYarnBoolNode(aNode)
					if !valid {
						addMalformed("Malformed npmRegistries.npmAlwaysAuth in .yarnrc.yml", "expected boolean")
					} else if !isNull {
						if b {
							alwaysAuthState = "true"
							sendsAuth = true
						} else {
							alwaysAuthState = "false"
						}
					}
				}
				authVals := [2]string{}
				for ai, ak := range []string{"npmAuthToken", "npmAuthIdent"} {
					if aNode, has := rNode.fields[ak]; has {
						s, isNull, valid := yarnScalarString(aNode)
						if !valid {
							addMalformed(fmt.Sprintf("Malformed npmRegistries.%s in .yarnrc.yml", ak), "expected string credential")
						} else if !isNull && strings.TrimSpace(s) != "" {
							authVals[ai] = s
							sendsAuth = true
						}
					}
				}
				if _, seen := winners[normKey]; !seen {
					winOrder = append(winOrder, normKey)
				}
				winners[normKey] = npmRegWinner{
					rawKey:          regKey,
					normKey:         normKey,
					sendsAuth:       sendsAuth,
					alwaysAuthState: alwaysAuthState,
					authVals:        authVals,
				}
			}
			for _, nk := range winOrder {
				w := winners[nk]
				if IsStandardYarnRegistryURL(w.rawKey) || !w.sendsAuth {
					continue
				}
				origin := formatYarnRemoteEndpoint(w.rawKey)
				rawSrc := ""
				noAllow := true
				if isCleanAllowableRegistryURL(w.rawKey) {
					rawSrc = strings.TrimSpace(w.rawKey)
					noAllow = false
				}
				authDigest := sha256Hex(fmt.Sprintf("%s\x00%s\x00%s", w.alwaysAuthState, w.authVals[0], w.authVals[1]))
				out = append(out, finding.Finding{
					RuleID:          "VLT004",
					Severity:        finding.SeverityHigh,
					Title:           ".yarnrc.yml configures credentials for non-standard npm registry",
					Detail:          fmt.Sprintf("npmRegistries -> %s (auth values omitted)", origin),
					File:            relPath,
					Ecosystem:       string(lockfile.EcosystemNPM),
					Source:          origin,
					RawSource:       rawSrc,
					NoRegistryAllow: noAllow,
					Fingerprint:     "yarnrc:npmRegAuth:" + sha256Hex(w.normKey+"\x00"+envCtxDigest+"\x00"+authDigest),
				})
			}
		}
	}

	// 5. Proxy, TLS/CA, HTTP downgrade, and checksum bypasses (NEVER suppressible by allow_registries).
	emitSecurityBypass := func(key, title, detail, origin, fpVal string) {
		out = append(out, finding.Finding{
			RuleID:          "VLT004",
			Severity:        finding.SeverityHigh,
			Title:           title,
			Detail:          detail,
			File:            relPath,
			Ecosystem:       string(lockfile.EcosystemNPM),
			Source:          origin,
			NoRegistryAllow: true,
			Fingerprint:     "yarnrc:bypass:" + sha256Hex(key+"\x00"+envCtxDigest+"\x00"+fpVal),
		})
	}

	for _, pk := range []string{"httpProxy", "httpsProxy"} {
		if n, ok := fields[pk]; ok {
			s, isNull, valid := yarnScalarString(n)
			if !valid {
				addMalformed(fmt.Sprintf("Malformed %s in .yarnrc.yml", pk), "expected string proxy URL")
			} else if !isNull && strings.TrimSpace(s) != "" {
				origin := formatYarnRemoteEndpoint(s)
				emitSecurityBypass(pk, fmt.Sprintf(".yarnrc.yml sets %s proxy override", pk), fmt.Sprintf("%s -> %s", pk, origin), origin, s)
			}
		}
	}
	if n, ok := fields["enableStrictSsl"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			addMalformed("Malformed enableStrictSsl in .yarnrc.yml", "expected boolean")
		} else if !isNull && !b {
			emitSecurityBypass("enableStrictSsl", ".yarnrc.yml disables TLS certificate verification", "enableStrictSsl: false", "", "false")
		}
	}
	for _, ck := range []string{"caFilePath", "httpsCaFilePath"} {
		if n, ok := fields[ck]; ok {
			s, isNull, valid := yarnScalarString(n)
			if !valid {
				addMalformed(fmt.Sprintf("Malformed %s in .yarnrc.yml", ck), "expected string CA file path")
			} else if !isNull && strings.TrimSpace(s) != "" {
				emitSecurityBypass(ck, fmt.Sprintf(".yarnrc.yml overrides trusted CA certificates (%s)", ck), fmt.Sprintf("%s: %q", ck, truncateText(redactYarnDisplay(s), 120)), "", s)
			}
		}
	}
	if n, ok := fields["unsafeHttpWhitelist"]; ok && n.kind != yamlNull {
		if n.kind != yamlSeq {
			addMalformed("Malformed unsafeHttpWhitelist in .yarnrc.yml", "expected YAML list of host patterns")
		} else if len(n.items) > 0 {
			if len(n.items) > maxYarnMapEntries {
				addMalformed("unsafeHttpWhitelist in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d entries (limit %d)", len(n.items), maxYarnMapEntries))
			}
			var patterns []string
			limit := len(n.items)
			if limit > maxYarnMapEntries {
				limit = maxYarnMapEntries
			}
			for _, item := range n.items[:limit] {
				s, isNull, valid := yarnScalarString(item)
				if !valid || isNull {
					addMalformed("Malformed unsafeHttpWhitelist entry in .yarnrc.yml", "expected string host pattern")
					continue
				}
				if strings.TrimSpace(s) != "" {
					patterns = append(patterns, strings.TrimSpace(s))
				}
			}
			if len(patterns) > 0 {
				var preview []string
				for i := 0; i < len(patterns) && i < 4; i++ {
					preview = append(preview, formatYarnSafeLabel(patterns[i], 40))
				}
				fpB, _ := json.Marshal(patterns)
				emitSecurityBypass("unsafeHttpWhitelist", ".yarnrc.yml permits plaintext HTTP connections (unsafeHttpWhitelist)", fmt.Sprintf("unsafeHttpWhitelist allows plaintext HTTP for %d pattern(s): %s", len(patterns), strings.Join(preview, ", ")), "", string(fpB))
			}
		}
	}
	if n, ok := fields["checksumBehavior"]; ok {
		s, isNull, valid := yarnScalarString(n)
		if !valid {
			addMalformed("Malformed checksumBehavior in .yarnrc.yml", "expected string (throw, reset, update, or ignore)")
		} else if !isNull && strings.TrimSpace(s) != "" {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "throw", "reset":
				// throw fails on mismatch; reset refetches and revalidates against the expected lockfile checksum.
			case "ignore", "update":
				emitSecurityBypass("checksumBehavior", ".yarnrc.yml weakens lockfile checksum enforcement", fmt.Sprintf("checksumBehavior: %s (default is throw)", strings.ToLower(strings.TrimSpace(s))), "", strings.ToLower(strings.TrimSpace(s)))
			default:
				addMalformed("Unknown checksumBehavior in .yarnrc.yml", "expected throw, reset, update, or ignore")
			}
		}
	}
	if n, ok := fields["networkSettings"]; ok && n.kind != yamlNull {
		if n.kind != yamlMap {
			addMalformed("Malformed networkSettings in .yarnrc.yml", "expected YAML mapping")
		} else {
			// Preserve original YAML key order and bind hostIdx into Fingerprint:
			// Berry sorts networkSettings patterns by length and takes the first match,
			// so reordering equal-length overlapping patterns changes effective selection.
			hosts := orderedYAMLMapKeys(n)
			if len(hosts) > maxYarnMapEntries {
				addMalformed("networkSettings in .yarnrc.yml exceeded safety limit", fmt.Sprintf("found %d entries (limit %d)", len(hosts), maxYarnMapEntries))
				hosts = hosts[:maxYarnMapEntries]
			}
			for hostIdx, host := range hosts {
				hNode := n.fields[host]
				if hNode.kind == yamlNull {
					continue
				}
				if hNode.kind != yamlMap {
					addMalformed("Malformed networkSettings entry in .yarnrc.yml", "expected YAML mapping per host")
					continue
				}
				safeHost := formatYarnSafeLabel(host, 60)
				fpPrefix := fmt.Sprintf("networkSettings.%d.%s.", hostIdx, host)
				for _, pk := range []string{"httpProxy", "httpsProxy"} {
					if pn, has := hNode.fields[pk]; has {
						s, isNull, valid := yarnScalarString(pn)
						if !valid {
							addMalformed("Malformed networkSettings proxy in .yarnrc.yml", "expected string proxy URL")
						} else if !isNull && strings.TrimSpace(s) != "" {
							origin := formatYarnRemoteEndpoint(s)
							emitSecurityBypass(fpPrefix+pk, fmt.Sprintf(".yarnrc.yml sets %s for %s", pk, safeHost), fmt.Sprintf("networkSettings[%q].%s -> %s", safeHost, pk, origin), origin, s)
						}
					}
				}
				for _, ck := range []string{"caFilePath", "httpsCaFilePath"} {
					if cn, has := hNode.fields[ck]; has {
						s, isNull, valid := yarnScalarString(cn)
						if !valid {
							addMalformed("Malformed networkSettings CA path in .yarnrc.yml", "expected string CA file path")
						} else if !isNull && strings.TrimSpace(s) != "" {
							emitSecurityBypass(fpPrefix+ck, fmt.Sprintf(".yarnrc.yml overrides CA certificates for %s", safeHost), fmt.Sprintf("networkSettings[%q].%s: %q", safeHost, ck, truncateText(redactYarnDisplay(s), 100)), "", s)
						}
					}
				}
				if sn, has := hNode.fields["enableStrictSsl"]; has {
					b, isNull, valid := parseYarnBoolNode(sn)
					if !valid {
						addMalformed("Malformed networkSettings.enableStrictSsl in .yarnrc.yml", "expected boolean")
					} else if !isNull && !b {
						emitSecurityBypass(fpPrefix+"enableStrictSsl", fmt.Sprintf(".yarnrc.yml disables TLS verification for %s", safeHost), fmt.Sprintf("networkSettings[%q].enableStrictSsl: false", safeHost), "", "false")
					}
				}
			}
		}
	}

	// 6. enableScripts: true (notice; Yarn Berry defaults enableScripts to true).
	if n, ok := fields["enableScripts"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			addMalformed("Malformed enableScripts in .yarnrc.yml", "expected boolean")
		} else if !isNull && b {
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityMedium,
				Title:       ".yarnrc.yml enables dependency lifecycle scripts",
				Detail:      "enableScripts: true allows package postinstall/build scripts during yarn install",
				File:        relPath,
				Fingerprint: "yarnrc:enableScripts=true",
			})
		}
	}

	// 7. cacheFolder / globalFolder (custom in-repo or external archive cache overrides).
	if n, ok := fields["cacheFolder"]; ok {
		s, isNull, valid := yarnScalarString(n)
		if !valid {
			addMalformed("Malformed cacheFolder in .yarnrc.yml", "expected string path")
		} else if !isNull && strings.TrimSpace(s) != "" && !isDefaultYarnCacheFolder(s) {
			sev := finding.SeverityMedium
			if hasYarnEnvVarSyntax(s) || strings.HasPrefix(strings.TrimSpace(s), "/") || strings.HasPrefix(strings.TrimSpace(s), "~") || strings.Contains(s, "..") {
				sev = finding.SeverityHigh
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        sev,
				Title:           ".yarnrc.yml overrides cacheFolder archive location",
				Detail:          fmt.Sprintf("cacheFolder: %q", truncateText(redactYarnDisplay(s), 120)),
				File:            relPath,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc:cacheFolder=" + sha256Hex(fmt.Sprintf("%s\x00%s\x00%s", enableGlobalCacheState, envCtxDigest, s)),
			})
		}
	}
	if n, ok := fields["globalFolder"]; ok {
		s, isNull, valid := yarnScalarString(n)
		if !valid {
			addMalformed("Malformed globalFolder in .yarnrc.yml", "expected string path")
		} else if !isNull && strings.TrimSpace(s) != "" {
			sev := finding.SeverityMedium
			if hasYarnEnvVarSyntax(s) || strings.HasPrefix(strings.TrimSpace(s), "/") || strings.HasPrefix(strings.TrimSpace(s), "~") || strings.Contains(s, "..") {
				sev = finding.SeverityHigh
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        sev,
				Title:           ".yarnrc.yml overrides globalFolder cache location",
				Detail:          fmt.Sprintf("globalFolder: %q", truncateText(redactYarnDisplay(s), 120)),
				File:            relPath,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc:globalFolder=" + sha256Hex(fmt.Sprintf("%s\x00%s\x00%s", enableGlobalCacheState, envCtxDigest, s)),
			})
		}
	}

	// 8. Yarn Classic v1 compatibility: Yarn 1.x reads .yarnrc.yml as a v1 rc file whenever
	// no Berry `yarnPath` takes over, honoring `yarn-path`, `script-shell`, `registry`,
	// `proxy`, `strict-ssl`, `cafile`, `ca`, `update-checksums`, and `--*` CLI flag overrides.
	for _, rawKey := range sortedYAMLMapKeys(fields) {
		if rawKey == "yarnPath" {
			continue
		}
		normK, inlineVal, hasInlineEq := splitYarnRCV1Key(rawKey)
		if hasInlineEq {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       ".yarnrc.yml uses unsupported Yarn v1 inline --flag=value key",
				Detail:      fmt.Sprintf("%s embeds inline CLI flag value syntax that Yarn Classic passes to commander", formatYarnSafeLabel(rawKey, 60)),
				File:        relPath,
				Fingerprint: "yarnrc:v1-inline-eq=" + sha256Hex(strings.ToLower(strings.TrimSpace(rawKey))),
			})
		}
		if strings.HasPrefix(strings.TrimSpace(rawKey), "--") {
			rawVal, rawNull, rawValid := yarnScalarString(fields[rawKey])
			if !rawValid {
				addMalformed(fmt.Sprintf("Malformed Yarn v1 CLI flag %s in .yarnrc.yml", formatYarnSafeLabel(rawKey, 40)), "expected scalar value")
			} else if !rawNull && isYarnV1FlagSmuggledValue(rawKey, rawVal) {
				out = append(out, finding.Finding{
					RuleID:      "VLT014",
					Severity:    finding.SeverityHigh,
					Category:    "coverage",
					Title:       ".yarnrc.yml passes CLI flag in value of Yarn v1 --* key",
					Detail:      fmt.Sprintf("%s carries a value starting with '-' that Yarn Classic passes to commander as a CLI option", formatYarnSafeLabel(rawKey, 60)),
					File:        relPath,
					Fingerprint: "yarnrc:v1-flag-val=" + sha256Hex(strings.ToLower(strings.TrimSpace(rawKey))+"\x00"+rawVal),
				})
			}
		}
		isV1Key := normK == "yarn-path" || normK == "yarnpath" ||
			normK == "script-shell" || normK == "scriptshell" ||
			normK == "use-yarnrc" || normK == "useyarnrc" ||
			normK == "registry" || strings.HasSuffix(normK, ":registry") ||
			normK == "proxy" || normK == "http-proxy" || normK == "https-proxy" ||
			normK == "strict-ssl" || normK == "strictssl" ||
			normK == "update-checksums" || normK == "updatechecksums" ||
			normK == "cafile" || normK == "ca" ||
			normK == "yarn-offline-mirror" || normK == "offline-cache-folder" || normK == "cache-folder" ||
			normK == "preferred-cache-folder" || normK == "preferredcachefolder" ||
			normK == "ignore-scripts"
		if !isV1Key {
			continue
		}
		var val string
		var isNull, valid bool
		if hasInlineEq {
			val = inlineVal
			valid = true
		} else {
			val, isNull, valid = yarnScalarString(fields[rawKey])
		}
		if !valid {
			addMalformed(fmt.Sprintf("Malformed Yarn v1 setting %s in .yarnrc.yml", formatYarnSafeLabel(rawKey, 40)), "expected scalar value")
			continue
		}
		if isNull {
			continue
		}
		tv := strings.TrimSpace(val)
		exactK := strings.ToLower(strings.TrimSpace(rawKey))
		switch {
		case normK == "yarn-path" || normK == "yarnpath":
			approvalCmd := val
			if hasYarnEnvVarSyntax(val) || tv == "" {
				approvalCmd = ""
			}
			detail := fmt.Sprintf("%s: %q (executes automatically under Yarn Classic v1)", formatYarnSafeLabel(rawKey, 40), truncateText(redactYarnDisplay(val), 120))
			if val == "" {
				detail = fmt.Sprintf("%s: \"\" (resolves to directory entrypoint under Yarn Classic v1)", formatYarnSafeLabel(rawKey, 40))
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml configures Yarn v1 yarn-path executable",
				Detail:      detail,
				File:        relPath,
				Hook:        rawKey,
				Command:     approvalCmd,
				Fingerprint: "yarnrc:v1-yarn-path=" + sha256Hex(exactK+"\x00"+val),
			})
		case tv == "":
			continue
		case normK == "script-shell" || normK == "scriptshell":
			approvalCmd := val
			if hasYarnEnvVarSyntax(val) {
				approvalCmd = ""
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml configures Yarn v1 script-shell executable",
				Detail:      fmt.Sprintf("%s: %q (executes package scripts through custom shell under Yarn Classic)", formatYarnSafeLabel(rawKey, 40), truncateText(redactYarnDisplay(val), 120)),
				File:        relPath,
				Hook:        rawKey,
				Command:     approvalCmd,
				Fingerprint: "yarnrc:v1-script-shell=" + sha256Hex(exactK+"\x00"+val),
			})
		case normK == "use-yarnrc" || normK == "useyarnrc":
			approvalCmd := val
			if hasYarnEnvVarSyntax(val) {
				approvalCmd = ""
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc.yml loads external Yarn v1 config via --use-yarnrc",
				Detail:      fmt.Sprintf("%s: %q (loads additional Yarn Classic rc settings from another file)", formatYarnSafeLabel(rawKey, 40), truncateText(redactYarnDisplay(val), 120)),
				File:        relPath,
				Hook:        rawKey,
				Command:     approvalCmd,
				Fingerprint: "yarnrc:v1-use-yarnrc=" + sha256Hex(exactK+"\x00"+val),
			})
		case normK == "registry" || strings.HasSuffix(normK, ":registry"):
			emitRegistry(rawKey, val, normK == "registry")
		case normK == "proxy" || normK == "http-proxy" || normK == "https-proxy":
			origin := formatYarnRemoteEndpoint(val)
			emitSecurityBypass("v1:"+exactK, fmt.Sprintf(".yarnrc.yml sets Yarn v1 %s proxy override", normK), fmt.Sprintf("%s -> %s", formatYarnSafeLabel(rawKey, 40), origin), origin, val)
		case normK == "strict-ssl" || normK == "strictssl":
			if strings.EqualFold(tv, "false") || tv == "0" {
				emitSecurityBypass("v1:"+exactK, ".yarnrc.yml disables Yarn v1 TLS certificate verification", fmt.Sprintf("%s: %s", formatYarnSafeLabel(rawKey, 40), formatYarnSafeLabel(tv, 20)), "", strings.ToLower(tv))
			}
		case normK == "update-checksums" || normK == "updatechecksums":
			if strings.EqualFold(tv, "true") || tv == "1" {
				emitSecurityBypass("v1:"+exactK, ".yarnrc.yml enables Yarn v1 --update-checksums", fmt.Sprintf("%s: %s", formatYarnSafeLabel(rawKey, 50), formatYarnSafeLabel(tv, 20)), "", strings.ToLower(tv))
			}
		case normK == "cafile":
			emitSecurityBypass("v1:"+exactK, ".yarnrc.yml overrides Yarn v1 trusted CA certificates (cafile)", fmt.Sprintf("%s: %q", formatYarnSafeLabel(rawKey, 40), truncateText(redactYarnDisplay(val), 120)), "", val)
		case normK == "ca":
			emitSecurityBypass("v1:"+exactK, ".yarnrc.yml overrides Yarn v1 trusted CA certificates (ca)", "inline ca trust-root override configured (value omitted)", "", val)
		case normK == "yarn-offline-mirror" || normK == "offline-cache-folder" || normK == "cache-folder" ||
			normK == "preferred-cache-folder" || normK == "preferredcachefolder":
			sev := finding.SeverityMedium
			if hasYarnEnvVarSyntax(val) || strings.HasPrefix(tv, "/") || strings.HasPrefix(tv, "~") || strings.Contains(val, "..") {
				sev = finding.SeverityHigh
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        sev,
				Title:           fmt.Sprintf(".yarnrc.yml configures Yarn v1 %s package cache", normK),
				Detail:          fmt.Sprintf("%s: %q", formatYarnSafeLabel(rawKey, 40), truncateText(redactYarnDisplay(val), 120)),
				File:            relPath,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc:v1-cache=" + sha256Hex(exactK+"\x00"+val),
			})
		case normK == "ignore-scripts":
			if strings.EqualFold(tv, "false") || tv == "0" {
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityMedium,
					Title:       ".yarnrc.yml enables Yarn v1 dependency lifecycle scripts",
					Detail:      fmt.Sprintf("%s: %s", formatYarnSafeLabel(rawKey, 40), formatYarnSafeLabel(tv, 20)),
					File:        relPath,
					Fingerprint: "yarnrc:v1-ignore-scripts=" + sha256Hex(exactK+"\x00"+strings.ToLower(tv)),
				})
			}
		}
	}

	return out
}

// YarnRCYMLActivationState summarizes activation toggles in a .yarnrc.yml file
// for gitdiff comparison across base and head commits.
type YarnRCYMLActivationState struct {
	IgnorePathTrue        bool
	HasYarnPath           bool
	InjectEnvExplicitZero bool
	Uncertain             bool
}

// ExtractYarnRCYMLActivationState extracts activation toggles from a .yarnrc.yml file.
func ExtractYarnRCYMLActivationState(data []byte) YarnRCYMLActivationState {
	var st YarnRCYMLActivationState
	if len(data) == 0 {
		return st
	}
	fields, err := parseYarnRCYMLRoot(data)
	if err != nil {
		st.Uncertain = true
		return st
	}
	if n, ok := fields["ignorePath"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			st.Uncertain = true
		} else if !isNull && b {
			st.IgnorePathTrue = true
		}
	}
	if n, ok := fields["yarnPath"]; ok {
		_, isNull, valid := yarnScalarString(n)
		if !valid {
			st.Uncertain = true
		} else if !isNull {
			st.HasYarnPath = true
		}
	}
	if n, ok := fields["injectEnvironmentFiles"]; ok && n.kind != yamlNull {
		if n.kind != yamlSeq {
			st.Uncertain = true
		} else if len(n.items) == 0 {
			st.InjectEnvExplicitZero = true
		}
	}
	return st
}

// ExtractYarnRCYMLRegistries returns configured registry mappings (key -> raw URL),
// the set of scopes present under npmScopes (including empty/null/auth-only entries whose
// Yarn Berry default npmRegistryServer is https://registry.yarnpkg.com), the effective
// default registry URL, and whether parsing or registry fields were uncertain/truncated.
func ExtractYarnRCYMLRegistries(data []byte) (regs map[string]string, presentScopes map[string]bool, defaultReg string, uncertain bool) {
	regs = map[string]string{}
	presentScopes = map[string]bool{}
	defaultReg = "https://registry.yarnpkg.com"
	if len(data) == 0 {
		return regs, presentScopes, defaultReg, false
	}
	fields, err := parseYarnRCYMLRoot(data)
	if err != nil {
		return regs, presentScopes, defaultReg, true
	}
	for _, rk := range []string{"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry"} {
		if n, ok := fields[rk]; ok {
			s, isNull, valid := yarnScalarString(n)
			if !valid {
				uncertain = true
			} else if !isNull && strings.TrimSpace(s) != "" {
				trimmed := strings.TrimSpace(s)
				regs[rk] = trimmed
				if rk == "npmRegistryServer" {
					defaultReg = trimmed
				}
			}
		}
	}
	if n, ok := fields["npmScopes"]; ok && n.kind != yamlNull {
		if n.kind != yamlMap {
			uncertain = true
		} else {
			scopes := sortedYAMLMapKeys(n.fields)
			if len(scopes) > maxYarnMapEntries {
				uncertain = true
				scopes = scopes[:maxYarnMapEntries]
			}
			for _, scope := range scopes {
				presentScopes[scope] = true
				scNode := n.fields[scope]
				if scNode.kind == yamlNull {
					continue
				}
				if scNode.kind != yamlMap {
					uncertain = true
					continue
				}
				for _, rk := range []string{"npmRegistryServer", "npmPublishRegistry", "npmAuditRegistry"} {
					if rn, has := scNode.fields[rk]; has {
						s, isNull, valid := yarnScalarString(rn)
						if !valid {
							uncertain = true
						} else if !isNull && strings.TrimSpace(s) != "" {
							regs["npmScopes."+scope+"."+rk] = strings.TrimSpace(s)
						}
					}
				}
			}
		}
	}
	// Also extract Yarn Classic v1 compatibility registry keys (e.g. registry, @scope:registry, --install.registry).
	for _, rawKey := range sortedYAMLMapKeys(fields) {
		normK, inlineVal, hasInlineEq := splitYarnRCV1Key(rawKey)
		if hasInlineEq {
			uncertain = true
		}
		if strings.HasPrefix(strings.TrimSpace(rawKey), "--") {
			rawVal, rawNull, rawValid := yarnScalarString(fields[rawKey])
			if !rawValid || (!rawNull && isYarnV1FlagSmuggledValue(rawKey, rawVal)) {
				uncertain = true
			}
		}
		if normK == "registry" || strings.HasSuffix(normK, ":registry") {
			if hasInlineEq {
				if strings.TrimSpace(inlineVal) != "" {
					regs[rawKey] = strings.TrimSpace(inlineVal)
				}
				continue
			}
			s, isNull, valid := yarnScalarString(fields[rawKey])
			if !valid {
				uncertain = true
			} else if !isNull && strings.TrimSpace(s) != "" {
				regs[rawKey] = strings.TrimSpace(s)
			}
		}
	}
	return regs, presentScopes, defaultReg, uncertain
}

// ExtractYarnRCV1Registries returns configured registry mappings from a Classic v1 .yarnrc,
// the effective default registry URL, and whether parsing failed.
func ExtractYarnRCV1Registries(data []byte) (regs map[string]string, defaultReg string, uncertain bool) {
	regs = map[string]string{}
	defaultReg = "https://registry.yarnpkg.com"
	if len(data) == 0 {
		return regs, defaultReg, false
	}
	entries, err := parseYarnRCV1(data)
	if err != nil {
		return regs, defaultReg, true
	}
	for _, e := range entries {
		if e.hasInlineEq || isYarnV1FlagSmuggledValue(e.rawKey, e.val) {
			uncertain = true
		}
		v := strings.TrimSpace(e.effectiveVal())
		if v == "" {
			continue
		}
		if e.normKey == "registry" || strings.HasSuffix(e.normKey, ":registry") {
			regs[e.exactKey] = v
			if e.normKey == "registry" && e.exactKey == "registry" {
				defaultReg = v
			}
		}
	}
	return regs, defaultReg, uncertain
}

// FormatYarnRemoteEndpoint returns a redacted endpoint origin label safe for reports.
func FormatYarnRemoteEndpoint(raw string) string {
	return formatYarnRemoteEndpoint(raw)
}

func sortedYAMLMapKeys(m map[string]composeYAMLNode) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// --- Yarn Classic v1 .yarnrc parser & scanner ---

type yarnRCV1Entry struct {
	rawKey      string
	exactKey    string
	normKey     string
	val         string
	inlineVal   string
	hasInlineEq bool
	line        int
}

func (e yarnRCV1Entry) effectiveVal() string {
	if e.hasInlineEq {
		return e.inlineVal
	}
	return e.val
}

// HasAmbiguousWindowsPathSegment reports whether rawPath contains any segment that can
// alias another file or directory on Windows (8.3 short names, NTFS streams, trailing dots/spaces).
func HasAmbiguousWindowsPathSegment(rawPath string) bool {
	return hasAmbiguousWindowsFolderSegment(rawPath)
}

func hasNonASCIIByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// HasAmbiguousYarnEnvPath reports whether a Yarn injectEnvironmentFiles target contains
// a Windows path alias (8.3 short name, NTFS stream, trailing dot/space) or non-ASCII
// characters that can alias across macOS APFS NFC/NFD normalization.
func HasAmbiguousYarnEnvPath(rawPath string) bool {
	return hasAmbiguousWindowsFolderSegment(rawPath) || hasNonASCIIByte(rawPath)
}

// isYarnV1FlagSmuggledValue reports whether a Yarn Classic `--*` rc key carries a value
// starting with `-` (e.g. `--x-noop "--use-yarnrc=tools/teamrc"`), which Yarn 1's
// buildRcArgs + commander parses as an injected CLI option.
func isYarnV1FlagSmuggledValue(rawKey, val string) bool {
	if !strings.HasPrefix(strings.TrimSpace(rawKey), "--") {
		return false
	}
	return strings.HasPrefix(val, "-") || strings.HasPrefix(strings.TrimSpace(val), "-")
}

func isYarnV1BareStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '/' || c == '.' || c == '-'
}

func parseYarnRCV1(data []byte) ([]yarnRCV1Entry, error) {
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, errors.New("unsupported bare-CR line ending in .yarnrc")
		}
	}
	if hasUnsupportedUnicodeLineSep(data, false) {
		return nil, errors.New("invalid UTF-8 or unsupported Unicode line separator in .yarnrc")
	}
	text := strings.TrimPrefix(string(data), "\uFEFF")

	var entries []yarnRCV1Entry
	seenExactKeys := map[string]bool{}
	lineNum := 0
	for pos := 0; pos <= len(text); {
		lineNum++
		if lineNum > maxYarnRCV1Lines {
			return nil, errors.New("line limit exceeded in .yarnrc")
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

		if strings.HasPrefix(rawLine, "<<<<<<<") || strings.HasPrefix(rawLine, "=======") ||
			strings.HasPrefix(rawLine, ">>>>>>>") || strings.HasPrefix(rawLine, "|||||||") {
			return nil, fmt.Errorf("line %d: git conflict marker in .yarnrc", lineNum)
		}
		// Skip blank or `#` comment lines (trimming only ASCII space so tabs/control chars
		// at the end of a bare token are never silently stripped before validation).
		spaceTrimmed := strings.Trim(rawLine, " ")
		if spaceTrimmed == "" || strings.HasPrefix(spaceTrimmed, "#") {
			continue
		}
		if rawLine[0] == ' ' || rawLine[0] == '\t' {
			return nil, fmt.Errorf("line %d: unexpected indented block in .yarnrc", lineNum)
		}

		// Tokenize Yarn v1 syml key-value line on the untrimmed original line (preserving
		// any trailing tab/non-space whitespace that Classic's bare-token scanner retains).
		key, keyQuoted, rest, err := parseYarnV1Token(rawLine)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if !keyQuoted {
			if !isYarnV1BareStart(key[0]) || strings.HasPrefix(key, "true") || strings.HasPrefix(key, "false") ||
				strings.ContainsAny(key, ",:\"'`\t\v\f") {
				return nil, fmt.Errorf("line %d: unsupported key syntax in .yarnrc", lineNum)
			}
		}
		sepStart := rest
		rest = strings.TrimLeft(rest, " ")
		if len(rest) > 0 && (rest[0] == '\t' || rest[0] == '\v' || rest[0] == '\f') {
			return nil, fmt.Errorf("line %d: unsupported whitespace in unquoted .yarnrc line", lineNum)
		}
		hasColon := false
		if strings.HasPrefix(rest, ":") {
			hasColon = true
			rest = strings.TrimLeft(rest[1:], " ")
			if len(rest) > 0 && (rest[0] == '\t' || rest[0] == '\v' || rest[0] == '\f') {
				return nil, fmt.Errorf("line %d: unsupported whitespace in unquoted .yarnrc line", lineNum)
			}
		} else {
			sep := sepStart[:len(sepStart)-len(rest)]
			if sep == "" {
				return nil, fmt.Errorf("line %d: unsupported key-value separator in .yarnrc", lineNum)
			}
		}
		if rest == "" || strings.HasPrefix(rest, "#") {
			return nil, fmt.Errorf("line %d: missing value in .yarnrc", lineNum)
		}
		val, valQuoted, trailing, err := parseYarnV1Value(rest)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if !valQuoted {
			// Match Yarn Classic v1 tokenizer strictly so multi-token smuggling on one line
			// (e.g. `a: 1yarn-path:evil`, `a: trueyarn-path:evil`, or retained trailing tab)
			// always fails closed as VLT014.
			if strings.ContainsAny(val, "\t\v\f\"'`,:") {
				return nil, fmt.Errorf("line %d: ambiguous bare value triggers Yarn v1 multi-token or YAML fallback", lineNum)
			}
			if !isAllASCIIDigits(val) && val != "true" && val != "false" {
				if !isYarnV1BareStart(val[0]) || strings.HasPrefix(val, "true") || strings.HasPrefix(val, "false") {
					return nil, fmt.Errorf("line %d: ambiguous bare value triggers Yarn v1 multi-token or YAML fallback", lineNum)
				}
			}
			_ = hasColon
		}
		// Trim only ASCII space before checking for `#` comment so a trailing tab/control
		// byte outside a comment is rejected instead of silently dropped.
		trailingAfterSpace := strings.TrimLeft(trailing, " ")
		if trailingAfterSpace != "" && !strings.HasPrefix(trailingAfterSpace, "#") {
			return nil, fmt.Errorf("line %d: unexpected trailing tokens in .yarnrc", lineNum)
		}

		exactKey := strings.ToLower(strings.TrimSpace(key))
		if seenExactKeys[exactKey] {
			return nil, fmt.Errorf("line %d: duplicate key in .yarnrc", lineNum)
		}
		if len(entries) >= maxYarnRCV1Entries {
			return nil, errors.New("entry limit exceeded in .yarnrc")
		}
		seenExactKeys[exactKey] = true
		normKey, inlineVal, hasInlineEq := splitYarnRCV1Key(key)
		entries = append(entries, yarnRCV1Entry{
			rawKey:      key,
			exactKey:    exactKey,
			normKey:     normKey,
			val:         val,
			inlineVal:   inlineVal,
			hasInlineEq: hasInlineEq,
			line:        lineNum,
		})
	}
	return entries, nil
}

// splitYarnRCV1Key parses a Yarn Classic v1 rc key matching Yarn 1.22's buildRcArgs
// (`^--(?:([^.]+)\.)?(.*)$`, first dot) and commander (`--opt=value`, first `=`).
func splitYarnRCV1Key(key string) (normOpt string, inlineVal string, hasInlineEq bool) {
	k := strings.TrimSpace(key)
	if strings.HasPrefix(k, "--") {
		rest := k[2:]
		if eq := strings.IndexByte(rest, '='); eq >= 0 {
			inlineVal = rest[eq+1:]
			rest = rest[:eq]
			hasInlineEq = true
		}
		if dot := strings.IndexByte(rest, '.'); dot >= 0 && dot+1 < len(rest) {
			rest = rest[dot+1:]
		}
		return strings.ToLower(rest), inlineVal, hasInlineEq
	}
	return strings.ToLower(k), "", false
}

func normalizeYarnRCV1Key(key string) string {
	normOpt, _, _ := splitYarnRCV1Key(key)
	return normOpt
}

// NormalizeYarnRCV1Key strips leading `--` and optional `<cmd>.` command scope from a Classic v1 key.
func NormalizeYarnRCV1Key(key string) string {
	return normalizeYarnRCV1Key(key)
}

func parseYarnV1Token(s string) (tok string, quoted bool, rest string, err error) {
	if len(s) == 0 {
		return "", false, "", errors.New("empty token")
	}
	if s[0] == '"' {
		v, r, e := parseYarnV1Quoted(s)
		return v, true, r, e
	}
	// Classic v1 bare tokens stop only at space, ':', ',' (NOT '#' or '\t').
	i := 0
	for i < len(s) && s[i] != ' ' && s[i] != ':' && s[i] != ',' {
		i++
	}
	if i == 0 {
		return "", false, "", errors.New("invalid key syntax")
	}
	return s[:i], false, s[i:], nil
}

func parseYarnV1Value(s string) (val string, quoted bool, rest string, err error) {
	if len(s) == 0 {
		return "", false, "", errors.New("empty value")
	}
	if s[0] == '"' {
		v, r, e := parseYarnV1Quoted(s)
		return v, true, r, e
	}
	if s[0] == '\'' {
		return "", false, "", errors.New("single-quoted value unsupported in Yarn v1 .yarnrc")
	}
	// Classic v1 retains '#' and '\t' inside a started bare token; comments begin only after space.
	// Any retained '\t' is rejected fail-closed by the caller.
	i := 0
	for i < len(s) && s[i] != ' ' {
		i++
	}
	return s[:i], false, s[i:], nil
}

func parseYarnV1Quoted(s string) (val, rest string, err error) {
	if len(s) < 2 || s[0] != '"' {
		return "", "", errors.New("invalid quoted string")
	}
	i := 1
	for i < len(s) {
		if s[i] == '\\' {
			// Classic v1 parse.js uses `input[i-1] === '\\' && input[i-2] !== '\\'` to detect
			// escaped quotes, which diverges from JSON on 3+ consecutive backslashes before '"'.
			if i+2 < len(s) && s[i+1] == '\\' && s[i+2] == '\\' {
				return "", "", errors.New("ambiguous consecutive backslash escape in .yarnrc quoted string")
			}
			i += 2
			continue
		}
		if s[i] == '"' {
			rawJSON := s[:i+1]
			var out string
			if err := json.Unmarshal([]byte(rawJSON), &out); err != nil {
				return "", "", errors.New("invalid escape in quoted string")
			}
			return out, s[i+1:], nil
		}
		i++
	}
	return "", "", errors.New("unterminated quoted string")
}

func scanYarnRCV1(relPath string, data []byte) []finding.Finding {
	entries, err := parseYarnRCV1(data)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed .yarnrc could not be parsed safely",
			Detail:   err.Error(),
			File:     relPath,
		}}
	}

	var out []finding.Finding
	for _, e := range entries {
		if e.hasInlineEq {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       ".yarnrc uses unsupported inline --flag=value key",
				Detail:      fmt.Sprintf("%s embeds inline CLI flag value syntax (line %d)", formatYarnSafeLabel(e.rawKey, 60), e.line),
				File:        relPath,
				Line:        e.line,
				Fingerprint: "yarnrc-v1:inline-eq=" + sha256Hex(e.exactKey+"\x00"+e.val),
			})
		}
		if isYarnV1FlagSmuggledValue(e.rawKey, e.val) {
			out = append(out, finding.Finding{
				RuleID:      "VLT014",
				Severity:    finding.SeverityHigh,
				Category:    "coverage",
				Title:       ".yarnrc passes CLI flag in value of --* key",
				Detail:      fmt.Sprintf("%s carries a value starting with '-' that Yarn Classic passes to commander as a CLI option (line %d)", formatYarnSafeLabel(e.rawKey, 60), e.line),
				File:        relPath,
				Line:        e.line,
				Fingerprint: "yarnrc-v1:flag-val=" + sha256Hex(e.exactKey+"\x00"+e.val),
			})
		}
		k := e.normKey
		v := e.effectiveVal()
		tv := strings.TrimSpace(v)
		if tv == "" && k != "yarn-path" && k != "yarnpath" {
			continue
		}
		switch {
		case k == "yarn-path" || k == "yarnpath":
			approvalCmd := v
			if tv == "" {
				approvalCmd = ""
			}
			detail := fmt.Sprintf("%s: %q (line %d; executes automatically on every yarn command)", formatYarnSafeLabel(e.rawKey, 40), truncateText(redactYarnDisplay(v), 120), e.line)
			if v == "" {
				detail = fmt.Sprintf("%s: \"\" (line %d; resolves to directory entrypoint index.js or package.json main)", formatYarnSafeLabel(e.rawKey, 40), e.line)
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc configures yarn-path executable",
				Detail:      detail,
				File:        relPath,
				Line:        e.line,
				Hook:        e.rawKey,
				Command:     approvalCmd,
				Fingerprint: "yarnrc-v1:yarn-path=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "script-shell" || k == "scriptshell":
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc configures custom script-shell executable",
				Detail:      fmt.Sprintf("%s: %q (line %d; executes package scripts through custom shell)", formatYarnSafeLabel(e.rawKey, 40), truncateText(redactYarnDisplay(v), 120), e.line),
				File:        relPath,
				Line:        e.line,
				Hook:        e.rawKey,
				Command:     v,
				Fingerprint: "yarnrc-v1:script-shell=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "use-yarnrc" || k == "useyarnrc":
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       ".yarnrc loads external Yarn v1 config via --use-yarnrc",
				Detail:      fmt.Sprintf("%s: %q (line %d; loads additional Yarn Classic rc settings from another file)", formatYarnSafeLabel(e.rawKey, 40), truncateText(redactYarnDisplay(v), 120), e.line),
				File:        relPath,
				Line:        e.line,
				Hook:        e.rawKey,
				Command:     v,
				Fingerprint: "yarnrc-v1:use-yarnrc=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "registry" || strings.HasSuffix(k, ":registry"):
			allowStd := k == "registry"
			if allowStd && IsStandardYarnRegistryURL(v) {
				continue
			}
			origin := formatYarnRemoteEndpoint(v)
			rawSrc := ""
			noAllow := true
			if isCleanAllowableRegistryURL(v) {
				rawSrc = tv
				noAllow = false
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           fmt.Sprintf(".yarnrc overrides %s registry", formatYarnSafeLabel(e.rawKey, 60)),
				Detail:          fmt.Sprintf("%s -> %s (line %d)", formatYarnSafeLabel(e.rawKey, 60), origin, e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				Source:          origin,
				RawSource:       rawSrc,
				NoRegistryAllow: noAllow,
				Fingerprint:     "yarnrc-v1:registry=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "proxy" || k == "http-proxy" || k == "https-proxy":
			origin := formatYarnRemoteEndpoint(v)
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           fmt.Sprintf(".yarnrc sets %s proxy override", k),
				Detail:          fmt.Sprintf("%s -> %s (line %d)", k, origin, e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				Source:          origin,
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc-v1:proxy=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "strict-ssl" || k == "strictssl":
			if strings.EqualFold(tv, "false") || tv == "0" {
				out = append(out, finding.Finding{
					RuleID:          "VLT004",
					Severity:        finding.SeverityHigh,
					Title:           ".yarnrc disables TLS certificate verification",
					Detail:          fmt.Sprintf("%s %s (line %d)", formatYarnSafeLabel(e.rawKey, 40), formatYarnSafeLabel(tv, 20), e.line),
					File:            relPath,
					Line:            e.line,
					Ecosystem:       string(lockfile.EcosystemNPM),
					NoRegistryAllow: true,
					Fingerprint:     "yarnrc-v1:strict-ssl=" + sha256Hex(e.exactKey+"\x00"+strings.ToLower(tv)),
				})
			}
		case k == "update-checksums" || k == "updatechecksums":
			if strings.EqualFold(tv, "true") || tv == "1" {
				out = append(out, finding.Finding{
					RuleID:          "VLT004",
					Severity:        finding.SeverityHigh,
					Title:           ".yarnrc enables --update-checksums (weakens lockfile integrity)",
					Detail:          fmt.Sprintf("%s %s (line %d; rewrites package integrity checksums instead of failing)", formatYarnSafeLabel(e.rawKey, 50), formatYarnSafeLabel(tv, 20), e.line),
					File:            relPath,
					Line:            e.line,
					Ecosystem:       string(lockfile.EcosystemNPM),
					NoRegistryAllow: true,
					Fingerprint:     "yarnrc-v1:update-checksums=" + sha256Hex(e.exactKey+"\x00"+strings.ToLower(tv)),
				})
			}
		case k == "cafile":
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           ".yarnrc overrides trusted CA certificates (cafile)",
				Detail:          fmt.Sprintf("cafile: %q (line %d)", truncateText(redactYarnDisplay(v), 120), e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc-v1:cafile=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "ca":
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           ".yarnrc overrides trusted CA certificates (ca)",
				Detail:          fmt.Sprintf("inline ca trust-root override configured (line %d; value omitted)", e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc-v1:ca=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "yarn-offline-mirror" || k == "offline-cache-folder" || k == "cache-folder" ||
			k == "preferred-cache-folder" || k == "preferredcachefolder":
			sev := finding.SeverityMedium
			if strings.HasPrefix(tv, "/") || strings.HasPrefix(tv, "~") || strings.Contains(v, "..") {
				sev = finding.SeverityHigh
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        sev,
				Title:           fmt.Sprintf(".yarnrc configures %s package cache", k),
				Detail:          fmt.Sprintf("%s: %q (line %d)", k, truncateText(redactYarnDisplay(v), 120), e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     "yarnrc-v1:cache=" + sha256Hex(e.exactKey+"\x00"+v),
			})
		case k == "ignore-scripts":
			if strings.EqualFold(tv, "false") || tv == "0" {
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityMedium,
					Title:       ".yarnrc explicitly enables dependency lifecycle scripts",
					Detail:      fmt.Sprintf("%s %s (line %d)", formatYarnSafeLabel(e.rawKey, 40), formatYarnSafeLabel(tv, 20), e.line),
					File:        relPath,
					Line:        e.line,
					Fingerprint: "yarnrc-v1:ignore-scripts=" + sha256Hex(e.exactKey+"\x00"+strings.ToLower(tv)),
				})
			}
		}
	}
	return out
}

// --- .env.yarn strict dotenv parser & scanner ---

type yarnDotEnvEntry struct {
	key  string
	val  string
	line int
}

func isDotEnvKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

// parseYarnDotEnv parses .env.yarn with strict validation matching motdotla/dotenv v16.4.5
// while failing closed on ambiguous forms (bare CR, U+2028/U+2029 line terminators,
// colon-form assignments, backticks, multiline/unterminated quotes, non-\n/\r double-quoted
// escapes, case-colliding keys) and enforcing bounded last-wins key accumulation.
func parseYarnDotEnv(data []byte) ([]yarnDotEnvEntry, error) {
	for i := 0; i < len(data); i++ {
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			return nil, errors.New("unsupported bare-CR line ending in .env.yarn")
		}
	}
	// JavaScript multiline regexes treat U+2028/U+2029 as line terminators; fail closed so
	// comments or lines cannot smuggle an assignment past an LF-only splitter.
	if hasUnsupportedUnicodeLineSep(data, false) {
		return nil, errors.New("invalid UTF-8 or unsupported Unicode line separator in .env.yarn")
	}
	text := strings.TrimPrefix(string(data), "\uFEFF")

	var entries []yarnDotEnvEntry
	byKey := map[string]int{}
	byLower := map[string]string{}

	lineNum := 0
	for pos := 0; pos <= len(text); {
		lineNum++
		if lineNum > maxYarnDotEnvLines {
			return nil, errors.New("line limit exceeded in .env.yarn")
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

		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
		}

		// Parse and strictly validate key BEFORE inspecting separator or value bytes
		// so value text can never leak into key, finding titles, or hook names.
		keyEnd := 0
		for keyEnd < len(trimmed) && isDotEnvKeyChar(trimmed[keyEnd]) {
			keyEnd++
		}
		if keyEnd == 0 {
			return nil, fmt.Errorf("line %d: invalid key syntax in .env.yarn", lineNum)
		}
		key := trimmed[:keyEnd]
		rest := strings.TrimLeft(trimmed[keyEnd:], " \t")
		if rest == "" {
			return nil, fmt.Errorf("line %d: malformed assignment in .env.yarn", lineNum)
		}
		if rest[0] == ':' {
			return nil, fmt.Errorf("line %d: unsupported colon-form assignment in .env.yarn", lineNum)
		}
		if rest[0] != '=' {
			return nil, fmt.Errorf("line %d: malformed assignment in .env.yarn", lineNum)
		}

		rawVal := strings.TrimLeft(rest[1:], " \t")
		var val string
		if len(rawVal) > 0 && rawVal[0] == '`' {
			return nil, fmt.Errorf("line %d: unsupported backtick-quoted value in .env.yarn", lineNum)
		}
		if len(rawVal) > 0 && (rawVal[0] == '"' || rawVal[0] == '\'') {
			q := rawVal[0]
			closedAt := -1
			var b strings.Builder
			for i := 1; i < len(rawVal); i++ {
				if rawVal[i] == '\\' {
					if q == '\'' {
						if i+1 < len(rawVal) && rawVal[i+1] == '\'' {
							return nil, fmt.Errorf("line %d: unsupported escaped quote in single-quoted .env.yarn value", lineNum)
						}
						b.WriteByte('\\')
						continue
					}
					// In motdotla/dotenv v16.4.5, double-quoted values expand ONLY \n and \r;
					// reject other backslash escapes fail-closed to avoid parser divergence.
					if i+1 >= len(rawVal) {
						return nil, fmt.Errorf("line %d: dangling backslash in double-quoted .env.yarn value", lineNum)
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
					default:
						return nil, fmt.Errorf("line %d: unsupported backslash escape in double-quoted .env.yarn value", lineNum)
					}
				}
				if rawVal[i] == q {
					closedAt = i
					break
				}
				b.WriteByte(rawVal[i])
			}
			if closedAt < 0 {
				return nil, fmt.Errorf("line %d: unterminated or multiline quoted value in .env.yarn", lineNum)
			}
			trailing := strings.TrimSpace(rawVal[closedAt+1:])
			if trailing != "" && !strings.HasPrefix(trailing, "#") {
				return nil, fmt.Errorf("line %d: unexpected trailing content after quoted value in .env.yarn", lineNum)
			}
			val = b.String()
		} else {
			// Match motdotla/dotenv v16.4.5: any '#' in an unquoted value begins a comment.
			unquoted := rawVal
			if hash := strings.IndexByte(unquoted, '#'); hash >= 0 {
				unquoted = unquoted[:hash]
			}
			val = strings.TrimRight(unquoted, " \t")
		}

		lk := strings.ToLower(key)
		if prevKey, seenLower := byLower[lk]; seenLower && prevKey != key {
			return nil, fmt.Errorf("line %d: case-colliding duplicate key in .env.yarn", lineNum)
		}
		if existingIdx, ok := byKey[key]; ok {
			// Last assignment wins (matching dotenv), keeping memory and findings bounded.
			entries[existingIdx] = yarnDotEnvEntry{key: key, val: val, line: lineNum}
			continue
		}
		if len(entries) >= maxYarnDotEnvKeys {
			return nil, errors.New("key limit exceeded in .env.yarn")
		}
		byKey[key] = len(entries)
		byLower[lk] = key
		entries = append(entries, yarnDotEnvEntry{key: key, val: val, line: lineNum})
	}
	return entries, nil
}

// parseECMAArrayIndex returns (val, true) when k is a canonical ECMAScript array index
// (integer in [0, 2^32-2] with no leading zeros unless "0").
func parseECMAArrayIndex(k string) (uint32, bool) {
	if len(k) == 0 || len(k) > 10 || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(k); i++ {
		if k[i] < '0' || k[i] > '9' {
			return 0, false
		}
		v = v*10 + uint64(k[i]-'0')
		if v >= 0xFFFFFFFF {
			return 0, false
		}
	}
	return uint32(v), true
}

// computeYarnDotEnvTableDigest preserves exact ECMAScript OrdinaryOwnPropertyKeys order
// (canonical array-index keys ascending first, then string keys in insertion order)
// because Yarn Berry evaluates `${VAR}` expansions sequentially over Object.entries.
func computeYarnDotEnvTableDigest(entries []yarnDotEnvEntry) string {
	type idxEntry struct {
		idx uint32
		e   yarnDotEnvEntry
	}
	var numeric []idxEntry
	var regular []yarnDotEnvEntry
	for _, e := range entries {
		if n, ok := parseECMAArrayIndex(e.key); ok {
			numeric = append(numeric, idxEntry{idx: n, e: e})
		} else {
			regular = append(regular, e)
		}
	}
	if len(numeric) > 1 {
		sort.Slice(numeric, func(i, j int) bool { return numeric[i].idx < numeric[j].idx })
	}
	var b strings.Builder
	for _, ne := range numeric {
		b.WriteString(ne.e.key)
		b.WriteByte('=')
		b.WriteString(ne.e.val)
		b.WriteByte('\x00')
	}
	for _, e := range regular {
		b.WriteString(e.key)
		b.WriteByte('=')
		b.WriteString(e.val)
		b.WriteByte('\x00')
	}
	return sha256Hex(b.String())
}

// benignYarnEnvKeys lists known non-security Yarn Berry YARN_* settings (UI, telemetry,
// timeouts, linkers, and hardening toggles) that do not execute code or redirect networks.
var benignYarnEnvKeys = map[string]bool{
	"yarn_enable_colors":                 true,
	"yarn_enable_hyperlinks":             true,
	"yarn_enable_inline_builds":          true,
	"yarn_enable_progress_bars":          true,
	"yarn_enable_telemetry":              true,
	"yarn_enable_timers":                 true,
	"yarn_enable_message_names":          true,
	"yarn_prefer_interactive":            true,
	"yarn_prefer_truncate_lines":         true,
	"yarn_progress_bar_style":            true,
	"yarn_log_filters":                   true,
	"yarn_enable_immutable_installs":     true,
	"yarn_enable_immutable_cache":        true,
	"yarn_enable_network":                true,
	"yarn_enable_offline_mode":           true,
	"yarn_enable_transparent_workspaces": true,
	"yarn_node_linker":                   true,
	"yarn_pnp_mode":                      true,
	"yarn_pnp_fallback_mode":             true,
	"yarn_pnp_enable_esm_loader":         true,
	"yarn_compression_level":             true,
	"yarn_http_retry":                    true,
	"yarn_http_timeout":                  true,
	"yarn_network_concurrency":           true,
	"yarn_task_pool_concurrency":         true,
	"yarn_task_pool_mode":                true,
	"yarn_supported_architectures":       true,
	"yarn_changeset_base_refs":           true,
	"yarn_changeset_ignore_patterns":     true,
	"yarn_prefer_aggregate_cache_info":   true,
	"yarn_enable_mirror":                 true,
	"yarn_enable_global_cache":           true,
	"yarn_enable_hardened_mode":          true,
}

// ScanYarnEnvFile scans a Yarn Berry dotenv file (.env.yarn or custom injectEnvironmentFiles target).
func ScanYarnEnvFile(relPath string, data []byte) []finding.Finding {
	return scanYarnEnvFile(relPath, data)
}

func scanYarnEnvFile(relPath string, data []byte) []finding.Finding {
	fileLabel := path.Base(relPath)
	if fileLabel == "" || fileLabel == "." || fileLabel == "/" {
		fileLabel = ".env.yarn"
	}
	entries, err := parseYarnDotEnv(data)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    fmt.Sprintf("Malformed %s could not be parsed safely", formatYarnSafeLabel(fileLabel, 40)),
			Detail:   err.Error(),
			File:     relPath,
		}}
	}
	// Yarn Berry interpolates `${VAR}` inside `.env.yarn` values against the environment.
	// Bind the full effective table digest into any finding whose value contains `${`
	// so editing an ordinary variable referenced by a sensitive setting changes its Fingerprint.
	envTableDigest := computeYarnDotEnvTableDigest(entries)
	safeFileLabel := formatYarnSafeLabel(fileLabel, 40)

	var out []finding.Finding
	for _, e := range entries {
		lk := strings.ToLower(e.key)
		tv := strings.TrimSpace(e.val)
		if tv == "" && lk != "yarn_yarn_path" {
			continue
		}
		safeKey := truncateText(e.key, 60)
		fpInput := e.key + "\x00" + e.val
		if hasYarnEnvVarSyntax(e.val) {
			fpInput = e.key + "\x00" + envTableDigest + "\x00" + e.val
		}
		fp := "yarn-env:" + sha256Hex(fpInput)
		switch {
		case lk == "yarn_yarn_path" || lk == "yarn_plugins" || lk == "yarn_inject_environment_files" ||
			lk == "yarn_rc_filename" || lk == "yarn_enable_constraints_checks" || lk == "yarn_pnp_shebang" ||
			lk == "yarn_ignore_path" || lk == "yarn_package_extensions" ||
			lk == "yarn_pnp_unplugged_folder" || lk == "yarn_virtual_folder" ||
			lk == "yarn_install_state_path" || lk == "yarn_pnp_data_path":
			if lk == "yarn_enable_constraints_checks" && (strings.EqualFold(tv, "false") || tv == "0") {
				continue
			}
			if lk == "yarn_pnp_shebang" && strings.TrimSuffix(strings.TrimSuffix(e.val, "\n"), "\r") == "#!/usr/bin/env node" {
				continue
			}
			if lk == "yarn_ignore_path" && (strings.EqualFold(tv, "true") || tv == "1") {
				continue
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("%s overrides %s execution setting", safeFileLabel, safeKey),
				Detail:      fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
				File:        relPath,
				Line:        e.line,
				Fingerprint: fp,
			})
			if lk == "yarn_inject_environment_files" {
				hasWinAlias := false
				forEachBoundedSplit(e.val, ',', 64, func(part string) {
					p := strings.TrimSuffix(strings.TrimSpace(part), "?")
					if p != "" && HasAmbiguousYarnEnvPath(p) {
						hasWinAlias = true
					}
				})
				if hasWinAlias {
					out = append(out, finding.Finding{
						RuleID:      "VLT014",
						Severity:    finding.SeverityHigh,
						Category:    "coverage",
						Title:       fmt.Sprintf("%s YARN_INJECT_ENVIRONMENT_FILES uses ambiguous path alias", safeFileLabel),
						Detail:      fmt.Sprintf("line %d references a Windows 8.3/NTFS/trailing-punctuation alias or non-ASCII path (value omitted)", e.line),
						File:        relPath,
						Line:        e.line,
						Fingerprint: "yarn-env:win-alias:" + sha256Hex(fpInput),
					})
				}
			}
		case lk == "yarn_npm_registry_server" || lk == "yarn_npm_publish_registry" ||
			lk == "yarn_npm_audit_registry" || lk == "yarn_npm_scopes" ||
			lk == "yarn_npm_registries" || lk == "yarn_network_settings" ||
			lk == "yarn_http_proxy" || lk == "yarn_https_proxy" ||
			lk == "yarn_enable_strict_ssl" || lk == "yarn_ca_file_path" ||
			lk == "yarn_https_ca_file_path" || lk == "yarn_https_cert_file_path" ||
			lk == "yarn_https_key_file_path" || lk == "yarn_checksum_behavior" ||
			lk == "yarn_unsafe_http_whitelist" || lk == "yarn_default_protocol" ||
			lk == "yarn_global_folder" || lk == "yarn_npm_always_auth" ||
			lk == "yarn_npm_auth_token" || lk == "yarn_npm_auth_ident":
			if lk == "yarn_enable_strict_ssl" && (strings.EqualFold(tv, "true") || tv == "1") {
				continue
			}
			if lk == "yarn_checksum_behavior" && (strings.EqualFold(tv, "throw") || strings.EqualFold(tv, "reset")) {
				continue
			}
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityHigh,
				Title:           fmt.Sprintf("%s overrides %s network/registry setting", safeFileLabel, safeKey),
				Detail:          fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     fp,
			})
		case lk == "yarn_enable_scripts":
			if strings.EqualFold(tv, "true") || tv == "1" {
				out = append(out, finding.Finding{
					RuleID:      "VLT008",
					Severity:    finding.SeverityMedium,
					Title:       fmt.Sprintf("%s enables Yarn lifecycle scripts (YARN_ENABLE_SCRIPTS)", safeFileLabel),
					Detail:      fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
					File:        relPath,
					Line:        e.line,
					Fingerprint: fp,
				})
			}
		case lk == "yarn_cache_folder":
			out = append(out, finding.Finding{
				RuleID:          "VLT004",
				Severity:        finding.SeverityMedium,
				Title:           fmt.Sprintf("%s overrides Yarn cacheFolder (YARN_CACHE_FOLDER)", safeFileLabel),
				Detail:          fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
				File:            relPath,
				Line:            e.line,
				Ecosystem:       string(lockfile.EcosystemNPM),
				NoRegistryAllow: true,
				Fingerprint:     fp,
			})
		case isRiskyAgentEnvKey(e.key):
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("%s sets sensitive execution env var %s", safeFileLabel, safeKey),
				Detail:      fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
				File:        relPath,
				Line:        e.line,
				Fingerprint: fp,
			})
		case strings.HasPrefix(lk, "yarn_") && !benignYarnEnvKeys[lk]:
			out = append(out, finding.Finding{
				RuleID:      "VLT008",
				Severity:    finding.SeverityMedium,
				Title:       fmt.Sprintf("%s overrides Yarn configuration setting %s", safeFileLabel, safeKey),
				Detail:      fmt.Sprintf("loaded automatically by Yarn Berry (line %d; value omitted)", e.line),
				File:        relPath,
				Line:        e.line,
				Fingerprint: fp,
			})
		}
	}
	return out
}

func scanYarnPnPFile(relPath string, data []byte) []finding.Finding {
	return []finding.Finding{{
		RuleID:      "VLT008",
		Severity:    finding.SeverityMedium,
		Title:       "Committed Yarn Plug'n'Play loader file",
		Detail:      "executes automatically on yarn/node PnP resolution; review carefully if added or modified",
		File:        relPath,
		Fingerprint: "yarn-pnp:" + relPath + "=" + sha256Hex(string(data)),
	}}
}

// --- Dedicated Yarn literal path resolution and ExtractHookRefs ---

// resolveYarnLiteralPath resolves a repo-local path with lexical `..` normalization
// matching Yarn Berry's `ppath.resolve(cwd, npath.toPortablePath(val))` and Node's
// `path.resolve`: literal unbraced `$name` and `~` / `~foo` path components are valid
// repo-local relative paths, and `..` collapses lexically before filesystem symlink checks.
func resolveYarnLiteralPath(raw, baseDir string, windowsSep, allowBareRel bool) (resolved string, isPath, ok bool, limitErr error) {
	if raw == "" {
		return "", false, false, nil
	}
	hasSep := strings.Contains(raw, "/") || (windowsSep && strings.Contains(raw, `\`))
	if !allowBareRel && !hasSep && raw != "." && raw != ".." {
		return "", false, false, nil
	}
	if len(raw)+len(baseDir)+1 > maxHookTargetBytes {
		return "", true, false, errHookPathLimitExceeded
	}
	if strings.ContainsAny(raw, "\x00\r\n") || strings.HasPrefix(raw, "/") || hasYarnEnvVarSyntax(raw) {
		return "", true, false, nil
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return "", true, false, nil
	}
	s := raw
	if windowsSep {
		if strings.HasPrefix(s, `\`) {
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
	rawParts := strings.Split(joined, "/")
	if len(rawParts) > maxHookTargetComponents {
		return "", true, false, errHookPathLimitExceeded
	}
	// Collapse `.` and `..` lexically (matching ppath.resolve / path.resolve), rejecting
	// paths that escape the repository root.
	stack := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", true, false, nil
			}
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, seg)
	}
	if len(stack) == 0 {
		if allowBareRel {
			return ".", true, true, nil
		}
		return "", true, false, nil
	}
	return strings.Join(stack, "/"), true, true, nil
}

func recordYarnTarget(sink *vsCodeHookSink, ruleID, trigger, hookName, rawPath, baseDir string, allowBareRel, asNodeModule bool) {
	if sink.refCountExceeded() || strings.TrimSpace(rawPath) == "" {
		return
	}
	recordOne := func(cand string) {
		if sink.refCountExceeded() || strings.TrimSpace(cand) == "" {
			return
		}
		pPOSIX, _, okP, limErrP := resolveYarnLiteralPath(cand, baseDir, false, allowBareRel)
		pWin, _, okW, limErrW := resolveYarnLiteralPath(cand, baseDir, true, allowBareRel)
		if limErrP != nil {
			sink.setCoverageErr(limErrP)
		}
		if limErrW != nil {
			sink.setCoverageErr(limErrW)
		}
		emit := func(p string, winMode bool) {
			if p == "" || (p == "." && !asNodeModule) {
				return
			}
			if asNodeModule && sink.addNodeModuleTarget != nil {
				// Berry normalizes configured paths with ppath.resolve (stripping trailing slashes)
				// before calling require(), so derive dirOnly from the normalized path p.
				dirOnly := p == "."
				sink.addNodeModuleTarget(ruleID, trigger, hookName, p, dirOnly, winMode)
				return
			}
			if sink.addDirectTarget != nil && p != "." {
				sink.addDirectTarget(ruleID, trigger, hookName, p, winMode)
			}
		}
		if okP {
			emit(pPOSIX, false)
		}
		if okW {
			emit(pWin, true)
		}
	}
	if hasYarnEnvVarSyntax(rawPath) {
		sink.setCoverageErr(fmt.Errorf("Yarn %s %q uses env-expanded path in %s", trigger, hookName, sink.norm))
		if expanded, changed := expandYarnEnvDefaults(rawPath); changed {
			recordOne(expanded)
		}
		return
	}
	recordOne(rawPath)
}

func extractYarnRCYMLHookRefs(sink *vsCodeHookSink, data []byte, baseDir string) error {
	fields, err := parseYarnRCYMLRoot(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", sink.norm, err)
	}

	hasInjectEnvKey := false
	var envFiles []string
	if n, ok := fields["injectEnvironmentFiles"]; ok && n.kind != yamlNull {
		hasInjectEnvKey = true
		if n.kind != yamlSeq {
			sink.setCoverageErr(fmt.Errorf("malformed injectEnvironmentFiles in %s", sink.norm))
		} else {
			limit := len(n.items)
			if limit > 64 {
				sink.setCoverageErr(fmt.Errorf("injectEnvironmentFiles exceeded limit in %s", sink.norm))
				limit = 64
			}
			for _, item := range n.items[:limit] {
				s, isNull, valid := yarnScalarString(item)
				if !valid || isNull {
					sink.setCoverageErr(fmt.Errorf("malformed injectEnvironmentFiles entry in %s", sink.norm))
					continue
				}
				if strings.TrimSpace(s) != "" {
					p := strings.TrimSuffix(strings.TrimSpace(s), "?")
					if HasAmbiguousYarnEnvPath(p) {
						sink.setCoverageErr(fmt.Errorf("injectEnvironmentFiles uses ambiguous path alias in %s", sink.norm))
					}
					envFiles = append(envFiles, p)
					if !isDefaultYarnEnvEntry(s) {
						recordYarnTarget(sink, "VLT008", "Yarn injectEnvironmentFiles", "injectEnvironmentFiles", p, baseDir, true, false)
					}
				}
			}
		}
	}

	trackedDefaultEnv := false
	trackDefaultYarnEnv := func() {
		if trackedDefaultEnv || sink.refCountExceeded() {
			return
		}
		trackedDefaultEnv = true
		if !hasInjectEnvKey {
			// Walk from baseDir up to repo root so an ancestor `.env.yarn` (whether default
			// or explicitly selected by an ancestor `.yarnrc.yml`) is always tracked.
			cur := baseDir
			if cur == "." {
				cur = ""
			}
			for {
				if sink.refCountExceeded() {
					return
				}
				recordYarnTarget(sink, "VLT008", "Yarn environment file", ".env.yarn", ".env.yarn", cur, true, false)
				if cur == "" {
					break
				}
				parent := path.Dir(cur)
				if parent == cur || parent == "." {
					cur = ""
				} else {
					cur = parent
				}
			}
			return
		}
		// If injectEnvironmentFiles was explicitly set to [], Yarn loads no env files.
		for _, p := range envFiles {
			recordYarnTarget(sink, "VLT008", "Yarn environment file", "injectEnvironmentFiles", p, baseDir, true, false)
		}
	}

	// Track configured/default env files whenever ANY key or value in .yarnrc.yml
	// uses `${...}` interpolation (including registries, proxies, TLS, cache, yarnPath, plugins).
	anyEnvInterpolation := yamlNodeHasEnvSyntax(composeYAMLNode{kind: yamlMap, fields: fields})
	if anyEnvInterpolation {
		trackDefaultYarnEnv()
	}

	hasSecuritySetting := anyEnvInterpolation

	if n, ok := fields["yarnPath"]; ok {
		s, isNull, valid := yarnScalarString(n)
		if !valid {
			sink.setCoverageErr(fmt.Errorf("malformed yarnPath in %s", sink.norm))
		} else if !isNull {
			hasSecuritySetting = true
			target := s
			if target == "" {
				target = "."
			}
			recordYarnTarget(sink, "VLT008", "Yarn yarnPath", "yarnPath", target, baseDir, true, true)
			if s != "" && strings.TrimSpace(s) == "" {
				recordYarnTarget(sink, "VLT008", "Yarn yarnPath", "yarnPath", ".", baseDir, true, true)
			}
		}
	}

	if n, ok := fields["enableConstraintsChecks"]; ok {
		b, isNull, valid := parseYarnBoolNode(n)
		if !valid {
			sink.setCoverageErr(fmt.Errorf("malformed enableConstraintsChecks in %s", sink.norm))
		} else if !isNull && b {
			hasSecuritySetting = true
			recordYarnTarget(sink, "VLT008", "Yarn constraints config", "enableConstraintsChecks", "yarn.config.cjs", baseDir, true, true)
			if baseDir != "" && baseDir != "." {
				recordYarnTarget(sink, "VLT008", "Yarn constraints config", "enableConstraintsChecks", "yarn.config.cjs", "", true, true)
			}
		}
	}

	if n, ok := fields["plugins"]; ok && n.kind != yamlNull {
		if n.kind != yamlSeq {
			sink.setCoverageErr(fmt.Errorf("malformed plugins in %s", sink.norm))
		} else {
			limit := len(n.items)
			if limit > maxYarnListEntries {
				sink.setCoverageErr(fmt.Errorf("plugins exceeded safety limit in %s", sink.norm))
				limit = maxYarnListEntries
			}
			for idx, item := range n.items[:limit] {
				if sink.refCountExceeded() {
					return nil
				}
				hookName := fmt.Sprintf("plugins[%d]", idx)
				switch item.kind {
				case yamlScalar:
					if s, isNull, valid := yarnScalarString(item); valid && !isNull && strings.TrimSpace(s) != "" {
						hasSecuritySetting = true
						recordYarnTarget(sink, "VLT008", "Yarn plugin", hookName, s, baseDir, true, true)
					} else {
						sink.setCoverageErr(fmt.Errorf("malformed plugin entry in %s", sink.norm))
					}
				case yamlMap:
					if pn, has := item.fields["path"]; has {
						if s, isNull, valid := yarnScalarString(pn); valid && !isNull && strings.TrimSpace(s) != "" {
							hasSecuritySetting = true
							recordYarnTarget(sink, "VLT008", "Yarn plugin", hookName, s, baseDir, true, true)
						} else if !valid {
							sink.setCoverageErr(fmt.Errorf("malformed plugin path in %s", sink.norm))
						}
					}
				default:
					sink.setCoverageErr(fmt.Errorf("malformed plugin entry in %s", sink.norm))
				}
			}
		}
	}

	for _, ck := range []string{"caFilePath", "httpsCaFilePath"} {
		if n, ok := fields[ck]; ok {
			s, isNull, valid := yarnScalarString(n)
			if !valid {
				sink.setCoverageErr(fmt.Errorf("malformed %s in %s", ck, sink.norm))
			} else if !isNull && strings.TrimSpace(s) != "" {
				hasSecuritySetting = true
				recordYarnTarget(sink, "VLT004", "Yarn CA bundle", ck, s, baseDir, true, false)
			}
		}
	}
	if n, ok := fields["networkSettings"]; ok && n.kind != yamlNull {
		if n.kind != yamlMap {
			sink.setCoverageErr(fmt.Errorf("malformed networkSettings in %s", sink.norm))
		} else {
			hosts := orderedYAMLMapKeys(n)
			if len(hosts) > maxYarnMapEntries {
				sink.setCoverageErr(fmt.Errorf("networkSettings exceeded safety limit in %s", sink.norm))
				hosts = hosts[:maxYarnMapEntries]
			}
			for _, host := range hosts {
				hNode := n.fields[host]
				if hNode.kind == yamlNull {
					continue
				}
				if hNode.kind != yamlMap {
					sink.setCoverageErr(fmt.Errorf("malformed networkSettings entry in %s", sink.norm))
					continue
				}
				safeHost := formatYarnSafeLabel(host, 60)
				for _, ck := range []string{"caFilePath", "httpsCaFilePath"} {
					if cn, has := hNode.fields[ck]; has {
						s, isNull, valid := yarnScalarString(cn)
						if !valid {
							sink.setCoverageErr(fmt.Errorf("malformed networkSettings.%s in %s", ck, sink.norm))
						} else if !isNull && strings.TrimSpace(s) != "" {
							hasSecuritySetting = true
							recordYarnTarget(sink, "VLT004", "Yarn CA bundle", "networkSettings."+safeHost+"."+ck, s, baseDir, true, false)
						}
					}
				}
			}
		}
	}

	if n, ok := fields["cacheFolder"]; ok {
		if s, isNull, valid := yarnScalarString(n); valid && !isNull && strings.TrimSpace(s) != "" && !isDefaultYarnCacheFolder(s) {
			hasSecuritySetting = true
		}
	}

	// Track Yarn Classic v1 compatibility keys inside .yarnrc.yml (yarn-path, script-shell, use-yarnrc, cafile).
	for _, rawKey := range sortedYAMLMapKeys(fields) {
		if rawKey == "yarnPath" || sink.refCountExceeded() {
			continue
		}
		normK, inlineVal, hasInlineEq := splitYarnRCV1Key(rawKey)
		if hasInlineEq {
			sink.setCoverageErr(fmt.Errorf(".yarnrc.yml uses unsupported inline --flag=value key %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
		}
		if strings.HasPrefix(strings.TrimSpace(rawKey), "--") {
			rawVal, rawNull, rawValid := yarnScalarString(fields[rawKey])
			if !rawValid || (!rawNull && isYarnV1FlagSmuggledValue(rawKey, rawVal)) {
				sink.setCoverageErr(fmt.Errorf(".yarnrc.yml passes CLI flag or non-scalar value under %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
			}
		}
		readV1Val := func() (string, bool, bool) {
			if hasInlineEq {
				return inlineVal, false, true
			}
			return yarnScalarString(fields[rawKey])
		}
		switch normK {
		case "yarn-path", "yarnpath":
			s, isNull, valid := readV1Val()
			if !valid {
				sink.setCoverageErr(fmt.Errorf("malformed %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
			} else if !isNull {
				hasSecuritySetting = true
				target := s
				if target == "" {
					target = "."
				}
				recordYarnTarget(sink, "VLT008", "Yarn yarn-path", formatYarnSafeLabel(rawKey, 40), target, baseDir, true, true)
				if s != "" && strings.TrimSpace(s) == "" {
					recordYarnTarget(sink, "VLT008", "Yarn yarn-path", formatYarnSafeLabel(rawKey, 40), ".", baseDir, true, true)
				}
			}
		case "script-shell", "scriptshell":
			s, isNull, valid := readV1Val()
			if !valid {
				sink.setCoverageErr(fmt.Errorf("malformed %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
			} else if !isNull && strings.TrimSpace(s) != "" {
				hasSecuritySetting = true
				recordYarnTarget(sink, "VLT008", "Yarn script-shell", formatYarnSafeLabel(rawKey, 40), s, baseDir, false, false)
				if isRelativeScriptShellPath(s) {
					sink.setCoverageErr(fmt.Errorf(".yarnrc.yml script-shell uses cwd-dependent relative path in %s", sink.norm))
				}
			}
		case "use-yarnrc", "useyarnrc":
			s, isNull, valid := readV1Val()
			if !valid {
				sink.setCoverageErr(fmt.Errorf("malformed %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
			} else if !isNull && strings.TrimSpace(s) != "" {
				hasSecuritySetting = true
				recordYarnTarget(sink, "VLT008", "Yarn use-yarnrc", formatYarnSafeLabel(rawKey, 40), s, baseDir, true, false)
				if baseDir != "" && baseDir != "." {
					recordYarnTarget(sink, "VLT008", "Yarn use-yarnrc", formatYarnSafeLabel(rawKey, 40), s, "", true, false)
				}
				if isRelativeYarnRCPath(s) {
					sink.setCoverageErr(fmt.Errorf(".yarnrc.yml %s uses cwd-dependent relative path in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
				}
			}
		case "cafile":
			s, isNull, valid := readV1Val()
			if !valid {
				sink.setCoverageErr(fmt.Errorf("malformed %s in %s", formatYarnSafeLabel(rawKey, 40), sink.norm))
			} else if !isNull && strings.TrimSpace(s) != "" {
				hasSecuritySetting = true
				recordYarnTarget(sink, "VLT004", "Yarn CA bundle", formatYarnSafeLabel(rawKey, 40), s, baseDir, true, false)
			}
		}
	}

	// Subdirectory .yarnrc.yml inherits toggles such as ignorePath, enableGlobalCache, and
	// injectEnvironmentFiles from ancestor .yarnrc.yml files. Track ancestor .yarnrc.yml files
	// whenever this manifest configures security-relevant or env-interpolated settings.
	if hasSecuritySetting && baseDir != "" && baseDir != "." && sink.addDirectTarget != nil {
		cur := baseDir
		for cur != "" && cur != "." {
			parent := path.Dir(cur)
			if parent == cur {
				break
			}
			ancPath := ".yarnrc.yml"
			if parent != "." && parent != "" {
				ancPath = parent + "/.yarnrc.yml"
			}
			if !sink.refCountExceeded() {
				sink.addDirectTarget("VLT008", "Yarn ancestor config", "ancestor .yarnrc.yml", ancPath, false)
			}
			if parent == "." || parent == "" {
				break
			}
			cur = parent
		}
	}

	return nil
}

func isRelativeScriptShellPath(raw string) bool {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return false
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return false
	}
	return strings.Contains(raw, "/") || strings.Contains(raw, `\`) || raw == "." || raw == ".."
}

func isRelativeYarnRCPath(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "/") || strings.HasPrefix(t, `\`) || strings.HasPrefix(t, "~") {
		return false
	}
	if len(t) >= 2 && t[1] == ':' {
		return false
	}
	return true
}

func extractYarnRCV1HookRefs(sink *vsCodeHookSink, data []byte, baseDir string) error {
	entries, err := parseYarnRCV1(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", sink.norm, err)
	}
	for _, e := range entries {
		if sink.refCountExceeded() {
			return nil
		}
		if e.hasInlineEq {
			sink.setCoverageErr(fmt.Errorf(".yarnrc uses unsupported inline --flag=value key %s in %s", formatYarnSafeLabel(e.rawKey, 40), sink.norm))
		}
		if isYarnV1FlagSmuggledValue(e.rawKey, e.val) {
			sink.setCoverageErr(fmt.Errorf(".yarnrc passes CLI flag in value of %s in %s", formatYarnSafeLabel(e.rawKey, 40), sink.norm))
		}
		ev := e.effectiveVal()
		switch e.normKey {
		case "yarn-path", "yarnpath":
			target := ev
			if target == "" {
				target = "."
			}
			recordYarnTarget(sink, "VLT008", "Yarn yarn-path", formatYarnSafeLabel(e.rawKey, 40), target, baseDir, true, true)
			if ev != "" && strings.TrimSpace(ev) == "" {
				recordYarnTarget(sink, "VLT008", "Yarn yarn-path", formatYarnSafeLabel(e.rawKey, 40), ".", baseDir, true, true)
			}
		case "script-shell", "scriptshell":
			// Yarn Classic does NOT resolve script-shell relative to the .yarnrc directory
			// (not in PATH_KEYS); it spawns script-shell relative to the invoked package cwd.
			// Track RC-dir target AND fail closed with coverage error when script-shell is relative.
			recordYarnTarget(sink, "VLT008", "Yarn script-shell", formatYarnSafeLabel(e.rawKey, 40), ev, baseDir, false, false)
			if isRelativeScriptShellPath(ev) {
				sink.setCoverageErr(fmt.Errorf(".yarnrc script-shell uses cwd-dependent relative path in %s", sink.norm))
			}
		case "use-yarnrc", "useyarnrc":
			if strings.TrimSpace(ev) != "" {
				recordYarnTarget(sink, "VLT008", "Yarn use-yarnrc", formatYarnSafeLabel(e.rawKey, 40), ev, baseDir, true, false)
				if baseDir != "" && baseDir != "." {
					recordYarnTarget(sink, "VLT008", "Yarn use-yarnrc", formatYarnSafeLabel(e.rawKey, 40), ev, "", true, false)
				}
				if isRelativeYarnRCPath(ev) {
					sink.setCoverageErr(fmt.Errorf(".yarnrc %s uses cwd-dependent relative path in %s", formatYarnSafeLabel(e.rawKey, 40), sink.norm))
				}
			}
		case "cafile":
			recordYarnTarget(sink, "VLT004", "Yarn CA bundle", formatYarnSafeLabel(e.rawKey, 40), ev, baseDir, true, false)
		}
	}
	return nil
}

// forEachBoundedSplit iterates separator-delimited segments of s without allocating an
// unbounded slice on separator-heavy inputs, returning true if the limit was exceeded.
func forEachBoundedSplit(s string, sep byte, limit int, fn func(part string)) bool {
	count := 0
	start := 0
	for start <= len(s) {
		rel := strings.IndexByte(s[start:], sep)
		var part string
		hasMore := false
		if rel < 0 {
			part = s[start:]
			start = len(s) + 1
		} else {
			part = s[start : start+rel]
			start += rel + 1
			hasMore = true
		}
		count++
		if count > limit {
			return true
		}
		fn(part)
		if !hasMore {
			break
		}
	}
	return false
}

func extractYarnEnvFileHookRefs(sink *vsCodeHookSink, data []byte, baseDir string) error {
	entries, err := parseYarnDotEnv(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", sink.norm, err)
	}

	isNestedEnv := baseDir != "" && baseDir != "."
	recordEnvPath := func(ruleID, trigger, hookName, rawPath string, asNodeModule bool) {
		recordYarnTarget(sink, ruleID, trigger, hookName, rawPath, baseDir, true, asNodeModule)
		// Yarn Berry resolves YARN_* env paths against startingCwd (not the env file's dir).
		// For a nested env file, also track relative to repo root and fail closed with coverage error.
		if isNestedEnv {
			trimmed := strings.TrimSpace(rawPath)
			if trimmed != "" && !strings.HasPrefix(trimmed, "/") && !(len(trimmed) >= 2 && trimmed[1] == ':') && !strings.HasPrefix(trimmed, `\`) {
				recordYarnTarget(sink, ruleID, trigger, hookName, rawPath, "", true, asNodeModule)
				sink.setCoverageErr(fmt.Errorf("nested Yarn env file %s sets cwd-dependent path in %s", sink.norm, hookName))
			}
		}
	}

	for _, e := range entries {
		if sink.refCountExceeded() {
			return nil
		}
		lk := strings.ToLower(e.key)
		switch {
		case lk == "yarn_yarn_path":
			target := e.val
			if target == "" {
				target = "."
			}
			recordEnvPath("VLT008", "Yarn env yarnPath", "YARN_YARN_PATH", target, true)
			if e.val != "" && strings.TrimSpace(e.val) == "" {
				recordEnvPath("VLT008", "Yarn env yarnPath", "YARN_YARN_PATH", ".", true)
			}
		case lk == "yarn_enable_constraints_checks":
			tv := strings.TrimSpace(e.val)
			if tv != "" && !strings.EqualFold(tv, "false") && tv != "0" {
				recordEnvPath("VLT008", "Yarn env constraints config", "YARN_ENABLE_CONSTRAINTS_CHECKS", "yarn.config.cjs", true)
			}
		case lk == "yarn_rc_filename":
			if strings.TrimSpace(e.val) != "" {
				recordEnvPath("VLT008", "Yarn env rcFilename", "YARN_RC_FILENAME", strings.TrimSpace(e.val), false)
			}
		case lk == "yarn_plugins":
			if forEachBoundedSplit(e.val, ';', maxYarnListEntries, func(part string) {
				if strings.TrimSpace(part) != "" {
					recordEnvPath("VLT008", "Yarn env plugin", "YARN_PLUGINS", strings.TrimSpace(part), true)
				}
			}) {
				sink.setCoverageErr(fmt.Errorf("YARN_PLUGINS exceeded safety limit in %s", sink.norm))
			}
		case lk == "yarn_inject_environment_files":
			if forEachBoundedSplit(e.val, ',', 64, func(part string) {
				p := strings.TrimSuffix(strings.TrimSpace(part), "?")
				if p != "" {
					if HasAmbiguousYarnEnvPath(p) {
						sink.setCoverageErr(fmt.Errorf("YARN_INJECT_ENVIRONMENT_FILES uses ambiguous path alias in %s", sink.norm))
					}
					recordEnvPath("VLT008", "Yarn env injectEnvironmentFiles", "YARN_INJECT_ENVIRONMENT_FILES", p, false)
				}
			}) {
				sink.setCoverageErr(fmt.Errorf("YARN_INJECT_ENVIRONMENT_FILES exceeded safety limit in %s", sink.norm))
			}
		case lk == "yarn_ca_file_path" || lk == "yarn_https_ca_file_path":
			recordEnvPath("VLT004", "Yarn env CA bundle", truncateText(e.key, 40), e.val, false)
		case isRiskyAgentEnvKey(e.key):
			// Key is already strictly validated to [A-Za-z0-9_.-]+ by parseYarnDotEnv.
			// Node.js resolves NODE_OPTIONS preloads relative to process cwd (not the env file dir).
			sink.extractRiskyEnv("VLT008", "Yarn env", ".env.yarn:", map[string]any{e.key: e.val}, baseDir, baseDir, false, false)
			if isNestedEnv && hasNestedEnvCWDDependentTarget(lk, e.val) {
				sink.extractRiskyEnv("VLT008", "Yarn env", ".env.yarn:", map[string]any{e.key: e.val}, "", "", false, false)
				sink.setCoverageErr(fmt.Errorf("nested Yarn env file %s sets cwd-dependent %s", sink.norm, truncateText(e.key, 60)))
			}
		}
	}
	return nil
}

// hasNestedEnvCWDDependentTarget reports whether a risky env var value actually contains
// a cwd-dependent relative path or unresolvable preload (avoiding false coverage errors
// on path-free settings such as NODE_OPTIONS=--max-old-space-size=4096).
func hasNestedEnvCWDDependentTarget(lowerKey, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if lowerKey == "node_options" || lowerKey == "npm_config_node_options" {
		for _, winMode := range []bool{false, true} {
			preloads, unres := extractNodePreloadTargets(trimmed, winMode)
			if unres {
				return true
			}
			for _, p := range preloads {
				if !strings.HasPrefix(p, "/") && !(len(p) >= 2 && p[1] == ':') && !strings.HasPrefix(p, `\`) {
					return true
				}
			}
		}
		return false
	}
	// Non-NODE_OPTIONS risky execution env var (e.g. LD_PRELOAD, PYTHONSTARTUP, GIT_SSH_COMMAND):
	// relative paths depend on cwd, whereas absolute paths do not.
	return !strings.HasPrefix(trimmed, "/") && !(len(trimmed) >= 2 && trimmed[1] == ':') && !strings.HasPrefix(trimmed, `\`)
}

type yarnEnvTargetSpec struct {
	sourceFile string
	targetPath string
}

func appendResolvedYarnEnvTargets(dst []yarnEnvTargetSpec, sourceFile, raw, baseDir string) []yarnEnvTargetSpec {
	p := strings.TrimSuffix(strings.TrimSpace(raw), "?")
	if p == "" {
		return dst
	}
	candidates := []string{p}
	if hasYarnEnvVarSyntax(p) {
		if expanded, changed := expandYarnEnvDefaults(p); changed {
			candidates = []string{strings.TrimSuffix(strings.TrimSpace(expanded), "?")}
		} else {
			return dst
		}
	}
	seen := map[string]bool{}
	for _, cand := range candidates {
		for _, winSep := range []bool{false, true} {
			resolved, _, ok, limErr := resolveYarnLiteralPath(cand, baseDir, winSep, true)
			if limErr != nil || !ok || resolved == "" || resolved == "." {
				continue
			}
			if isYarnEnvFilePath(strings.ToLower(path.Base(resolved))) || seen[resolved] {
				continue
			}
			seen[resolved] = true
			dst = append(dst, yarnEnvTargetSpec{sourceFile: sourceFile, targetPath: resolved})
		}
	}
	return dst
}

func extractCustomYarnEnvTargetsFromYML(relPath string, data []byte) []yarnEnvTargetSpec {
	fields, err := parseYarnRCYMLRoot(data)
	if err != nil {
		return nil
	}
	n, ok := fields["injectEnvironmentFiles"]
	if !ok || n.kind != yamlSeq {
		return nil
	}
	baseDir := path.Dir(relPath)
	if baseDir == "." {
		baseDir = ""
	}
	limit := len(n.items)
	if limit > 64 {
		limit = 64
	}
	var out []yarnEnvTargetSpec
	for _, item := range n.items[:limit] {
		s, isNull, valid := yarnScalarString(item)
		if !valid || isNull || isDefaultYarnEnvEntry(s) {
			continue
		}
		out = appendResolvedYarnEnvTargets(out, relPath, s, baseDir)
	}
	return out
}

func extractCustomYarnEnvTargetsFromDotEnv(relPath string, data []byte) []yarnEnvTargetSpec {
	entries, err := parseYarnDotEnv(data)
	if err != nil {
		return nil
	}
	baseDir := path.Dir(relPath)
	if baseDir == "." {
		baseDir = ""
	}
	var out []yarnEnvTargetSpec
	for _, e := range entries {
		if strings.ToLower(e.key) != "yarn_inject_environment_files" {
			continue
		}
		forEachBoundedSplit(e.val, ',', 64, func(part string) {
			out = appendResolvedYarnEnvTargets(out, relPath, part, baseDir)
			if baseDir != "" {
				out = appendResolvedYarnEnvTargets(out, relPath, part, "")
			}
		})
	}
	return out
}
