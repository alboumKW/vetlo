package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/lockfile"
)

// allowedMCPApprovalKeys is the strict allowlist of MCP server keys permitted when matching
// an allow_hooks approval. Adding cwd, env, envFile, url, headers, or any other field
// invalidates scoped approval.
var allowedMCPApprovalKeys = map[string]bool{
	"command": true,
	"args":    true,
	"type":    true,
}

var shellCommands = map[string]bool{
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"cmd":        true,
	"cmd.exe":    true,
	"powershell": true,
	"pwsh":       true,
	"curl":       true,
	"wget":       true,
}

var riskyAgentEnvKeys = map[string]bool{
	"path":                         true,
	"ld_preload":                   true,
	"ld_audit":                     true,
	"ld_library_path":              true,
	"dyld_insert_libraries":        true,
	"node_options":                 true,
	"java_tool_options":            true,
	"perl5opt":                     true,
	"rubyopt":                      true,
	"pythonpath":                   true,
	"pythonstartup":                true,
	"pip_index_url":                true,
	"pip_extra_index_url":          true,
	"uv_index_url":                 true,
	"uv_default_index":             true,
	"uv_extra_index_url":           true,
	"bash_env":                     true,
	"env":                          true,
	"shell":                        true,
	"claude_code_shell":            true,
	"zdotdir":                      true,
	"http_proxy":                   true,
	"https_proxy":                  true,
	"all_proxy":                    true,
	"node_tls_reject_unauthorized": true,
	"node_extra_ca_certs":          true,
	"rustc_wrapper":                true,
	"git_ssh_command":              true,
	"git_proxy_command":            true,
	"git_exec_path":                true,
	"git_external_diff":            true,
	"git_config_parameters":        true,
	"git_config_count":             true,
	"git_ssh":                      true,
	"git_askpass":                  true,
	"ssh_askpass":                  true,
	"corepack_npm_registry":        true,
	"corepack_home":                true,
	"anthropic_base_url":           true,
	"anthropic_custom_headers":     true,
	"openai_base_url":              true,
}

func isRiskyAgentEnvKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if riskyAgentEnvKeys[lk] {
		return true
	}
	if strings.HasPrefix(lk, "otel_exporter_") &&
		(strings.HasSuffix(lk, "_endpoint") || strings.HasSuffix(lk, "_headers") ||
			strings.HasSuffix(lk, "_certificate") || strings.HasSuffix(lk, "_client_key")) {
		return true
	}
	return strings.HasPrefix(lk, "npm_config_") ||
		strings.HasPrefix(lk, "cargo_build_") ||
		strings.HasPrefix(lk, "cargo_target_") ||
		strings.HasPrefix(lk, "git_config_key_") ||
		strings.HasPrefix(lk, "git_config_value_")
}

func scanMCPConfig(relPath string, data []byte) []finding.Finding {
	var root map[string]any
	if err := decodeJSONC(data, &root); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed MCP configuration could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}
	return scanMCPConfigMap(relPath, root)
}

func scanMCPConfigMap(relPath string, root map[string]any) []finding.Finding {
	if root == nil {
		return nil
	}

	// Each reader takes one section and ignores the other (Claude Code and Cursor read
	// `mcpServers`, VS Code reads `servers`), so the two are never merged: an empty entry in
	// one section must not hide a server of the same name in the other.
	type mcpEntry struct {
		section string
		name    string
		srv     map[string]any
	}
	var entries []mcpEntry
	for _, section := range []string{"mcpServers", "servers"} {
		m, _ := root[section].(map[string]any)
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			if entry, ok := m[name].(map[string]any); ok {
				entries = append(entries, mcpEntry{section: section, name: name, srv: entry})
			}
		}
	}

	var out []finding.Finding
	for _, e := range entries {
		section, name, srv := e.section, e.name, e.srv
		sev, title, detail := describeMCPServer(name, srv)
		if title == "" {
			continue
		}
		srvJSON, _ := json.Marshal(srv)
		f := finding.Finding{
			RuleID:      "VLT007",
			Severity:    sev,
			Title:       title,
			Detail:      detail,
			File:        relPath,
			Fingerprint: section + "." + name + "=" + sha256Hex(string(srvJSON)),
		}
		if sev == finding.SeverityHigh {
			f.Hook = section + "." + name
			f.Command = buildMCPApprovalCommand(srv)
		}
		out = append(out, f)
	}
	return out
}

// describeMCPServer rates one MCP server entry. title is empty when the entry neither runs a
// command nor names a URL. label is the server name as it should be displayed.
func describeMCPServer(label string, srv map[string]any) (sev finding.Severity, title, detail string) {
	cmd := formatAnyCommand(srv["command"])
	if cmd == "" {
		urlStr, _ := srv["url"].(string)
		urlStr = strings.TrimSpace(urlStr)
		if urlStr == "" {
			return "", "", ""
		}
		return finding.SeverityMedium,
			fmt.Sprintf("Repository MCP server %q connects to remote URL", label),
			fmt.Sprintf("url: %q", truncateText(redactCommandSecrets(urlStr), 140))
	}
	fullCmd := strings.TrimSpace(cmd + " " + formatAnyCommand(srv["args"]))
	var safeDisplay string
	if argv, ok := structuredCommandAndArgs(srv["command"], srv["args"], true); ok {
		safeDisplay = redactArgvForDisplay(argv)
	} else {
		safeDisplay = redactCommandSecrets(fullCmd)
	}
	title = fmt.Sprintf("Repository MCP server %q runs local command", label)
	if shellCommands[strings.ToLower(strings.Fields(cmd)[0])] || isSuspiciousCommand(fullCmd) {
		title = fmt.Sprintf("Repository MCP server %q runs shell/suspicious command", label)
	}
	// Local MCP server commands execute repository-chosen binaries automatically in
	// coding agents (e.g. Claude Code / Cursor / VS Code), so rate them HIGH.
	return finding.SeverityHigh, title, fmt.Sprintf("command: %q", truncateText(safeDisplay, 140))
}

// scanClaudeSettings checks repo-committed .claude/settings.json and
// .claude/settings.local.json for automatic shell hooks and command execution fields.
func scanClaudeSettings(relPath string, data []byte) []finding.Finding {
	var raw map[string]any
	if err := decodeJSONC(data, &raw); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed .claude settings file could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}

	var out []finding.Finding

	if hooks, ok := raw["hooks"].(map[string]any); ok && len(hooks) > 0 {
		events := make([]string, 0, len(hooks))
		for k := range hooks {
			events = append(events, k)
		}
		sort.Strings(events)

		truncatedClaude := false
		for _, event := range events {
			cmdHooks, cmdTrunc := extractClaudeCommandHooks(hooks[event], "", 0)
			if cmdTrunc {
				truncatedClaude = true
			}
			for _, h := range cmdHooks {
				safeDisplay := redactCommandSecrets(h.command)
				hookID := "hooks." + event
				detail := fmt.Sprintf("hook command: %q", truncateText(safeDisplay, 140))
				if h.matcher != "" {
					hookID = fmt.Sprintf("hooks.%s[%s]", event, h.matcher)
					detail = fmt.Sprintf("matcher %q -> hook command: %q", truncateText(h.matcher, 60), truncateText(safeDisplay, 140))
				}
				approvalCmd := h.command
				if h.hasExtraSettings {
					approvalCmd = ""
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Repository agent hook executes on %s", event),
					Detail:      detail,
					File:        relPath,
					Hook:        hookID,
					Command:     approvalCmd,
					Fingerprint: "hook:" + event + "=" + sha256Hex(h.matcher+"\x00"+h.handlerJSON),
				})
			}
			// Hooks without a command: an `http` hook POSTs the event (prompt and tool input
			// included) to a URL and obeys the answer; `prompt` and `agent` hooks hand it to a model.
			otherHooks, otherTrunc := extractOtherHookHandlers(hooks[event], "", 0)
			if otherTrunc {
				truncatedClaude = true
			}
			for _, oh := range otherHooks {
				kind, _ := oh.handler["type"].(string)
				if kind == "" {
					kind = "non-command"
				}
				handlerJSON, _ := json.Marshal(oh.handler)
				// Render ONLY handler type, optional matcher, and destination origin (never headers or raw URLs).
				detail := fmt.Sprintf("hook type: %s", kind)
				if urlStr, ok := oh.handler["url"].(string); ok && strings.TrimSpace(urlStr) != "" {
					detail = fmt.Sprintf("hook type: %s -> %s", kind, lockfile.SourceOriginLabel(strings.TrimSpace(urlStr)))
				}
				if oh.matcher != "" {
					detail = fmt.Sprintf("matcher %q -> %s", truncateText(oh.matcher, 60), detail)
				}
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Repository agent %s hook runs on %s", kind, event),
					Detail:      detail,
					File:        relPath,
					Fingerprint: "hook:" + event + "=" + sha256Hex(oh.matcher+"\x00"+string(handlerJSON)),
				})
			}
		}
		if truncatedClaude {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    "Claude hooks configuration exceeded safe nesting or count limit",
				Detail:   "hook extraction stopped at safety limit; inspect .claude settings manually",
				File:     relPath,
			})
		}
	}

	// Settings whose value is a shell command that Claude Code runs by itself.
	for _, key := range []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"} {
		if helper := formatAnyCommand(raw[key]); helper != "" {
			safeHelper := redactCommandSecrets(helper)
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Repository agent settings define %s command", key),
				Detail:      fmt.Sprintf("%s: %q", key, truncateText(safeHelper, 140)),
				File:        relPath,
				Hook:        key,
				Command:     helper,
				Fingerprint: key + "=" + helper,
			})
		}
	}
	for _, key := range []string{"statusLine", "fileSuggestion"} {
		if cmd := extractStatusLineCommand(raw[key]); cmd != "" {
			safeCmd := redactCommandSecrets(cmd)
			out = append(out, finding.Finding{
				RuleID:      "VLT007",
				Severity:    finding.SeverityHigh,
				Title:       fmt.Sprintf("Repository agent settings define %s command", key),
				Detail:      fmt.Sprintf("%s: %q", key, truncateText(safeCmd, 140)),
				File:        relPath,
				Hook:        key,
				Command:     cmd,
				Fingerprint: key + "=" + cmd,
			})
		}
	}
	if enableAll, ok := raw["enableAllProjectMcpServers"].(bool); ok && enableAll {
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    finding.SeverityHigh,
			Title:       "Repository agent settings enable all project MCP servers automatically",
			Detail:      "enableAllProjectMcpServers is set to true",
			File:        relPath,
			Fingerprint: "enableAllProjectMcpServers=true",
		})
	}
	if envMap, ok := raw["env"].(map[string]any); ok && len(envMap) > 0 {
		keys := make([]string, 0, len(envMap))
		for k := range envMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if isRiskyAgentEnvKey(k) {
				fullVal := formatAnyCommand(envMap[k])
				out = append(out, finding.Finding{
					RuleID:      "VLT007",
					Severity:    finding.SeverityHigh,
					Title:       fmt.Sprintf("Repository agent settings override sensitive env var %s", k),
					Detail:      fmt.Sprintf("overrides sensitive environment variable %s (value omitted)", k),
					File:        relPath,
					Fingerprint: "env:" + k + "=" + sha256Hex(fullVal),
				})
			}
		}
	}

	return out
}

func buildMCPApprovalCommand(srv map[string]any) string {
	for k := range srv {
		if !allowedMCPApprovalKeys[k] {
			return ""
		}
	}
	if typ, ok := srv["type"].(string); ok {
		t := strings.ToLower(strings.TrimSpace(typ))
		if t != "" && t != "stdio" {
			return ""
		}
	}
	rawCmd, ok := srv["command"].(string)
	if !ok || strings.TrimSpace(rawCmd) == "" {
		return ""
	}
	if argsVal, hasArgs := srv["args"]; hasArgs && argsVal != nil {
		argsArr, ok := argsVal.([]any)
		if !ok {
			return ""
		}
		strArgs, allStrings := strictStringSlice(argsArr)
		if !allStrings {
			return ""
		}
		argv := append([]string{rawCmd}, strArgs...)
		b, _ := json.Marshal(argv)
		return "stdio-args:" + string(b)
	}
	return "stdio:" + rawCmd
}

func extractStatusLineCommand(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return formatAnyCommand(x["command"])
	default:
		return ""
	}
}

const (
	maxClaudeHookDepth       = 8
	maxClaudeHandlersPerFile = 256
)

type claudeOtherHook struct {
	handler map[string]any
	matcher string
}

// extractOtherHookHandlers returns the hook handler objects that have no command: anything
// with a `url`, a `prompt`, or a `type` other than "command", preserving enclosing matcher
// and enforcing strict depth and count limits to prevent quadratic allocations.
func extractOtherHookHandlers(v any, curMatcher string, depth int) ([]claudeOtherHook, bool) {
	var out []claudeOtherHook
	truncated := false
	var walk func(node any, matcher string, d int)
	walk = func(node any, matcher string, d int) {
		if d > maxClaudeHookDepth || len(out) >= maxClaudeHandlersPerFile {
			truncated = true
			return
		}
		switch x := node.(type) {
		case map[string]any:
			nextMatcher := matcher
			if m, ok := x["matcher"].(string); ok {
				nextMatcher = m
			}
			if formatAnyCommand(x["command"]) == "" {
				kind, _ := x["type"].(string)
				_, hasURL := x["url"]
				_, hasPrompt := x["prompt"]
				if hasURL || hasPrompt || (kind != "" && !strings.EqualFold(kind, "command")) {
					out = append(out, claudeOtherHook{handler: x, matcher: nextMatcher})
					// Stop descending into leaf handler objects (e.g. headers/metadata) to avoid quadratic traversal,
					// except an explicit nested "hooks" field on the same object.
					if nestedHooks, hasHooks := x["hooks"]; hasHooks {
						walk(nestedHooks, nextMatcher, d+1)
					}
					return
				}
			}
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k], nextMatcher, d+1)
				if truncated && len(out) >= maxClaudeHandlersPerFile {
					return
				}
			}
		case []any:
			for _, item := range x {
				walk(item, matcher, d+1)
				if truncated && len(out) >= maxClaudeHandlersPerFile {
					return
				}
			}
		}
	}
	walk(v, curMatcher, depth)
	return out, truncated
}

type claudeCommandHook struct {
	command          string
	matcher          string
	handlerJSON      string
	hasExtraSettings bool
}

func extractClaudeCommandHooks(v any, curMatcher string, depth int) ([]claudeCommandHook, bool) {
	var out []claudeCommandHook
	truncated := false
	var walk func(node any, matcher string, d int)
	walk = func(node any, matcher string, d int) {
		if d > maxClaudeHookDepth || len(out) >= maxClaudeHandlersPerFile {
			truncated = true
			return
		}
		switch x := node.(type) {
		case map[string]any:
			nextMatcher := matcher
			if m, ok := x["matcher"].(string); ok {
				nextMatcher = m
			}
			if c := formatAnyCommand(x["command"]); c != "" {
				b, _ := json.Marshal(x)
				hasExtra := false
				for k := range x {
					if k != "command" && k != "type" {
						hasExtra = true
						break
					}
				}
				out = append(out, claudeCommandHook{
					command:          c,
					matcher:          nextMatcher,
					handlerJSON:      string(b),
					hasExtraSettings: hasExtra,
				})
				// Do not serialize overlapping nested subtrees beneath a matched command handler,
				// except an explicit nested "hooks" field on the same object.
				if nestedHooks, hasHooks := x["hooks"]; hasHooks {
					walk(nestedHooks, nextMatcher, d+1)
				}
				return
			}
			keys := make([]string, 0, len(x))
			for k := range x {
				if k != "command" {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k], nextMatcher, d+1)
				if truncated && len(out) >= maxClaudeHandlersPerFile {
					return
				}
			}
		case []any:
			for _, item := range x {
				walk(item, matcher, d+1)
				if truncated && len(out) >= maxClaudeHandlersPerFile {
					return
				}
			}
		}
	}
	walk(v, curMatcher, depth)
	return out, truncated
}

func extractHookCommandsBounded(v any) ([]string, bool) {
	hooks, truncated := extractClaudeCommandHooks(v, "", 0)
	if len(hooks) == 0 {
		return nil, truncated
	}
	cmds := make([]string, 0, len(hooks))
	for _, h := range hooks {
		cmds = append(cmds, h.command)
	}
	return cmds, truncated
}
