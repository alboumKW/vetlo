package scanner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
	"github.com/alboumKW/vetlo/internal/safefs"
)

// allowedVSCodeTaskApprovalKeys is the strict set of benign VS Code task fields permitted
// when matching an allow_hooks approval. Any execution-affecting field (dependsOn,
// dependsOrder, windows, osx, linux, options, or unknown keys) invalidates scoped approval.
var allowedVSCodeTaskApprovalKeys = map[string]bool{
	"label":          true,
	"type":           true,
	"command":        true,
	"args":           true,
	"runOptions":     true,
	"group":          true,
	"detail":         true,
	"presentation":   true,
	"problemMatcher": true,
	"hide":           true,
}

var riskyVSCodeSettingKeys = []string{
	"git.path",
	"php.validate.executablePath",
	"python.defaultInterpreterPath",
	"python.pythonPath",
	"eslint.nodePath",
	"eslint.runtime",
	"prettier.prettierPath",
	"typescript.tsdk",
	"terminal.integrated.shell.windows",
	"terminal.integrated.shell.linux",
	"terminal.integrated.shell.osx",
	"terminal.integrated.profiles.linux",
	"terminal.integrated.profiles.osx",
	"terminal.integrated.profiles.windows",
	"terminal.integrated.automationProfile.linux",
	"terminal.integrated.automationProfile.osx",
	"terminal.integrated.automationProfile.windows",
	"terminal.integrated.env.linux",
	"terminal.integrated.env.osx",
	"terminal.integrated.env.windows",
	"go.goroot",
	"go.alternateTools",
	"rust-analyzer.server.path",
}

func scanVSCodeTasks(relPath string, data []byte) []finding.Finding {
	var root map[string]any
	if err := decodeJSONC(data, &root); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed .vscode/tasks.json could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}
	normRoot, err := normalizeVSCodeTaskContainer(root)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Conflicting task configuration keys in .vscode/tasks.json",
			Detail:   err.Error(),
			File:     relPath,
		}}
	}
	return folderOpenTaskFindingsWithSettings(relPath, normRoot, nil)
}

// folderOpenTaskFindings reports every actual VS Code task definition whose runOptions.runOn
// is folderOpen. Both automatic-task discovery and dependency indexing share the same direct
// task-array enumeration and unified dependency resolver (label, identifier, and structured
// task identifiers) so nested settings/inputs objects never produce false positives.
func folderOpenTaskFindings(relPath string, doc any) []finding.Finding {
	return folderOpenTaskFindingsWithSettings(relPath, doc, nil)
}

func folderOpenTaskFindingsWithSettings(relPath string, doc any, settingsCache *vsCodeSettingsCache) []finding.Finding {
	allTasks := enumerateVSCodeTasks(doc)
	var seedIndices []int
	for i, t := range allTasks {
		if hasFolderOpenRunOn(t) {
			seedIndices = append(seedIndices, i)
		}
	}
	if len(seedIndices) == 0 {
		return nil
	}

	inheritedDigest, hasInherited, inheritedObj := extractVSCodeInheritedContextDigest(doc)
	var inheritedCfgKeys []string
	var inheritedOtherExec bool
	if inheritedObj != nil {
		inheritedCfgKeys, inheritedOtherExec = extractVSCodeVarRefs(inheritedObj)
	}
	inheritedCfgDigest, inheritedCfgOtherExec, inheritedCfgOverflow, inheritedCfgConflict := computeVSCodeConfigRefsDigest(settingsCache, inheritedCfgKeys)
	idx := newVSCodeTaskIndex(allTasks)
	depSummary := computeVSCodeTaskDepDigests(idx, seedIndices, settingsCache)

	out := make([]finding.Finding, 0, len(seedIndices))
	var hasUnresolvedDep bool
	hasConfigOverflow := inheritedCfgOverflow
	hasConfigConflict := inheritedCfgConflict
	for _, seed := range seedIndices {
		x := allTasks[seed]
		label, _ := x["label"].(string)
		if label == "" {
			if id, ok := x["identifier"].(string); ok && strings.TrimSpace(id) != "" {
				label = id
			} else {
				label = "(unnamed task)"
			}
		}
		var safeDisplay string
		taskType, _ := x["type"].(string)
		isProcess := strings.EqualFold(strings.TrimSpace(taskType), "process")
		if argv, ok := structuredCommandAndArgs(x["command"], x["args"], isProcess); ok {
			if isProcess {
				safeDisplay = redactArgvForDisplay(argv)
			} else if len(argv) == 1 {
				safeDisplay = redactCommandSecrets(argv[0])
			} else {
				safeDisplay = redactShellCommandAndArgs(argv[0], argv[1:])
			}
		} else {
			fullCmd := strings.TrimSpace(formatAnyCommand(x["command"]) + " " + formatAnyCommand(x["args"]))
			safeDisplay = redactCommandSecrets(fullCmd)
		}

		// Reuse per-task variable/config digests computed once in computeVSCodeTaskDepDigests
		// and the hoisted inherited-context digest computed once per file.
		hasExecVar := depSummary.ownHasExecVar[seed] || depSummary.hasExecVar[seed] ||
			inheritedOtherExec || inheritedCfgOtherExec || len(inheritedCfgKeys) > 0
		if depSummary.ownCfgOverflow[seed] || depSummary.hasConfigOverflow[seed] {
			hasConfigOverflow = true
		}
		if depSummary.ownCfgConflict[seed] || depSummary.hasConfigConflict[seed] {
			hasConfigConflict = true
		}
		var cfgParts []string
		if d := depSummary.ownCfgDigest[seed]; d != "" {
			cfgParts = append(cfgParts, "own="+d)
		}
		if inheritedCfgDigest != "" {
			cfgParts = append(cfgParts, "inh="+inheritedCfgDigest)
		}
		if d := depSummary.depConfigDigest[seed]; d != "" {
			cfgParts = append(cfgParts, "dep="+d)
		}
		cfgDigest := ""
		if len(cfgParts) == 1 {
			cfgDigest = cfgParts[0]
		} else if len(cfgParts) > 1 {
			cfgDigest = sha256Hex(strings.Join(cfgParts, "|"))
		}

		approvalCmd := ""
		if !hasInherited && !depSummary.ownHasCfgKeys[seed] && len(inheritedCfgKeys) == 0 && !hasExecVar {
			approvalCmd = buildVSCodeTaskApprovalCommand(x)
		}
		depDigest := depSummary.depDigest[seed]
		fp := "vscode-task=" + sha256Hex(depSummary.ownDigest[seed]+"|"+inheritedDigest+"|"+depDigest)
		if cfgDigest != "" {
			fp += "|cfg=" + cfgDigest
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT006",
			Severity:    finding.SeverityHigh,
			Title:       "VS Code task configured to auto-run on folderOpen",
			Detail:      fmt.Sprintf("task %q runs %q automatically when the workspace is opened", label, truncateText(safeDisplay, 120)),
			File:        relPath,
			Hook:        label,
			Command:     approvalCmd,
			Fingerprint: fp,
		})
		if depSummary.hasUnresolved[seed] {
			hasUnresolvedDep = true
		}
	}
	if hasUnresolvedDep {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "VS Code folderOpen task depends on an unresolved task definition",
			Detail:   "a reachable dependsOn entry could not be resolved to a task in this file; inspect task dependencies manually",
			File:     relPath,
		})
	}
	if hasConfigOverflow {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable closure exceeded safety limit",
			Detail:      fmt.Sprintf("config variable expansion reached more than %d settings; inspect workspace settings manually", maxVSCodeConfigClosureKeys),
			File:        relPath,
			Fingerprint: "vscode-config-overflow=" + settingsCache.digest(),
		})
	}
	if hasConfigConflict {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable references conflicting setting path",
			Detail:      "workspace settings define conflicting dotted or nested keys for a referenced ${config:...} variable; inspect workspace settings manually",
			File:        relPath,
			Fingerprint: "vscode-config-conflict=" + settingsCache.digest(),
		})
	}
	return out
}

func hasFolderOpenRunOn(task map[string]any) bool {
	check := func(m map[string]any) bool {
		if m == nil {
			return false
		}
		runOpts, _ := m["runOptions"].(map[string]any)
		runOn, _ := runOpts["runOn"].(string)
		return strings.EqualFold(strings.TrimSpace(runOn), "folderOpen")
	}
	if check(task) {
		return true
	}
	for _, osKey := range []string{"windows", "osx", "linux"} {
		if osBlock, ok := task[osKey].(map[string]any); ok && check(osBlock) {
			return true
		}
	}
	return false
}

func extractVSCodeInheritedContextDigest(doc any) (string, bool, map[string]any) {
	root, ok := doc.(map[string]any)
	if !ok {
		return "", false, nil
	}
	containers := []map[string]any{root}
	if sub, ok := root["tasks"].(map[string]any); ok {
		containers = append(containers, sub)
	}
	inherited := map[string]any{}
	for idx, c := range containers {
		prefix := ""
		if idx > 0 {
			prefix = "tasks."
		}
		for _, k := range []string{"options", "windows", "osx", "linux", "command", "args", "type", "inputs"} {
			if v, exists := c[k]; exists && v != nil {
				inherited[prefix+k] = v
			}
			if idx == 0 {
				if v, exists := c["tasks."+k]; exists && v != nil {
					inherited["tasks."+k] = v
				}
			}
		}
	}
	if len(inherited) == 0 {
		return "", false, nil
	}
	b, _ := json.Marshal(inherited)
	return sha256Hex(string(b)), true, inherited
}

// enumerateVSCodeTasks collects only direct task definitions from VS Code task arrays
// (top-level `tasks`, per-OS `windows`/`osx`/`linux` blocks and dotted `<os>.tasks` keys,
// and `.vscode/settings.json` `tasks` / `tasks.tasks` containers). Because task entries are
// strictly disjoint array elements, nested settings/inputs objects can never cause repeated
// subtree serialization or bogus automatic-task findings.
func enumerateVSCodeTasks(doc any) []map[string]any {
	root, ok := doc.(map[string]any)
	if !ok {
		return nil
	}
	var tasks []map[string]any
	addArray := func(v any) {
		arr, ok := v.([]any)
		if !ok {
			return
		}
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				tasks = append(tasks, m)
			}
		}
	}
	addContainer := func(c map[string]any) {
		if c == nil {
			return
		}
		addArray(c["tasks"])
		for _, osKey := range []string{"windows", "osx", "linux"} {
			if osBlock, ok := c[osKey].(map[string]any); ok {
				addArray(osBlock["tasks"])
			}
			addArray(c[osKey+".tasks"])
		}
	}
	addContainer(root)
	if sub, ok := root["tasks"].(map[string]any); ok {
		addContainer(sub)
	}
	addArray(root["tasks.tasks"])
	for _, osKey := range []string{"windows", "osx", "linux"} {
		if osBlock, ok := root["tasks."+osKey].(map[string]any); ok {
			addArray(osBlock["tasks"])
		}
		addArray(root["tasks."+osKey+".tasks"])
	}
	return tasks
}

func isShellQuotedStringMap(m map[string]any) bool {
	if len(m) == 0 || len(m) > 2 {
		return false
	}
	if _, ok := m["value"].(string); !ok {
		return false
	}
	for k := range m {
		if k != "value" && k != "quoting" {
			return false
		}
	}
	return true
}

func formatAnyCommand(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if isShellQuotedStringMap(x) {
			return strings.TrimSpace(x["value"].(string))
		}
		b, _ := json.Marshal(x)
		return string(b)
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			parts = append(parts, fmt.Sprint(item))
		}
		return strings.TrimSpace(strings.Join(parts, " "))
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func isNonEmptyVSCodeSettingValue(key string, val any) bool {
	if val == nil {
		return false
	}
	if m, isMap := val.(map[string]any); isMap {
		// In VS Code's terminalEnvironment.ts, terminal.integrated.env.* applies empty
		// string assignments (e.g. {"PATH":""} or {"LANG":""}) and null removals; only an
		// empty map {} is a no-op.
		if strings.HasPrefix(key, "terminal.integrated.env.") {
			return len(m) > 0
		}
		return hasNonEmptyMapEntry(m)
	}
	return formatAnyCommand(val) != ""
}

func hasNonEmptyMapEntry(m map[string]any) bool {
	for _, v := range m {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		if sub, ok := v.(map[string]any); ok && !hasNonEmptyMapEntry(sub) {
			continue
		}
		return true
	}
	return false
}

func collectVSCodeProfileSummary(prof map[string]any, depth int, paths *[]string, seenPath map[string]bool, envKeys *[]string, seenEnv map[string]bool) {
	if prof == nil || depth > 4 {
		return
	}
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
		if p == "" {
			return
		}
		safe := redactCommandSecrets(p)
		if !seenPath[safe] {
			seenPath[safe] = true
			*paths = append(*paths, safe)
		}
	}
	switch px := prof["path"].(type) {
	case string:
		addPath(px)
	case []any:
		for _, item := range px {
			if s, ok := item.(string); ok {
				addPath(s)
			}
		}
	}
	if envMap, ok := prof["env"].(map[string]any); ok {
		for ek, ev := range envMap {
			if ev == nil || seenEnv[ek] {
				continue
			}
			seenEnv[ek] = true
			*envKeys = append(*envKeys, ek)
		}
	}
	// Walk any nested profile objects (never inspecting raw env/args values) so nested
	// profile path and env key names are still summarized without leaking secret values.
	childKeys := make([]string, 0, len(prof))
	for k := range prof {
		if k == "env" || k == "path" || k == "args" {
			continue
		}
		childKeys = append(childKeys, k)
	}
	sort.Strings(childKeys)
	for _, k := range childKeys {
		if sub, ok := prof[k].(map[string]any); ok {
			collectVSCodeProfileSummary(sub, depth+1, paths, seenPath, envKeys, seenEnv)
		}
	}
}

func summarizeVSCodeTerminalProfile(prof map[string]any) string {
	var paths []string
	var envKeys []string
	collectVSCodeProfileSummary(prof, 0, &paths, map[string]bool{}, &envKeys, map[string]bool{})
	sort.Strings(envKeys)
	var parts []string
	if len(paths) > 0 {
		parts = append(parts, "path: "+strings.Join(paths, ", "))
	}
	if len(envKeys) > 0 {
		parts = append(parts, "env keys: "+strings.Join(envKeys, ", "))
	}
	return strings.Join(parts, ", ")
}

func summarizeVSCodeTerminalProfiles(val any) string {
	profs, ok := val.(map[string]any)
	if !ok {
		return ""
	}
	names := make([]string, 0, len(profs))
	for name, entry := range profs {
		if entry == nil {
			continue
		}
		if m, isMap := entry.(map[string]any); isMap && !hasNonEmptyMapEntry(m) {
			continue
		}
		if s, isStr := entry.(string); isStr && strings.TrimSpace(s) == "" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var summaries []string
	for _, name := range names {
		entry := profs[name]
		if prof, ok := entry.(map[string]any); ok {
			if details := summarizeVSCodeTerminalProfile(prof); details != "" {
				summaries = append(summaries, fmt.Sprintf("%s (%s)", name, details))
				continue
			}
		}
		summaries = append(summaries, name)
	}
	return strings.Join(summaries, "; ")
}

func scanVSCodeSettings(relPath string, data []byte) []finding.Finding {
	var raw map[string]any
	if err := decodeJSONC(data, &raw); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed .vscode/settings.json could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}
	return scanVSCodeSettingsMap(relPath, raw)
}

func scanVSCodeSettingsMap(relPath string, raw map[string]any) []finding.Finding {
	if raw == nil {
		return nil
	}
	tree, conflicts, err := normalizeVSCodeSettingsTreeWithConflicts(raw)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Conflicting VS Code configuration keys could not be normalized",
			Detail:   err.Error(),
			File:     relPath,
		}}
	}
	return scanVSCodeSettingsTree(relPath, newVSCodeSettingsCacheWithConflicts(tree, raw, conflicts))
}

func scanVSCodeSettingsTree(relPath string, settingsCache *vsCodeSettingsCache) []finding.Finding {
	return scanVSCodeSettingsTreeOpts(relPath, settingsCache, false)
}

func scanVSCodeSettingsTreeOpts(relPath string, settingsCache *vsCodeSettingsCache, skipTasks bool) []finding.Finding {
	if settingsCache == nil || settingsCache.tree == nil {
		return nil
	}
	tree := settingsCache.tree
	var out []finding.Finding
	var hasConfigOverflow bool
	var hasConfigConflict bool
	for _, key := range riskyVSCodeSettingKeys {
		val, ok := lookupVSCodeSettingValue(tree, key)
		if !ok || !isNonEmptyVSCodeSettingValue(key, val) {
			continue
		}
		rawValJSON, _ := json.Marshal(val)
		cfgKeys, hasExecVar := extractVSCodeVarRefs(val)
		cfgDigest, cfgOtherExec, cfgOverflow, cfgConflict := computeVSCodeConfigRefsDigest(settingsCache, cfgKeys)
		if cfgOtherExec {
			hasExecVar = true
		}
		if cfgOverflow {
			hasConfigOverflow = true
		}
		if cfgConflict {
			hasConfigConflict = true
		}
		fpSuffix := ""
		if cfgDigest != "" {
			fpSuffix = "|cfg=" + cfgDigest
		}

		if strings.HasPrefix(key, "terminal.integrated.env.") {
			envMap, _ := val.(map[string]any)
			var envKeys []string
			for ek := range envMap {
				envKeys = append(envKeys, ek)
			}
			sort.Strings(envKeys)
			out = append(out, finding.Finding{
				RuleID:      "VLT006",
				Severity:    finding.SeverityHigh,
				Title:       "Workspace VS Code setting overrides integrated terminal environment",
				Detail:      fmt.Sprintf("%s sets env var(s): %s (values omitted)", key, truncateText(strings.Join(envKeys, ", "), 120)),
				File:        relPath,
				Hook:        key,
				Fingerprint: key + "=" + sha256Hex(string(rawValJSON)) + fpSuffix,
			})
			continue
		}
		if strings.HasPrefix(key, "terminal.integrated.profiles.") {
			summary := summarizeVSCodeTerminalProfiles(val)
			detail := fmt.Sprintf("%s defines terminal profile(s) (values omitted)", key)
			if summary != "" {
				detail = fmt.Sprintf("%s defines profile(s): %s (values omitted)", key, truncateText(summary, 200))
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT006",
				Severity:    finding.SeverityHigh,
				Title:       "Workspace VS Code setting overrides integrated terminal profiles",
				Detail:      detail,
				File:        relPath,
				Hook:        key,
				Fingerprint: key + "=" + sha256Hex(string(rawValJSON)) + fpSuffix,
			})
			continue
		}
		if strings.HasPrefix(key, "terminal.integrated.automationProfile.") {
			summary := ""
			if prof, ok := val.(map[string]any); ok {
				summary = summarizeVSCodeTerminalProfile(prof)
			}
			detail := fmt.Sprintf("%s configures automation profile (values omitted)", key)
			if summary != "" {
				detail = fmt.Sprintf("%s configures automation profile (%s; values omitted)", key, truncateText(summary, 200))
			}
			out = append(out, finding.Finding{
				RuleID:      "VLT006",
				Severity:    finding.SeverityHigh,
				Title:       "Workspace VS Code setting overrides integrated terminal automation profile",
				Detail:      detail,
				File:        relPath,
				Hook:        key,
				Fingerprint: key + "=" + sha256Hex(string(rawValJSON)) + fpSuffix,
			})
			continue
		}
		str := formatAnyCommand(val)
		if str == "" {
			str = string(rawValJSON)
		}
		safeStr := redactCommandSecrets(str)
		approvalCmd := str
		if len(cfgKeys) > 0 || hasExecVar {
			approvalCmd = ""
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT006",
			Severity:    finding.SeverityHigh,
			Title:       "Workspace VS Code setting overrides an executable path",
			Detail:      fmt.Sprintf("%s = %q", key, truncateText(safeStr, 120)),
			File:        relPath,
			Hook:        key,
			Command:     approvalCmd,
			Fingerprint: key + "=" + str + fpSuffix,
		})
	}
	// VS Code supports embedded MCP server definitions under `mcp` (or dotted `mcp.servers`).
	if mcpMap, ok := tree["mcp"].(map[string]any); ok && len(mcpMap) > 0 {
		out = append(out, scanMCPConfigMapWithSettings(relPath, mcpMap, settingsCache)...)
	}
	// VS Code merges a `tasks` section of settings.json with tasks.json.
	if !skipTasks {
		if rawTasks, exists := tree["tasks"]; exists && rawTasks != nil {
			var tasksDoc map[string]any
			switch t := rawTasks.(type) {
			case map[string]any:
				tasksDoc = t
			case []any:
				tasksDoc = map[string]any{"tasks": t}
			}
			if tasksDoc != nil {
				normTasks, err := normalizeVSCodeTaskContainer(tasksDoc)
				if err != nil {
					out = append(out, finding.Finding{
						RuleID:   "VLT014",
						Severity: finding.SeverityHigh,
						Title:    "Conflicting task configuration keys in VS Code settings",
						Detail:   err.Error(),
						File:     relPath,
					})
				} else {
					out = append(out, folderOpenTaskFindingsWithSettings(relPath, normTasks, settingsCache)...)
				}
			}
		}
	}
	if hasConfigOverflow {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable closure exceeded safety limit",
			Detail:      fmt.Sprintf("config variable expansion reached more than %d settings; inspect workspace settings manually", maxVSCodeConfigClosureKeys),
			File:        relPath,
			Fingerprint: "vscode-config-overflow=" + settingsCache.digest(),
		})
	}
	if hasConfigConflict {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable references conflicting setting path",
			Detail:      "workspace settings define conflicting dotted or nested keys for a referenced ${config:...} variable; inspect workspace settings manually",
			File:        relPath,
			Fingerprint: "vscode-config-conflict=" + settingsCache.digest(),
		})
	}
	return out
}

func scanMCPConfigMapWithSettings(relPath string, mcpMap map[string]any, settingsCache *vsCodeSettingsCache) []finding.Finding {
	findings := scanMCPConfigMap(relPath, mcpMap)
	if len(findings) == 0 || mcpMap == nil {
		return findings
	}
	// Bind any ${config:...} values referenced by MCP servers and withhold allow_hooks
	// approval when execution-affecting variables are present.
	hasConfigOverflow := false
	hasConfigConflict := false
	for i := range findings {
		if findings[i].RuleID != "VLT007" {
			continue
		}
		var srvObj map[string]any
		for _, sec := range []string{"mcpServers", "servers"} {
			if m, ok := mcpMap[sec].(map[string]any); ok {
				prefix := sec + "."
				if strings.HasPrefix(findings[i].Fingerprint, prefix) {
					rest := strings.TrimPrefix(findings[i].Fingerprint, prefix)
					if eq := strings.LastIndexByte(rest, '='); eq >= 0 {
						if e, ok := m[rest[:eq]].(map[string]any); ok {
							srvObj = e
							break
						}
					}
				}
			}
		}
		if srvObj == nil {
			continue
		}
		cfgKeys, hasExecVar := extractVSCodeVarRefs(srvObj)
		cfgDigest, cfgOtherExec, cfgOverflow, cfgConflict := computeVSCodeConfigRefsDigest(settingsCache, cfgKeys)
		if cfgDigest != "" {
			findings[i].Fingerprint += "|cfg=" + cfgDigest
		}
		if len(cfgKeys) > 0 || hasExecVar || cfgOtherExec {
			findings[i].Command = ""
		}
		if cfgOverflow {
			hasConfigOverflow = true
		}
		if cfgConflict {
			hasConfigConflict = true
		}
	}
	if hasConfigOverflow {
		findings = append(findings, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable closure exceeded safety limit",
			Detail:      fmt.Sprintf("config variable expansion reached more than %d settings; inspect workspace settings manually", maxVSCodeConfigClosureKeys),
			File:        relPath,
			Fingerprint: "vscode-config-overflow=" + settingsCache.digest(),
		})
	}
	if hasConfigConflict {
		findings = append(findings, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code ${config:...} variable references conflicting setting path",
			Detail:      "workspace settings define conflicting dotted or nested keys for a referenced ${config:...} variable; inspect workspace settings manually",
			File:        relPath,
			Fingerprint: "vscode-config-conflict=" + settingsCache.digest(),
		})
	}
	return findings
}

func buildVSCodeTaskApprovalCommand(x map[string]any) string {
	for k := range x {
		if !allowedVSCodeTaskApprovalKeys[k] {
			return ""
		}
	}
	taskType, _ := x["type"].(string)
	taskType = strings.ToLower(strings.TrimSpace(taskType))
	if taskType != "" && taskType != "shell" && taskType != "process" {
		return ""
	}
	rawCmd, ok := x["command"].(string)
	if !ok || strings.TrimSpace(rawCmd) == "" {
		return ""
	}
	modePrefix := "shell"
	if taskType == "process" {
		modePrefix = "process"
	} else {
		rawCmd = strings.TrimSpace(rawCmd)
	}
	if argsVal, hasArgs := x["args"]; hasArgs && argsVal != nil {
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
		return modePrefix + "-args:" + string(b)
	}
	return modePrefix + ":" + rawCmd
}

func scanGitHooksDir(safeDir *safefs.Dir) []finding.Finding {
	if safeDir == nil {
		return nil
	}
	gitDir, isSym, err := safeDir.OpenSubdirNoFollow(".git")
	if isSym {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Symlinked or junctioned .git directory skipped",
			Detail:   "vetlo does not follow symlinks or directory junctions for .git; inspect manually",
			File:     ".git",
		}}
	}
	if err != nil {
		return nil
	}
	defer gitDir.Close()

	hooksDir, isSym, err := gitDir.OpenSubdirNoFollow("hooks")
	if isSym {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Symlinked or junctioned .git/hooks directory skipped",
			Detail:   "vetlo does not follow symlinks or directory junctions for .git/hooks; inspect manually",
			File:     ".git/hooks",
		}}
	}
	if err != nil {
		return nil
	}
	defer hooksDir.Close()

	entries, err := hooksDir.ReadEntries()
	if err != nil {
		return nil
	}
	return scanGitHookEntries(entries, runtime.GOOS == "windows")
}

var canonicalGitHookNames = map[string]bool{
	"applypatch-msg":        true,
	"pre-applypatch":        true,
	"post-applypatch":       true,
	"pre-commit":            true,
	"pre-merge-commit":      true,
	"prepare-commit-msg":    true,
	"commit-msg":            true,
	"post-commit":           true,
	"pre-rebase":            true,
	"post-checkout":         true,
	"post-merge":            true,
	"pre-push":              true,
	"pre-receive":           true,
	"update":                true,
	"proc-receive":          true,
	"post-receive":          true,
	"post-update":           true,
	"reference-transaction": true,
	"push-to-checkout":      true,
	"pre-auto-gc":           true,
	"post-rewrite":          true,
	"sendemail-validate":    true,
	"fsmonitor-watchman":    true,
	"p4-changelist":         true,
	"p4-prepare-changelist": true,
	"p4-post-changelist":    true,
	"p4-pre-submit":         true,
	"post-index-change":     true,
}

func isCanonicalGitHookName(name string) bool {
	lower := strings.ToLower(name)
	if canonicalGitHookNames[lower] {
		return true
	}
	for _, ext := range []string{".exe", ".bat", ".cmd"} {
		if strings.HasSuffix(lower, ext) && canonicalGitHookNames[strings.TrimSuffix(lower, ext)] {
			return true
		}
	}
	return false
}

func scanGitHookEntries(entries []safefs.Entry, isWindows bool) []finding.Finding {
	var out []finding.Finding
	for _, entry := range entries {
		hookPath := filepath.ToSlash(filepath.Join(".git", "hooks", entry.Name))
		if entry.Err != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Uninspectable path in .git/hooks skipped (fail-closed)",
				Detail:   fmt.Sprintf("inspect failed: %v", entry.Err),
				File:     hookPath,
			})
			continue
		}
		if strings.HasSuffix(strings.ToLower(entry.Name), ".sample") {
			continue
		}
		if entry.Kind == safefs.EntrySymlink {
			out = append(out, finding.Finding{
				RuleID:   "VLT011",
				Severity: finding.SeverityHigh,
				Title:    "Symlinked git hook present in .git/hooks",
				Detail:   fmt.Sprintf("hook %q is a symlink; verify target before running git commands", entry.Name),
				File:     hookPath,
			})
			continue
		}
		if entry.Kind != safefs.EntryRegular || entry.Size == 0 || !entry.Executable {
			continue
		}
		if isWindows && !isCanonicalGitHookName(entry.Name) {
			continue
		}
		out = append(out, finding.Finding{
			RuleID:   "VLT011",
			Severity: finding.SeverityHigh,
			Title:    "Active git hook present in .git/hooks",
			Detail:   fmt.Sprintf("hook %q executes automatically on git operations (%d bytes)", entry.Name, entry.Size),
			File:     hookPath,
		})
	}
	return out
}
