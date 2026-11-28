package scanner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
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
	"terminal.integrated.shell.windows",
	"terminal.integrated.shell.linux",
	"terminal.integrated.shell.osx",
	"go.goroot",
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
	return folderOpenTaskFindings(relPath, root)
}

// folderOpenTaskFindings reports every actual VS Code task definition whose runOptions.runOn
// is folderOpen. Both automatic-task discovery and dependency indexing share the same direct
// task-array enumeration so nested settings/inputs objects never produce false positives or
// overlapping subtree serialization.
func folderOpenTaskFindings(relPath string, doc any) []finding.Finding {
	allTasks := enumerateVSCodeTasks(doc)
	var autoTasks []map[string]any
	for _, t := range allTasks {
		if hasFolderOpenRunOn(t) {
			autoTasks = append(autoTasks, t)
		}
	}
	if len(autoTasks) == 0 {
		return nil
	}

	inheritedDigest, hasInherited := extractVSCodeInheritedContextDigest(doc)
	var seedLabels []string
	seedSeen := map[string]bool{}
	for _, x := range autoTasks {
		for _, lbl := range extractDependsOnLabels(x["dependsOn"]) {
			if !seedSeen[lbl] {
				seedSeen[lbl] = true
				seedLabels = append(seedLabels, lbl)
			}
		}
	}
	var sccDigestByLabel map[string]string
	if len(seedLabels) > 0 {
		sort.Strings(seedLabels)
		tasksByLabel := indexVSCodeTasksFromList(allTasks)
		sccDigestByLabel = computeVSCodeTaskSCCDigests(tasksByLabel, seedLabels)
	}

	out := make([]finding.Finding, 0, len(autoTasks))
	for _, x := range autoTasks {
		label, _ := x["label"].(string)
		if label == "" {
			label = "(unnamed task)"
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
		approvalCmd := ""
		if !hasInherited {
			approvalCmd = buildVSCodeTaskApprovalCommand(x)
		}
		taskJSON, _ := json.Marshal(x)
		depDigest := resolveVSCodeDependsOnDigest(x["dependsOn"], sccDigestByLabel)
		fp := "vscode-task=" + sha256Hex(string(taskJSON)+"|"+inheritedDigest+"|"+depDigest)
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

func extractVSCodeInheritedContextDigest(doc any) (string, bool) {
	root, ok := doc.(map[string]any)
	if !ok {
		return "", false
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
		return "", false
	}
	b, _ := json.Marshal(inherited)
	return sha256Hex(string(b)), true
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

func indexVSCodeTasksFromList(tasks []map[string]any) map[string][]map[string]any {
	byLabel := map[string][]map[string]any{}
	for _, m := range tasks {
		if lbl, ok := m["label"].(string); ok && strings.TrimSpace(lbl) != "" {
			byLabel[lbl] = append(byLabel[lbl], m)
		}
	}
	return byLabel
}

func extractDependsOnLabels(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

// computeVSCodeTaskSCCDigests runs Tarjan's strongly connected components algorithm ONCE
// over only the task labels reachable from seedLabels, computing a canonical transitive
// SHA-256 digest in O(V_reachable + E_reachable) time and O(V_reachable) memory.
func computeVSCodeTaskSCCDigests(byLabel map[string][]map[string]any, seedLabels []string) map[string]string {
	if len(byLabel) == 0 || len(seedLabels) == 0 {
		return nil
	}

	ownDigest := make(map[string]string)
	adj := make(map[string][]string)
	ensureNode := func(lbl string) {
		if _, done := ownDigest[lbl]; done {
			return
		}
		matches := byLabel[lbl]
		b, _ := json.Marshal(matches)
		ownDigest[lbl] = sha256Hex(string(b))
		seen := map[string]bool{}
		for _, m := range matches {
			for _, next := range extractDependsOnLabels(m["dependsOn"]) {
				if !seen[next] {
					seen[next] = true
					adj[lbl] = append(adj[lbl], next)
				}
			}
		}
		sort.Strings(adj[lbl])
	}

	nextIndex := 1
	index := make(map[string]int)
	lowlink := make(map[string]int)
	onStack := make(map[string]bool)
	var stack []string
	var sccs [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		ensureNode(v)
		index[v] = nextIndex
		lowlink[v] = nextIndex
		nextIndex++
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adj[v] {
			if _, defined := byLabel[w]; !defined {
				continue
			}
			if index[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] && index[w] < lowlink[v] {
				lowlink[v] = index[w]
			}
		}

		if lowlink[v] == index[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			sort.Strings(comp)
			sccs = append(sccs, comp)
		}
	}

	for _, lbl := range seedLabels {
		if _, defined := byLabel[lbl]; !defined {
			continue
		}
		if index[lbl] == 0 {
			strongConnect(lbl)
		}
	}

	// Tarjan emits SCCs in reverse topological order (dependencies before dependents),
	// so one linear pass hashes every reachable SCC and its outgoing SCC digests.
	sccDigest := make(map[string]string, len(ownDigest))
	for _, comp := range sccs {
		inComp := make(map[string]bool, len(comp))
		for _, m := range comp {
			inComp[m] = true
		}
		memberParts := make([]string, 0, len(comp))
		outSeen := map[string]bool{}
		var outParts []string
		for _, m := range comp {
			memberParts = append(memberParts, m+"="+ownDigest[m])
			for _, dep := range adj[m] {
				if inComp[dep] {
					continue
				}
				if outSeen[dep] {
					continue
				}
				outSeen[dep] = true
				if d, ok := sccDigest[dep]; ok {
					outParts = append(outParts, dep+"="+d)
				} else {
					outParts = append(outParts, dep+"=(unresolved)")
				}
			}
		}
		sort.Strings(outParts)
		d := sha256Hex(strings.Join(memberParts, "\x00") + "|out|" + strings.Join(outParts, "\x00"))
		for _, m := range comp {
			sccDigest[m] = d
		}
	}
	return sccDigest
}

func resolveVSCodeDependsOnDigest(depVal any, sccDigest map[string]string) string {
	initial := extractDependsOnLabels(depVal)
	if len(initial) == 0 {
		return ""
	}
	sort.Strings(initial)
	parts := make([]string, 0, len(initial))
	seen := map[string]bool{}
	for _, lbl := range initial {
		if seen[lbl] {
			continue
		}
		seen[lbl] = true
		if d, ok := sccDigest[lbl]; ok {
			parts = append(parts, lbl+"="+d)
		} else {
			parts = append(parts, lbl+"=(unresolved)")
		}
	}
	return sha256Hex(strings.Join(parts, "\x00"))
}

func formatAnyCommand(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if val, ok := x["value"].(string); ok {
			return strings.TrimSpace(val)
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
	var out []finding.Finding
	for _, key := range riskyVSCodeSettingKeys {
		val, ok := raw[key]
		if !ok || val == nil {
			continue
		}
		str := formatAnyCommand(val)
		if str == "" {
			continue
		}
		safeStr := redactCommandSecrets(str)
		out = append(out, finding.Finding{
			RuleID:      "VLT006",
			Severity:    finding.SeverityHigh,
			Title:       "Workspace VS Code setting overrides an executable path",
			Detail:      fmt.Sprintf("%s = %q", key, truncateText(safeStr, 120)),
			File:        relPath,
			Hook:        key,
			Command:     str,
			Fingerprint: key + "=" + str,
		})
	}
	// VS Code merges a `tasks` section of settings.json with tasks.json.
	out = append(out, folderOpenTaskFindings(relPath, raw)...)
	return out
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
	var out []finding.Finding
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, ".sample") {
			continue
		}
		if entry.Kind == safefs.EntrySymlink {
			out = append(out, finding.Finding{
				RuleID:   "VLT011",
				Severity: finding.SeverityHigh,
				Title:    "Symlinked git hook present in .git/hooks",
				Detail:   fmt.Sprintf("hook %q is a symlink; verify target before running git commands", entry.Name),
				File:     filepath.ToSlash(filepath.Join(".git", "hooks", entry.Name)),
			})
			continue
		}
		if entry.Kind != safefs.EntryRegular || entry.Size == 0 || !entry.Executable {
			continue
		}
		out = append(out, finding.Finding{
			RuleID:   "VLT011",
			Severity: finding.SeverityHigh,
			Title:    "Active git hook present in .git/hooks",
			Detail:   fmt.Sprintf("hook %q executes automatically on git operations (%d bytes)", entry.Name, entry.Size),
			File:     filepath.ToSlash(filepath.Join(".git", "hooks", entry.Name)),
		})
	}
	return out
}
