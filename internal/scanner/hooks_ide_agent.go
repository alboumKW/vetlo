package scanner

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

var (
	// vsCodeWorkspaceExpandByteBudget bounds total string bytes produced while
	// expanding workspace variables in one *.code-workspace manifest. Injectable in tests.
	vsCodeWorkspaceExpandByteBudget = 4 * 1024 * 1024
	errVSCodeWorkspaceExpandBudget  = errors.New("VS Code workspace variable expansion exceeded memory budget")
)

type vsCodeExpandBudget struct {
	remaining int
}

func (b *vsCodeExpandBudget) consume(n int) error {
	if b == nil {
		return nil
	}
	if n < 0 {
		return nil
	}
	if n > b.remaining {
		b.remaining = 0
		return errVSCodeWorkspaceExpandBudget
	}
	b.remaining -= n
	return nil
}

type vsCodeHookSink struct {
	norm                string
	opts                HookExtractOptions
	addCmd              func(ruleID, trigger, hookName, cmd, baseDir, wsRoot string, windowsSep bool, allowWinFallback ...bool)
	addArgs             func(ruleID, trigger, hookName string, args []string, baseDir, wsRoot string, execForm, windowsSep bool, allowWinFallback ...bool)
	addCmdWithPkgMode   func(ruleID, trigger, hookName, cmd, baseDir, wsRoot string, windowsSep, suppressBackslashAmbig, allowPkgScripts bool)
	addArgsWithPkgMode  func(ruleID, trigger, hookName string, args []string, baseDir, wsRoot string, execForm, windowsSep, suppressBackslashAmbig, allowPkgScripts bool)
	addDelegatedPkgRef  func(ruleID, trigger, hookName, pkgDir, manager, scriptName string, extraArgs []string, caseInsensitive, isContainer bool, dcBaseDir, dcWsTarget, dcWsSource string, dcExtra []DevcontainerExtraMount)
	extractMCP          func(root map[string]any, baseDir, wsRoot string)
	extractRiskyEnv     func(ruleID, trigger, hookPrefix string, envMap map[string]any, baseDir, wsRoot string, platformOnlyWin, platformOnlyPOSIX bool)
	addDirectTarget     func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool)
	addNodeModuleTarget func(ruleID, trigger, hookName, targetPath string, dirOnly, caseInsensitive bool)
	addPythonTarget     func(ruleID, trigger, hookName, targetPath string, isModule, isPackageOnly, isSearchDir, isArchiveRoot, caseInsensitive bool)
	hasBunCall          func(calls []delegatedNPMCall) bool
	setCoverageErr      func(err error)
	refCountExceeded    func() bool
}

// extractVSCodeSettingsHookRefs extracts repository-local executable targets from a
// normalized VS Code settings value tree (produced by normalizeVSCodeSettingsTree).
func extractVSCodeSettingsHookRefs(sink *vsCodeHookSink, settingsTree map[string]any, baseDir, wsRoot string) {
	if settingsTree == nil {
		return
	}
	extractProfileObj := func(key string, prof map[string]any, isWin, isPOSIX bool) {
		if prof == nil {
			return
		}
		var pPaths []string
		switch px := prof["path"].(type) {
		case string:
			if strings.TrimSpace(px) != "" {
				pPaths = append(pPaths, strings.TrimSpace(px))
			}
		case []any:
			for _, item := range px {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					pPaths = append(pPaths, strings.TrimSpace(s))
				}
			}
		}
		var pArgs []string
		if argsArr, ok := prof["args"].([]any); ok {
			for _, a := range argsArr {
				if s, ok := a.(string); ok {
					pArgs = append(pArgs, s)
				}
			}
		} else if argsStr, ok := prof["args"].(string); ok && strings.TrimSpace(argsStr) != "" {
			pArgs = splitShellTokens(argsStr, isWin)
		}
		for _, pp := range pPaths {
			argv := append([]string{pp}, pArgs...)
			if isWin {
				sink.addArgs("VLT006", "VS Code workspace setting", key, argv, baseDir, wsRoot, true, true)
			} else if isPOSIX {
				sink.addArgs("VLT006", "VS Code workspace setting", key, argv, baseDir, wsRoot, true, false)
			} else {
				sink.addArgs("VLT006", "VS Code workspace setting", key, argv, baseDir, wsRoot, true, false, true)
				sink.addArgs("VLT006", "VS Code workspace setting", key, argv, baseDir, wsRoot, true, true)
			}
		}
		if envSub, ok := prof["env"].(map[string]any); ok {
			sink.extractRiskyEnv("VLT006", "VS Code workspace setting", key+".env.", envSub, baseDir, wsRoot, isWin, isPOSIX)
		}
	}

	for _, key := range riskyVSCodeSettingKeys {
		val, exists := lookupVSCodeSettingValue(settingsTree, key)
		if !exists || val == nil {
			continue
		}
		isWin := strings.HasSuffix(key, ".windows")
		isPOSIX := strings.HasSuffix(key, ".linux") || strings.HasSuffix(key, ".osx")
		if strings.HasPrefix(key, "terminal.integrated.env.") {
			if envMap, ok := val.(map[string]any); ok {
				sink.extractRiskyEnv("VLT006", "VS Code workspace setting", key+".", envMap, baseDir, wsRoot, isWin, isPOSIX)
			}
			continue
		}
		if strings.HasPrefix(key, "terminal.integrated.automationProfile.") {
			if prof, ok := val.(map[string]any); ok {
				extractProfileObj(key, prof, isWin, isPOSIX)
			}
			continue
		}
		if strings.HasPrefix(key, "terminal.integrated.profiles.") {
			if profs, ok := val.(map[string]any); ok {
				pNames := make([]string, 0, len(profs))
				for pn := range profs {
					pNames = append(pNames, pn)
				}
				sort.Strings(pNames)
				for _, pn := range pNames {
					if prof, ok := profs[pn].(map[string]any); ok {
						extractProfileObj(key+"."+pn, prof, isWin, isPOSIX)
					}
				}
			}
			continue
		}
		if key == "go.alternateTools" {
			if tools, ok := val.(map[string]any); ok {
				tNames := make([]string, 0, len(tools))
				for tn := range tools {
					tNames = append(tNames, tn)
				}
				sort.Strings(tNames)
				for _, tn := range tNames {
					if ep, ok := tools[tn].(string); ok && strings.TrimSpace(ep) != "" {
						sink.addArgs("VLT006", "VS Code workspace setting", key+"."+tn, []string{strings.TrimSpace(ep)}, baseDir, wsRoot, true, false, true)
						sink.addArgs("VLT006", "VS Code workspace setting", key+"."+tn, []string{strings.TrimSpace(ep)}, baseDir, wsRoot, true, true)
					}
				}
			}
			continue
		}

		var execPaths []string
		switch x := val.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				execPaths = append(execPaths, strings.TrimSpace(x))
			}
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					execPaths = append(execPaths, strings.TrimSpace(s))
				}
			}
		}
		for _, ep := range execPaths {
			switch {
			case isWin:
				sink.addArgs("VLT006", "VS Code workspace setting", key, []string{ep}, baseDir, wsRoot, true, true)
			case isPOSIX:
				sink.addArgs("VLT006", "VS Code workspace setting", key, []string{ep}, baseDir, wsRoot, true, false)
			default:
				sink.addArgs("VLT006", "VS Code workspace setting", key, []string{ep}, baseDir, wsRoot, true, false, true)
				sink.addArgs("VLT006", "VS Code workspace setting", key, []string{ep}, baseDir, wsRoot, true, true)
			}
			// Directory-valued settings (e.g. python.defaultInterpreterPath: "${workspaceFolder}/.venv",
			// go.goroot, eslint.nodePath, typescript.tsdk) execute platform-specific binaries beneath the directory.
			trimmedEP := strings.TrimRight(ep, `/\`)
			if trimmedEP != "" {
				switch key {
				case "python.defaultInterpreterPath", "python.pythonPath":
					for _, sub := range []string{"/bin/python", "/bin/python3", "/python", "/python3"} {
						sink.addArgs("VLT006", "VS Code workspace setting", key, []string{trimmedEP + sub}, baseDir, wsRoot, true, false, true)
					}
					for _, sub := range []string{`\Scripts\python.exe`, `\python.exe`, `\Scripts\python.cmd`, `\Scripts\python.bat`} {
						sink.addArgs("VLT006", "VS Code workspace setting", key, []string{trimmedEP + sub}, baseDir, wsRoot, true, true)
					}
				case "go.goroot":
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{trimmedEP + "/bin/go"}, baseDir, wsRoot, true, false, true)
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{trimmedEP + `\bin\go.exe`}, baseDir, wsRoot, true, true)
				case "eslint.nodePath":
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP + "/eslint"}, baseDir, wsRoot, true, false, true)
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP + `\eslint`}, baseDir, wsRoot, true, true)
				case "typescript.tsdk":
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP + "/tsserver.js"}, baseDir, wsRoot, true, false, true)
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP + `\tsserver.js`}, baseDir, wsRoot, true, true)
				case "prettier.prettierPath":
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP}, baseDir, wsRoot, true, false, true)
					sink.addArgs("VLT006", "VS Code workspace setting", key, []string{"node", trimmedEP}, baseDir, wsRoot, true, true)
				}
			}
		}
	}
	if mcpMap, ok := settingsTree["mcp"].(map[string]any); ok && len(mcpMap) > 0 {
		sink.extractMCP(mcpMap, baseDir, wsRoot)
	}
}

// extractVSCodeTasksHookRefs uses the unified dependency resolver (label, identifier,
// and structured task identifiers) to extract targets for all folderOpen tasks and
// their reachable dependencies. Unresolvable reachable dependencies fail closed.
func extractVSCodeTasksHookRefs(sink *vsCodeHookSink, doc any, topContainer map[string]any, baseDir, wsRoot string) {
	allTasks := enumerateVSCodeTasks(doc)
	if len(allTasks) == 0 {
		return
	}
	idx := newVSCodeTaskIndex(allTasks)

	extractTaskObj := func(x map[string]any, label string) {
		variants, varErr := resolveVSCodeTaskVariantsWithWS(topContainer, x, baseDir, wsRoot)
		if varErr != nil {
			sink.setCoverageErr(varErr)
		}
		for _, variant := range variants {
			hookLabel := "task " + label + variant.suffix
			if variant.shellExec != "" {
				sink.addArgs("VLT006", "VS Code folderOpen", hookLabel+" (shell.executable)", []string{variant.shellExec}, variant.cwd, wsRoot, true, variant.windowsSep, variant.allowWinFallback)
			}
			if variant.taskType == "npm" && variant.npmScript != "" {
				npmDir := variant.cwd
				if variant.npmPath != "" {
					resolvedNPMDir, dirErr := resolveEffectiveBaseDirWithWS(variant.npmPath, baseDir, wsRoot, variant.windowsSep)
					if dirErr != nil {
						if !(variant.allowWinFallback && strings.Contains(variant.npmPath, `\`)) {
							sink.setCoverageErr(dirErr)
						}
					} else {
						npmDir = resolvedNPMDir
					}
				}
				sink.addDelegatedPkgRef("VLT006", "VS Code folderOpen", hookLabel, npmDir, "npm", variant.npmScript, nil, variant.windowsSep, false, "", "", "", nil)
			}
			var calls []delegatedNPMCall
			var shs, nopts []string
			var hasDyn bool
			if len(variant.argv) > 0 {
				calls, shs, nopts, hasDyn = extractDelegatedNPMScriptsFromArgs(variant.argv, nil, variant.execForm, variant.windowsSep)
				deferBun := sink.opts.DeferDelegatedBunCheck && sink.hasBunCall(calls)
				sink.addArgsWithPkgMode("VLT006", "VS Code folderOpen", hookLabel, variant.argv, variant.cwd, wsRoot, variant.execForm, variant.windowsSep, variant.allowWinFallback, deferBun)
			} else if variant.cmdStr != "" {
				calls, shs, nopts, hasDyn = extractDelegatedNPMScripts(variant.cmdStr, nil, 0, variant.windowsSep)
				deferBun := sink.opts.DeferDelegatedBunCheck && sink.hasBunCall(calls)
				sink.addCmdWithPkgMode("VLT006", "VS Code folderOpen", hookLabel, variant.cmdStr, variant.cwd, wsRoot, variant.windowsSep, variant.allowWinFallback, deferBun)
			}
			if hasDyn {
				sink.setCoverageErr(fmt.Errorf("VS Code %s delegates via workspace, prefix, or dynamic npm script selector", hookLabel))
			}
			for _, shPath := range shs {
				if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
					sink.setCoverageErr(fmt.Errorf("VS Code %s configures unresolvable --script-shell", hookLabel))
					continue
				}
				sink.addArgs("VLT006", "VS Code folderOpen", hookLabel+" (--script-shell)", []string{shPath}, variant.cwd, wsRoot, true, variant.windowsSep, variant.allowWinFallback)
			}
			for _, optVal := range nopts {
				preloads, unres := extractNodePreloadTargets(optVal, variant.windowsSep)
				if unres {
					sink.setCoverageErr(fmt.Errorf("VS Code %s configures unresolvable --node-options preload", hookLabel))
				}
				for _, preload := range preloads {
					sink.addArgs("VLT006", "VS Code folderOpen", hookLabel+" (--node-options)", []string{"node", preload}, variant.cwd, wsRoot, true, variant.windowsSep, variant.allowWinFallback)
				}
			}
			for _, c := range calls {
				sink.addDelegatedPkgRef("VLT006", "VS Code folderOpen", hookLabel, variant.cwd, c.manager, c.name, c.extraArgs, variant.windowsSep, false, "", "", "", nil)
			}
		}
	}

	taskDisplayLabel := func(t map[string]any, fallback string) string {
		if lbl, ok := t["label"].(string); ok && strings.TrimSpace(lbl) != "" {
			return lbl
		}
		if id, ok := t["identifier"].(string); ok && strings.TrimSpace(id) != "" {
			return id
		}
		return fallback
	}

	// Deduplicate visited task indices globally across all folderOpen roots so shared
	// task graphs stay strictly O(tasks) instead of quadratic.
	visited := make([]bool, len(allTasks))
	var queue []int
	enqueueDeps := func(t map[string]any, parentLabel string) {
		for _, ref := range extractTaskDependsOnRefs(t) {
			matches, resolved := idx.resolveDep(ref)
			if !resolved {
				// Even when unresolved in-file, extract delegated npm script targets for
				// structured {"type":"npm","script":"..."} identifiers before failing closed.
				if ref.structured != nil {
					if typ, ok := ref.structured["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "npm") {
						if sc, ok := ref.structured["script"].(string); ok && strings.TrimSpace(sc) != "" {
							npmDir := baseDir
							if np, ok := ref.structured["path"].(string); ok && strings.TrimSpace(np) != "" {
								if rDir, err := resolveEffectiveBaseDirWithWS(np, baseDir, wsRoot, false); err == nil {
									npmDir = rDir
								}
							}
							sink.addDelegatedPkgRef("VLT006", "VS Code folderOpen", "task "+parentLabel+" (dependsOn npm)", npmDir, "npm", strings.TrimSpace(sc), nil, false, false, "", "", "", nil)
						}
					}
				}
				sink.setCoverageErr(fmt.Errorf("VS Code task %q depends on an unresolved task definition", parentLabel))
				continue
			}
			for _, mIdx := range matches {
				if !visited[mIdx] {
					visited[mIdx] = true
					queue = append(queue, mIdx)
				}
			}
		}
	}

	for i, x := range allTasks {
		if !hasFolderOpenRunOn(x) {
			continue
		}
		lbl := taskDisplayLabel(x, "folderOpen task")
		visited[i] = true
		extractTaskObj(x, lbl)
		enqueueDeps(x, lbl)
	}
	for len(queue) > 0 && !sink.refCountExceeded() {
		depIdx := queue[0]
		queue = queue[1:]
		depTask := allTasks[depIdx]
		lbl := "dependsOn:" + taskDisplayLabel(depTask, fmt.Sprintf("#%d", depIdx))
		extractTaskObj(depTask, lbl)
		enqueueDeps(depTask, lbl)
	}
}

func hasActiveLocalMCPMap(m map[string]any) bool {
	if m == nil {
		return false
	}
	for _, sec := range []string{"mcpServers", "servers"} {
		sub, ok := m[sec].(map[string]any)
		if !ok {
			continue
		}
		for _, rawSrv := range sub {
			srv, ok := rawSrv.(map[string]any)
			if !ok {
				continue
			}
			if formatAnyCommand(srv["command"]) != "" {
				return true
			}
			if ef, has := srv["envFile"]; has && ef != nil {
				if formatAnyCommand(ef) != "" {
					return true
				}
			}
		}
	}
	return false
}

// hasActiveLocalVSCodeWorkspaceHooks reports whether the workspace declares any
// automatic task, risky executable/env setting, or local MCP server/envFile that
// could reference repository files. Remote-URL-only MCP servers do not require
// local folder resolution and therefore return false.
func hasActiveLocalVSCodeWorkspaceHooks(tasksDoc, settingsTree, mcpMap map[string]any) bool {
	if tasksDoc != nil {
		for _, t := range enumerateVSCodeTasks(tasksDoc) {
			if hasFolderOpenRunOn(t) {
				return true
			}
		}
	}
	if hasActiveLocalMCPMap(mcpMap) {
		return true
	}
	if settingsTree != nil {
		for _, key := range riskyVSCodeSettingKeys {
			val, exists := lookupVSCodeSettingValue(settingsTree, key)
			if !exists || !isNonEmptyVSCodeSettingValue(key, val) {
				continue
			}
			return true
		}
		if subMCP, ok := settingsTree["mcp"].(map[string]any); ok && hasActiveLocalMCPMap(subMCP) {
			return true
		}
		if rawTasks, exists := settingsTree["tasks"]; exists && rawTasks != nil {
			var subDoc map[string]any
			switch t := rawTasks.(type) {
			case map[string]any:
				subDoc = t
			case []any:
				subDoc = map[string]any{"tasks": t}
			}
			for _, t := range enumerateVSCodeTasks(subDoc) {
				if hasFolderOpenRunOn(t) {
					return true
				}
			}
		}
	}
	return false
}

type vsCodeRewriteOpts struct {
	folderRoot         string
	namedFolders       map[string][]vsCodeNamedFolder
	settingsTree       map[string]any
	settingsConflicts  *vsCodeConflictIndex
	posixMode          bool
	budget             *vsCodeExpandBudget
	usedUnscopedFolder bool
}

func valueUsesUnscopedFolder(v any, isPathField bool) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		t := strings.TrimSpace(x)
		if t == "" {
			return false
		}
		if strings.Contains(t, "${workspaceFolder}") || strings.Contains(t, "${workspaceRoot}") {
			return true
		}
		if stringMayUseRelativePath(t) {
			return true
		}
		if isPathField && !strings.Contains(t, "${workspaceFolder:") && !strings.Contains(t, "${workspaceRoot:") &&
			!strings.HasPrefix(t, "/") && !strings.HasPrefix(t, `\`) && !(len(t) >= 2 && t[1] == ':') {
			return true
		}
		return false
	case []any:
		for _, item := range x {
			if valueUsesUnscopedFolder(item, isPathField) {
				return true
			}
		}
		return false
	case map[string]any:
		for k, val := range x {
			childPath := isPathField || k == "cwd" || k == "envFile" || k == "path" || k == "executable"
			if valueUsesUnscopedFolder(val, childPath) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// stringMayUseRelativePath reports whether a command, argument, or path string
// contains a relative path or unscoped working-directory reference that depends on
// which workspace folder is active.
func stringMayUseRelativePath(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	// Strip resolved named-folder tokens before inspecting the remaining text for
	// relative path tokens (e.g. "./x.js", "../x.js", ".\x.js") or bare path args.
	stripped := stripNamedWorkspaceVarTokens(t)
	if strings.TrimSpace(stripped) == "" {
		return false
	}
	for _, tok := range strings.Fields(stripped) {
		tok = strings.Trim(tok, `"'`)
		if tok == "" {
			continue
		}
		if tok == "." || tok == ".." ||
			strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") ||
			strings.HasPrefix(tok, `.\`) || strings.HasPrefix(tok, `..\`) {
			return true
		}
	}
	// Single-path setting/cwd/envFile without any named variable or absolute prefix
	// (e.g. "bin/git", ".env", "tools/init.sh") resolves relative to a workspace folder.
	if !strings.Contains(t, "${workspaceFolder:") && !strings.Contains(t, "${workspaceRoot:") &&
		!strings.HasPrefix(t, "/") && !strings.HasPrefix(t, `\`) && !(len(t) >= 2 && t[1] == ':') {
		// Commands like `npx -y evil-mcp` or `python3 -m http.server` have no local relative
		// path when all tokens are plain identifiers, whereas path-like tokens do.
		if strings.ContainsAny(t, `/\`) || strings.HasPrefix(t, ".") {
			return true
		}
	}
	return false
}

func stripNamedWorkspaceVarTokens(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "${workspaceFolder:") || strings.HasPrefix(s[i:], "${workspaceRoot:") {
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return sb.String()
			}
			// Skip the variable plus its attached non-whitespace path suffix.
			j := i + end + 1
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' && s[j] != '\n' && s[j] != '"' && s[j] != '\'' {
				j++
			}
			i = j
			continue
		}
		sb.WriteByte(s[i])
		i++
	}
	return sb.String()
}

// rewriteVSCodeWorkspaceString performs a bounded single-pass substitution of
// ${workspaceFolder:<name>}, ${workspaceRoot:<name>}, ${workspaceFolder},
// ${workspaceRoot}, and ${config:<key>} into repo-root-anchored ${workspaceFolder}[/<dir>]
// values while treating any other ${...} variable (such as ${fileWorkspaceFolder},
// ${selectedText}, ${lineNumber}, ${input:...}, ${command:...}, ${env:...}) as unresolved.
func rewriteVSCodeWorkspaceString(s string, opts *vsCodeRewriteOpts, cfgDepth int, activeCfg map[string]bool) (string, error) {
	if !strings.Contains(s, "${") {
		if err := opts.budget.consume(len(s)); err != nil {
			return "", err
		}
		return s, nil
	}
	formatRoot := func(root string) string {
		if root == "" || root == "." {
			return "${workspaceFolder}"
		}
		return "${workspaceFolder}/" + root
	}
	var sb strings.Builder
	writeChunk := func(chunk string) error {
		if err := opts.budget.consume(len(chunk)); err != nil {
			return err
		}
		sb.WriteString(chunk)
		return nil
	}

	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	var tokenEnds []int32
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], "${")
		if idx < 0 {
			if err := writeChunk(s[i:]); err != nil {
				return "", err
			}
			break
		}
		if idx > 0 {
			if err := writeChunk(s[i : i+idx]); err != nil {
				return "", err
			}
		}
		start := i + idx
		rest := s[start+2:]
		closeIdx := vsCodeVarTokenEndAt(s, start, &tokenEnds)
		if closeIdx < 0 {
			recordErr(errors.New("unterminated VS Code variable reference"))
			if err := writeChunk("${"); err != nil {
				return "", err
			}
			i = start + 2
			continue
		}
		body := rest[:closeIdx]
		rawTok := s[start : start+2+closeIdx+1]
		nextIdx := start + 2 + closeIdx + 1

		switch {
		case strings.HasPrefix(body, "workspaceFolder:") || strings.HasPrefix(body, "workspaceRoot:"):
			var name string
			if strings.HasPrefix(body, "workspaceFolder:") {
				name = strings.TrimPrefix(body, "workspaceFolder:")
			} else {
				name = strings.TrimPrefix(body, "workspaceRoot:")
			}
			entries := opts.namedFolders[name]
			switch {
			case len(entries) == 0:
				recordErr(fmt.Errorf("unknown workspace folder %q", name))
				if err := writeChunk(rawTok); err != nil {
					return "", err
				}
			case len(entries) > 1:
				recordErr(fmt.Errorf("ambiguous duplicate workspace folder name %q", name))
				target := entries[0].winPath
				if opts.posixMode {
					target = entries[0].posixPath
				}
				if target == "" {
					if err := writeChunk(rawTok); err != nil {
						return "", err
					}
				} else if err := writeChunk(formatRoot(target)); err != nil {
					return "", err
				}
			default:
				target := entries[0].winPath
				if opts.posixMode {
					target = entries[0].posixPath
				}
				if target == "" {
					recordErr(fmt.Errorf("workspace folder %q lies outside repository", name))
					if err := writeChunk(rawTok); err != nil {
						return "", err
					}
				} else {
					if opts.posixMode && strings.Contains(target, `\`) {
						recordErr(fmt.Errorf("workspace folder %q contains backslash path ambiguous between Windows and POSIX", name))
					}
					if err := writeChunk(formatRoot(target)); err != nil {
						return "", err
					}
				}
			}

		case body == "workspaceFolder" || body == "workspaceRoot":
			opts.usedUnscopedFolder = true
			if opts.folderRoot == "" {
				recordErr(errors.New("VS Code workspace defines no in-repo folder for ${workspaceFolder}"))
				if err := writeChunk(rawTok); err != nil {
					return "", err
				}
			} else if err := writeChunk(formatRoot(opts.folderRoot)); err != nil {
				return "", err
			}

		case strings.HasPrefix(body, "config:"):
			key := strings.TrimPrefix(body, "config:")
			if key == "" || cfgDepth >= 4 || activeCfg[key] {
				recordErr(fmt.Errorf("unresolvable ${config:%s} variable", key))
				if err := writeChunk(rawTok); err != nil {
					return "", err
				}
				i = nextIdx
				continue
			}
			if vsCodeKeyHitsConflict(opts.settingsConflicts, key) {
				recordErr(fmt.Errorf("conflicting ${config:%s} variable in workspace settings", key))
				if err := writeChunk(rawTok); err != nil {
					return "", err
				}
				i = nextIdx
				continue
			}
			val, found := lookupVSCodeSettingValue(opts.settingsTree, key)
			strVal, isStr := val.(string)
			if !found || !isStr || strings.TrimSpace(strVal) == "" {
				recordErr(fmt.Errorf("unresolved ${config:%s} variable in workspace settings", key))
				if err := writeChunk(rawTok); err != nil {
					return "", err
				}
				i = nextIdx
				continue
			}
			if stringMayUseRelativePath(strVal) {
				opts.usedUnscopedFolder = true
			}
			nextActive := make(map[string]bool, len(activeCfg)+1)
			for k, v := range activeCfg {
				nextActive[k] = v
			}
			nextActive[key] = true
			expanded, err := rewriteVSCodeWorkspaceString(strVal, opts, cfgDepth+1, nextActive)
			if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
				return "", err
			}
			recordErr(err)
			if err := writeChunk(expanded); err != nil {
				return "", err
			}

		default:
			recordErr(errors.New("unresolved VS Code variable in executable configuration"))
			if err := writeChunk(rawTok); err != nil {
				return "", err
			}
		}
		i = nextIdx
	}
	return sb.String(), firstErr
}

func rewriteVSCodeWorkspaceValue(v any, opts *vsCodeRewriteOpts, depth int) (any, error) {
	if depth > maxJSONCDepth || v == nil {
		return v, nil
	}
	switch x := v.(type) {
	case string:
		return rewriteVSCodeWorkspaceString(x, opts, 0, nil)
	case []any:
		out := make([]any, len(x))
		var firstErr error
		for i, item := range x {
			rw, err := rewriteVSCodeWorkspaceValue(item, opts, depth+1)
			if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
				return nil, err
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			out[i] = rw
		}
		return out, firstErr
	case map[string]any:
		out := make(map[string]any, len(x))
		var firstErr error
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rwKey, kErr := rewriteVSCodeWorkspaceString(k, opts, 0, nil)
			if errors.Is(kErr, errVSCodeWorkspaceExpandBudget) {
				return nil, kErr
			}
			if kErr != nil && firstErr == nil {
				firstErr = kErr
			}
			rw, err := rewriteVSCodeWorkspaceValue(x[k], opts, depth+1)
			if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
				return nil, err
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			if _, dup := out[rwKey]; dup && firstErr == nil {
				firstErr = errors.New("workspace variable expansion produced conflicting map keys")
			}
			out[rwKey] = rw
		}
		return out, firstErr
	default:
		return v, nil
	}
}

// rewriteVSCodeWorkspaceTasksDoc rewrites workspace folder and ${config:...} variables
// only inside inherited task container fields and tasks reachable from folderOpen
// definitions (using the unified dependency resolver), so manual tasks referencing
// external folders do not cause false coverage errors.
func rewriteVSCodeWorkspaceTasksDoc(doc, topContainer map[string]any, opts *vsCodeRewriteOpts) (map[string]any, error) {
	if doc == nil {
		return nil, nil
	}
	if topContainer == nil {
		topContainer = doc
	}
	allTasks := enumerateVSCodeTasks(doc)
	if len(allTasks) == 0 {
		return nil, nil
	}
	idx := newVSCodeTaskIndex(allTasks)
	added := make([]bool, len(allTasks))
	var queue []int
	var activeTasks []map[string]any
	addTaskIdx := func(i int) {
		if added[i] {
			return
		}
		added[i] = true
		activeTasks = append(activeTasks, allTasks[i])
	}
	enqueueDeps := func(t map[string]any) {
		for _, ref := range extractTaskDependsOnRefs(t) {
			matches, resolved := idx.resolveDep(ref)
			if !resolved {
				continue
			}
			for _, m := range matches {
				if !added[m] {
					addTaskIdx(m)
					queue = append(queue, m)
				}
			}
		}
	}
	for i, t := range allTasks {
		if hasFolderOpenRunOn(t) {
			addTaskIdx(i)
			enqueueDeps(t)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		enqueueDeps(allTasks[cur])
	}
	if len(activeTasks) == 0 {
		return nil, nil
	}

	var firstErr error
	var budgetErr error
	rwVal := func(v any) any {
		if budgetErr != nil {
			return v
		}
		rw, err := rewriteVSCodeWorkspaceValue(v, opts, 0)
		if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
			budgetErr = err
			return nil
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return rw
	}

	// Rewrite only execution-affecting task fields (leaving display metadata such as
	// label, detail, group, presentation, and problemMatcher untouched so display text
	// never triggers false variable or external-folder coverage errors).
	rewriteTaskExecFields := func(task map[string]any) map[string]any {
		cp := make(map[string]any, len(task))
		for k, v := range task {
			switch k {
			case "options", "command", "args", "path":
				if valueUsesUnscopedFolder(v, k == "path") {
					opts.usedUnscopedFolder = true
				}
				cp[k] = rwVal(v)
			case "windows", "osx", "linux":
				if osBlock, ok := v.(map[string]any); ok {
					osCopy := make(map[string]any, len(osBlock))
					for okKey, okVal := range osBlock {
						switch okKey {
						case "options", "command", "args", "path":
							if valueUsesUnscopedFolder(okVal, okKey == "path") {
								opts.usedUnscopedFolder = true
							}
							osCopy[okKey] = rwVal(okVal)
						default:
							osCopy[okKey] = okVal
						}
					}
					cp[k] = osCopy
				} else {
					cp[k] = v
				}
			default:
				cp[k] = v
			}
		}
		return cp
	}

	out := make(map[string]any, len(topContainer))
	for _, k := range []string{"options", "command", "args", "type", "script", "path"} {
		if v, ok := topContainer[k]; ok && v != nil {
			if k == "options" || k == "command" || k == "args" || k == "path" {
				if valueUsesUnscopedFolder(v, k == "path") {
					opts.usedUnscopedFolder = true
				}
			}
			out[k] = rwVal(v)
		}
	}
	for _, osKey := range []string{"windows", "osx", "linux"} {
		if osBlock, ok := topContainer[osKey].(map[string]any); ok {
			rwOS := make(map[string]any, len(osBlock))
			for k, v := range osBlock {
				if k == "tasks" {
					continue
				}
				if k == "options" || k == "command" || k == "args" || k == "path" {
					if valueUsesUnscopedFolder(v, k == "path") {
						opts.usedUnscopedFolder = true
					}
				}
				rwOS[k] = rwVal(v)
			}
			out[osKey] = rwOS
		}
	}
	rwTasks := make([]any, 0, len(activeTasks))
	for _, t := range activeTasks {
		rwTasks = append(rwTasks, rewriteTaskExecFields(t))
	}
	if budgetErr != nil {
		return nil, budgetErr
	}
	out["tasks"] = rwTasks
	return out, firstErr
}

// rewriteVSCodeWorkspaceSettingsTree rewrites variables only in security-relevant
// setting paths and embedded MCP servers inside a normalized settings value tree.
func rewriteVSCodeWorkspaceSettingsTree(settingsTree map[string]any, opts *vsCodeRewriteOpts) (map[string]any, error) {
	if settingsTree == nil {
		return nil, nil
	}
	flat := make(map[string]any)
	var firstErr error
	for _, key := range riskyVSCodeSettingKeys {
		val, exists := lookupVSCodeSettingValue(settingsTree, key)
		if !exists || val == nil {
			continue
		}
		if valueUsesUnscopedFolder(val, !strings.HasPrefix(key, "terminal.integrated.env.")) {
			opts.usedUnscopedFolder = true
		}
		rw, err := rewriteVSCodeWorkspaceValue(val, opts, 0)
		if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
			return nil, err
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		flat[key] = rw
	}
	if mcpMap, ok := settingsTree["mcp"].(map[string]any); ok && hasActiveLocalMCPMap(mcpMap) {
		rw, err := rewriteVSCodeWorkspaceMCPMap(mcpMap, opts)
		if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
			return nil, err
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		flat["mcp"] = rw
	}
	if len(flat) == 0 {
		return nil, firstErr
	}
	tree, err := normalizeVSCodeSettingsTree(flat)
	if err != nil {
		return nil, err
	}
	return tree, firstErr
}

// rewriteVSCodeWorkspaceMCPMap rewrites variables only inside MCP servers that run
// local commands or load envFile (skipping remote-URL-only servers so they never
// trigger false folder-resolution errors).
func rewriteVSCodeWorkspaceMCPMap(mcpMap map[string]any, opts *vsCodeRewriteOpts) (map[string]any, error) {
	if mcpMap == nil {
		return nil, nil
	}
	out := make(map[string]any)
	var firstErr error
	for _, sec := range []string{"mcpServers", "servers"} {
		sub, ok := mcpMap[sec].(map[string]any)
		if !ok || len(sub) == 0 {
			continue
		}
		rwSub := make(map[string]any)
		names := make([]string, 0, len(sub))
		for k := range sub {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			srv, ok := sub[name].(map[string]any)
			if !ok {
				continue
			}
			hasLocal := formatAnyCommand(srv["command"]) != "" ||
				(srv["envFile"] != nil && formatAnyCommand(srv["envFile"]) != "")
			if !hasLocal {
				continue
			}
			if valueUsesUnscopedFolder(srv["cwd"], true) || valueUsesUnscopedFolder(srv["envFile"], true) ||
				valueUsesUnscopedFolder(srv["command"], false) || valueUsesUnscopedFolder(srv["args"], false) {
				opts.usedUnscopedFolder = true
			}
			rwSrv, err := rewriteVSCodeWorkspaceValue(srv, opts, 0)
			if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
				return nil, err
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			rwSub[name] = rwSrv
		}
		if len(rwSub) > 0 {
			out[sec] = rwSub
		}
	}
	return out, firstErr
}

func extractVSCodeWorkspaceHookRefs(sink *vsCodeHookSink, data []byte) error {
	var root map[string]any
	if err := decodeJSONC(data, &root); err != nil {
		return fmt.Errorf("parse %s: %w", sink.norm, err)
	}

	wsFolders := parseVSCodeWorkspaceFolders(sink.norm, root)
	if wsFolders.parseErr != nil {
		return fmt.Errorf("parse %s: %w", sink.norm, wsFolders.parseErr)
	}
	tasksDoc, settingsTree, settingsConflictPaths, mcpMap, sectionErrs := validateVSCodeWorkspaceSections(root)
	if len(sectionErrs) > 0 {
		return fmt.Errorf("parse %s: %s", sink.norm, sectionErrs[0])
	}
	settingsConflicts := newVSCodeConflictIndex(settingsConflictPaths)

	if !hasActiveLocalVSCodeWorkspaceHooks(tasksDoc, settingsTree, mcpMap) {
		return nil
	}

	// Empty or omitted folders[] means VS Code has zero workspace folders (falling back
	// to the user's home directory), so any active local hook cannot be resolved inside
	// the repository and must fail closed.
	if wsFolders.hasNoFolders {
		sink.setCoverageErr(fmt.Errorf("VS Code workspace %s defines no folders for active local hooks", sink.norm))
		return nil
	}

	roots := wsFolders.folderRoots
	if len(roots) > maxVSCodeWorkspaceFolders {
		sink.setCoverageErr(fmt.Errorf("VS Code workspace %s folder count exceeded safety limit (%d)", sink.norm, maxVSCodeWorkspaceFolders))
		roots = roots[:maxVSCodeWorkspaceFolders]
	}

	// Check whether any named folder has distinct Windows vs POSIX interpretations
	// (e.g. `path: ".\\sub"` -> Windows `sub` vs POSIX `.\sub`).
	hasDivergentNamed := false
	for _, entries := range wsFolders.namedFolders {
		for _, nf := range entries {
			if nf.posixPath != nf.winPath {
				hasDivergentNamed = true
				break
			}
		}
		if hasDivergentNamed {
			break
		}
	}
	posixModes := []bool{false}
	if hasDivergentNamed {
		posixModes = []bool{false, true}
	}

	// When all folders lie outside the repo (len(roots) == 0), still run one pass with
	// empty folderRoot so variable errors (and unresolved root errors) are surfaced cleanly.
	iterRoots := roots
	if len(iterRoots) == 0 {
		iterRoots = []string{""}
	}

	budget := &vsCodeExpandBudget{remaining: vsCodeWorkspaceExpandByteBudget}
	usedUnscopedFolder := false

	for _, posixMode := range posixModes {
		for _, folderRoot := range iterRoots {
			if sink.refCountExceeded() {
				break
			}
			rwOpts := &vsCodeRewriteOpts{
				folderRoot:        folderRoot,
				namedFolders:      wsFolders.namedFolders,
				settingsTree:      settingsTree,
				settingsConflicts: settingsConflicts,
				posixMode:         posixMode,
				budget:            budget,
			}
			baseDir := folderRoot
			if baseDir == "" {
				baseDir = "."
			}

			var mergedTasksDoc map[string]any
			if settingsTree != nil {
				rwSettings, err := rewriteVSCodeWorkspaceSettingsTree(settingsTree, rwOpts)
				if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
					return err
				}
				if err != nil {
					sink.setCoverageErr(err)
				}
				if rwSettings != nil {
					extractVSCodeSettingsHookRefs(sink, rwSettings, baseDir, ".")
				}

				normSTasks, normErr := extractNormalizedSettingsTasksDoc(settingsTree)
				if normErr != nil {
					return fmt.Errorf("parse %s: %w", sink.norm, normErr)
				}
				mergedTasksDoc = mergeVSCodeWorkspaceTasksDocs(normSTasks, tasksDoc)
			} else {
				mergedTasksDoc = tasksDoc
			}
			if mergedTasksDoc != nil {
				rwTasks, err := rewriteVSCodeWorkspaceTasksDoc(mergedTasksDoc, mergedTasksDoc, rwOpts)
				if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
					return err
				}
				if err != nil {
					sink.setCoverageErr(err)
				}
				if rwTasks != nil {
					extractVSCodeTasksHookRefs(sink, rwTasks, rwTasks, baseDir, ".")
				}
			}
			if hasActiveLocalMCPMap(mcpMap) {
				rwMCP, err := rewriteVSCodeWorkspaceMCPMap(mcpMap, rwOpts)
				if errors.Is(err, errVSCodeWorkspaceExpandBudget) {
					return err
				}
				if err != nil {
					sink.setCoverageErr(err)
				}
				if rwMCP != nil {
					sink.extractMCP(rwMCP, baseDir, ".")
				}
			}
			if rwOpts.usedUnscopedFolder {
				usedUnscopedFolder = true
			}
		}
	}

	if wsFolders.hasAmbiguousPath {
		sink.setCoverageErr(fmt.Errorf("VS Code workspace %s defines ambiguous Windows short-name or trailing-punctuation folder path", sink.norm))
	}
	if wsFolders.hasUnresolved && (usedUnscopedFolder || len(roots) == 0) {
		sink.setCoverageErr(fmt.Errorf("VS Code workspace %s defines external or URI folder(s) outside repository", sink.norm))
	}
	if usedUnscopedFolder {
		for _, r := range roots {
			if strings.Contains(r, `\`) {
				sink.setCoverageErr(fmt.Errorf("VS Code workspace %s defines backslash folder path ambiguous between Windows and POSIX", sink.norm))
				break
			}
		}
	}
	return nil
}
