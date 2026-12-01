package scanner

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
)

const maxVSCodeWorkspaceFolders = 64

type vsCodeNamedFolder struct {
	winPath   string // Windows-separator normalized repo path ("" if outside repo)
	posixPath string // POSIX-literal repo path ("" if outside repo)
	inRepo    bool
}

type vsCodeWorkspaceFolders struct {
	folderRoots       []string
	namedFolders      map[string][]vsCodeNamedFolder
	hasNoFolders      bool
	hasUnresolved     bool
	hasAmbiguousPath  bool
	singleLocalFolder bool
	singleFolderPath  string
	foldersDigest     string
	parseErr          error
}

// hasAmbiguousWindowsFolderSegment reports true when a workspace folder path
// contains a segment that can alias another directory on Windows (8.3 short names
// such as LONGTO~1, NTFS alternate data streams containing ':', or trailing
// dots/spaces stripped by Win32 path normalization).
func hasAmbiguousWindowsFolderSegment(rawPath string) bool {
	slashed := strings.ReplaceAll(rawPath, `\`, "/")
	for idx, seg := range strings.Split(slashed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		// Skip only an absolute drive prefix ("C:/..." or "C:\..."). A bare "C:" is
		// drive-relative and win32 path.resolve maps it to the workspace file's directory.
		if idx == 0 && len(seg) == 2 && len(slashed) > 2 && seg[1] == ':' && ((seg[0] >= 'A' && seg[0] <= 'Z') || (seg[0] >= 'a' && seg[0] <= 'z')) {
			continue
		}
		if strings.ContainsRune(seg, ':') {
			return true
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return true
		}
		for i := 0; i+1 < len(seg); i++ {
			if seg[i] == '~' && seg[i+1] >= '0' && seg[i+1] <= '9' {
				return true
			}
		}
	}
	return false
}

// mergeVSCodeWorkspaceTasksDocs deep-merges a workspace's `settings.tasks` base
// with top-level `tasks`, conservatively unioning any `tasks` arrays present in
// both so folderOpen tasks in either section are always audited.
func mergeVSCodeWorkspaceTasksDocs(base, override map[string]any) map[string]any {
	if base == nil && override == nil {
		return nil
	}
	if base == nil {
		return override
	}
	if override == nil {
		return base
	}
	return mergeVSCodeTaskMap(base, override, 0)
}

func mergeVSCodeTaskMap(base, override map[string]any, depth int) map[string]any {
	if depth > maxJSONCDepth {
		return override
	}
	out := make(map[string]any, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, ov := range override {
		bv, exists := out[k]
		if !exists || bv == nil {
			out[k] = ov
			continue
		}
		if k == "tasks" {
			bArr, bOK := bv.([]any)
			oArr, oOK := ov.([]any)
			if bOK && oOK {
				combined := make([]any, 0, len(bArr)+len(oArr))
				combined = append(combined, bArr...)
				combined = append(combined, oArr...)
				out[k] = combined
				continue
			}
		}
		bMap, bOK := bv.(map[string]any)
		oMap, oOK := ov.(map[string]any)
		if bOK && oOK {
			out[k] = mergeVSCodeTaskMap(bMap, oMap, depth+1)
			continue
		}
		out[k] = ov
	}
	return out
}

func extractNormalizedSettingsTasksDoc(settingsTree map[string]any) (map[string]any, error) {
	if settingsTree == nil {
		return nil, nil
	}
	rawTasks, exists := settingsTree["tasks"]
	if !exists || rawTasks == nil {
		return nil, nil
	}
	var rawMap map[string]any
	switch t := rawTasks.(type) {
	case map[string]any:
		rawMap = t
	case []any:
		rawMap = map[string]any{"tasks": t}
	default:
		return nil, nil
	}
	return normalizeVSCodeTaskContainer(rawMap)
}

func isVSCodeWorkspacePath(base string) bool {
	return strings.HasSuffix(base, ".code-workspace")
}

// encodeVSCodeWorkspaceHook formats a single-folder workspace approval hook key as an
// unambiguous JSON 2-tuple so colons or punctuation in folder paths and task labels
// can never collide across the field boundary.
func encodeVSCodeWorkspaceHook(folderPath, hook string) string {
	b, _ := json.Marshal([]string{folderPath, hook})
	return "folder=" + string(b)
}

// resolveVSCodeWorkspaceFolderPath resolves a workspace folder path relative to the
// directory containing the *.code-workspace file. VS Code's resources.ts does not
// expand a leading '~' as $HOME, so "~docs" and "./~docs" resolve identically as
// repo-relative directories.
func resolveVSCodeWorkspaceFolderPath(rawPath, wsFileDir string) (string, bool) {
	if strings.TrimSpace(rawPath) == "" {
		return "", false
	}
	if strings.ContainsAny(rawPath, "\x00\r\n") {
		return "", false
	}
	if strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, `\`) {
		return "", false
	}
	if len(rawPath) >= 2 && rawPath[1] == ':' {
		return "", false
	}
	slashPath := strings.ReplaceAll(rawPath, `\`, "/")
	joined := slashPath
	if wsFileDir != "" && wsFileDir != "." {
		joined = wsFileDir + "/" + slashPath
	}
	cleaned := path.Clean(joined)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func resolveVSCodeWorkspaceFolderPathPOSIX(rawPath, wsFileDir string) (string, bool) {
	if strings.TrimSpace(rawPath) == "" {
		return "", false
	}
	if strings.ContainsAny(rawPath, "\x00\r\n") {
		return "", false
	}
	if strings.HasPrefix(rawPath, "/") {
		return "", false
	}
	joined := rawPath
	if wsFileDir != "" && wsFileDir != "." {
		joined = wsFileDir + "/" + rawPath
	}
	cleaned := path.Clean(joined)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func inferVSCodeWorkspaceFolderName(resolvedPath, rawPath string, inRepo bool) string {
	if inRepo && resolvedPath != "" && resolvedPath != "." {
		base := path.Base(resolvedPath)
		if base != "" && base != "." && base != ".." && base != "/" {
			return base
		}
	}
	slash := strings.TrimRight(strings.ReplaceAll(rawPath, `\`, "/"), "/")
	if slash == "" || slash == "." || slash == ".." {
		return ""
	}
	base := path.Base(slash)
	if base == "" || base == "." || base == ".." || base == "/" {
		return ""
	}
	return base
}

func parseVSCodeWorkspaceFolders(relPath string, root map[string]any) vsCodeWorkspaceFolders {
	wsFileDir := path.Dir(relPath)
	if wsFileDir == "" {
		wsFileDir = "."
	}
	res := vsCodeWorkspaceFolders{
		namedFolders:  map[string][]vsCodeNamedFolder{},
		foldersDigest: "none",
	}

	rawFolders, exists := root["folders"]
	if !exists || rawFolders == nil {
		// VS Code treats a workspace without folders as having zero workspace folders
		// (falling back to the user's home directory for tasks), never the workspace
		// file's directory. Represent this as zero roots and withhold approval.
		res.hasNoFolders = true
		return res
	}

	b, _ := json.Marshal(rawFolders)
	res.foldersDigest = sha256Hex(string(b))

	arr, ok := rawFolders.([]any)
	if !ok {
		res.parseErr = fmt.Errorf("workspace folders must be an array")
		return res
	}
	if len(arr) == 0 {
		res.hasNoFolders = true
		return res
	}

	seenRoots := map[string]bool{}
	addRoot := func(r string) {
		if r == "" {
			return
		}
		if !seenRoots[r] {
			seenRoots[r] = true
			res.folderRoots = append(res.folderRoots, r)
		}
	}

	hasExtraKeys := false
	hasBackslash := false
	for idx, item := range arr {
		entry, ok := item.(map[string]any)
		if !ok {
			res.parseErr = fmt.Errorf("workspace folders[%d] must be an object", idx)
			return res
		}
		for k := range entry {
			if k != "path" && k != "name" && k != "uri" {
				hasExtraKeys = true
			}
		}

		var pathStr, nameStr, uriStr string
		if pv, has := entry["path"]; has && pv != nil {
			s, ok := pv.(string)
			if !ok {
				res.parseErr = fmt.Errorf("workspace folders[%d].path must be a string", idx)
				return res
			}
			pathStr = s
		}
		if nv, has := entry["name"]; has && nv != nil {
			s, ok := nv.(string)
			if !ok {
				res.parseErr = fmt.Errorf("workspace folders[%d].name must be a string", idx)
				return res
			}
			// Preserve explicit folder name verbatim (VS Code matches exact name without trimming).
			nameStr = s
		}
		if uv, has := entry["uri"]; has && uv != nil {
			s, ok := uv.(string)
			if !ok {
				res.parseErr = fmt.Errorf("workspace folders[%d].uri must be a string", idx)
				return res
			}
			uriStr = s
		}

		// VS Code's workspace parser (isRawFileWorkspaceFolder) checks `path` before `uri`.
		// If both are present, prefer `path` for folder resolution and withhold approval.
		if strings.TrimSpace(pathStr) != "" && strings.TrimSpace(uriStr) != "" {
			hasExtraKeys = true
		}
		if strings.TrimSpace(pathStr) == "" {
			if strings.TrimSpace(uriStr) != "" {
				res.hasUnresolved = true
				folderName := nameStr
				if folderName == "" {
					folderName = inferVSCodeWorkspaceFolderName("", uriStr, false)
				}
				if folderName != "" {
					res.namedFolders[folderName] = append(res.namedFolders[folderName], vsCodeNamedFolder{})
				}
				continue
			}
			res.hasUnresolved = true
			if nameStr != "" {
				res.namedFolders[nameStr] = append(res.namedFolders[nameStr], vsCodeNamedFolder{})
			}
			continue
		}
		if strings.Contains(pathStr, `\`) {
			hasBackslash = true
		}
		if hasAmbiguousWindowsFolderSegment(pathStr) {
			res.hasAmbiguousPath = true
			res.hasUnresolved = true
		}

		winPath, winInRepo := resolveVSCodeWorkspaceFolderPath(pathStr, wsFileDir)
		posixPath, posixInRepo := winPath, winInRepo
		if strings.Contains(pathStr, `\`) {
			posixPath, posixInRepo = resolveVSCodeWorkspaceFolderPathPOSIX(pathStr, wsFileDir)
		}

		folderName := nameStr
		if folderName == "" {
			folderName = inferVSCodeWorkspaceFolderName(winPath, pathStr, winInRepo)
		}

		if winInRepo || posixInRepo {
			if winInRepo {
				addRoot(winPath)
			}
			if posixInRepo && posixPath != winPath {
				addRoot(posixPath)
			}
			if !winInRepo || !posixInRepo {
				res.hasUnresolved = true
			}
			if folderName != "" {
				nf := vsCodeNamedFolder{inRepo: winInRepo || posixInRepo}
				if winInRepo {
					nf.winPath = winPath
				}
				if posixInRepo {
					nf.posixPath = posixPath
				}
				res.namedFolders[folderName] = append(res.namedFolders[folderName], nf)
			}
		} else {
			res.hasUnresolved = true
			if folderName != "" {
				res.namedFolders[folderName] = append(res.namedFolders[folderName], vsCodeNamedFolder{})
			}
		}
	}

	if len(arr) == 1 && !res.hasUnresolved && !hasExtraKeys && !hasBackslash &&
		len(res.folderRoots) == 1 && len(res.folderRoots[0]) <= maxHookTargetBytes {
		res.singleLocalFolder = true
		res.singleFolderPath = res.folderRoots[0]
	}
	return res
}

// ExtractVSCodeWorkspaceFolders parses a *.code-workspace file and returns its resolved
// in-repo folder roots and whether any folder lies outside the repository or uses a URI.
// Used by gitdiff to detect newly included folders that already contain .vscode manifests.
func ExtractVSCodeWorkspaceFolders(relPath string, data []byte) ([]string, bool, error) {
	var root map[string]any
	if err := decodeJSONC(data, &root); err != nil {
		return nil, false, err
	}
	wsFolders := parseVSCodeWorkspaceFolders(relPath, root)
	if wsFolders.parseErr != nil {
		return nil, false, wsFolders.parseErr
	}
	return append([]string(nil), wsFolders.folderRoots...), wsFolders.hasUnresolved, nil
}

func validateVSCodeWorkspaceSections(root map[string]any) (tasksDoc map[string]any, settingsTree map[string]any, settingsConflicts map[string]bool, mcpMap map[string]any, errs []string) {
	if rawTasks, exists := root["tasks"]; exists && rawTasks != nil {
		switch t := rawTasks.(type) {
		case map[string]any:
			normTasks, err := normalizeVSCodeTaskContainer(t)
			if err != nil {
				errs = append(errs, "tasks section conflict: "+err.Error())
			} else {
				if inner, has := normTasks["tasks"]; has && inner != nil {
					if _, ok := inner.([]any); !ok {
						errs = append(errs, "tasks.tasks must be an array")
					}
				}
				tasksDoc = normTasks
			}
		case []any:
			normTasks, err := normalizeVSCodeTaskContainer(map[string]any{"tasks": t})
			if err != nil {
				errs = append(errs, "tasks section conflict: "+err.Error())
			} else {
				tasksDoc = normTasks
			}
		default:
			errs = append(errs, "tasks section must be an object or array")
		}
	}

	if rawSettings, exists := root["settings"]; exists && rawSettings != nil {
		if m, ok := rawSettings.(map[string]any); ok {
			tree, conflicts, err := normalizeVSCodeSettingsTreeWithConflicts(m)
			if err != nil {
				errs = append(errs, "settings section conflict: "+err.Error())
			} else {
				settingsConflicts = conflicts
				if innerMCP, has := tree["mcp"]; has && innerMCP != nil {
					if mm, isMap := innerMCP.(map[string]any); !isMap {
						errs = append(errs, "settings.mcp must be an object")
					} else {
						for _, sec := range []string{"servers", "mcpServers"} {
							if sv, hasSec := mm[sec]; hasSec && sv != nil {
								if _, ok := sv.(map[string]any); !ok {
									errs = append(errs, fmt.Sprintf("settings.mcp.%s must be an object", sec))
								}
							}
						}
					}
				}
				if innerTasks, has := tree["tasks"]; has && innerTasks != nil {
					switch it := innerTasks.(type) {
					case map[string]any:
						if innerArr, hasArr := it["tasks"]; hasArr && innerArr != nil {
							if _, isArr := innerArr.([]any); !isArr {
								errs = append(errs, "settings.tasks.tasks must be an array")
							}
						}
					case []any:
					default:
						errs = append(errs, "settings.tasks must be an object or array")
					}
				}
				settingsTree = tree
			}
		} else {
			errs = append(errs, "settings section must be an object")
		}
	}

	if rawMCP, exists := root["mcp"]; exists && rawMCP != nil {
		if m, ok := rawMCP.(map[string]any); ok {
			for _, sec := range []string{"servers", "mcpServers"} {
				if sv, has := m[sec]; has && sv != nil {
					if _, isMap := sv.(map[string]any); !isMap {
						errs = append(errs, fmt.Sprintf("mcp.%s must be an object", sec))
					}
				}
			}
			mcpMap = m
		} else {
			errs = append(errs, "mcp section must be an object")
		}
	}

	return tasksDoc, settingsTree, settingsConflicts, mcpMap, errs
}

// scanVSCodeWorkspace audits VS Code multi-root workspace files (*.code-workspace)
// for folderOpen tasks, risky executable/terminal settings, and embedded MCP servers.
// Every finding binds the workspace folders[] digest and referenced ${config:...}
// values into its Fingerprint, and scopes allow_hooks approvals to an unambiguous
// single in-repo folder using a JSON-tuple hook key so folder-only edits cannot
// silently retarget an approved task or setting.
func scanVSCodeWorkspace(relPath string, data []byte) []finding.Finding {
	var root map[string]any
	if err := decodeJSONC(data, &root); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed VS Code workspace file could not be parsed",
			Detail:   fmt.Sprintf("JSONC parse error: %v", err),
			File:     relPath,
		}}
	}

	wsFolders := parseVSCodeWorkspaceFolders(relPath, root)
	tasksDoc, settingsTree, settingsConflicts, mcpMap, sectionErrs := validateVSCodeWorkspaceSections(root)

	var out []finding.Finding
	if wsFolders.parseErr != nil {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed folders section in VS Code workspace file",
			Detail:   wsFolders.parseErr.Error(),
			File:     relPath,
		})
	}
	for _, msg := range sectionErrs {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed section in VS Code workspace file",
			Detail:   msg,
			File:     relPath,
		})
	}

	if wsFolders.hasAmbiguousPath {
		out = append(out, finding.Finding{
			RuleID:      "VLT014",
			Severity:    finding.SeverityHigh,
			Category:    "coverage",
			Title:       "VS Code workspace folder path uses ambiguous Windows short name, NTFS stream, or trailing punctuation",
			Detail:      "workspace folders[] contains a Windows 8.3 short-name (~N), NTFS alternate data stream (:), or trailing dot/space segment that can alias another directory; inspect workspace folders manually",
			File:        relPath,
			Fingerprint: "vscode-ws-ambiguous-folder=" + wsFolders.foldersDigest,
		})
	}

	rawSettingsMap, _ := root["settings"].(map[string]any)
	settingsCache := newVSCodeSettingsCacheWithConflicts(settingsTree, rawSettingsMap, settingsConflicts)
	var settingsTasksDoc map[string]any
	if settingsTree != nil {
		st, err := extractNormalizedSettingsTasksDoc(settingsTree)
		if err != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    "Conflicting task configuration keys in VS Code workspace settings",
				Detail:   err.Error(),
				File:     relPath,
			})
		} else {
			settingsTasksDoc = st
		}
	}
	mergedTasksDoc := mergeVSCodeWorkspaceTasksDocs(settingsTasksDoc, tasksDoc)

	var detected []finding.Finding
	if mergedTasksDoc != nil {
		detected = append(detected, folderOpenTaskFindingsWithSettings(relPath, mergedTasksDoc, settingsCache)...)
	}
	if settingsTree != nil {
		detected = append(detected, scanVSCodeSettingsTreeOpts(relPath, settingsCache, true)...)
	}
	if mcpMap != nil {
		detected = append(detected, scanMCPConfigMapWithSettings(relPath, mcpMap, settingsCache)...)
	}

	// Bind folder identity into every finding so folder-only retargets always invalidate
	// both diff subtraction and allow_hooks command approvals.
	for i := range detected {
		if detected[i].RuleID == "VLT014" {
			continue
		}
		if detected[i].Fingerprint == "" {
			detected[i].Fingerprint = detected[i].RuleID + ":" + detected[i].Hook
		}
		detected[i].Fingerprint += "|folders=" + wsFolders.foldersDigest

		if wsFolders.singleLocalFolder && detected[i].Command != "" {
			if detected[i].Hook != "" {
				detected[i].Hook = encodeVSCodeWorkspaceHook(wsFolders.singleFolderPath, detected[i].Hook)
			}
		} else {
			// Empty folders[], multi-root, external/URI folder, malformed folders,
			// oversized folder path, or execution-affecting variables make static
			// allow_hooks command approval unsafe.
			detected[i].Command = ""
		}
	}

	if wsFolders.hasNoFolders && hasActiveLocalVSCodeWorkspaceHooks(tasksDoc, settingsTree, mcpMap) {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    "VS Code workspace defines no folders for active automatic hooks",
			Detail:   "folders is empty or omitted; VS Code resolves workspace tasks outside the repository (e.g. user home directory), so approval is withheld",
			File:     relPath,
		})
	}

	return append(out, detected...)
}
