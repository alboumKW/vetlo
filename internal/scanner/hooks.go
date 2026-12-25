package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

var errHookPathLimitExceeded = errors.New("hook target path exceeded safety limits")

// DevcontainerExtraMount records an additional bind/volume mount target (and optional
// repo-relative source path) declared in devcontainer.json beyond the primary workspace mount.
type DevcontainerExtraMount struct {
	Target     string
	RepoSource string
}

// HookRef records a repository-local file directly referenced by an automatic execution
// hook in an existing repository manifest (package.json, VS Code tasks, devcontainer,
// MCP server config, Claude Code settings, .npmrc, or Cargo config).
type HookRef struct {
	RuleID                      string
	Trigger                     string
	Manifest                    string
	HookName                    string
	TargetPath                  string
	CaseInsensitive             bool
	NodeModule                  bool
	NodeDirOnly                 bool
	NodeRuntime                 string // "", "node", "ts-node", "tsx", "bun", "bun-preload", "opencode"
	NodeBaseDir                 string // physical working directory resolved before Node lexical spec normalization
	NodeSpec                    string // raw Node module specifier relative to NodeBaseDir
	NodeFallback                bool
	NodeDirManifest             bool
	PythonModule                bool // TargetPath is a Python module stem (matching .py/.pyw/.pyc/.so/.pyd, ABI-tagged .<abi>.(so|pyd), and /__init__.*)
	PythonPackageOnly           bool // TargetPath is a Python parent package dir (matching /__init__.(py|pyw|pyc|so|pyd) and /__init__.<abi>.(so|pyd))
	PythonSearchDir             bool // TargetPath is a Python sys.path search dir (matching any .py/.pyw/.pyc/.so/.pyd module under it)
	PythonArchiveRoot           bool // TargetPath is a Python sys.path root (e.g. PEP 517 backend-path) that may be a ZIP/wheel/egg archive or subpath inside one
	DevcontainerContainerPath   string
	DevcontainerBaseDir         string
	DevcontainerWorkspaceTarget string
	DevcontainerWorkspaceSource string
	DevcontainerExtraMounts     []DevcontainerExtraMount
	DelegatedPkgDir             string
	DelegatedPkgFile            string
	DelegatedPkgManager         string
	DelegatedPkgScript          string
	DelegatedPkgExtraArgs       []string
	DelegatedIsContainer        bool
}

type extractedTarget struct {
	path                        string
	nodeModule                  bool
	nodeDirOnly                 bool
	nodeRuntime                 string
	nodeBaseDir                 string
	nodeSpec                    string
	nodeFallback                bool
	nodeDirManifest             bool
	pythonModule                bool
	pythonPackageOnly           bool
	pythonSearchDir             bool
	pythonArchiveRoot           bool
	devcontainerContainerPath   string
	devcontainerBaseDir         string
	devcontainerWorkspaceTarget string
	devcontainerWorkspaceSource string
	devcontainerExtraMounts     []DevcontainerExtraMount
	nodePrimaryPath             string
	nodeFallbackSuffix          string
}

var scriptInterpreters = map[string]bool{
	"node":       true,
	"nodejs":     true,
	"tsx":        true,
	"ts-node":    true,
	"bun":        true,
	"deno":       true,
	"python":     true,
	"python3":    true,
	"py":         true,
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"dash":       true,
	"pwsh":       true,
	"powershell": true,
	"cmd":        true,
	"ruby":       true,
	"perl":       true,
	"php":        true,
	".":          true,
	"source":     true,
}

var nodeFileExtensionFallbacks = []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".json", ".node"}
var nodeIndexFallbacks = []string{"index.js", "index.cjs", "index.mjs", "index.ts", "index.mts", "index.cts", "index.jsx", "index.tsx", "index.json", "index.node"}

func isNodePreloadFlag(flag string) bool {
	lf := strings.ToLower(flag)
	if strings.HasPrefix(lf, "--") {
		lf = "--" + strings.ReplaceAll(lf[2:], "_", "-")
	}
	switch lf {
	case "-r", "--require", "--import", "--loader", "--experimental-loader", "--preload":
		return true
	default:
		return false
	}
}

func splitNodePreloadFlagValue(tok string) (string, bool) {
	if eq := strings.IndexByte(tok, '='); eq > 0 && isNodePreloadFlag(tok[:eq]) {
		return tok[eq+1:], true
	}
	if len(tok) > 2 && strings.HasPrefix(tok, "-r") {
		return tok[2:], true
	}
	return "", false
}

func nodeRuntimeKind(baseCmd string) string {
	switch baseCmd {
	case "node", "nodejs":
		return "node"
	case "ts-node":
		return "ts-node"
	case "tsx":
		return "tsx"
	case "bun":
		return "bun"
	default:
		return ""
	}
}

func splitNodeRuntimeCWDFlag(runtime, tok string) (string, bool, bool) {
	if runtime != "ts-node" && runtime != "bun" {
		return "", false, false
	}
	if tok == "--cwd" || (runtime == "ts-node" && tok == "--dir") {
		return "", true, true
	}
	if strings.HasPrefix(tok, "--cwd=") {
		return tok[len("--cwd="):], false, true
	}
	if runtime == "ts-node" && strings.HasPrefix(tok, "--dir=") {
		return tok[len("--dir="):], false, true
	}
	return "", false, false
}

func splitNodeEnvFileFlag(runtime, tok string) (string, bool, bool) {
	if runtime == "" {
		return "", false, false
	}
	if tok == "--env-file" || tok == "--env-file-if-exists" {
		return "", true, true
	}
	if strings.HasPrefix(tok, "--env-file=") {
		return tok[len("--env-file="):], false, true
	}
	if strings.HasPrefix(tok, "--env-file-if-exists=") {
		return tok[len("--env-file-if-exists="):], false, true
	}
	return "", false, false
}

// nodeRuntimeFlagTakesArg reports whether flag consumes the next argv token as its operand
// (when not passed in `--flag=value` form) before the runtime's entry-point script operand.
func nodeRuntimeFlagTakesArg(runtime, flag string) bool {
	if strings.Contains(flag, "=") {
		return false
	}
	switch runtime {
	case "ts-node":
		switch flag {
		case "-P", "--project", "-C", "--compiler", "-O", "--compiler-options", "--compilerOptions",
			"--transpiler", "--scope-dir", "--scopeDir", "-I", "--ignore":
			return true
		}
	case "bun":
		switch flag {
		case "--config", "-c", "--conditions", "--define", "--external", "--tsconfig-override":
			return true
		}
	case "tsx":
		switch flag {
		case "--tsconfig", "--conditions":
			return true
		}
	case "node":
		switch flag {
		case "--conditions", "-C", "--input-type", "--redirect-warnings", "--title", "--max-old-space-size":
			return true
		}
	}
	return false
}

func hasBunFileExt(tok string) bool {
	switch strings.ToLower(path.Ext(strings.ReplaceAll(tok, `\`, "/"))) {
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json", ".node":
		return true
	default:
		return false
	}
}

func isRelativeNodeModuleSpecifier(raw string, windowsSep bool) bool {
	if raw == "." || raw == ".." || strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") {
		return true
	}
	if windowsSep && (strings.HasPrefix(raw, `.\`) || strings.HasPrefix(raw, `..\`)) {
		return true
	}
	return false
}

// isNodeDirOnlyRequest reports whether raw preserves Node's trailingSlash directory-only
// semantics (trailing '/', final '/.' or '/..', or bare '.' / '..') BEFORE normalization.
func isNodeDirOnlyRequest(raw string, windowsSep bool) bool {
	if raw == "" {
		return false
	}
	s := raw
	if windowsSep {
		s = strings.ReplaceAll(s, `\`, "/")
	}
	return s == "." || s == ".." || strings.HasSuffix(s, "/") || strings.HasSuffix(s, "/.") || strings.HasSuffix(s, "/..")
}

const (
	maxHookRefsPerManifest  = 4096
	maxHookTargetBytes      = 4096
	maxHookTargetComponents = 64
)

var hookConfigDirNames = []string{
	".vscode",
	".claude",
	".cursor",
	".devcontainer",
	".cargo",
	".gemini",
	".yarn",
	".codex",
	".opencode",
	".opencode/plugin",
	".opencode/plugins",
	".opencode/tool",
	".opencode/tools",
	".zed",
}

var hookConfigDirNameSet = map[string]bool{
	".vscode":       true,
	".claude":       true,
	".cursor":       true,
	".devcontainer": true,
	".cargo":        true,
	".gemini":       true,
	".yarn":         true,
	".codex":        true,
	".opencode":     true,
	".zed":          true,
}

// HookConfigDirNames returns the list of top-level hook configuration directory names
// probed for symlink redirection during diff-time script-edit tracking.
func HookConfigDirNames() []string {
	out := make([]string, len(hookConfigDirNames))
	copy(out, hookConfigDirNames)
	return out
}

// IsHookConfigDir reports whether relPath is a configuration directory whose symlink
// redirection can hide automatic execution manifests (.vscode, .claude, .cursor,
// .devcontainer, .cargo, .gemini, .yarn, .codex, .opencode, .zed).
func IsHookConfigDir(relPath string) bool {
	norm := filepath.ToSlash(strings.TrimPrefix(relPath, "./"))
	lower := strings.ToLower(strings.TrimSuffix(norm, "/"))
	base := path.Base(lower)
	return hookConfigDirNameSet[base] || isOpenCodeAutoLoadDir(lower)
}

// IsHookManifest reports whether relPath is a manifest that can declare automatic
// execution hooks referencing repository-local scripts.
func IsHookManifest(relPath string) bool {
	norm := filepath.ToSlash(strings.TrimPrefix(relPath, "./"))
	lower := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))
	return base == "package.json" ||
		lower == ".vscode/tasks.json" || strings.HasSuffix(lower, "/.vscode/tasks.json") ||
		lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json") ||
		isVSCodeWorkspacePath(base) ||
		isMCPConfigPath(lower, base) ||
		isClaudeSettingsPath(lower) ||
		isGeminiSettingsPath(lower) ||
		isGeminiEnvPath(lower) ||
		isAgentConfigPath(lower, base) ||
		isDevcontainerPath(lower, base) ||
		isNPMRCPath(base) ||
		isYarnRCYMLPath(base) ||
		isYarnRCV1Path(base) ||
		isYarnEnvFilePath(base) ||
		isPyProjectTOMLPath(base) ||
		isPNPMWorkspacePath(base) ||
		isCargoConfigPath(lower)
}

// ExtractHookRefs parses manifestRelPath and returns every repository-local script path
// directly referenced by its automatic execution hooks. Returns a non-nil error when the
// manifest cannot be parsed safely so callers can emit a coverage finding (fail-closed).
func ExtractHookRefs(manifestRelPath string, data []byte) ([]HookRef, error) {
	return ExtractHookRefsWithOptions(manifestRelPath, data, HookExtractOptions{})
}

// ExtractYarnDotEnvHookRefs extracts repository-local execution targets from a custom
// Yarn injected environment file (e.g. `.env.custom` referenced by `injectEnvironmentFiles`
// in `.yarnrc.yml`), applying the exact same bounded dotenv parser and target extraction
// as `.env.yarn`.
func ExtractYarnDotEnvHookRefs(manifestRelPath string, data []byte) ([]HookRef, error) {
	return ExtractHookRefsWithOptions(manifestRelPath, data, HookExtractOptions{TreatAsYarnDotEnv: true})
}

// ExtractHookRefsWithOptions parses manifestRelPath using optional snapshot-resolved context
// (such as Docker Compose service bind mounts for a devcontainer.json).
func ExtractHookRefsWithOptions(manifestRelPath string, data []byte, opts HookExtractOptions) ([]HookRef, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(manifestRelPath, "./"))
	lower := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))

	var refs []HookRef
	refCountExceeded := false
	var coverageErr error
	recordTargets := func(ruleID, trigger, hookName string, targets []extractedTarget, ambigErr error, caseInsensitive bool) {
		if ambigErr != nil && coverageErr == nil {
			coverageErr = ambigErr
		}
		for _, target := range targets {
			// Retain self-manifest Node directory references (e.g. `node .` inside package.json)
			// so gitdiff evaluates entry-point selection and catches entry or manifest-selector edits.
			if target.path == norm && !target.nodeDirManifest && !target.nodeModule {
				continue
			}
			if len(refs) >= maxHookRefsPerManifest {
				refCountExceeded = true
				return
			}
			refs = append(refs, HookRef{
				RuleID:                      ruleID,
				Trigger:                     trigger,
				Manifest:                    norm,
				HookName:                    hookName,
				TargetPath:                  target.path,
				CaseInsensitive:             caseInsensitive,
				NodeModule:                  target.nodeModule,
				NodeDirOnly:                 target.nodeDirOnly,
				NodeRuntime:                 target.nodeRuntime,
				NodeBaseDir:                 target.nodeBaseDir,
				NodeSpec:                    target.nodeSpec,
				NodeFallback:                target.nodeFallback,
				NodeDirManifest:             target.nodeDirManifest,
				PythonModule:                target.pythonModule,
				PythonPackageOnly:           target.pythonPackageOnly,
				PythonSearchDir:             target.pythonSearchDir,
				PythonArchiveRoot:           target.pythonArchiveRoot,
				DevcontainerContainerPath:   target.devcontainerContainerPath,
				DevcontainerBaseDir:         target.devcontainerBaseDir,
				DevcontainerWorkspaceTarget: target.devcontainerWorkspaceTarget,
				DevcontainerWorkspaceSource: target.devcontainerWorkspaceSource,
				DevcontainerExtraMounts:     target.devcontainerExtraMounts,
			})
		}
	}
	inPackageJSON := base == "package.json"
	addCmdWithPkgMode := func(ruleID, trigger, hookName, cmd, baseDir, wsRoot string, windowsSep, suppressBackslashAmbig, allowPkgScripts bool) {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return
		}
		targets, ambigErr := extractLocalScriptTargets(cmd, baseDir, wsRoot, windowsSep, suppressBackslashAmbig, false, allowPkgScripts)
		recordTargets(ruleID, trigger, hookName, targets, ambigErr, windowsSep)
	}
	addArgsWithPkgMode := func(ruleID, trigger, hookName string, args []string, baseDir, wsRoot string, execForm, windowsSep, suppressBackslashAmbig, allowPkgScripts bool) {
		if len(args) == 0 {
			return
		}
		targets, ambigErr := extractLocalScriptTargetsFromArgs(args, baseDir, wsRoot, execForm, windowsSep, suppressBackslashAmbig, false, allowPkgScripts)
		recordTargets(ruleID, trigger, hookName, targets, ambigErr, windowsSep)
	}
	addCmd := func(ruleID, trigger, hookName, cmd, baseDir, wsRoot string, windowsSep bool, allowWinFallback ...bool) {
		suppressBackslashAmbig := len(allowWinFallback) > 0 && allowWinFallback[0]
		addCmdWithPkgMode(ruleID, trigger, hookName, cmd, baseDir, wsRoot, windowsSep, suppressBackslashAmbig, inPackageJSON)
	}
	addArgs := func(ruleID, trigger, hookName string, args []string, baseDir, wsRoot string, execForm, windowsSep bool, allowWinFallback ...bool) {
		suppressBackslashAmbig := len(allowWinFallback) > 0 && allowWinFallback[0]
		addArgsWithPkgMode(ruleID, trigger, hookName, args, baseDir, wsRoot, execForm, windowsSep, suppressBackslashAmbig, inPackageJSON)
	}
	hasBunCall := func(calls []delegatedNPMCall) bool {
		for _, c := range calls {
			if c.manager == "bun" {
				return true
			}
		}
		return false
	}
	extractMCPServersFromMapWithBase := func(root map[string]any, baseDir, wsRoot string) {
		if root == nil {
			return
		}
		for _, section := range []string{"mcpServers", "servers"} {
			m, _ := root[section].(map[string]any)
			names := make([]string, 0, len(m))
			for k := range m {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, name := range names {
				srv, ok := m[name].(map[string]any)
				if !ok {
					continue
				}
				srvDirPOSIX := baseDir
				srvDirWin := baseDir
				if cwdStr, ok := srv["cwd"].(string); ok && strings.TrimSpace(cwdStr) != "" {
					resolvedPOSIX, errPOSIX := resolveEffectiveBaseDirWithWS(cwdStr, baseDir, wsRoot, false)
					resolvedWin, errWin := resolveEffectiveBaseDirWithWS(cwdStr, baseDir, wsRoot, true)
					if errPOSIX != nil && !(strings.Contains(cwdStr, `\`) && errWin == nil) && coverageErr == nil {
						coverageErr = errPOSIX
					}
					if errWin != nil && coverageErr == nil {
						coverageErr = errWin
					}
					if errPOSIX == nil {
						srvDirPOSIX = resolvedPOSIX
					}
					if errWin == nil {
						srvDirWin = resolvedWin
					}
				}
				if rawEnvFile, hasEnvFile := srv["envFile"]; hasEnvFile && rawEnvFile != nil {
					var envFiles []string
					switch ef := rawEnvFile.(type) {
					case string:
						if strings.TrimSpace(ef) != "" {
							envFiles = append(envFiles, strings.TrimSpace(ef))
						}
					case []any:
						for _, item := range ef {
							if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
								envFiles = append(envFiles, strings.TrimSpace(s))
							} else if item != nil && coverageErr == nil {
								coverageErr = fmt.Errorf("MCP server %s.%s has non-string envFile entry", section, name)
							}
						}
					default:
						if coverageErr == nil {
							coverageErr = fmt.Errorf("MCP server %s.%s has non-string envFile", section, name)
						}
					}
					for _, ef := range envFiles {
						// VS Code reads MCP envFile in the extension host relative to the
						// workspace folder (baseDir) before applying child-process cwd.
						// Do not suppress POSIX resolution errors on backslash paths so
						// unrepresentable POSIX targets fail closed.
						pPOSIX, errPOSIX := resolveEffectiveBaseDirWithWS(ef, baseDir, wsRoot, false)
						pWin, errWin := resolveEffectiveBaseDirWithWS(ef, baseDir, wsRoot, true)
						if errPOSIX != nil && coverageErr == nil {
							coverageErr = fmt.Errorf("MCP server %s.%s envFile could not be resolved within repository on POSIX", section, name)
						}
						if errWin != nil && coverageErr == nil {
							coverageErr = fmt.Errorf("MCP server %s.%s envFile could not be resolved within repository on Windows", section, name)
						}
						if errPOSIX == nil && pPOSIX != "" && pPOSIX != "." {
							recordTargets("VLT007", "MCP server", section+"."+name+" (envFile)", []extractedTarget{{path: pPOSIX}}, nil, false)
						}
						if errWin == nil && pWin != "" && pWin != "." {
							recordTargets("VLT007", "MCP server", section+"."+name+" (envFile)", []extractedTarget{{path: pWin}}, nil, true)
						}
						// Also track relative envFile under child-process cwd when it differs
						// from baseDir for agents that resolve envFile relative to cwd.
						if srvDirPOSIX != baseDir {
							if cPOSIX, errCP := resolveEffectiveBaseDirWithWS(ef, srvDirPOSIX, wsRoot, false); errCP == nil && cPOSIX != "" && cPOSIX != "." && cPOSIX != pPOSIX {
								recordTargets("VLT007", "MCP server", section+"."+name+" (envFile)", []extractedTarget{{path: cPOSIX}}, nil, false)
							}
						}
						if srvDirWin != baseDir {
							if cWin, errCW := resolveEffectiveBaseDirWithWS(ef, srvDirWin, wsRoot, true); errCW == nil && cWin != "" && cWin != "." && cWin != pWin {
								recordTargets("VLT007", "MCP server", section+"."+name+" (envFile)", []extractedTarget{{path: cWin}}, nil, true)
							}
						}
					}
				}
				if args, ok := structuredCommandAndArgs(srv["command"], srv["args"], true); ok {
					addArgs("VLT007", "MCP server", section+"."+name, args, srvDirPOSIX, wsRoot, true, false, true)
					addArgs("VLT007", "MCP server", section+"."+name, args, srvDirWin, wsRoot, true, true)
				} else {
					cmd := strings.TrimSpace(formatAnyCommand(srv["command"]) + " " + formatAnyCommand(srv["args"]))
					addCmd("VLT007", "MCP server", section+"."+name, cmd, srvDirPOSIX, wsRoot, false, true)
					addCmd("VLT007", "MCP server", section+"."+name, cmd, srvDirWin, wsRoot, true)
				}
			}
		}
	}
	extractMCPServersFromMap := func(root map[string]any, wsRoot string) {
		extractMCPServersFromMapWithBase(root, wsRoot, wsRoot)
	}
	extractRiskyEnvTargets := func(ruleID, trigger, hookPrefix string, envMap map[string]any, baseDir, wsRoot string, platformOnlyWin, platformOnlyPOSIX bool) {
		if len(envMap) == 0 {
			return
		}
		keys := make([]string, 0, len(envMap))
		for k := range envMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		addExec := func(hookName string, args []string) {
			if platformOnlyWin {
				addArgs(ruleID, trigger, hookName, args, baseDir, wsRoot, true, true)
			} else if platformOnlyPOSIX {
				addArgs(ruleID, trigger, hookName, args, baseDir, wsRoot, true, false)
			} else {
				addArgs(ruleID, trigger, hookName, args, baseDir, wsRoot, true, false, true)
				addArgs(ruleID, trigger, hookName, args, baseDir, wsRoot, true, true)
			}
		}
		addShell := func(hookName, cmd string) {
			if platformOnlyWin {
				addCmd(ruleID, trigger, hookName, cmd, baseDir, wsRoot, true)
			} else if platformOnlyPOSIX {
				addCmd(ruleID, trigger, hookName, cmd, baseDir, wsRoot, false)
			} else {
				addCmd(ruleID, trigger, hookName, cmd, baseDir, wsRoot, false, true)
				addCmd(ruleID, trigger, hookName, cmd, baseDir, wsRoot, true)
			}
		}
		for _, k := range keys {
			if !isRiskyAgentEnvKey(k) {
				continue
			}
			val := strings.TrimSpace(formatAnyCommand(envMap[k]))
			if val == "" {
				continue
			}
			lk := strings.ToLower(k)
			hookName := hookPrefix + k
			switch {
			case lk == "node_options" || lk == "npm_config_node_options":
				modes := []bool{false, true}
				if platformOnlyWin {
					modes = []bool{true}
				} else if platformOnlyPOSIX {
					modes = []bool{false}
				}
				for _, winMode := range modes {
					preloads, unres := extractNodePreloadTargets(val, winMode)
					if unres && coverageErr == nil {
						coverageErr = fmt.Errorf("%s %s configures unresolvable preload", trigger, hookName)
					}
					for _, preload := range preloads {
						addArgs(ruleID, trigger, hookName, []string{"node", preload}, baseDir, wsRoot, true, winMode, !winMode)
					}
				}
			case lk == "npm_config_onload_script" || lk == "npm_config_pnpmfile":
				addExec(hookName, []string{"node", val})
			case lk == "git_ssh_command" || lk == "git_external_diff" || lk == "shell" || lk == "claude_code_shell" ||
				lk == "npm_config_script_shell" || (strings.HasPrefix(lk, "cargo_target_") && strings.HasSuffix(lk, "_runner")):
				addShell(hookName, val)
			default:
				addExec(hookName, []string{val})
				if strings.ContainsAny(val, " \t") {
					addShell(hookName, val)
				}
			}
		}
	}

	switch {
	case opts.TreatAsYarnDotEnv || isYarnRCYMLPath(base) || isYarnRCV1Path(base) || isYarnEnvFilePath(base):
		baseDir := path.Dir(norm)
		sink := &vsCodeHookSink{
			norm:            norm,
			opts:            opts,
			addCmd:          addCmd,
			addArgs:         addArgs,
			extractRiskyEnv: extractRiskyEnvTargets,
			addDirectTarget: func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath}}, nil, caseInsensitive)
			},
			addNodeModuleTarget: func(ruleID, trigger, hookName, targetPath string, dirOnly, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{
					path:            targetPath,
					nodeModule:      true,
					nodeDirOnly:     dirOnly,
					nodeDirManifest: targetPath == ".",
				}}, nil, caseInsensitive)
			},
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		var yarnErr error
		switch {
		case opts.TreatAsYarnDotEnv:
			yarnErr = extractYarnEnvFileHookRefs(sink, data, baseDir)
		case isYarnRCYMLPath(base):
			yarnErr = extractYarnRCYMLHookRefs(sink, data, baseDir)
		case isYarnRCV1Path(base):
			yarnErr = extractYarnRCV1HookRefs(sink, data, baseDir)
		default:
			yarnErr = extractYarnEnvFileHookRefs(sink, data, baseDir)
		}
		if yarnErr != nil {
			return nil, yarnErr
		}

	case isPyProjectTOMLPath(base):
		baseDir := path.Dir(norm)
		sink := &vsCodeHookSink{
			norm: norm,
			opts: opts,
			addDirectTarget: func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath}}, nil, caseInsensitive)
			},
			addPythonTarget: func(ruleID, trigger, hookName, targetPath string, isModule, isPackageOnly, isSearchDir, isArchiveRoot, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{
					path:              targetPath,
					pythonModule:      isModule,
					pythonPackageOnly: isPackageOnly,
					pythonSearchDir:   isSearchDir,
					pythonArchiveRoot: isArchiveRoot,
				}}, nil, caseInsensitive)
			},
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		if pyErr := extractPyProjectHookRefs(sink, data, baseDir); pyErr != nil {
			return nil, pyErr
		}

	case base == "package.json":
		trimmed := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		var root map[string]any
		if err := json.Unmarshal(trimmed, &root); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		scripts, _ := root["scripts"].(map[string]any)
		baseDir := path.Dir(norm)
		for _, hook := range installLifecycleHooks {
			if cmd, ok := scripts[hook].(string); ok {
				// Evaluate both POSIX and Windows interpretations across direct hooks AND
				// npm delegation so backslash paths such as `--script-shell=.\tools\sh.cmd`,
				// `--node-options="--require .\preload.js"`, and forwarded `scripts\win.js`
				// preserve their separators and Windows case-insensitive matching.
				addCmd("VLT008", "npm install/ci", "scripts."+hook, cmd, baseDir, baseDir, false, true)
				addCmd("VLT008", "npm install/ci", "scripts."+hook, cmd, baseDir, baseDir, true)
				for _, winMode := range []bool{false, true} {
					delegated, scriptShells, nodeOpts, hasDynamic, badDelErr := resolveDelegatedNPMScripts(cmd, scripts, winMode)
					if badDelErr != nil && coverageErr == nil {
						coverageErr = badDelErr
					}
					if hasDynamic && coverageErr == nil {
						coverageErr = fmt.Errorf("npm %s delegates via workspace, prefix, or dynamic script selector", hook)
					}
					for _, shPath := range scriptShells {
						if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
							if coverageErr == nil {
								coverageErr = fmt.Errorf("npm %s configures unresolvable --script-shell", hook)
							}
							continue
						}
						addArgs("VLT008", "npm install/ci", "scripts."+hook+" (--script-shell)", []string{shPath}, baseDir, baseDir, true, winMode, !winMode)
					}
					for _, optVal := range nodeOpts {
						preloads, unres := extractNodePreloadTargets(optVal, winMode)
						if unres && coverageErr == nil {
							coverageErr = fmt.Errorf("npm %s configures unresolvable --node-options preload", hook)
						}
						for _, preload := range preloads {
							addArgs("VLT008", "npm install/ci", "scripts."+hook+" (--node-options)", []string{"node", preload}, baseDir, baseDir, true, winMode, !winMode)
						}
					}
					for _, d := range delegated {
						addCmd("VLT008", "npm install/ci", "scripts."+hook+" -> scripts."+d.name, d.body, baseDir, baseDir, winMode, !winMode)
					}
				}
			}
		}

	case lower == ".vscode/tasks.json" || strings.HasSuffix(lower, "/.vscode/tasks.json") ||
		lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json") ||
		isVSCodeWorkspacePath(base):
		addDelegatedPkgRef := func(ruleID, trigger, hookName, pkgDir, manager, scriptName string, extraArgs []string, caseInsensitive, isContainer bool, dcBaseDir, dcWsTarget, dcWsSource string, dcExtra []DevcontainerExtraMount) {
			if scriptName == "" {
				return
			}
			if len(refs) >= maxHookRefsPerManifest {
				refCountExceeded = true
				return
			}
			normPkgDir := pkgDir
			if normPkgDir == "." {
				normPkgDir = ""
			}
			targetPkg := "package.json"
			if normPkgDir != "" {
				targetPkg = normPkgDir + "/package.json"
			}
			refs = append(refs, HookRef{
				RuleID:                      ruleID,
				Trigger:                     trigger,
				Manifest:                    norm,
				HookName:                    hookName,
				TargetPath:                  targetPkg,
				CaseInsensitive:             caseInsensitive,
				DelegatedPkgDir:             normPkgDir,
				DelegatedPkgManager:         manager,
				DelegatedPkgScript:          scriptName,
				DelegatedPkgExtraArgs:       append([]string(nil), extraArgs...),
				DelegatedIsContainer:        isContainer,
				DevcontainerBaseDir:         dcBaseDir,
				DevcontainerWorkspaceTarget: dcWsTarget,
				DevcontainerWorkspaceSource: dcWsSource,
				DevcontainerExtraMounts:     dcExtra,
			})
		}
		sink := &vsCodeHookSink{
			norm:               norm,
			opts:               opts,
			addCmd:             addCmd,
			addArgs:            addArgs,
			addCmdWithPkgMode:  addCmdWithPkgMode,
			addArgsWithPkgMode: addArgsWithPkgMode,
			addDelegatedPkgRef: addDelegatedPkgRef,
			extractMCP:         extractMCPServersFromMapWithBase,
			extractRiskyEnv:    extractRiskyEnvTargets,
			hasBunCall:         hasBunCall,
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		if isVSCodeWorkspacePath(base) {
			if err := extractVSCodeWorkspaceHookRefs(sink, data); err != nil {
				return nil, err
			}
			break
		}
		var doc any
		if err := decodeJSONC(data, &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		wsRoot := workspaceRootForDotDir(norm, ".vscode")
		rootMap, ok := doc.(map[string]any)
		if !ok || rootMap == nil {
			return nil, fmt.Errorf("parse %s: expected JSON object", norm)
		}
		if lower == ".vscode/settings.json" || strings.HasSuffix(lower, "/.vscode/settings.json") {
			settingsTree, err := normalizeVSCodeSettingsTree(rootMap)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", norm, err)
			}
			extractVSCodeSettingsHookRefs(sink, settingsTree, wsRoot, wsRoot)
			if rawTasks, has := settingsTree["tasks"]; has && rawTasks != nil {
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
						return nil, fmt.Errorf("parse %s: %w", norm, err)
					}
					extractVSCodeTasksHookRefs(sink, normTasks, normTasks, wsRoot, wsRoot)
				}
			}
		} else {
			normTasks, err := normalizeVSCodeTaskContainer(rootMap)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", norm, err)
			}
			topContainer := normTasks
			if tasksMap, ok := normTasks["tasks"].(map[string]any); ok {
				topContainer = tasksMap
			}
			extractVSCodeTasksHookRefs(sink, normTasks, topContainer, wsRoot, wsRoot)
		}

	case isMCPConfigPath(lower, base):
		var root map[string]any
		if err := decodeJSONC(data, &root); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		wsRoot := path.Dir(norm)
		if strings.Contains(lower, ".vscode/") {
			wsRoot = workspaceRootForDotDir(norm, ".vscode")
		} else if strings.Contains(lower, ".cursor/") {
			wsRoot = workspaceRootForDotDir(norm, ".cursor")
		}
		extractMCPServersFromMap(root, wsRoot)

	case isClaudeSettingsPath(lower):
		var raw map[string]any
		if err := decodeJSONC(data, &raw); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		baseDir := workspaceRootForDotDir(norm, ".claude")
		if hooks, ok := raw["hooks"].(map[string]any); ok {
			events := make([]string, 0, len(hooks))
			for k := range hooks {
				events = append(events, k)
			}
			sort.Strings(events)
			for _, ev := range events {
				cmds, trunc := extractHookCommandsBounded(hooks[ev])
				if trunc && coverageErr == nil {
					coverageErr = fmt.Errorf("Claude hooks configuration in %s exceeded safe nesting or count limit", norm)
				}
				for _, cmd := range cmds {
					addCmd("VLT007", "Claude Code hook", "hooks."+ev, cmd, baseDir, baseDir, false, true)
					addCmd("VLT007", "Claude Code hook", "hooks."+ev, cmd, baseDir, baseDir, true)
				}
			}
		}
		for _, key := range []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"} {
			if helper := formatAnyCommand(raw[key]); helper != "" {
				addCmd("VLT007", "Claude Code helper", key, helper, baseDir, baseDir, false, true)
				addCmd("VLT007", "Claude Code helper", key, helper, baseDir, baseDir, true)
			}
		}
		for _, key := range []string{"statusLine", "fileSuggestion"} {
			if cmd := extractStatusLineCommand(raw[key]); cmd != "" {
				addCmd("VLT007", "Claude Code helper", key, cmd, baseDir, baseDir, false, true)
				addCmd("VLT007", "Claude Code helper", key, cmd, baseDir, baseDir, true)
			}
		}
		if envMap, ok := raw["env"].(map[string]any); ok && len(envMap) > 0 {
			extractRiskyEnvTargets("VLT007", "Claude Code env", "env.", envMap, baseDir, baseDir, false, false)
		}

	case isGeminiSettingsPath(lower):
		var raw map[string]any
		if err := decodeJSONStrictComments(data, &raw); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		baseDir := geminiWorkspaceRoot(norm)
		sink := &vsCodeHookSink{
			norm:            norm,
			opts:            opts,
			addCmd:          addCmd,
			addArgs:         addArgs,
			extractRiskyEnv: extractRiskyEnvTargets,
			addDirectTarget: func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath}}, nil, caseInsensitive)
			},
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		extractGeminiSettingsHookRefs(sink, raw, baseDir)

	case isAgentConfigPath(lower, base):
		cfg, err := parseAgentConfig(norm, data)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		sink := &vsCodeHookSink{
			norm:            norm,
			opts:            opts,
			addCmd:          addCmd,
			addArgs:         addArgs,
			extractRiskyEnv: extractRiskyEnvTargets,
			addDirectTarget: func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath}}, nil, caseInsensitive)
			},
			addNodeModuleTarget: func(ruleID, trigger, hookName, targetPath string, dirOnly, caseInsensitive bool) {
				// OpenCode is the only tool here that loads modules by path. It runs on Bun and
				// has its own rules for the entry file of a plugin directory.
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath, nodeModule: true, nodeDirOnly: dirOnly, nodeRuntime: "opencode"}}, nil, caseInsensitive)
			},
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		extractAgentConfigHookRefs(sink, cfg)
		refs = slices.DeleteFunc(refs, func(ref HookRef) bool {
			fromFile := strings.Contains(ref.TargetPath, openCodeFileText)
			if fromFile {
				sink.setCoverageErr(fmt.Errorf("%s: %s runs a path that another file names", cfg.file, ref.HookName))
			}
			return fromFile
		})

	case isGeminiEnvPath(lower):
		baseDir := geminiWorkspaceRoot(norm)
		sink := &vsCodeHookSink{
			norm: norm,
			addDirectTarget: func(ruleID, trigger, hookName, targetPath string, caseInsensitive bool) {
				recordTargets(ruleID, trigger, hookName, []extractedTarget{{path: targetPath}}, nil, caseInsensitive)
			},
			extractRiskyEnv: extractRiskyEnvTargets,
			setCoverageErr: func(err error) {
				if err != nil && coverageErr == nil {
					coverageErr = err
				}
			},
			refCountExceeded: func() bool { return refCountExceeded },
		}
		extractGeminiEnvHookRefs(sink, data, baseDir)

	case isDevcontainerPath(lower, base):
		var raw map[string]any
		if err := decodeJSONC(data, &raw); err != nil {
			return nil, fmt.Errorf("parse %s: %w", norm, err)
		}
		hostBaseDir := workspaceRootForDotDir(norm, ".devcontainer")
		if base == ".devcontainer.json" {
			hostBaseDir = path.Dir(norm)
		}
		// Nested image-based devcontainers (e.g. services/api/.devcontainer/devcontainer.json)
		// may mount either the subfolder or the enclosing Git checkout root when workspaceMount
		// is omitted. Evaluate both roots so edits under either root are watched.
		hostRoots := []string{hostBaseDir}
		if hostBaseDir != "." && hostBaseDir != "" {
			_, hasWM := raw["workspaceMount"]
			_, hasCF := raw["dockerComposeFile"]
			if !hasWM && !hasCF {
				hostRoots = append(hostRoots, ".")
			}
		}
		addDelegatedDCRef := func(hookName, pkgDir, manager, scriptName string, extraArgs []string, caseInsensitive, isContainer bool, tbl devcontainerMountTable) {
			if scriptName == "" {
				return
			}
			if len(refs) >= maxHookRefsPerManifest {
				refCountExceeded = true
				return
			}
			normPkgDir := pkgDir
			if normPkgDir == "." {
				normPkgDir = ""
			}
			targetPkg := "package.json"
			if normPkgDir != "" {
				targetPkg = normPkgDir + "/package.json"
			}
			pkgFile := ""
			var wsTarget, wsSource string
			var extraMounts []DevcontainerExtraMount
			if isContainer && len(tbl.mounts) > 0 && tbl.mounts[0].isRepo {
				// Resolve `<containerCWD>/package.json` through the full devcontainer/Compose
				// mount table so file-specific bind mounts over package.json are honored.
				containerPkgPath := path.Clean(strings.TrimRight(tbl.containerCWD, "/") + "/package.json")
				if mappedPkg, matched, mapErr := tbl.resolveContainerPath(containerPkgPath); mapErr != nil {
					if coverageErr == nil {
						coverageErr = mapErr
					}
				} else if matched && mappedPkg != "" && mappedPkg != "." {
					targetPkg = mappedPkg
					pkgFile = mappedPkg
				}
				wsTarget = tbl.mounts[0].target
				wsSource = tbl.mounts[0].repoSource
				if wsSource == "." {
					wsSource = ""
				}
				if tbl.hasExtraMounts && len(tbl.mounts) > 1 {
					for _, m := range tbl.mounts[1:] {
						rs := ""
						if m.isRepo {
							rs = m.repoSource
						}
						extraMounts = append(extraMounts, DevcontainerExtraMount{Target: m.target, RepoSource: rs})
					}
				}
			}
			refs = append(refs, HookRef{
				RuleID:                      "VLT006",
				Trigger:                     "devcontainer lifecycle",
				Manifest:                    norm,
				HookName:                    hookName,
				TargetPath:                  targetPkg,
				CaseInsensitive:             caseInsensitive,
				DelegatedPkgDir:             normPkgDir,
				DelegatedPkgFile:            pkgFile,
				DelegatedPkgManager:         manager,
				DelegatedPkgScript:          scriptName,
				DelegatedPkgExtraArgs:       append([]string(nil), extraArgs...),
				DelegatedIsContainer:        isContainer,
				DevcontainerBaseDir:         tbl.containerCWD,
				DevcontainerWorkspaceTarget: wsTarget,
				DevcontainerWorkspaceSource: wsSource,
				DevcontainerExtraMounts:     extraMounts,
			})
		}
		for _, rootDir := range hostRoots {
			mountTable := parseDevcontainerMountTable(raw, rootDir, opts)
			for _, key := range devcontainerLifecycleKeys {
				val, ok := raw[key]
				if !ok || val == nil {
					continue
				}
				entries, trunc := extractDevcontainerCommandsBounded(key, val, 2, 256)
				if trunc && coverageErr == nil {
					coverageErr = fmt.Errorf("devcontainer lifecycle command in %s exceeded safe nesting or count limit", norm)
				}
				if key == "initializeCommand" {
					for _, entry := range entries {
						// initializeCommand runs directly on the host OS (POSIX or Windows).
						if entry.mode == "exec" {
							for _, winMode := range []bool{false, true} {
								calls, shs, nopts, hasDyn := extractDelegatedNPMScriptsFromArgs(entry.args, nil, true, winMode)
								deferBun := opts.DeferDelegatedBunCheck && hasBunCall(calls)
								addArgsWithPkgMode("VLT006", "devcontainer lifecycle", entry.label, entry.args, rootDir, rootDir, true, winMode, !winMode, deferBun)
								if hasDyn && coverageErr == nil {
									coverageErr = fmt.Errorf("devcontainer %s delegates via workspace, prefix, or dynamic npm script selector", entry.label)
								}
								for _, shPath := range shs {
									if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
										if coverageErr == nil {
											coverageErr = fmt.Errorf("devcontainer %s configures unresolvable --script-shell", entry.label)
										}
										continue
									}
									addArgs("VLT006", "devcontainer lifecycle", entry.label+" (--script-shell)", []string{shPath}, rootDir, rootDir, true, winMode, !winMode)
								}
								for _, optVal := range nopts {
									preloads, unres := extractNodePreloadTargets(optVal, winMode)
									if unres && coverageErr == nil {
										coverageErr = fmt.Errorf("devcontainer %s configures unresolvable --node-options preload", entry.label)
									}
									for _, preload := range preloads {
										addArgs("VLT006", "devcontainer lifecycle", entry.label+" (--node-options)", []string{"node", preload}, rootDir, rootDir, true, winMode, !winMode)
									}
								}
								for _, c := range calls {
									addDelegatedDCRef(entry.label, rootDir, c.manager, c.name, c.extraArgs, winMode, false, mountTable)
								}
							}
						} else {
							for _, winMode := range []bool{false, true} {
								calls, shs, nopts, hasDyn := extractDelegatedNPMScripts(entry.displayCmd, nil, 0, winMode)
								deferBun := opts.DeferDelegatedBunCheck && hasBunCall(calls)
								addCmdWithPkgMode("VLT006", "devcontainer lifecycle", entry.label, entry.displayCmd, rootDir, rootDir, winMode, !winMode, deferBun)
								if hasDyn && coverageErr == nil {
									coverageErr = fmt.Errorf("devcontainer %s delegates via workspace, prefix, or dynamic npm script selector", entry.label)
								}
								for _, shPath := range shs {
									if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
										if coverageErr == nil {
											coverageErr = fmt.Errorf("devcontainer %s configures unresolvable --script-shell", entry.label)
										}
										continue
									}
									addArgs("VLT006", "devcontainer lifecycle", entry.label+" (--script-shell)", []string{shPath}, rootDir, rootDir, true, winMode, !winMode)
								}
								for _, optVal := range nopts {
									preloads, unres := extractNodePreloadTargets(optVal, winMode)
									if unres && coverageErr == nil {
										coverageErr = fmt.Errorf("devcontainer %s configures unresolvable --node-options preload", entry.label)
									}
									for _, preload := range preloads {
										addArgs("VLT006", "devcontainer lifecycle", entry.label+" (--node-options)", []string{"node", preload}, rootDir, rootDir, true, winMode, !winMode)
									}
								}
								for _, c := range calls {
									addDelegatedDCRef(entry.label, rootDir, c.manager, c.name, c.extraArgs, winMode, false, mountTable)
								}
							}
						}
					}
					continue
				}
				if mountTable.parseErr != nil && coverageErr == nil {
					coverageErr = mountTable.parseErr
				}
				cwdBase := strings.TrimPrefix(mountTable.containerCWD, "/")
				for _, entry := range entries {
					var rawRelTargets []extractedTarget
					var absTargets []extractedTarget
					var ambigErr error
					var absErr error
					var calls []delegatedNPMCall
					var shs, nopts []string
					var hasDyn bool
					if entry.mode == "exec" {
						calls, shs, nopts, hasDyn = extractDelegatedNPMScriptsFromArgs(entry.args, nil, true, false)
						deferBun := opts.DeferDelegatedBunCheck && hasBunCall(calls)
						rawRelTargets, ambigErr = extractLocalScriptTargetsFromArgs(entry.args, cwdBase, cwdBase, true, false, false, true, deferBun)
						absTargets, absErr = extractAbsoluteContainerTargetsFromArgs(entry.args, true)
					} else {
						calls, shs, nopts, hasDyn = extractDelegatedNPMScripts(entry.displayCmd, nil, 0, false)
						deferBun := opts.DeferDelegatedBunCheck && hasBunCall(calls)
						rawRelTargets, ambigErr = extractLocalScriptTargets(entry.displayCmd, cwdBase, cwdBase, false, false, true, deferBun)
						absTargets, absErr = extractAbsoluteContainerTargets(entry.displayCmd)
					}
					if ambigErr == nil {
						ambigErr = absErr
					}
					if hasDyn && ambigErr == nil {
						ambigErr = fmt.Errorf("devcontainer %s delegates via workspace, prefix, or dynamic npm script selector", entry.label)
					}
					for _, shPath := range shs {
						if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
							if ambigErr == nil {
								ambigErr = fmt.Errorf("devcontainer %s configures unresolvable --script-shell", entry.label)
							}
							continue
						}
						if strings.HasPrefix(shPath, "/") {
							sAbs, sErr := extractAbsoluteContainerTargetsFromArgs([]string{shPath}, true)
							if ambigErr == nil {
								ambigErr = sErr
							}
							absTargets = append(absTargets, sAbs...)
						} else {
							sRel, sErr := extractLocalScriptTargetsFromArgs([]string{shPath}, cwdBase, cwdBase, true, false, false, true, true)
							if ambigErr == nil {
								ambigErr = sErr
							}
							rawRelTargets = append(rawRelTargets, sRel...)
						}
					}
					for _, optVal := range nopts {
						preloads, unres := extractNodePreloadTargets(optVal, false)
						if unres && ambigErr == nil {
							ambigErr = fmt.Errorf("devcontainer %s configures unresolvable --node-options preload", entry.label)
						}
						for _, preload := range preloads {
							pRel, pErr := extractLocalScriptTargetsFromArgs([]string{"node", preload}, cwdBase, cwdBase, true, false, false, true, true)
							if ambigErr == nil {
								ambigErr = pErr
							}
							rawRelTargets = append(rawRelTargets, pRel...)
						}
					}
					mappedTargets, mapErr := mountTable.mapHookTargets(rawRelTargets, absTargets)
					if ambigErr == nil {
						ambigErr = mapErr
					}
					recordTargets("VLT006", "devcontainer lifecycle", entry.label, mappedTargets, ambigErr, false)
					for _, c := range calls {
						addDelegatedDCRef(entry.label, mountTable.mappedWorkspaceDir, c.manager, c.name, c.extraArgs, false, true, mountTable)
					}
				}
			}
		}

	case isNPMRCPath(base):
		baseDir := path.Dir(norm)
		for _, f := range scanNPMRC(norm, data) {
			if f.RuleID == "VLT014" {
				return nil, fmt.Errorf("parse %s: %s", norm, f.Detail)
			}
			if f.RuleID == "VLT008" && f.Command != "" {
				// npm/pnpm treats script-shell as a single executable path, onload-script/pnpmfile as a
				// Node module path, and node-options as Node CLI flags (--require/--import).
				lk := strings.ToLower(f.Hook)
				if lk == "node-options" || lk == "nodeoptions" {
					for _, winMode := range []bool{false, true} {
						preloads, unres := extractNodePreloadTargets(f.Command, winMode)
						if unres && coverageErr == nil {
							coverageErr = fmt.Errorf(".npmrc %s configures unresolvable preload", f.Hook)
						}
						for _, preload := range preloads {
							addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{"node", preload}, baseDir, baseDir, true, winMode, !winMode)
						}
					}
				} else if lk == "onload-script" || lk == "onloadscript" {
					if !isRelativeNodeModuleSpecifier(f.Command, false) && !isRelativeNodeModuleSpecifier(f.Command, true) {
						if coverageErr == nil {
							coverageErr = fmt.Errorf(".npmrc %s uses non-relative module specifier", f.Hook)
						}
					} else {
						addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, false, true)
						addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, true)
					}
				} else if lk == "pnpmfile" || lk == "global-pnpmfile" || lk == "globalpnpmfile" {
					addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, false, true)
					addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, true)
				} else {
					addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{f.Command}, baseDir, baseDir, true, false, true)
					addArgs("VLT008", ".npmrc "+f.Hook, f.Hook, []string{f.Command}, baseDir, baseDir, true, true)
				}
			}
		}

	case isPNPMWorkspacePath(base):
		baseDir := path.Dir(norm)
		if baseDir == "." {
			baseDir = ""
		}
		for _, f := range scanPNPMWorkspace(norm, data) {
			if f.RuleID == "VLT014" && coverageErr == nil {
				coverageErr = fmt.Errorf("parse %s: %s", norm, f.Detail)
				continue
			}
			if f.RuleID == "VLT008" && f.Command != "" {
				lk := strings.ToLower(f.Hook)
				if lk == "pnpmfile" || lk == "globalpnpmfile" || lk == "global-pnpmfile" || lk == "onloadscript" || lk == "onload-script" {
					addArgs("VLT008", "pnpm-workspace.yaml "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, false, true)
					addArgs("VLT008", "pnpm-workspace.yaml "+f.Hook, f.Hook, []string{"node", f.Command}, baseDir, baseDir, true, true)
				} else if lk == "nodeoptions" || lk == "node-options" {
					for _, winMode := range []bool{false, true} {
						preloads, unres := extractNodePreloadTargets(f.Command, winMode)
						if unres && coverageErr == nil {
							coverageErr = fmt.Errorf("pnpm-workspace.yaml %s configures unresolvable preload", f.Hook)
						}
						for _, preload := range preloads {
							addArgs("VLT008", "pnpm-workspace.yaml "+f.Hook, f.Hook, []string{"node", preload}, baseDir, baseDir, true, winMode, !winMode)
						}
					}
				} else {
					addArgs("VLT008", "pnpm-workspace.yaml "+f.Hook, f.Hook, []string{f.Command}, baseDir, baseDir, true, false, true)
					addArgs("VLT008", "pnpm-workspace.yaml "+f.Hook, f.Hook, []string{f.Command}, baseDir, baseDir, true, true)
				}
			}
		}

	case isCargoConfigPath(lower):
		baseDir := workspaceRootForDotDir(norm, ".cargo")
		settings, parseFindings := parseCargoConfigSettings(norm, data)
		if len(parseFindings) > 0 {
			return nil, fmt.Errorf("parse %s: %s", norm, parseFindings[0].Detail)
		}
		cfgDir := path.Dir(norm)
		for _, st := range settings {
			if len(st.fullPath) > 0 && st.fullPath[0] == "include" {
				if len(st.fullPath) > 2 || (len(st.fullPath) == 2 && st.fullPath[1] != "path") {
					continue
				}
				// Record repo-local included Cargo configs as watched targets AND report a
				// coverage error because included configs can define hidden wrappers/registries.
				if coverageErr == nil {
					coverageErr = fmt.Errorf("Cargo config %s uses include directive", norm)
				}
				incPaths := st.arrVal
				if !st.isArray && strings.TrimSpace(st.strVal) != "" {
					incPaths = []string{st.strVal}
				}
				for _, inc := range incPaths {
					for _, winMode := range []bool{false, true} {
						p, ok, limitErr := resolveLocalRepoPathChecked(inc, cfgDir, winMode)
						if limitErr != nil {
							recordTargets("VLT009", "Cargo config include", "include", nil, limitErr, winMode)
						} else if ok {
							recordTargets("VLT009", "Cargo config include", "include", []extractedTarget{{path: p}}, nil, winMode)
						}
					}
				}
				continue
			}
			if len(st.fullPath) < 2 {
				continue
			}
			p0 := st.fullPath[0]
			last := st.fullPath[len(st.fullPath)-1]
			hookID := strings.Join(st.fullPath, ".")
			if ((p0 == "build" && len(st.fullPath) == 2) || (p0 == "target" && len(st.fullPath) >= 3)) && (last == "rustflags" || last == "rustdocflags") {
				for _, linker := range extractCargoRustflagsLinkers(st) {
					addArgs("VLT009", "Cargo config "+hookID, hookID, []string{linker}, baseDir, baseDir, true, false, true)
					addArgs("VLT009", "Cargo config "+hookID, hookID, []string{linker}, baseDir, baseDir, true, true)
				}
				continue
			}
			if (p0 == "registry" && len(st.fullPath) == 2 && (last == "credential-provider" || last == "global-credential-providers")) ||
				(p0 == "registries" && len(st.fullPath) >= 3 && last == "credential-provider") {
				if !isCargoCredentialProviderExec(st) {
					continue
				}
				if st.isArray {
					if last == "global-credential-providers" {
						for _, item := range st.arrVal {
							if strings.TrimSpace(item) == "" || isBuiltinCargoCredentialProvider(item) {
								continue
							}
							addCmd("VLT009", "Cargo config "+hookID, hookID, item, baseDir, baseDir, false, true)
							addCmd("VLT009", "Cargo config "+hookID, hookID, item, baseDir, baseDir, true)
						}
					} else {
						addArgs("VLT009", "Cargo config "+hookID, hookID, st.arrVal, baseDir, baseDir, true, false, true)
						addArgs("VLT009", "Cargo config "+hookID, hookID, st.arrVal, baseDir, baseDir, true, true)
					}
				} else {
					addCmd("VLT009", "Cargo config "+hookID, hookID, st.strVal, baseDir, baseDir, false, true)
					addCmd("VLT009", "Cargo config "+hookID, hookID, st.strVal, baseDir, baseDir, true)
				}
				continue
			}
			if p0 == "env" && (len(st.fullPath) == 2 || (len(st.fullPath) == 3 && last == "value")) {
				envKey := strings.ToUpper(st.fullPath[1])
				if !sensitiveCargoEnvKeys[envKey] || st.isArray || strings.TrimSpace(st.strVal) == "" {
					continue
				}
				envHookID := "env." + st.fullPath[1]
				switch envKey {
				case "NODE_OPTIONS":
					for _, winMode := range []bool{false, true} {
						preloads, unres := extractNodePreloadTargets(st.strVal, winMode)
						if unres && coverageErr == nil {
							coverageErr = fmt.Errorf("Cargo config %s configures unresolvable preload", envHookID)
						}
						for _, preload := range preloads {
							addArgs("VLT009", "Cargo config "+envHookID, envHookID, []string{"node", preload}, baseDir, baseDir, true, winMode, !winMode)
						}
					}
				case "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS":
					flagSt := cargoSetting{strVal: strings.ReplaceAll(st.strVal, "\x1f", " ")}
					for _, linker := range extractCargoRustflagsLinkers(flagSt) {
						addArgs("VLT009", "Cargo config "+envHookID, envHookID, []string{linker}, baseDir, baseDir, true, false, true)
						addArgs("VLT009", "Cargo config "+envHookID, envHookID, []string{linker}, baseDir, baseDir, true, true)
					}
				default:
					addArgs("VLT009", "Cargo config "+envHookID, envHookID, []string{st.strVal}, baseDir, baseDir, true, false, true)
					addArgs("VLT009", "Cargo config "+envHookID, envHookID, []string{st.strVal}, baseDir, baseDir, true, true)
				}
				continue
			}
			isExec := (p0 == "build" && len(st.fullPath) == 2 && (last == "rustc-wrapper" || last == "rustc-workspace-wrapper" || last == "rustc" || last == "rustdoc")) ||
				(p0 == "target" && len(st.fullPath) >= 3 && (last == "runner" || last == "linker"))
			if !isExec {
				continue
			}
			if st.isArray {
				addArgs("VLT009", "Cargo config "+hookID, hookID, st.arrVal, baseDir, baseDir, true, false, true)
				addArgs("VLT009", "Cargo config "+hookID, hookID, st.arrVal, baseDir, baseDir, true, true)
			} else if last == "runner" {
				// Cargo splits string `target.*.runner` on whitespace, whereas build wrappers,
				// rustc, rustdoc, and target linkers are single executable paths (preserving spaces).
				addCmd("VLT009", "Cargo config "+hookID, hookID, st.strVal, baseDir, baseDir, false, true)
				addCmd("VLT009", "Cargo config "+hookID, hookID, st.strVal, baseDir, baseDir, true)
			} else {
				addArgs("VLT009", "Cargo config "+hookID, hookID, []string{st.strVal}, baseDir, baseDir, true, false, true)
				addArgs("VLT009", "Cargo config "+hookID, hookID, []string{st.strVal}, baseDir, baseDir, true, true)
			}
		}
	}

	if refCountExceeded {
		return dedupHookRefs(refs), fmt.Errorf("hook reference count in %s exceeded safety limit (%d)", norm, maxHookRefsPerManifest)
	}
	if coverageErr != nil {
		return dedupHookRefs(refs), coverageErr
	}
	return dedupHookRefs(refs), nil
}

type devcontainerMount struct {
	target     string // cleaned absolute container path (e.g. "/workspace" or "/workspace/scripts")
	repoSource string // repo-relative directory when isRepo is true
	isRepo     bool
	unmappable bool
}

type devcontainerMountTable struct {
	workspaceTarget    string
	containerCWD       string
	mappedWorkspaceDir string
	mounts             []devcontainerMount
	hasExtraMounts     bool
	parseErr           error
}

const devcontainerDefaultWorkspaceSentinel = "/.vetlo-default-workspace"

func normalizeDevcontainerContainerPathVar(p string) string {
	return strings.ReplaceAll(p, "/workspaces/${localWorkspaceFolderBasename}", devcontainerDefaultWorkspaceSentinel)
}

// parseDevcontainerMountTable parses workspaceMount, workspaceFolder, Docker Compose
// service mounts, and additional bind mounts so every container lifecycle hook target
// resolves through its most specific mount, failing closed on unmappable mounts.
func parseDevcontainerMountTable(raw map[string]any, hostBaseDir string, opts HookExtractOptions) devcontainerMountTable {
	tbl := devcontainerMountTable{
		workspaceTarget:    devcontainerDefaultWorkspaceSentinel,
		containerCWD:       devcontainerDefaultWorkspaceSentinel,
		mappedWorkspaceDir: hostBaseDir,
	}

	wsMount := devcontainerMount{
		target:     devcontainerDefaultWorkspaceSentinel,
		repoSource: hostBaseDir,
		isRepo:     true,
	}

	mountRaw, hasMount := raw["workspaceMount"]
	_, hasCompose := raw["dockerComposeFile"]
	if hasMount && mountRaw != nil {
		mountStr, ok := mountRaw.(string)
		if !ok || strings.TrimSpace(mountStr) == "" {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceMount cannot be mapped safely")
			return tbl
		}
		m, err := parseDevcontainerMountSpec(mountStr, hostBaseDir, devcontainerDefaultWorkspaceSentinel)
		if err != nil {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceMount: %w", err)
			return tbl
		}
		if !m.isRepo {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceMount uses non-local or dynamic source")
			return tbl
		}
		wsMount = m
		tbl.workspaceTarget = m.target
		tbl.containerCWD = m.target
		tbl.mappedWorkspaceDir = m.repoSource
		tbl.mounts = append(tbl.mounts, wsMount)
	} else if hasCompose && raw["dockerComposeFile"] != nil {
		if opts.ComposeMountErr != nil {
			tbl.parseErr = opts.ComposeMountErr
			return tbl
		}
		if !opts.HasComposeMounts {
			tbl.parseErr = fmt.Errorf("devcontainer dockerComposeFile service mounts could not be resolved")
			return tbl
		}
		foundRepo := false
		for _, cm := range opts.ComposeMounts {
			m := devcontainerMount{
				target:     cm.Target,
				repoSource: cm.RepoSource,
				isRepo:     cm.IsRepo,
				unmappable: cm.Unmappable,
			}
			if !foundRepo && m.isRepo {
				foundRepo = true
				tbl.workspaceTarget = m.target
				tbl.containerCWD = m.target
				tbl.mappedWorkspaceDir = m.repoSource
				// Place primary repo mount first so mapHookTargets exports it as workspace mount.
				tbl.mounts = append([]devcontainerMount{m}, tbl.mounts...)
			} else {
				tbl.mounts = append(tbl.mounts, m)
			}
		}
		if len(tbl.mounts) > 1 {
			tbl.hasExtraMounts = true
		}
		if !foundRepo {
			tbl.parseErr = fmt.Errorf("devcontainer dockerComposeFile service has no mapped repository bind mount")
			return tbl
		}
	} else {
		tbl.mounts = append(tbl.mounts, wsMount)
	}

	containerWSVar := tbl.workspaceTarget
	if wsFolderStr, ok := raw["workspaceFolder"].(string); ok {
		if norm := normalizeDevcontainerContainerPathVar(wsFolderStr); strings.HasPrefix(norm, "/") {
			containerWSVar = path.Clean(norm)
		}
	}

	if mountsRaw, hasMounts := raw["mounts"]; hasMounts && mountsRaw != nil {
		arr, ok := mountsRaw.([]any)
		if !ok {
			tbl.parseErr = fmt.Errorf("devcontainer mounts is not an array")
			return tbl
		}
		for _, item := range arr {
			var m devcontainerMount
			var err error
			switch x := item.(type) {
			case string:
				m, err = parseDevcontainerMountSpec(x, hostBaseDir, containerWSVar)
			case map[string]any:
				m, err = parseDevcontainerMountObject(x, hostBaseDir, containerWSVar)
			default:
				err = fmt.Errorf("unsupported mount entry type")
			}
			if err != nil {
				if tbl.parseErr == nil {
					tbl.parseErr = fmt.Errorf("devcontainer mounts: %w", err)
				}
				continue
			}
			tbl.mounts = append(tbl.mounts, m)
			tbl.hasExtraMounts = true
		}
	}

	if wsFolderRaw, hasWSFolder := raw["workspaceFolder"]; hasWSFolder && wsFolderRaw != nil {
		wsFolder, ok := wsFolderRaw.(string)
		if !ok || strings.TrimSpace(wsFolder) == "" {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceFolder cannot be mapped safely")
			return tbl
		}
		wsFolder = normalizeDevcontainerContainerPathVar(wsFolder)
		if !strings.HasPrefix(wsFolder, "/") {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceFolder is not an absolute container path")
			return tbl
		}
		cleanFolder := path.Clean(wsFolder)
		mappedDir, matched, err := tbl.resolveContainerPath(cleanFolder)
		if err != nil {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceFolder: %w", err)
			return tbl
		}
		if !matched {
			tbl.parseErr = fmt.Errorf("devcontainer workspaceFolder lies outside mapped repository mounts")
			return tbl
		}
		tbl.containerCWD = cleanFolder
		tbl.mappedWorkspaceDir = mappedDir
	}

	return tbl
}

func parseDevcontainerMountSpec(spec, hostBaseDir, wsTarget string) (devcontainerMount, error) {
	var sourceVal, targetVal, typeVal string
	for _, part := range strings.Split(spec, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := kv[1]
		switch k {
		case "source", "src":
			sourceVal = v
		case "target", "dst", "destination":
			targetVal = v
		case "type":
			typeVal = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return buildDevcontainerMount(sourceVal, targetVal, typeVal, hostBaseDir, wsTarget)
}

func parseDevcontainerMountObject(obj map[string]any, hostBaseDir, wsTarget string) (devcontainerMount, error) {
	strField := func(trim bool, keys ...string) string {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				if trim {
					return strings.TrimSpace(v)
				}
				return v
			}
		}
		return ""
	}
	return buildDevcontainerMount(
		strField(false, "source", "src"),
		strField(false, "target", "dst", "destination"),
		strings.ToLower(strField(true, "type")),
		hostBaseDir,
		wsTarget,
	)
}

func buildDevcontainerMount(sourceVal, targetVal, typeVal, hostBaseDir, wsTarget string) (devcontainerMount, error) {
	if targetVal == "" {
		return devcontainerMount{}, fmt.Errorf("mount lacks target")
	}
	targetVal = normalizeDevcontainerContainerPathVar(strings.ReplaceAll(targetVal, "${containerWorkspaceFolder}", wsTarget))
	if !strings.HasPrefix(targetVal, "/") {
		return devcontainerMount{}, fmt.Errorf("mount target is not an absolute container path")
	}
	cleanTarget := path.Clean(targetVal)
	if strings.Contains(cleanTarget, "$") {
		return devcontainerMount{}, fmt.Errorf("mount target contains unresolved variable")
	}
	if typeVal == "volume" || typeVal == "tmpfs" {
		return devcontainerMount{target: cleanTarget, isRepo: false, unmappable: false}, nil
	}
	if sourceVal == "" {
		return devcontainerMount{target: cleanTarget, isRepo: false, unmappable: true}, nil
	}
	if sourceVal == "${localWorkspaceFolder}" {
		return devcontainerMount{target: cleanTarget, repoSource: hostBaseDir, isRepo: true}, nil
	}
	if strings.HasPrefix(sourceVal, "${localWorkspaceFolder}/") {
		sub := strings.TrimPrefix(sourceVal, "${localWorkspaceFolder}/")
		p, ok := resolveLocalRepoPath(sub, hostBaseDir, false)
		if !ok {
			return devcontainerMount{target: cleanTarget, isRepo: false, unmappable: true}, nil
		}
		return devcontainerMount{target: cleanTarget, repoSource: p, isRepo: true}, nil
	}
	return devcontainerMount{target: cleanTarget, isRepo: false, unmappable: true}, nil
}

func (t devcontainerMountTable) bestMountIndex(cleanContainerPath string) int {
	bestIdx := -1
	bestLen := -1
	for i, m := range t.mounts {
		if cleanContainerPath == m.target {
			if len(m.target) >= bestLen {
				bestLen = len(m.target)
				bestIdx = i
			}
			continue
		}
		prefix := strings.TrimRight(m.target, "/") + "/"
		if strings.HasPrefix(cleanContainerPath, prefix) && len(m.target) >= bestLen {
			bestLen = len(m.target)
			bestIdx = i
		}
	}
	return bestIdx
}

func (t devcontainerMountTable) resolveContainerPath(cleanContainerPath string) (string, bool, error) {
	bestIdx := t.bestMountIndex(cleanContainerPath)
	if bestIdx < 0 {
		return "", false, nil
	}
	m := t.mounts[bestIdx]
	if m.unmappable {
		return "", false, fmt.Errorf("container path %s maps through unmappable bind mount at %s", cleanContainerPath, m.target)
	}
	if !m.isRepo {
		return "", false, nil
	}
	if cleanContainerPath == m.target {
		return m.repoSource, true, nil
	}
	prefix := strings.TrimRight(m.target, "/") + "/"
	relSub := strings.TrimPrefix(cleanContainerPath, prefix)
	if strings.Contains(relSub, "$") {
		return "", false, fmt.Errorf("container path contains dynamic variable")
	}
	p, ok := resolveLocalRepoPath(relSub, m.repoSource, false)
	if !ok {
		return "", false, fmt.Errorf("container path subpath could not be resolved inside repository")
	}
	return p, true, nil
}

func (t devcontainerMountTable) mapHookTargets(relTargets, absTargets []extractedTarget) ([]extractedTarget, error) {
	idxByKey := map[string]int{}
	var out []extractedTarget
	var firstErr error
	wsTarget := ""
	wsSource := ""
	if len(t.mounts) > 0 && t.mounts[0].isRepo {
		wsTarget = t.mounts[0].target
		wsSource = t.mounts[0].repoSource
		if wsSource == "." {
			wsSource = ""
		}
	}
	add := func(p string, nodeModule, nodeDirOnly bool, nodeRuntime, nodeBaseDir, nodeSpec string, nodeFallback, nodeDirManifest bool, dcContainerPath, dcBaseDir string, dcExtraMounts []DevcontainerExtraMount) {
		if p == "" {
			if !nodeModule {
				return
			}
			p = "."
		}
		k := p
		if dcContainerPath != "" {
			k += "\x00dcp:" + dcContainerPath
		}
		if dcBaseDir != "" {
			k += "\x00dcb:" + dcBaseDir
		}
		if nodeModule {
			if nodeDirOnly {
				k += "\x00dir"
			}
			if nodeRuntime != "" {
				k += "\x00rt:" + nodeRuntime
			}
			if nodeBaseDir != "" {
				k += "\x00bd:" + nodeBaseDir
			}
		}
		if prevIdx, exists := idxByKey[k]; exists {
			if nodeModule {
				out[prevIdx].nodeModule = true
				out[prevIdx].nodeFallback = false
			}
			if nodeDirManifest {
				out[prevIdx].nodeDirManifest = true
			}
			if dcContainerPath != "" && out[prevIdx].devcontainerContainerPath == "" {
				out[prevIdx].devcontainerContainerPath = dcContainerPath
				out[prevIdx].devcontainerBaseDir = dcBaseDir
				out[prevIdx].devcontainerWorkspaceTarget = wsTarget
				out[prevIdx].devcontainerWorkspaceSource = wsSource
			}
			if len(dcExtraMounts) > 0 && len(out[prevIdx].devcontainerExtraMounts) == 0 {
				out[prevIdx].devcontainerExtraMounts = dcExtraMounts
			}
			if !nodeFallback {
				out[prevIdx].nodeFallback = false
			}
			return
		}
		if len(out) >= maxHookRefsPerManifest {
			if firstErr == nil {
				firstErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return
		}
		idxByKey[k] = len(out)
		et := extractedTarget{
			path:                      p,
			nodeModule:                nodeModule,
			nodeDirOnly:               nodeDirOnly,
			nodeRuntime:               nodeRuntime,
			nodeBaseDir:               nodeBaseDir,
			nodeSpec:                  nodeSpec,
			nodeFallback:              nodeFallback,
			nodeDirManifest:           nodeDirManifest,
			devcontainerContainerPath: dcContainerPath,
			devcontainerBaseDir:       dcBaseDir,
			devcontainerExtraMounts:   dcExtraMounts,
		}
		if dcContainerPath != "" {
			et.devcontainerWorkspaceTarget = wsTarget
			et.devcontainerWorkspaceSource = wsSource
		}
		out = append(out, et)
	}

	resolveOne := func(rawContainerPath string, allowRoot, recordErr bool) (string, bool) {
		rawNorm := normalizeAbsPreserveDotDot(rawContainerPath)
		if rawNorm == "" {
			return "", false
		}
		if !containsDotDotSegment(rawNorm) {
			mapped, matched, err := t.resolveContainerPath(rawNorm)
			if err != nil && recordErr && firstErr == nil {
				firstErr = err
			}
			if !matched {
				return "", false
			}
			if mapped == "" {
				if !allowRoot {
					return "", false
				}
				return ".", true
			}
			return mapped, true
		}
		if !t.hasExtraMounts && len(t.mounts) == 1 && t.mounts[0].isRepo {
			m := t.mounts[0]
			prefix := strings.TrimRight(m.target, "/") + "/"
			if strings.HasPrefix(rawNorm, prefix) {
				relSub := strings.TrimPrefix(rawNorm, prefix)
				if staysWithinMountDepth(relSub) {
					if p, ok, _ := resolveLocalRepoPathChecked(relSub, m.repoSource, false, allowRoot); ok {
						return p, true
					}
					return "", false
				}
				if recordErr && firstErr == nil {
					firstErr = fmt.Errorf("devcontainer hook target %s traverses above workspace mount %s", rawNorm, m.target)
				}
				return "", false
			}
		}
		cleanCP := path.Clean(rawNorm)
		mapped, matched, err := t.resolveContainerPath(cleanCP)
		if err != nil && recordErr && firstErr == nil {
			firstErr = err
		}
		if matched || t.touchesAnyMount(rawNorm) {
			if recordErr && firstErr == nil {
				firstErr = fmt.Errorf("devcontainer hook target uses '..' across mounts or symlinks")
			}
		}
		if !matched {
			return "", false
		}
		if mapped == "" {
			if !allowRoot {
				return "", false
			}
			return ".", true
		}
		return mapped, true
	}

	type containerItem struct {
		containerPath string
		primaryPath   string
		target        extractedTarget
	}
	var primaries []containerItem
	var fallbacks []containerItem
	toContainerPath := func(p string, isRel bool) string {
		if !isRel {
			return normalizeDevcontainerContainerPathVar(p)
		}
		if p == "." {
			return "/"
		}
		return "/" + strings.TrimPrefix(p, "/")
	}
	for _, rel := range relTargets {
		item := containerItem{
			containerPath: toContainerPath(rel.path, true),
			target:        rel,
		}
		if rel.nodePrimaryPath != "" {
			item.primaryPath = normalizeAbsPreserveDotDot(toContainerPath(rel.nodePrimaryPath, true))
		}
		if rel.nodeFallback {
			fallbacks = append(fallbacks, item)
		} else {
			primaries = append(primaries, item)
		}
	}
	for _, abs := range absTargets {
		item := containerItem{
			containerPath: toContainerPath(abs.path, false),
			target:        abs,
		}
		if abs.nodePrimaryPath != "" {
			item.primaryPath = normalizeAbsPreserveDotDot(toContainerPath(abs.nodePrimaryPath, false))
		}
		if abs.nodeFallback {
			fallbacks = append(fallbacks, item)
		} else {
			primaries = append(primaries, item)
		}
	}

	var extraMounts []DevcontainerExtraMount
	if t.hasExtraMounts && len(t.mounts) > 1 {
		for _, m := range t.mounts[1:] {
			repoSrc := ""
			if m.isRepo {
				repoSrc = m.repoSource
			}
			extraMounts = append(extraMounts, DevcontainerExtraMount{Target: m.target, RepoSource: repoSrc})
		}
	}
	for _, it := range primaries {
		rawNorm := normalizeAbsPreserveDotDot(it.containerPath)
		mapped, ok := resolveOne(it.containerPath, it.target.nodeModule, true)
		if !ok {
			// Retain a Node module request whose base container path is not itself mounted
			// when a mount covers a file/directory/replacement candidate under it (e.g. a
			// single-file bind mount at `/tools/setup.js` invoked via `node /tools/setup`).
			if it.target.nodeModule && rawNorm != "" {
				cleanCP := path.Clean(rawNorm)
				if t.hasCandidateMount(cleanCP, it.target.nodeDirOnly, it.target.nodeRuntime) {
					dcBaseDir := ""
					mappedSpec := ""
					if it.target.nodeBaseDir != "" && it.target.nodeSpec != "" {
						dcBaseDir = "/" + strings.TrimPrefix(it.target.nodeBaseDir, "/")
						mappedSpec = it.target.nodeSpec
					}
					add(".", true, it.target.nodeDirOnly, it.target.nodeRuntime, "", mappedSpec, false, false, cleanCP, dcBaseDir, extraMounts)
				}
			}
			continue
		}
		dcContainerPath := ""
		dcBaseDir := ""
		var dcMounts []DevcontainerExtraMount
		mappedBaseDir := ""
		mappedSpec := mapped
		if rawNorm != "" {
			if it.target.nodeModule {
				dcContainerPath = path.Clean(rawNorm)
			} else {
				dcContainerPath = rawNorm
			}
			dcMounts = extraMounts
			if it.target.nodeBaseDir != "" && it.target.nodeSpec != "" {
				dcBaseDir = "/" + strings.TrimPrefix(it.target.nodeBaseDir, "/")
				mappedSpec = it.target.nodeSpec
				if it.target.nodeModule {
					baseContainer := path.Clean(dcBaseDir)
					if !t.hasExtraMounts || t.bestMountIndex(baseContainer) == t.bestMountIndex(dcContainerPath) {
						if bd, bdOK := resolveOne(dcBaseDir, true, true); bdOK {
							if bd == "." {
								bd = ""
							}
							mappedBaseDir = bd
						}
					}
				}
			}
		}
		add(mapped, it.target.nodeModule, it.target.nodeDirOnly, it.target.nodeRuntime, mappedBaseDir, mappedSpec, false, it.target.nodeDirManifest, dcContainerPath, dcBaseDir, dcMounts)
	}
	for _, it := range fallbacks {
		// Defer unmappable-mount errors on Node fallback candidates to gitdiff's
		// loader-order snapshot resolver so inactive fallbacks (e.g. index.json when
		// index.js exists) never raise VLT014 on unrelated PRs.
		mapped, ok := resolveOne(it.containerPath, false, false)
		if !ok {
			continue
		}
		add(mapped, false, false, "", "", "", true, it.target.nodeDirManifest, "", "", nil)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, firstErr
}

// hasCandidateMount reports whether any configured devcontainer mount targets a file
// extension candidate, Bun TypeScript replacement candidate, or directory entry under cleanCP.
func (t devcontainerMountTable) hasCandidateMount(cleanCP string, dirOnly bool, runtime string) bool {
	if cleanCP == "" {
		return false
	}
	dirPrefix := strings.TrimRight(cleanCP, "/") + "/"
	var bunRepls []string
	if !dirOnly && (runtime == "bun" || runtime == "bun-preload") {
		switch {
		case strings.HasSuffix(cleanCP, ".js"):
			stem := cleanCP[:len(cleanCP)-3]
			bunRepls = []string{stem + ".ts", stem + ".tsx", stem + ".mts"}
		case strings.HasSuffix(cleanCP, ".jsx"):
			stem := cleanCP[:len(cleanCP)-4]
			bunRepls = []string{stem + ".ts", stem + ".tsx", stem + ".mts"}
		case strings.HasSuffix(cleanCP, ".mjs"):
			stem := cleanCP[:len(cleanCP)-4]
			bunRepls = []string{stem + ".mts"}
		}
	}
	for _, m := range t.mounts {
		mt := m.target
		if mt == cleanCP || strings.HasPrefix(mt, dirPrefix) {
			return true
		}
		if !dirOnly && strings.HasPrefix(mt, cleanCP+".") {
			return true
		}
		for _, r := range bunRepls {
			if mt == r {
				return true
			}
		}
	}
	return false
}

func normalizeAbsPreserveDotDot(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	var segs []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		segs = append(segs, seg)
	}
	return "/" + strings.Join(segs, "/")
}

func staysWithinMountDepth(relSub string) bool {
	depth := 0
	for _, seg := range strings.Split(relSub, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			depth--
			if depth < 0 {
				return false
			}
		} else {
			depth++
		}
	}
	return true
}

func (t devcontainerMountTable) touchesAnyMount(rawNorm string) bool {
	for _, m := range t.mounts {
		if rawNorm == m.target || strings.HasPrefix(rawNorm, strings.TrimRight(m.target, "/")+"/") {
			return true
		}
	}
	return false
}

func containsDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func extractAbsoluteContainerTargets(cmd string) ([]extractedTarget, error) {
	return extractAbsoluteContainerTargetsFromTypedTokens(splitShellTypedTokens(cmd, false), false)
}

func extractAbsoluteContainerTargetsFromArgs(args []string, execForm bool) ([]extractedTarget, error) {
	if len(args) == 0 {
		return nil, nil
	}
	if !execForm && strings.ContainsAny(args[0], " \t\n\r;&|") {
		out, err1 := extractAbsoluteContainerTargets(args[0])
		rest, err2 := extractAbsoluteContainerTargetsFromTokens(args[1:], true)
		if err1 == nil {
			err1 = err2
		}
		for _, r := range rest {
			if len(out) >= maxHookRefsPerManifest {
				if err1 == nil {
					err1 = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
				}
				break
			}
			out = append(out, r)
		}
		return out, err1
	}
	return extractAbsoluteContainerTargetsFromTokens(args, true)
}

func extractAbsoluteContainerTargetsFromTokens(tokens []string, isArgv bool) ([]extractedTarget, error) {
	typed := make([]shellToken, len(tokens))
	for i, tok := range tokens {
		typed[i] = shellToken{text: tok, quoted: isArgv}
	}
	return extractAbsoluteContainerTargetsFromTypedTokens(typed, isArgv)
}

func extractAbsoluteContainerTargetsFromTypedTokens(tokens []shellToken, isArgv bool) ([]extractedTarget, error) {
	idxByKey := map[string]int{}
	var out []extractedTarget
	var limitErr error
	addTarget := func(p string, nodeModule, nodeDirOnly bool, nodeRuntime string, nodeFallback, nodeDirManifest bool, primaryPath, fallbackSuffix string) bool {
		k := p
		if nodeModule {
			if nodeDirOnly {
				k += "\x00dir"
			}
			if nodeRuntime != "" {
				k += "\x00rt:" + nodeRuntime
			}
		}
		if prevIdx, exists := idxByKey[k]; exists {
			if nodeModule {
				out[prevIdx].nodeModule = true
				out[prevIdx].nodeFallback = false
			}
			if nodeDirManifest {
				out[prevIdx].nodeDirManifest = true
			}
			if !nodeFallback {
				out[prevIdx].nodeFallback = false
			}
			return true
		}
		if len(out) >= maxHookRefsPerManifest {
			if limitErr == nil {
				limitErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return false
		}
		idxByKey[k] = len(out)
		out = append(out, extractedTarget{
			path:               p,
			nodeModule:         nodeModule,
			nodeDirOnly:        nodeDirOnly,
			nodeRuntime:        nodeRuntime,
			nodeFallback:       nodeFallback,
			nodeDirManifest:    nodeDirManifest,
			nodePrimaryPath:    primaryPath,
			nodeFallbackSuffix: fallbackSuffix,
		})
		return true
	}
	recordAbs := func(tok string, runtime string) {
		if len(out) >= maxHookRefsPerManifest {
			if limitErr == nil {
				limitErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return
		}
		isNode := runtime != ""
		normTok := normalizeDevcontainerContainerPathVar(tok)
		if !strings.HasPrefix(normTok, "/") || strings.ContainsAny(normTok, "*?[]<>|\x00\r\n$") {
			return
		}
		rawNorm := normalizeAbsPreserveDotDot(normTok)
		if rawNorm == "" {
			return
		}
		dirOnly := isNode && (rawNorm == "/" || isNodeDirOnlyRequest(normTok, false))
		if !addTarget(rawNorm, isNode, dirOnly, runtime, false, false, "", "") {
			return
		}
		if isNode {
			basePrefix := strings.TrimRight(rawNorm, "/")
			if !dirOnly && basePrefix != "" {
				for _, ext := range nodeFileExtensionFallbacks {
					if !addTarget(basePrefix+ext, false, false, "", true, false, rawNorm, ext) {
						return
					}
				}
			}
			if !addTarget(basePrefix+"/package.json", false, false, "", true, true, rawNorm, "/package.json") {
				return
			}
			for _, idx := range nodeIndexFallbacks {
				if !addTarget(basePrefix+"/"+idx, false, false, "", true, false, rawNorm, "/"+idx) {
					return
				}
			}
		}
	}

	atCmdStart := true
	expectScript := false
	nodeRuntime := ""
	consumedBunRun := false
	expectNodePreload := false
	inShell := false
	expectInline := false
	skipNext := false
	expectRedirTarget := false
	expectStdinRedirTarget := false
	var pendingStdinTargets []string
	for _, st := range tokens {
		tok := st.text
		if !isArgv && !st.quoted && st.isOp && isShellCommandSeparator(tok) {
			atCmdStart = true
			expectScript = false
			nodeRuntime = ""
			consumedBunRun = false
			expectNodePreload = false
			inShell = false
			expectInline = false
			skipNext = false
			expectRedirTarget = false
			expectStdinRedirTarget = false
			pendingStdinTargets = nil
			continue
		}
		if !isArgv && expectRedirTarget {
			if expectStdinRedirTarget {
				if inShell {
					recordAbs(tok, "")
				} else if atCmdStart {
					pendingStdinTargets = append(pendingStdinTargets, tok)
				}
			}
			expectRedirTarget = false
			expectStdinRedirTarget = false
			continue
		}
		if !isArgv && !st.quoted && st.isOp {
			if isRedir, takesTarget, isStdin := classifyShellRedir(tok); isRedir {
				expectRedirTarget = takesTarget
				expectStdinRedirTarget = isStdin
				continue
			}
		}
		if expectInline {
			expectInline = false
			subs, subErr := extractAbsoluteContainerTargets(tok)
			if subErr != nil && limitErr == nil {
				limitErr = subErr
			}
			for _, sub := range subs {
				if !addTarget(sub.path, sub.nodeModule, sub.nodeDirOnly, sub.nodeRuntime, sub.nodeFallback, sub.nodeDirManifest, sub.nodePrimaryPath, sub.nodeFallbackSuffix) {
					break
				}
			}
			continue
		}
		if expectNodePreload {
			expectNodePreload = false
			recordAbs(tok, nodeRuntime)
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if atCmdStart {
			if !isArgv && !st.quoted && isShellControlWord(tok) {
				continue
			}
			if !isArgv && strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") {
				if k, v, ok := strings.Cut(tok, "="); ok && strings.EqualFold(k, "NODE_OPTIONS") {
					optToks := splitShellTokens(v, false)
					for oi := 0; oi < len(optToks); oi++ {
						if pVal, hasVal := splitNodePreloadFlagValue(optToks[oi]); hasVal {
							recordAbs(pVal, "node")
						} else if isNodePreloadFlag(optToks[oi]) && oi+1 < len(optToks) {
							recordAbs(optToks[oi+1], "node")
							oi++
						}
					}
				}
				continue
			}
			baseCmd := strings.ToLower(path.Base(tok))
			if baseCmd == "env" || baseCmd == "exec" || baseCmd == "command" || baseCmd == "nohup" || baseCmd == "nice" || baseCmd == "time" || baseCmd == "builtin" {
				if strings.HasPrefix(tok, "/") {
					recordAbs(tok, "")
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				if tok == "-a" || tok == "-n" || tok == "-u" {
					skipNext = true
				}
				continue
			}
			atCmdStart = false
			if strings.HasPrefix(tok, "/") {
				recordAbs(tok, "")
			}
			if scriptInterpreters[baseCmd] {
				expectScript = true
				nodeRuntime = nodeRuntimeKind(baseCmd)
				consumedBunRun = false
				inShell = baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash"
				if inShell {
					for _, st := range pendingStdinTargets {
						recordAbs(st, "")
					}
				}
			}
			pendingStdinTargets = nil
			continue
		}
		if expectScript {
			if strings.HasPrefix(tok, "-") || (inShell && strings.EqualFold(tok, "/c")) {
				lf := strings.ToLower(tok)
				if inShell && isInlineShellFlag(tok) {
					expectScript = false
					nodeRuntime = ""
					expectInline = true
					continue
				}
				if nodeRuntime != "" {
					if preloadVal, ok := splitNodePreloadFlagValue(tok); ok {
						recordAbs(preloadVal, nodeRuntime)
						continue
					}
					if isNodePreloadFlag(tok) {
						expectNodePreload = true
						continue
					}
					if nodeRuntimeFlagTakesArg(nodeRuntime, tok) {
						skipNext = true
						continue
					}
				}
				if lf == "-e" || lf == "--eval" || lf == "-c" || lf == "-p" || lf == "-m" || lf == "-command" {
					expectScript = false
					nodeRuntime = ""
					skipNext = true
				}
				continue
			}
			if nodeRuntime == "bun" && !consumedBunRun && tok == "run" {
				consumedBunRun = true
				continue
			}
			recordAbs(tok, nodeRuntime)
			expectScript = false
			nodeRuntime = ""
			continue
		}
	}
	return out, limitErr
}

type vsCodeTaskVariant struct {
	suffix           string
	cwd              string
	argv             []string
	cmdStr           string
	execForm         bool
	windowsSep       bool
	allowWinFallback bool
	taskType         string
	npmScript        string
	npmPath          string
	shellExec        string
}

func resolveVSCodeTaskVariants(topContainer, task map[string]any, wsRoot string) ([]vsCodeTaskVariant, error) {
	return resolveVSCodeTaskVariantsWithWS(topContainer, task, wsRoot, wsRoot)
}

func resolveVSCodeTaskVariantsWithWS(topContainer, task map[string]any, baseDir, wsRoot string) ([]vsCodeTaskVariant, error) {
	extractCWD := func(m map[string]any) string {
		if m == nil {
			return ""
		}
		if opts, ok := m["options"].(map[string]any); ok {
			if s, ok := opts["cwd"].(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	extractShellExec := func(m map[string]any) string {
		if m == nil {
			return ""
		}
		if opts, ok := m["options"].(map[string]any); ok {
			if sh, ok := opts["shell"].(map[string]any); ok {
				if s, ok := sh["executable"].(string); ok {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	var firstErr error
	pick := func(osKey string, winSep, fallbackOnWin bool, suffix string) vsCodeTaskVariant {
		topOS, _ := topContainer[osKey].(map[string]any)
		taskOS, _ := task[osKey].(map[string]any)

		var cmdVal, argsVal any
		taskType := ""
		npmScript := ""
		npmPath := ""
		shellExec := ""
		cwd := baseDir
		for _, layer := range []map[string]any{topContainer, topOS, task, taskOS} {
			if layer == nil {
				continue
			}
			if v, ok := layer["command"]; ok && v != nil {
				cmdVal = v
			}
			if v, ok := layer["args"]; ok && v != nil {
				argsVal = v
			}
			if t, ok := layer["type"].(string); ok && strings.TrimSpace(t) != "" {
				taskType = strings.ToLower(strings.TrimSpace(t))
			}
			if sc, ok := layer["script"].(string); ok && strings.TrimSpace(sc) != "" {
				npmScript = strings.TrimSpace(sc)
			}
			if np, ok := layer["path"].(string); ok && strings.TrimSpace(np) != "" {
				npmPath = strings.TrimSpace(np)
			}
			if se := extractShellExec(layer); se != "" {
				shellExec = se
			}
			if c := extractCWD(layer); c != "" {
				resolvedCWD, err := resolveEffectiveBaseDirWithWS(c, baseDir, wsRoot, winSep)
				if err != nil {
					// On a generic task that also runs on Windows, a backslash cwd such as
					// `.\win-tools` is valid for the Windows variant; only fail closed if
					// it cannot be resolved on Windows either.
					if fallbackOnWin && strings.Contains(c, `\`) {
						if _, winErr := resolveEffectiveBaseDirWithWS(c, baseDir, wsRoot, true); winErr == nil {
							cwd = baseDir
							continue
						}
					}
					if firstErr == nil {
						firstErr = err
					}
				}
				cwd = resolvedCWD
			}
		}
		isExec := taskType == "process"
		if argv, ok := structuredCommandAndArgs(cmdVal, argsVal, isExec); ok {
			return vsCodeTaskVariant{
				suffix:           suffix,
				cwd:              cwd,
				argv:             argv,
				execForm:         isExec,
				windowsSep:       winSep,
				allowWinFallback: fallbackOnWin,
				taskType:         taskType,
				npmScript:        npmScript,
				npmPath:          npmPath,
				shellExec:        shellExec,
			}
		}
		return vsCodeTaskVariant{
			suffix:           suffix,
			cwd:              cwd,
			cmdStr:           strings.TrimSpace(formatAnyCommand(cmdVal) + " " + formatAnyCommand(argsVal)),
			windowsSep:       winSep,
			allowWinFallback: fallbackOnWin,
			taskType:         taskType,
			npmScript:        npmScript,
			npmPath:          npmPath,
			shellExec:        shellExec,
		}
	}
	// Always evaluate both the generic POSIX variant and the effective Windows variant,
	// because a generic VS Code task without an explicit `windows` block still executes
	// backslash-separated relative executables on Windows.
	_, hasTopWin := topContainer["windows"].(map[string]any)
	_, hasTaskWin := task["windows"].(map[string]any)
	winSuffix := ""
	if hasTopWin || hasTaskWin {
		winSuffix = " [windows]"
	}
	variants := []vsCodeTaskVariant{pick("", false, true, ""), pick("windows", true, false, winSuffix)}
	for _, osKey := range []string{"osx", "linux"} {
		_, hasTop := topContainer[osKey].(map[string]any)
		_, hasTask := task[osKey].(map[string]any)
		if hasTop || hasTask {
			variants = append(variants, pick(osKey, false, false, " ["+osKey+"]"))
		}
	}
	return variants, firstErr
}

func extractArgElementString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case map[string]any:
		// VS Code ShellQuotedString form: {"value": "./scripts/run.js", "quoting": "strong"}
		if val, ok := x["value"].(string); ok {
			return val, true
		}
	}
	return "", false
}

func structuredCommandAndArgs(cmdVal, argsVal any, execForm bool) ([]string, bool) {
	if argsVal == nil {
		if arr, ok := cmdVal.([]any); ok {
			var out []string
			for _, item := range arr {
				if s, ok := extractArgElementString(item); ok {
					out = append(out, s)
				}
			}
			return out, len(out) > 0
		}
		// For exec-form invocations (MCP stdio, VS Code process tasks) with omitted args,
		// preserve the literal executable string (including spaces) without shell splitting.
		if execForm {
			if s, ok := extractArgElementString(cmdVal); ok && strings.TrimSpace(s) != "" {
				return []string{s}, true
			}
		}
		return nil, false
	}
	argsArr, ok := argsVal.([]any)
	if !ok {
		return nil, false
	}
	var out []string
	switch c := cmdVal.(type) {
	case string:
		if strings.TrimSpace(c) != "" {
			if execForm {
				out = append(out, c)
			} else {
				out = append(out, strings.TrimSpace(c))
			}
		}
	case map[string]any:
		if val, ok := c["value"].(string); ok && strings.TrimSpace(val) != "" {
			if execForm {
				out = append(out, val)
			} else {
				out = append(out, strings.TrimSpace(val))
			}
		}
	case []any:
		for _, item := range c {
			if s, ok := extractArgElementString(item); ok {
				out = append(out, s)
			}
		}
	}
	for _, item := range argsArr {
		if s, ok := extractArgElementString(item); ok {
			out = append(out, s)
		}
	}
	return out, len(out) > 0
}

func resolveEffectiveBaseDir(cwdRaw, wsRoot string, windowsSep bool) (string, error) {
	return resolveEffectiveBaseDirWithWS(cwdRaw, wsRoot, wsRoot, windowsSep)
}

func resolveEffectiveBaseDirWithWS(cwdRaw, baseDir, wsRoot string, windowsSep bool) (string, error) {
	s := strings.TrimSpace(cwdRaw)
	if s == "" || s == "." {
		return baseDir, nil
	}
	if expanded, hadVar := expandWorkspaceVar(s); hadVar {
		if p, ok := resolveLocalRepoPath(expanded, wsRoot, windowsSep); ok {
			return p, nil
		}
		return baseDir, fmt.Errorf("hook working directory %q could not be resolved within repository", cwdRaw)
	}
	if s == "${workspaceFolder}" || s == "${workspaceRoot}" || s == "${containerWorkspaceFolder}" {
		return wsRoot, nil
	}
	if p, ok := resolveLocalRepoPath(s, baseDir, windowsSep); ok {
		return p, nil
	}
	return baseDir, fmt.Errorf("hook working directory %q could not be resolved within repository", cwdRaw)
}

func workspaceRootForDotDir(normPath, dotDir string) string {
	lower := strings.ToLower(normPath)
	needle := "/" + strings.ToLower(dotDir) + "/"
	if idx := strings.Index(lower, needle); idx >= 0 {
		return normPath[:idx]
	}
	return "."
}

func dedupHookRefs(in []HookRef) []HookRef {
	idxByKey := map[string]int{}
	var out []HookRef
	for _, r := range in {
		k := r.Manifest + "\x00" + r.HookName + "\x00" + r.TargetPath
		if r.DelegatedPkgScript != "" {
			k += "\x00pkg:" + r.DelegatedPkgDir + "|" + r.DelegatedPkgFile + "|" + r.DelegatedPkgManager + "|" + encodeDelegatedKey(r.DelegatedPkgScript, r.DelegatedPkgExtraArgs)
			if r.CaseInsensitive {
				k += "\x00win"
			} else {
				k += "\x00posix"
			}
		}
		if r.DevcontainerContainerPath != "" {
			k += "\x00dcp:" + r.DevcontainerContainerPath
		}
		if r.DevcontainerBaseDir != "" {
			k += "\x00dcb:" + r.DevcontainerBaseDir
		}
		// Preserve POSIX vs Windows, directory-only vs file+dir, and per-runtime loader
		// variants for Node module resolution so none overwrites another.
		if r.NodeModule || r.NodeDirManifest {
			if r.CaseInsensitive {
				k += "\x00win"
			} else {
				k += "\x00posix"
			}
		}
		if r.NodeModule {
			if r.NodeDirOnly {
				k += "\x00dir"
			}
			if r.NodeRuntime != "" {
				k += "\x00rt:" + r.NodeRuntime
			}
			if r.NodeBaseDir != "" {
				k += "\x00bd:" + r.NodeBaseDir
			}
		}
		// Preserve Python reference kinds (module stem vs package-only vs search-dir vs archive root)
		// and POSIX vs Windows sensitivity so an archive root never suppresses a module stem at the same path.
		if r.PythonModule || r.PythonPackageOnly || r.PythonSearchDir || r.PythonArchiveRoot {
			if r.PythonModule {
				k += "\x00pymod"
			}
			if r.PythonPackageOnly {
				k += "\x00pypkg"
			}
			if r.PythonSearchDir {
				k += "\x00pysearch"
			}
			if r.PythonArchiveRoot {
				k += "\x00pyarch"
			}
			if r.CaseInsensitive {
				k += "\x00win"
			} else {
				k += "\x00posix"
			}
		}
		if prevIdx, exists := idxByKey[k]; exists {
			if r.CaseInsensitive {
				out[prevIdx].CaseInsensitive = true
			}
			if r.NodeModule {
				out[prevIdx].NodeModule = true
				out[prevIdx].NodeFallback = false
			}
			if r.NodeDirManifest {
				out[prevIdx].NodeDirManifest = true
			}
			if r.DevcontainerContainerPath != "" && out[prevIdx].DevcontainerContainerPath == "" {
				out[prevIdx].DevcontainerContainerPath = r.DevcontainerContainerPath
				out[prevIdx].DevcontainerBaseDir = r.DevcontainerBaseDir
				out[prevIdx].DevcontainerWorkspaceTarget = r.DevcontainerWorkspaceTarget
				out[prevIdx].DevcontainerWorkspaceSource = r.DevcontainerWorkspaceSource
			}
			if len(r.DevcontainerExtraMounts) > 0 && len(out[prevIdx].DevcontainerExtraMounts) == 0 {
				out[prevIdx].DevcontainerExtraMounts = r.DevcontainerExtraMounts
			}
			if !r.NodeFallback {
				out[prevIdx].NodeFallback = false
			}
			continue
		}
		idxByKey[k] = len(out)
		out = append(out, r)
	}
	return out
}

// extractLocalScriptTargetsFromArgs extracts repository-local script paths from a
// structured exec-form argv slice (preserving argument boundaries and spaces), and
// recursively parses inline shell strings passed to `sh -c` / `bash -c` / `cmd /c`.
func extractLocalScriptTargetsFromArgs(args []string, baseDir, wsRoot string, execForm, windowsSep, suppressBackslashAmbig bool, modeOpts ...bool) ([]extractedTarget, error) {
	if len(args) == 0 {
		return nil, nil
	}
	containerMode := len(modeOpts) > 0 && modeOpts[0]
	allowPkgScripts := len(modeOpts) > 1 && modeOpts[1]
	idxByKey := map[string]int{}
	var out []extractedTarget
	var ambigErr error
	addTarget := func(p string, nodeModule, nodeDirOnly bool, nodeRuntime, nodeBaseDir, nodeSpec string, nodeFallback, nodeDirManifest bool, primaryPath, fallbackSuffix string) bool {
		k := p
		if nodeModule {
			if nodeDirOnly {
				k += "\x00dir"
			}
			if nodeRuntime != "" {
				k += "\x00rt:" + nodeRuntime
			}
			if nodeBaseDir != "" {
				k += "\x00bd:" + nodeBaseDir
			}
		}
		if prevIdx, exists := idxByKey[k]; exists {
			if nodeModule {
				out[prevIdx].nodeModule = true
				out[prevIdx].nodeFallback = false
			}
			if nodeDirManifest {
				out[prevIdx].nodeDirManifest = true
			}
			if !nodeFallback {
				out[prevIdx].nodeFallback = false
			}
			return true
		}
		if len(out) >= maxHookRefsPerManifest {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return false
		}
		idxByKey[k] = len(out)
		out = append(out, extractedTarget{
			path:               p,
			nodeModule:         nodeModule,
			nodeDirOnly:        nodeDirOnly,
			nodeRuntime:        nodeRuntime,
			nodeBaseDir:        nodeBaseDir,
			nodeSpec:           nodeSpec,
			nodeFallback:       nodeFallback,
			nodeDirManifest:    nodeDirManifest,
			nodePrimaryPath:    primaryPath,
			nodeFallbackSuffix: fallbackSuffix,
		})
		return true
	}
	addPath := func(raw, dir string, runtime string, isPreload ...bool) {
		isNode := runtime != ""
		preload := len(isPreload) > 0 && isPreload[0]
		if len(out) >= maxHookRefsPerManifest {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return
		}
		if isNode && strings.HasPrefix(raw, "#") {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node package subpath import uses package.json imports map (fail-closed)")
			}
			return
		}
		if preload && !isRelativeNodeModuleSpecifier(raw, windowsSep) {
			if !windowsSep && suppressBackslashAmbig && isRelativeNodeModuleSpecifier(raw, true) {
				return
			}
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node preload uses non-relative package, workspace, or inline module specifier (fail-closed)")
			}
			return
		}
		if !windowsSep && !suppressBackslashAmbig && strings.Contains(raw, `\`) && !strings.HasPrefix(raw, "-") {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("ambiguous backslash path separator in non-Windows hook target")
			}
		}
		dirOnly := isNode && isNodeDirOnlyRequest(raw, windowsSep)
		p, ok, limitErr := resolveLocalRepoPathChecked(raw, dir, windowsSep, isNode)
		if limitErr != nil {
			if ambigErr == nil {
				ambigErr = limitErr
			}
			return
		}
		if !ok {
			return
		}
		normBaseDir := dir
		if normBaseDir == "." {
			normBaseDir = ""
		}
		normSpec := raw
		if windowsSep {
			normSpec = strings.ReplaceAll(normSpec, `\`, "/")
		}
		if p == "." {
			if !isNode {
				return
			}
			if !addTarget(".", true, true, runtime, normBaseDir, normSpec, false, false, "", "") {
				return
			}
			if !addTarget("package.json", false, false, "", "", "", true, true, ".", "/package.json") {
				return
			}
			for _, idx := range nodeIndexFallbacks {
				if !addTarget(idx, false, false, "", "", "", true, false, ".", "/"+idx) {
					return
				}
			}
			return
		}
		if !addTarget(p, isNode, dirOnly, runtime, normBaseDir, normSpec, false, false, "", "") {
			return
		}
		if isNode {
			if !dirOnly {
				for _, ext := range nodeFileExtensionFallbacks {
					if !addTarget(p+ext, false, false, "", "", "", true, false, p, ext) {
						return
					}
				}
			}
			if !addTarget(p+"/package.json", false, false, "", "", "", true, true, p, "/package.json") {
				return
			}
			for _, idx := range nodeIndexFallbacks {
				if !addTarget(p+"/"+idx, false, false, "", "", "", true, false, p, "/"+idx) {
					return
				}
			}
		}
	}

	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "" {
			i++
			continue
		}
		baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
		baseCmd = strings.TrimSuffix(baseCmd, ".exe")
		if baseCmd == "env" {
			// Record explicit repo-local executable even when its basename is `env`.
			if expanded, hadVar := expandWorkspaceVar(tok); hadVar {
				addPath(expanded, wsRoot, "")
			} else if isLocalExecutablePath(tok, windowsSep) {
				addPath(tok, baseDir, "")
			}
			i++
			for i < len(args) && (strings.HasPrefix(args[i], "-") || strings.Contains(args[i], "=")) {
				if k, v, ok := strings.Cut(args[i], "="); ok && strings.EqualFold(k, "NODE_OPTIONS") {
					preloads, unres := extractNodePreloadTargets(v, windowsSep)
					if unres && ambigErr == nil {
						ambigErr = fmt.Errorf("leading NODE_OPTIONS configures unresolvable preload (fail-closed)")
					}
					for _, preload := range preloads {
						addPath(preload, baseDir, "node", true)
					}
				}
				i++
			}
			continue
		}
		if baseCmd == "exec" || baseCmd == "command" || baseCmd == "nohup" || baseCmd == "nice" || baseCmd == "time" || baseCmd == "builtin" {
			if expanded, hadVar := expandWorkspaceVar(tok); hadVar {
				addPath(expanded, wsRoot, "")
			} else if isLocalExecutablePath(tok, windowsSep) {
				addPath(tok, baseDir, "")
			}
			i++
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				flag := args[i]
				i++
				if flag == "--" {
					break
				}
				if (baseCmd == "exec" && flag == "-a") || (baseCmd == "nice" && flag == "-n") {
					if i < len(args) {
						i++
					}
				}
			}
			continue
		}
		break
	}
	if i >= len(args) {
		return nil, ambigErr
	}

	cmdTok := args[i]
	// Only re-parse argv[0] as shell text for shell-form tasks (e.g. VS Code type:"shell"),
	// NEVER for exec-form arrays where argv[0] can be a literal executable path containing spaces.
	// When separate `args` are supplied to a VS Code shell task, VS Code also quotes a spaced
	// executable path, so record the literal executable path too when it has no shell operators.
	if !execForm && strings.ContainsAny(cmdTok, " \t\n\r;&|") {
		if len(args) > i+1 && !strings.ContainsAny(cmdTok, "\n\r;&|") {
			if expanded, hadVar := expandWorkspaceVar(cmdTok); hadVar {
				addPath(expanded, wsRoot, "")
			} else if isLocalExecutablePath(cmdTok, windowsSep) {
				addPath(cmdTok, baseDir, "")
			}
		}
		combinedToks := splitShellTypedTokens(cmdTok, windowsSep)
		for _, a := range args[i+1:] {
			combinedToks = append(combinedToks, shellToken{text: a, quoted: true})
		}
		subs, subErr := extractLocalScriptTargetsFromTokens(combinedToks, baseDir, wsRoot, windowsSep, suppressBackslashAmbig, containerMode, allowPkgScripts)
		if subErr != nil && ambigErr == nil {
			ambigErr = subErr
		}
		for _, sub := range subs {
			addTarget(sub.path, sub.nodeModule, sub.nodeDirOnly, sub.nodeRuntime, sub.nodeBaseDir, sub.nodeSpec, sub.nodeFallback, sub.nodeDirManifest, sub.nodePrimaryPath, sub.nodeFallbackSuffix)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
		return out, ambigErr
	}

	// Always record a repo-local executable FIRST (even when its basename matches a known
	// interpreter such as ./bin/node), then inspect its arguments if it is an interpreter.
	if expanded, hadVar := expandWorkspaceVar(cmdTok); hadVar {
		addPath(expanded, wsRoot, "")
	} else if isLocalExecutablePath(cmdTok, windowsSep) {
		addPath(cmdTok, baseDir, "")
	}

	baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(cmdTok, `\`, "/")))
	baseCmd = strings.TrimSuffix(baseCmd, ".exe")
	if scriptInterpreters[baseCmd] {
		nodeRuntime := nodeRuntimeKind(baseCmd)
		consumedBunRun := false
		isShell := baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash" || baseCmd == "cmd" || baseCmd == "pwsh" || baseCmd == "powershell"
		isPosixShell := baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash"
		expectScript := true
		effBaseDir := baseDir
		if effBaseDir == "." {
			effBaseDir = ""
		}
		cmdDirs := []string{effBaseDir}
		applyRuntimeCWD := func(cwdVal string) {
			var next []string
			for _, d := range cmdDirs {
				var cands []string
				var ok bool
				var limitErr error
				if containerMode {
					cands, ok, limitErr = resolveContainerCDDirs(cwdVal, d, wsRoot, "L")
				} else {
					cands, ok, limitErr = resolveLocalRepoCDDirs(cwdVal, d, wsRoot, "L")
				}
				if limitErr != nil && ambigErr == nil {
					ambigErr = limitErr
				}
				if ok {
					next = append(next, cands...)
				}
			}
			if len(next) == 0 {
				if ambigErr == nil {
					ambigErr = fmt.Errorf("Node runtime --cwd points outside repository or is unresolvable (fail-closed)")
				}
				return
			}
			cmdDirs = next
		}
		applyRuntimeEnvFile := func(envVal string) {
			if expanded, hadVar := expandWorkspaceVar(envVal); hadVar {
				addPath(expanded, wsRoot, "")
			} else {
				for _, d := range cmdDirs {
					addPath(envVal, d, "")
				}
			}
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node runtime loads external env file (may configure NODE_OPTIONS; fail-closed)")
			}
		}
		for j := i + 1; j < len(args); j++ {
			a := args[j]
			if a == "" {
				continue
			}
			lowerFlag := strings.ToLower(a)
			if isShell && isInlineShellFlag(a) && j+1 < len(args) {
				subs, subErr := extractLocalScriptTargets(args[j+1], baseDir, wsRoot, windowsSep, suppressBackslashAmbig, containerMode, allowPkgScripts)
				if subErr != nil && ambigErr == nil {
					ambigErr = subErr
				}
				for _, sub := range subs {
					addTarget(sub.path, sub.nodeModule, sub.nodeDirOnly, sub.nodeRuntime, sub.nodeBaseDir, sub.nodeSpec, sub.nodeFallback, sub.nodeDirManifest, sub.nodePrimaryPath, sub.nodeFallbackSuffix)
				}
				expectScript = false
				j++
				continue
			}
			if expectScript && strings.HasPrefix(a, "-") {
				if nodeRuntime != "" {
					if cwdVal, needsNext, ok := splitNodeRuntimeCWDFlag(nodeRuntime, a); ok {
						if needsNext {
							if j+1 < len(args) {
								applyRuntimeCWD(args[j+1])
								j++
							} else if ambigErr == nil {
								ambigErr = fmt.Errorf("Node runtime --cwd missing operand (fail-closed)")
							}
						} else {
							applyRuntimeCWD(cwdVal)
						}
						continue
					}
					if envVal, needsNext, ok := splitNodeEnvFileFlag(nodeRuntime, a); ok {
						if needsNext {
							if j+1 < len(args) {
								applyRuntimeEnvFile(args[j+1])
								j++
							} else if ambigErr == nil {
								ambigErr = fmt.Errorf("Node runtime --env-file missing operand (fail-closed)")
							}
						} else {
							applyRuntimeEnvFile(envVal)
						}
						continue
					}
					if preloadVal, ok := splitNodePreloadFlagValue(a); ok {
						preloadRT := nodeRuntime
						if preloadRT == "bun" {
							preloadRT = "bun-preload"
						}
						if expanded, hadVar := expandWorkspaceVar(preloadVal); hadVar {
							addPath(expanded, wsRoot, preloadRT)
						} else {
							for _, d := range cmdDirs {
								addPath(preloadVal, d, preloadRT, true)
							}
						}
						continue
					}
					if isNodePreloadFlag(a) && j+1 < len(args) {
						nextArg := args[j+1]
						preloadRT := nodeRuntime
						if preloadRT == "bun" {
							preloadRT = "bun-preload"
						}
						if expanded, hadVar := expandWorkspaceVar(nextArg); hadVar {
							addPath(expanded, wsRoot, preloadRT)
						} else {
							for _, d := range cmdDirs {
								addPath(nextArg, d, preloadRT, true)
							}
						}
						j++
						continue
					}
					if nodeRuntimeFlagTakesArg(nodeRuntime, a) && j+1 < len(args) {
						j++
						continue
					}
				}
				if !isPosixShell && (lowerFlag == "-e" || lowerFlag == "--eval" || lowerFlag == "-c" || lowerFlag == "-p" || lowerFlag == "-m" || lowerFlag == "-command") {
					expectScript = false
					j++
				} else if (baseCmd == "pwsh" || baseCmd == "powershell") && (lowerFlag == "-executionpolicy" || lowerFlag == "-ep") {
					j++
				}
				continue
			}
			if expectScript && nodeRuntime == "bun" && !consumedBunRun && a == "run" {
				consumedBunRun = true
				continue
			}
			if expectScript && nodeRuntime == "bun" && consumedBunRun && !allowPkgScripts {
				if !isRelativeNodeModuleSpecifier(a, windowsSep) && !strings.HasPrefix(a, "/") {
					if _, hadVar := expandWorkspaceVar(a); !hadVar {
						if ambigErr == nil {
							ambigErr = fmt.Errorf("bun run resolves package.json scripts before file paths (fail-closed)")
						}
					}
				}
			}
			if expectScript {
				if expanded, hadVar := expandWorkspaceVar(a); hadVar {
					addPath(expanded, wsRoot, nodeRuntime)
				} else {
					for _, d := range cmdDirs {
						addPath(a, d, nodeRuntime)
					}
				}
				expectScript = false
				continue
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, ambigErr
}

func isLocalExecutablePath(tok string, windowsSep bool) bool {
	if strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") || strings.Contains(tok, "/") {
		return true
	}
	if windowsSep && (strings.HasPrefix(tok, `.\`) || strings.HasPrefix(tok, `..\`) || strings.Contains(tok, `\`)) {
		return true
	}
	return false
}

func isExplicitRelativePath(tok string, windowsSep bool) bool {
	if strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "../") {
		return true
	}
	if windowsSep && (strings.HasPrefix(tok, `.\`) || strings.HasPrefix(tok, `..\`)) {
		return true
	}
	return false
}

// extractLocalScriptTargets extracts repository-local file paths referenced by a shell
// command string, tracking effective working directory changes (`cd` / `pushd`),
// workspace variables (relative to wsRoot), multiline commands, and inline `sh -c` / `bash -c`.
func extractLocalScriptTargets(cmd, baseDir, wsRoot string, windowsSep, suppressBackslashAmbig bool, modeOpts ...bool) ([]extractedTarget, error) {
	containerMode := len(modeOpts) > 0 && modeOpts[0]
	allowPkgScripts := len(modeOpts) > 1 && modeOpts[1]
	tokens := splitShellTypedTokens(cmd, windowsSep)
	return extractLocalScriptTargetsFromTokens(tokens, baseDir, wsRoot, windowsSep, suppressBackslashAmbig, containerMode, allowPkgScripts)
}

func extractLocalScriptTargetsFromTokens(tokens []shellToken, baseDir, wsRoot string, windowsSep, suppressBackslashAmbig, containerMode, allowPkgScripts bool) ([]extractedTarget, error) {
	idxByKey := map[string]int{}
	var out []extractedTarget
	var ambigErr error
	addTarget := func(p string, nodeModule, nodeDirOnly bool, nodeRuntime, nodeBaseDir, nodeSpec string, nodeFallback, nodeDirManifest bool, primaryPath, fallbackSuffix string) bool {
		k := p
		if nodeModule {
			if nodeDirOnly {
				k += "\x00dir"
			}
			if nodeRuntime != "" {
				k += "\x00rt:" + nodeRuntime
			}
			if nodeBaseDir != "" {
				k += "\x00bd:" + nodeBaseDir
			}
		}
		if prevIdx, exists := idxByKey[k]; exists {
			if nodeModule {
				out[prevIdx].nodeModule = true
				out[prevIdx].nodeFallback = false
			}
			if nodeDirManifest {
				out[prevIdx].nodeDirManifest = true
			}
			if !nodeFallback {
				out[prevIdx].nodeFallback = false
			}
			return true
		}
		if len(out) >= maxHookRefsPerManifest {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return false
		}
		idxByKey[k] = len(out)
		out = append(out, extractedTarget{
			path:               p,
			nodeModule:         nodeModule,
			nodeDirOnly:        nodeDirOnly,
			nodeRuntime:        nodeRuntime,
			nodeBaseDir:        nodeBaseDir,
			nodeSpec:           nodeSpec,
			nodeFallback:       nodeFallback,
			nodeDirManifest:    nodeDirManifest,
			nodePrimaryPath:    primaryPath,
			nodeFallbackSuffix: fallbackSuffix,
		})
		return true
	}

	initDir := baseDir
	if initDir == "." {
		initDir = ""
	}
	if wsRoot == "." {
		wsRoot = ""
	}
	curDirs := []string{initDir}
	listStartDirs := []string{initDir}
	var cmdOverrideDirs []string
	var preCDDirs []string
	var postCDDirs []string
	lastCmdWasCD := false
	inOrAfterCD := false

	const maxPlausibleDirs = 8
	mergeDirs := func(a, b []string) []string {
		seenD := map[string]bool{}
		var res []string
		for _, list := range [][]string{a, b} {
			for _, d := range list {
				if !seenD[d] {
					seenD[d] = true
					res = append(res, d)
				}
			}
		}
		if len(res) > maxPlausibleDirs {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("hook working directory has too many conditional branches")
			}
			res = res[:maxPlausibleDirs]
		}
		return res
	}

	activeDirs := func() []string {
		if len(cmdOverrideDirs) > 0 {
			return cmdOverrideDirs
		}
		return curDirs
	}

	recordIn := func(raw, dir string, runtime string, isPreload ...bool) {
		isNode := runtime != ""
		preload := len(isPreload) > 0 && isPreload[0]
		if len(out) >= maxHookRefsPerManifest {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("hook reference count exceeded safety limit (%d)", maxHookRefsPerManifest)
			}
			return
		}
		if isNode && strings.HasPrefix(raw, "#") {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node package subpath import uses package.json imports map (fail-closed)")
			}
			return
		}
		if preload && !isRelativeNodeModuleSpecifier(raw, windowsSep) {
			if !windowsSep && suppressBackslashAmbig && isRelativeNodeModuleSpecifier(raw, true) {
				return
			}
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node preload uses non-relative package, workspace, or inline module specifier (fail-closed)")
			}
			return
		}
		if !windowsSep && !suppressBackslashAmbig && strings.Contains(raw, `\`) && !strings.HasPrefix(raw, "-") {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("ambiguous backslash path separator in non-Windows hook target")
			}
		}
		dirOnly := isNode && isNodeDirOnlyRequest(raw, windowsSep)
		p, ok, limitErr := resolveLocalRepoPathChecked(raw, dir, windowsSep, isNode)
		if limitErr != nil {
			if ambigErr == nil {
				ambigErr = limitErr
			}
			return
		}
		if !ok {
			return
		}
		normBaseDir := dir
		if normBaseDir == "." {
			normBaseDir = ""
		}
		normSpec := raw
		if windowsSep {
			normSpec = strings.ReplaceAll(normSpec, `\`, "/")
		}
		if p == "." {
			if !isNode {
				return
			}
			if !addTarget(".", true, true, runtime, normBaseDir, normSpec, false, false, "", "") {
				return
			}
			if !addTarget("package.json", false, false, "", "", "", true, true, ".", "/package.json") {
				return
			}
			for _, idx := range nodeIndexFallbacks {
				if !addTarget(idx, false, false, "", "", "", true, false, ".", "/"+idx) {
					return
				}
			}
			return
		}
		if !addTarget(p, isNode, dirOnly, runtime, normBaseDir, normSpec, false, false, "", "") {
			return
		}
		if isNode {
			if !dirOnly {
				for _, ext := range nodeFileExtensionFallbacks {
					if !addTarget(p+ext, false, false, "", "", "", true, false, p, ext) {
						return
					}
				}
			}
			if !addTarget(p+"/package.json", false, false, "", "", "", true, true, p, "/package.json") {
				return
			}
			for _, idx := range nodeIndexFallbacks {
				if !addTarget(p+"/"+idx, false, false, "", "", "", true, false, p, "/"+idx) {
					return
				}
			}
		}
	}
	recordAll := func(raw string, runtime string, isPreload ...bool) {
		for _, d := range activeDirs() {
			recordIn(raw, d, runtime, isPreload...)
		}
	}
	applyRuntimeCWD := func(cwdVal string) {
		var next []string
		for _, d := range activeDirs() {
			var cands []string
			var ok bool
			var limitErr error
			if containerMode {
				cands, ok, limitErr = resolveContainerCDDirs(cwdVal, d, wsRoot, "L")
			} else {
				cands, ok, limitErr = resolveLocalRepoCDDirs(cwdVal, d, wsRoot, "L")
			}
			if limitErr != nil && ambigErr == nil {
				ambigErr = limitErr
			}
			if ok {
				next = mergeDirs(next, cands)
			}
		}
		if len(next) == 0 {
			if ambigErr == nil {
				ambigErr = fmt.Errorf("Node runtime --cwd points outside repository or is unresolvable (fail-closed)")
			}
			return
		}
		cmdOverrideDirs = next
	}
	applyRuntimeEnvFile := func(envVal string) {
		if expanded, hadVar := expandWorkspaceVar(envVal); hadVar {
			recordIn(expanded, wsRoot, "")
		} else {
			recordAll(envVal, "")
		}
		if ambigErr == nil {
			ambigErr = fmt.Errorf("Node runtime loads external env file (may configure NODE_OPTIONS; fail-closed)")
		}
	}

	expectScript := false
	nodeRuntime := ""
	consumedBunRun := false
	expectNodePreload := false
	expectNodeCWD := false
	expectNodeEnvFile := false
	expectCDDir := false
	expectPushd := false
	cdMode := "" // "", "L" (logical), or "P" (physical)
	cdEndFlags := false
	expectInlineShell := false
	inShellCmd := false
	inPosixShell := false
	skipNextArg := false
	atCmdStart := true
	expectRedirTarget := false
	expectStdinRedirTarget := false
	var pendingStdinTargets []string
	var dirStack [][]string
	var prevDirs []string
	type subshellDirState struct {
		curDirs       []string
		prevDirs      []string
		listStartDirs []string
		preCDDirs     []string
		postCDDirs    []string
		inOrAfterCD   bool
		lastCmdWasCD  bool
		dirStack      [][]string
	}
	var subshellStack []subshellDirState
	recordShellStdinTarget := func(rawTok string) {
		if expanded, hadVar := expandWorkspaceVar(rawTok); hadVar {
			recordIn(expanded, wsRoot, "")
			return
		}
		recordAll(rawTok, "")
	}

	for _, st := range tokens {
		tok := st.text
		if !st.quoted && st.isOp && isShellCommandSeparator(tok) {
			if expectCDDir && containerMode && ambigErr == nil {
				ambigErr = fmt.Errorf("devcontainer hook uses bare cd without target directory")
			}
			switch tok {
			case "(", "$(":
				if !windowsSep {
					stackCopy := make([][]string, len(dirStack))
					copy(stackCopy, dirStack)
					subshellStack = append(subshellStack, subshellDirState{
						curDirs:       append([]string(nil), curDirs...),
						prevDirs:      append([]string(nil), prevDirs...),
						listStartDirs: append([]string(nil), listStartDirs...),
						preCDDirs:     append([]string(nil), preCDDirs...),
						postCDDirs:    append([]string(nil), postCDDirs...),
						inOrAfterCD:   inOrAfterCD,
						lastCmdWasCD:  lastCmdWasCD,
						dirStack:      stackCopy,
					})
				}
				if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
					inOrAfterCD = false
					postCDDirs = nil
				}
				lastCmdWasCD = false
				preCDDirs = nil
				listStartDirs = curDirs
			case ")":
				if !windowsSep && len(subshellStack) > 0 {
					saved := subshellStack[len(subshellStack)-1]
					subshellStack = subshellStack[:len(subshellStack)-1]
					curDirs = saved.curDirs
					prevDirs = saved.prevDirs
					listStartDirs = saved.listStartDirs
					preCDDirs = saved.preCDDirs
					postCDDirs = saved.postCDDirs
					inOrAfterCD = saved.inOrAfterCD
					lastCmdWasCD = saved.lastCmdWasCD
					dirStack = saved.dirStack
				} else {
					if inOrAfterCD && len(postCDDirs) > 0 {
						curDirs = mergeDirs(curDirs, postCDDirs)
						inOrAfterCD = false
						postCDDirs = nil
					}
					lastCmdWasCD = false
					preCDDirs = nil
				}
			case "`":
				if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
					inOrAfterCD = false
					postCDDirs = nil
				}
				lastCmdWasCD = false
				preCDDirs = nil
				listStartDirs = curDirs
			case "||":
				if lastCmdWasCD && len(preCDDirs) > 0 {
					// If `cd` fails, the `||` branch executes in the pre-`cd` working directory,
					// while accumulating the successful branch outcomes in postCDDirs until rejoin.
					postCDDirs = mergeDirs(postCDDirs, curDirs)
					curDirs = preCDDirs
					inOrAfterCD = true
				} else if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
				}
			case ";":
				if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
					inOrAfterCD = false
					postCDDirs = nil
				}
				lastCmdWasCD = false
				preCDDirs = nil
				listStartDirs = curDirs
			case "&":
				if windowsSep {
					// In Windows cmd.exe (`cd tools & node run.js`), `&` separates sequential
					// commands in the same shell, preserving working directory changes.
					if inOrAfterCD && len(postCDDirs) > 0 {
						curDirs = mergeDirs(curDirs, postCDDirs)
						inOrAfterCD = false
						postCDDirs = nil
					}
					lastCmdWasCD = false
					preCDDirs = nil
					listStartDirs = curDirs
				} else {
					// On POSIX (`cd client && ./build.sh & ./watch.sh`), an asynchronous command
					// list runs in a subshell, leaving the foreground shell's working directory unchanged.
					curDirs = listStartDirs
					inOrAfterCD = false
					postCDDirs = nil
					lastCmdWasCD = false
					preCDDirs = nil
				}
			case "|":
				if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
					inOrAfterCD = false
					postCDDirs = nil
				}
				lastCmdWasCD = false
				preCDDirs = nil
			case "&&":
				// In POSIX/Bash left-associative lists (`cd first || cd second && ./setup.sh`),
				// both the earlier successful `cd` (`postCDDirs`) and the fallback `cd` (`curDirs`)
				// reach the right-hand side of `&&`.
				if inOrAfterCD && len(postCDDirs) > 0 {
					curDirs = mergeDirs(curDirs, postCDDirs)
					inOrAfterCD = false
					postCDDirs = nil
				}
				// After `cd dir && cmd`, cmd runs in post-cd dir; if followed by `||`,
				// the `||` branch may run either because `cd` failed (preCDDirs) or `cmd` failed (curDirs).
				if lastCmdWasCD && len(preCDDirs) > 0 {
					preCDDirs = mergeDirs(preCDDirs, curDirs)
				}
			}
			expectScript = false
			nodeRuntime = ""
			consumedBunRun = false
			expectNodePreload = false
			expectNodeCWD = false
			expectNodeEnvFile = false
			cmdOverrideDirs = nil
			expectCDDir = false
			expectPushd = false
			cdMode = ""
			cdEndFlags = false
			expectInlineShell = false
			inShellCmd = false
			inPosixShell = false
			skipNextArg = false
			expectRedirTarget = false
			expectStdinRedirTarget = false
			pendingStdinTargets = nil
			atCmdStart = true
			continue
		}
		if expectRedirTarget {
			if expectStdinRedirTarget {
				if inShellCmd {
					recordShellStdinTarget(tok)
				} else if atCmdStart {
					pendingStdinTargets = append(pendingStdinTargets, tok)
				}
			}
			expectRedirTarget = false
			expectStdinRedirTarget = false
			continue
		}
		if !st.quoted && st.isOp {
			if isRedir, takesTarget, isStdin := classifyShellRedir(tok); isRedir {
				expectRedirTarget = takesTarget
				expectStdinRedirTarget = isStdin
				continue
			}
		}
		if expectInlineShell {
			expectInlineShell = false
			for _, d := range curDirs {
				subs, subErr := extractLocalScriptTargets(tok, d, wsRoot, windowsSep, suppressBackslashAmbig, containerMode, allowPkgScripts)
				if subErr != nil && ambigErr == nil {
					ambigErr = subErr
				}
				for _, sub := range subs {
					addTarget(sub.path, sub.nodeModule, sub.nodeDirOnly, sub.nodeRuntime, sub.nodeBaseDir, sub.nodeSpec, sub.nodeFallback, sub.nodeDirManifest, sub.nodePrimaryPath, sub.nodeFallbackSuffix)
				}
			}
			continue
		}
		if expectNodeCWD {
			expectNodeCWD = false
			applyRuntimeCWD(tok)
			continue
		}
		if expectNodeEnvFile {
			expectNodeEnvFile = false
			applyRuntimeEnvFile(tok)
			continue
		}
		if expectNodePreload {
			expectNodePreload = false
			preloadRT := nodeRuntime
			if preloadRT == "bun" {
				preloadRT = "bun-preload"
			}
			if expanded, hadVar := expandWorkspaceVar(tok); hadVar {
				recordIn(expanded, wsRoot, preloadRT)
			} else {
				recordAll(tok, preloadRT, true)
			}
			continue
		}
		if skipNextArg {
			skipNextArg = false
			continue
		}
		if expectCDDir {
			if !cdEndFlags && strings.HasPrefix(tok, "-") && tok != "-" {
				if tok == "--" {
					cdEndFlags = true
					continue
				}
				for _, ch := range tok[1:] {
					if ch == 'L' {
						cdMode = "L"
					} else if ch == 'P' {
						cdMode = "P"
					}
				}
				continue
			}
			expectCDDir = false
			wasPushd := expectPushd
			expectPushd = false
			mode := cdMode
			cdMode = ""
			cdEndFlags = false

			oldDirs := curDirs
			var nextDirs []string
			failed := false
			var cdLimitErr error
			if tok == "-" {
				if len(prevDirs) == 0 {
					failed = true
				} else {
					nextDirs = prevDirs
				}
			} else {
				for _, d := range curDirs {
					if containerMode {
						cands, ok, limitErr := resolveContainerCDDirs(tok, d, wsRoot, mode)
						if limitErr != nil && cdLimitErr == nil {
							cdLimitErr = limitErr
						}
						if !ok {
							failed = true
							continue
						}
						nextDirs = mergeDirs(nextDirs, cands)
					} else {
						cands, ok, limitErr := resolveLocalRepoCDDirs(tok, d, wsRoot, mode)
						if limitErr != nil && cdLimitErr == nil {
							cdLimitErr = limitErr
						}
						if ok {
							nextDirs = mergeDirs(nextDirs, cands)
						}
					}
				}
			}
			if cdLimitErr != nil && ambigErr == nil {
				ambigErr = cdLimitErr
			}
			if containerMode && (failed || len(nextDirs) == 0) {
				if ambigErr == nil {
					ambigErr = fmt.Errorf("devcontainer hook changes directory to unresolvable container path")
				}
				continue
			}
			if len(nextDirs) > 0 {
				if wasPushd {
					dirStack = append(dirStack, oldDirs)
				}
				preCDDirs = oldDirs
				prevDirs = oldDirs
				curDirs = nextDirs
				lastCmdWasCD = true
				// Preserve postCDDirs when already inside a `||` fallback branch so
				// `cd first || cd second; ./setup.sh` retains both `first` and `second`.
			}
			continue
		}
		if atCmdStart && strings.Contains(tok, "=") && !strings.HasPrefix(tok, ".") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, "$") {
			if k, v, ok := strings.Cut(tok, "="); ok && strings.EqualFold(k, "NODE_OPTIONS") {
				preloads, unres := extractNodePreloadTargets(v, windowsSep)
				if unres && ambigErr == nil {
					ambigErr = fmt.Errorf("leading NODE_OPTIONS configures unresolvable preload (fail-closed)")
				}
				for _, preload := range preloads {
					recordAll(preload, "node", true)
				}
			}
			continue
		}

		// Expand workspace/project root variables relative to wsRoot ONLY in command or script position.
		if atCmdStart || expectScript {
			expanded, hadVarPrefix := expandWorkspaceVar(tok)
			if hadVarPrefix {
				rt := ""
				if expectScript {
					rt = nodeRuntime
				}
				recordIn(expanded, wsRoot, rt)
				if atCmdStart {
					baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(expanded, `\`, "/")))
					baseCmd = strings.TrimSuffix(baseCmd, ".exe")
					if scriptInterpreters[baseCmd] {
						expectScript = true
						nodeRuntime = nodeRuntimeKind(baseCmd)
						consumedBunRun = false
						inShellCmd = baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash" || baseCmd == "cmd" || baseCmd == "pwsh" || baseCmd == "powershell"
						inPosixShell = baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash"
					}
				} else {
					expectScript = false
					nodeRuntime = ""
				}
				atCmdStart = false
				continue
			}
		}

		if atCmdStart {
			if !st.quoted && isShellControlWord(tok) {
				continue
			}
			baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
			baseCmd = strings.TrimSuffix(baseCmd, ".exe")
			if baseCmd == "env" || baseCmd == "exec" || baseCmd == "command" || baseCmd == "nohup" || baseCmd == "nice" || baseCmd == "time" || baseCmd == "builtin" {
				if isLocalExecutablePath(tok, windowsSep) {
					recordAll(tok, "")
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				if tok == "-a" || tok == "-n" || tok == "-u" {
					skipNextArg = true
				}
				continue
			}
			atCmdStart = false
			if baseCmd == "cd" || baseCmd == "pushd" {
				expectCDDir = true
				expectPushd = baseCmd == "pushd"
				pendingStdinTargets = nil
				continue
			}
			if baseCmd == "popd" {
				if len(dirStack) > 0 {
					prevDirs = curDirs
					curDirs = dirStack[len(dirStack)-1]
					dirStack = dirStack[:len(dirStack)-1]
				}
				pendingStdinTargets = nil
				continue
			}
			if isLocalExecutablePath(tok, windowsSep) {
				recordAll(tok, "")
			}
			if scriptInterpreters[baseCmd] {
				expectScript = true
				nodeRuntime = nodeRuntimeKind(baseCmd)
				consumedBunRun = false
				inShellCmd = baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash" || baseCmd == "cmd" || baseCmd == "pwsh" || baseCmd == "powershell"
				inPosixShell = baseCmd == "sh" || baseCmd == "bash" || baseCmd == "zsh" || baseCmd == "dash"
				if inShellCmd {
					for _, st := range pendingStdinTargets {
						recordShellStdinTarget(st)
					}
				}
			}
			pendingStdinTargets = nil
			continue
		}

		if expectScript {
			if strings.HasPrefix(tok, "-") || (inShellCmd && strings.EqualFold(tok, "/c")) {
				lowerFlag := strings.ToLower(tok)
				if inShellCmd && isInlineShellFlag(tok) {
					expectScript = false
					nodeRuntime = ""
					expectInlineShell = true
					continue
				}
				if nodeRuntime != "" {
					if cwdVal, needsNext, ok := splitNodeRuntimeCWDFlag(nodeRuntime, tok); ok {
						if needsNext {
							expectNodeCWD = true
						} else {
							applyRuntimeCWD(cwdVal)
						}
						continue
					}
					if envVal, needsNext, ok := splitNodeEnvFileFlag(nodeRuntime, tok); ok {
						if needsNext {
							expectNodeEnvFile = true
						} else {
							applyRuntimeEnvFile(envVal)
						}
						continue
					}
					if preloadVal, ok := splitNodePreloadFlagValue(tok); ok {
						preloadRT := nodeRuntime
						if preloadRT == "bun" {
							preloadRT = "bun-preload"
						}
						if expanded, hadVar := expandWorkspaceVar(preloadVal); hadVar {
							recordIn(expanded, wsRoot, preloadRT)
						} else {
							recordAll(preloadVal, preloadRT, true)
						}
						continue
					}
					if isNodePreloadFlag(tok) {
						expectNodePreload = true
						continue
					}
					if nodeRuntimeFlagTakesArg(nodeRuntime, tok) {
						skipNextArg = true
						continue
					}
				}
				if !inPosixShell && (lowerFlag == "-e" || lowerFlag == "--eval" || lowerFlag == "-c" || lowerFlag == "-p" || lowerFlag == "-m" || lowerFlag == "-command") {
					expectScript = false
					nodeRuntime = ""
					skipNextArg = true
				} else if inShellCmd && (lowerFlag == "-executionpolicy" || lowerFlag == "-ep") {
					skipNextArg = true
				}
				continue
			}
			if nodeRuntime == "bun" && !consumedBunRun && tok == "run" {
				consumedBunRun = true
				continue
			}
			if nodeRuntime == "bun" && consumedBunRun && !allowPkgScripts {
				if !isRelativeNodeModuleSpecifier(tok, windowsSep) && !strings.HasPrefix(tok, "/") {
					if _, hadVar := expandWorkspaceVar(tok); !hadVar {
						if ambigErr == nil {
							ambigErr = fmt.Errorf("bun run resolves package.json scripts before file paths (fail-closed)")
						}
					}
				}
			}
			recordAll(tok, nodeRuntime)
			expectScript = false
			nodeRuntime = ""
			continue
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, ambigErr
}

// resolveContainerCDDirs resolves a container cd/pushd target according to Bash cd semantics:
// explicit -L collapses ".." logically, explicit -P preserves ".." for physical symlink
// resolution, and default cd retains both plausible directories when they diverge.
func resolveContainerCDDirs(tok, curDir, wsRoot, mode string) ([]string, bool, error) {
	s := strings.TrimSpace(tok)
	if s == "" || s == "." {
		return []string{curDir}, true, nil
	}
	if len(curDir)+len(s)+2 > maxHookTargetBytes {
		return nil, false, errHookPathLimitExceeded
	}
	if s == "${workspaceFolder}" || s == "${workspaceRoot}" || s == "${containerWorkspaceFolder}" {
		return []string{wsRoot}, true, nil
	}
	var rawAbs string
	if expanded, hadVar := expandWorkspaceVar(s); hadVar {
		p, ok, limitErr := resolveLocalRepoPathChecked(expanded, wsRoot, false)
		if limitErr != nil {
			return nil, false, limitErr
		}
		if !ok {
			return nil, false, nil
		}
		rawAbs = "/" + p
	} else {
		s = normalizeDevcontainerContainerPathVar(s)
		if strings.HasPrefix(s, "~") || strings.ContainsAny(s, "$*?[]<>|\x00\r\n") {
			return nil, false, nil
		}
		if strings.HasPrefix(s, "/") {
			rawAbs = s
		} else if curDir != "" {
			rawAbs = "/" + curDir + "/" + s
		} else {
			rawAbs = "/" + s
		}
	}
	physAbs := normalizeAbsPreserveDotDot(rawAbs)
	if physAbs == "" {
		return nil, false, nil
	}
	physDir := strings.TrimPrefix(physAbs, "/")
	if strings.Count(physDir, "/") >= maxHookTargetComponents {
		return nil, false, errHookPathLimitExceeded
	}
	logDir := strings.TrimPrefix(path.Clean(rawAbs), "/")
	if mode == "P" {
		return []string{physDir}, true, nil
	}
	if mode == "L" || logDir == physDir {
		return []string{logDir}, true, nil
	}
	return []string{logDir, physDir}, true, nil
}

func resolveLocalRepoCDDirs(tok, curDir, wsRoot, mode string) ([]string, bool, error) {
	s := strings.TrimSpace(tok)
	if s == "" || s == "." {
		return []string{curDir}, true, nil
	}
	if len(curDir)+len(s)+2 > maxHookTargetBytes {
		return nil, false, errHookPathLimitExceeded
	}
	if s == "${workspaceFolder}" || s == "${workspaceRoot}" || s == "${containerWorkspaceFolder}" {
		return []string{wsRoot}, true, nil
	}
	base := curDir
	target := s
	if expanded, hadVar := expandWorkspaceVar(s); hadVar {
		base = wsRoot
		target = expanded
	}
	logDir, logOK := resolveLocalRepoDir(target, base)
	if logOK && strings.Count(logDir, "/") >= maxHookTargetComponents {
		return nil, false, errHookPathLimitExceeded
	}
	physDir, physOK, limitErr := resolveLocalRepoPathChecked(target, base, false)
	if limitErr != nil {
		return nil, false, limitErr
	}
	if mode == "P" {
		if physOK {
			return []string{physDir}, true, nil
		}
		return nil, false, nil
	}
	if mode == "L" {
		if logOK {
			return []string{logDir}, true, nil
		}
		return nil, false, nil
	}
	var out []string
	if logOK {
		out = append(out, logDir)
	}
	if physOK && (!logOK || physDir != logDir) {
		out = append(out, physDir)
	}
	return out, len(out) > 0, nil
}

func resolveLocalRepoDir(raw, baseDir string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "." {
		return baseDir, true
	}
	if s == "${workspaceFolder}" || s == "${workspaceRoot}" || s == "${containerWorkspaceFolder}" {
		return "", true
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) || strings.HasPrefix(s, "~") || strings.Contains(s, "$") {
		return "", false
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", false
	}
	s = strings.ReplaceAll(s, `\`, "/")
	joined := s
	if baseDir != "" && baseDir != "." {
		joined = baseDir + "/" + s
	}
	cleaned := path.Clean(joined)
	if cleaned == "." {
		return "", true
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func expandWorkspaceVar(tok string) (string, bool) {
	for _, prefix := range []string{
		"${workspaceFolder}/",
		"${workspaceFolder}\\",
		"${workspaceRoot}/",
		"${workspaceRoot}\\",
		"${containerWorkspaceFolder}/",
		"${containerWorkspaceFolder}\\",
		"$CLAUDE_PROJECT_DIR/",
		"${CLAUDE_PROJECT_DIR}/",
		"$GITHUB_WORKSPACE/",
		"${GITHUB_WORKSPACE}/",
	} {
		if strings.HasPrefix(tok, prefix) {
			return strings.TrimPrefix(tok, prefix), true
		}
	}
	return tok, false
}

// resolveLocalRepoPath preserves filename whitespace and non-leading ".." segments so
// gitdiff's POSIX symlink resolver can resolve intervening symlinks before stepping "..".
// When windowsSep is true (e.g. VS Code windows task blocks), backslashes are interpreted
// as path separators while still rejecting UNC paths and drive letters.
func resolveLocalRepoPath(raw, baseDir string, windowsSep bool) (string, bool) {
	p, ok, _ := resolveLocalRepoPathChecked(raw, baseDir, windowsSep)
	return p, ok
}

func resolveLocalRepoPathChecked(raw, baseDir string, windowsSep bool, allowRepoRootOpt ...bool) (string, bool, error) {
	allowRepoRoot := len(allowRepoRootOpt) > 0 && allowRepoRootOpt[0]
	if raw == "" || strings.HasPrefix(raw, "-") || lockfile.IsURIReference(raw) {
		return "", false, nil
	}
	if len(raw)+len(baseDir)+1 > maxHookTargetBytes {
		return "", false, errHookPathLimitExceeded
	}
	if strings.ContainsAny(raw, "*?[]<>|\x00\r\n") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") || strings.Contains(raw, "$") {
		return "", false, nil
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return "", false, nil
	}
	s := raw
	if strings.Contains(s, `\`) {
		if !windowsSep || strings.HasPrefix(s, `\`) {
			return "", false, nil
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
		if len(segs) > maxHookTargetComponents {
			return "", false, errHookPathLimitExceeded
		}
	}
	if len(segs) == 0 {
		if allowRepoRoot {
			return ".", true, nil
		}
		return "", false, nil
	}
	if segs[0] == ".." {
		return "", false, nil
	}
	return strings.Join(segs, "/"), true, nil
}

func isShellCommandSeparator(tok string) bool {
	switch tok {
	case "&&", "||", ";", "|", "&", "(", ")", "$(", "`":
		return true
	default:
		return false
	}
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isShellWordBreak(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
		c == ';' || c == '&' || c == '|' || c == '(' || c == ')' ||
		c == '<' || c == '>' || c == '`'
}

// classifyShellRedir identifies a shell redirection operator token emitted by
// splitShellTokens, reporting whether it is a redirection, whether it consumes the
// next token as its target, and whether it redirects stdin from a file (`<` / `0<` / `<>`).
func classifyShellRedir(tok string) (isRedir bool, takesTarget bool, isStdinFile bool) {
	if tok == "" {
		return false, false, false
	}
	d := 0
	for d < len(tok) && tok[d] >= '0' && tok[d] <= '9' {
		d++
	}
	fd := tok[:d]
	rest := tok[d:]
	if d == 0 && (rest == "&>" || rest == "&>>") {
		return true, true, false
	}
	switch rest {
	case "<", "<>":
		return true, true, fd == "" || fd == "0"
	case "<<", "<<-", "<<<", ">", ">>", ">|":
		return true, true, false
	}
	if strings.HasPrefix(rest, ">&") || strings.HasPrefix(rest, "<&") {
		if len(rest) == 2 {
			return true, true, false
		}
		tail := rest[2:]
		if tail == "-" || isAllASCIIDigits(tail) {
			return true, false, false
		}
	}
	return false, false, false
}

type shellToken struct {
	text   string
	quoted bool
	isOp   bool
}

func splitShellTokens(cmd string, windowsSep bool) []string {
	typed := splitShellTypedTokens(cmd, windowsSep)
	if len(typed) == 0 {
		return nil
	}
	out := make([]string, len(typed))
	for i, tok := range typed {
		out[i] = tok.text
	}
	return out
}

func splitShellTypedTokens(cmd string, windowsSep bool) []shellToken {
	if !windowsSep {
		cmd = stripShellLineContinuations(cmd)
	}
	var tokens []shellToken
	var cur strings.Builder
	curHadQuote := false
	var quote byte
	escaped := false

	flush := func() {
		if cur.Len() > 0 || curHadQuote {
			tokens = append(tokens, shellToken{text: cur.String(), quoted: curHadQuote, isOp: false})
			cur.Reset()
		}
		curHadQuote = false
	}

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			curHadQuote = true
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' && quote == '"' && !windowsSep {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\\' && !windowsSep {
			escaped = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			curHadQuote = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			flush()
			continue
		}
		if c == '\n' || c == ';' {
			flush()
			tokens = append(tokens, shellToken{text: ";", isOp: true})
			continue
		}
		if c == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			flush()
			tokens = append(tokens, shellToken{text: "$(", isOp: true})
			i++
			continue
		}
		if c == '(' || c == ')' || c == '`' {
			flush()
			tokens = append(tokens, shellToken{text: string(c), isOp: true})
			continue
		}
		if c == '&' {
			if i+1 < len(cmd) && cmd[i+1] == '>' {
				flush()
				if i+2 < len(cmd) && cmd[i+2] == '>' {
					tokens = append(tokens, shellToken{text: "&>>", isOp: true})
					i += 2
				} else {
					tokens = append(tokens, shellToken{text: "&>", isOp: true})
					i++
				}
				continue
			}
			flush()
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				tokens = append(tokens, shellToken{text: "&&", isOp: true})
				i++
			} else {
				tokens = append(tokens, shellToken{text: "&", isOp: true})
			}
			continue
		}
		if c == '>' || c == '<' {
			fdPrefix := ""
			if cur.Len() > 0 && !curHadQuote && isAllASCIIDigits(cur.String()) {
				fdPrefix = cur.String()
				cur.Reset()
				curHadQuote = false
			} else {
				flush()
			}
			if c == '>' {
				op := fdPrefix + ">"
				if i+1 < len(cmd) && cmd[i+1] == '>' {
					op += ">"
					i++
				} else if i+1 < len(cmd) && cmd[i+1] == '|' {
					op += "|"
					i++
				} else if i+1 < len(cmd) && cmd[i+1] == '&' {
					op += "&"
					i++
					if i+1 < len(cmd) && cmd[i+1] == '-' {
						op += "-"
						i++
					} else {
						j := i + 1
						for j < len(cmd) && cmd[j] >= '0' && cmd[j] <= '9' {
							j++
						}
						if j > i+1 && (j == len(cmd) || isShellWordBreak(cmd[j])) {
							op += cmd[i+1 : j]
							i = j - 1
						}
					}
				}
				tokens = append(tokens, shellToken{text: op, isOp: true})
				continue
			}
			// c == '<'
			op := fdPrefix + "<"
			if i+1 < len(cmd) && cmd[i+1] == '<' {
				op += "<"
				i++
				if i+1 < len(cmd) && cmd[i+1] == '<' {
					op += "<"
					i++
				} else if i+1 < len(cmd) && cmd[i+1] == '-' {
					op += "-"
					i++
				}
			} else if i+1 < len(cmd) && cmd[i+1] == '>' {
				op += ">"
				i++
			} else if i+1 < len(cmd) && cmd[i+1] == '&' {
				op += "&"
				i++
				if i+1 < len(cmd) && cmd[i+1] == '-' {
					op += "-"
					i++
				} else {
					j := i + 1
					for j < len(cmd) && cmd[j] >= '0' && cmd[j] <= '9' {
						j++
					}
					if j > i+1 && (j == len(cmd) || isShellWordBreak(cmd[j])) {
						op += cmd[i+1 : j]
						i = j - 1
					}
				}
			}
			tokens = append(tokens, shellToken{text: op, isOp: true})
			continue
		}
		if c == '|' {
			flush()
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				tokens = append(tokens, shellToken{text: "||", isOp: true})
				i++
			} else {
				tokens = append(tokens, shellToken{text: "|", isOp: true})
			}
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens
}

// ResolvedDelegatedScript holds one package.json script (and its pre/post or transitive
// callees) resolved for an external editor or devcontainer hook.
type ResolvedDelegatedScript struct {
	Name        string
	RawBody     string
	SafeBody    string
	Fingerprint string
}

// ResolveDelegatedPackageScript resolves a delegated package.json script invocation
// (e.g. from a VS Code folderOpen task or devcontainer lifecycle command) against pkgData,
// returning all executed script bodies (including pre/post and transitive callees), up to
// maxRefs repository-local file targets referenced by those scripts, and whether the
// reference budget was reached.
func ResolveDelegatedPackageScript(ref HookRef, pkgPath string, pkgData []byte, maxRefsOpt ...int) ([]ResolvedDelegatedScript, []HookRef, bool, error) {
	if ref.DelegatedPkgScript == "" || len(pkgData) == 0 {
		return nil, nil, false, nil
	}
	maxRefs := maxHookRefsPerManifest
	if len(maxRefsOpt) > 0 && maxRefsOpt[0] >= 0 {
		maxRefs = maxRefsOpt[0]
	}
	trimmed := bytes.TrimPrefix(pkgData, []byte{0xEF, 0xBB, 0xBF})
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, nil, false, fmt.Errorf("parse %s: %w", pkgPath, err)
	}
	scripts, _ := root["scripts"].(map[string]any)
	if scripts == nil {
		scripts = map[string]any{}
	}
	isNPM := ref.DelegatedPkgManager == "" || ref.DelegatedPkgManager == "npm"
	// Only resolve scripts actually defined in package.json (plus npm's documented
	// `npm start` fallback to `node server.js` even when package.json has no scripts map).
	if _, hasMain := scripts[ref.DelegatedPkgScript]; !hasMain {
		if _, hasPre := scripts["pre"+ref.DelegatedPkgScript]; !hasPre {
			if _, hasPost := scripts["post"+ref.DelegatedPkgScript]; !hasPost && !(isNPM && ref.DelegatedPkgScript == "start") {
				return nil, nil, false, nil
			}
		}
	}

	// Build a synthetic root invocation preserving the package manager so
	// resolveDelegatedNPMScripts expands pre/main/post and transitive callees cleanly.
	mgr := ref.DelegatedPkgManager
	if mgr == "" {
		mgr = "npm"
	}
	var synArgs []string
	if isNPM && ref.DelegatedPkgScript == "start" {
		synArgs = []string{"npm", "start"}
	} else {
		synArgs = []string{mgr, "run", ref.DelegatedPkgScript}
	}
	if len(ref.DelegatedPkgExtraArgs) > 0 {
		synArgs = append(synArgs, "--")
		synArgs = append(synArgs, ref.DelegatedPkgExtraArgs...)
	}
	var cmdBuf strings.Builder
	for i, a := range synArgs {
		if i > 0 {
			cmdBuf.WriteByte(' ')
		}
		cmdBuf.WriteString(quoteShellArg(a, ref.CaseInsensitive, true))
	}

	delegated, scriptShells, nodeOpts, hasDynamic, badDelErr := resolveDelegatedNPMScripts(cmdBuf.String(), scripts, ref.CaseInsensitive)
	var covErr error
	if badDelErr != nil {
		covErr = badDelErr
	} else if hasDynamic {
		covErr = fmt.Errorf("%s (%s) delegated script %q in %s uses dynamic or workspace selector", ref.Manifest, ref.HookName, ref.DelegatedPkgScript, pkgPath)
	}

	pkgDir := path.Dir(pkgPath)
	if pkgDir == "." {
		pkgDir = ""
	}
	var resolved []ResolvedDelegatedScript
	var childRefs []HookRef
	budgetHit := false

	// Reconstruct devcontainer mount table when the delegated script runs inside a container.
	var dcTable devcontainerMountTable
	if ref.DelegatedIsContainer && ref.DevcontainerWorkspaceTarget != "" {
		wsSrc := ref.DevcontainerWorkspaceSource
		if wsSrc == "" {
			wsSrc = "."
		}
		dcTable = devcontainerMountTable{
			workspaceTarget:    ref.DevcontainerWorkspaceTarget,
			containerCWD:       ref.DevcontainerBaseDir,
			mappedWorkspaceDir: pkgDir,
			mounts: []devcontainerMount{{
				target:     ref.DevcontainerWorkspaceTarget,
				repoSource: wsSrc,
				isRepo:     true,
			}},
		}
		if dcTable.containerCWD == "" {
			dcTable.containerCWD = ref.DevcontainerWorkspaceTarget
		}
		for _, em := range ref.DevcontainerExtraMounts {
			dcTable.mounts = append(dcTable.mounts, devcontainerMount{
				target:     em.Target,
				repoSource: em.RepoSource,
				isRepo:     em.RepoSource != "",
				unmappable: em.RepoSource == "",
			})
			dcTable.hasExtraMounts = true
		}
	}

	appendTargets := func(hookSuffix string, targets []extractedTarget, tErr error) {
		if tErr != nil && covErr == nil {
			covErr = tErr
		}
		for _, target := range targets {
			if len(childRefs) >= maxRefs {
				budgetHit = true
				return
			}
			childRefs = append(childRefs, HookRef{
				RuleID:                      ref.RuleID,
				Trigger:                     ref.Trigger,
				Manifest:                    ref.Manifest,
				HookName:                    ref.HookName + " -> " + pkgPath + "#" + hookSuffix,
				TargetPath:                  target.path,
				CaseInsensitive:             ref.CaseInsensitive,
				NodeModule:                  target.nodeModule,
				NodeDirOnly:                 target.nodeDirOnly,
				NodeRuntime:                 target.nodeRuntime,
				NodeBaseDir:                 target.nodeBaseDir,
				NodeSpec:                    target.nodeSpec,
				NodeFallback:                target.nodeFallback,
				NodeDirManifest:             target.nodeDirManifest,
				PythonModule:                target.pythonModule,
				PythonPackageOnly:           target.pythonPackageOnly,
				PythonSearchDir:             target.pythonSearchDir,
				PythonArchiveRoot:           target.pythonArchiveRoot,
				DevcontainerContainerPath:   target.devcontainerContainerPath,
				DevcontainerBaseDir:         target.devcontainerBaseDir,
				DevcontainerWorkspaceTarget: target.devcontainerWorkspaceTarget,
				DevcontainerWorkspaceSource: target.devcontainerWorkspaceSource,
				DevcontainerExtraMounts:     target.devcontainerExtraMounts,
			})
		}
	}

	for _, d := range delegated {
		resolved = append(resolved, ResolvedDelegatedScript{
			Name:        d.name,
			RawBody:     d.body,
			SafeBody:    redactCommandSecrets(d.body),
			Fingerprint: sha256Hex(d.body),
		})
		if budgetHit {
			continue
		}
		if ref.DelegatedIsContainer && dcTable.workspaceTarget != "" {
			cwdBase := strings.TrimPrefix(dcTable.containerCWD, "/")
			relTargets, ambigErr := extractLocalScriptTargets(d.body, cwdBase, cwdBase, false, false, true, true)
			absTargets, absErr := extractAbsoluteContainerTargets(d.body)
			if ambigErr == nil {
				ambigErr = absErr
			}
			mapped, mapErr := dcTable.mapHookTargets(relTargets, absTargets)
			if ambigErr == nil {
				ambigErr = mapErr
			}
			appendTargets("scripts."+d.name, mapped, ambigErr)
		} else {
			targets, ambigErr := extractLocalScriptTargets(d.body, pkgDir, pkgDir, ref.CaseInsensitive, !ref.CaseInsensitive, false, true)
			appendTargets("scripts."+d.name, targets, ambigErr)
		}
	}

	for _, shPath := range scriptShells {
		if budgetHit {
			break
		}
		if strings.Contains(shPath, "$") || strings.HasPrefix(shPath, "~") {
			if covErr == nil {
				covErr = fmt.Errorf("%s (%s) delegated script configures unresolvable --script-shell", ref.Manifest, ref.HookName)
			}
			continue
		}
		if ref.DelegatedIsContainer && dcTable.workspaceTarget != "" {
			cwdBase := strings.TrimPrefix(dcTable.containerCWD, "/")
			var relTargets, absTargets []extractedTarget
			var tErr error
			if strings.HasPrefix(shPath, "/") {
				absTargets, tErr = extractAbsoluteContainerTargetsFromArgs([]string{shPath}, true)
			} else {
				relTargets, tErr = extractLocalScriptTargetsFromArgs([]string{shPath}, cwdBase, cwdBase, true, false, false, true, true)
			}
			mapped, mapErr := dcTable.mapHookTargets(relTargets, absTargets)
			if tErr == nil {
				tErr = mapErr
			}
			appendTargets("scripts."+ref.DelegatedPkgScript+"(--script-shell)", mapped, tErr)
		} else {
			targets, ambigErr := extractLocalScriptTargetsFromArgs([]string{shPath}, pkgDir, pkgDir, true, ref.CaseInsensitive, !ref.CaseInsensitive, false, true)
			appendTargets("scripts."+ref.DelegatedPkgScript+"(--script-shell)", targets, ambigErr)
		}
	}
	for _, optVal := range nodeOpts {
		if budgetHit {
			break
		}
		preloads, unres := extractNodePreloadTargets(optVal, ref.CaseInsensitive)
		if unres && covErr == nil {
			covErr = fmt.Errorf("%s (%s) delegated script configures unresolvable --node-options preload", ref.Manifest, ref.HookName)
		}
		for _, preload := range preloads {
			if budgetHit {
				break
			}
			if ref.DelegatedIsContainer && dcTable.workspaceTarget != "" {
				cwdBase := strings.TrimPrefix(dcTable.containerCWD, "/")
				relTargets, ambigErr := extractLocalScriptTargetsFromArgs([]string{"node", preload}, cwdBase, cwdBase, true, false, false, true, true)
				mapped, mapErr := dcTable.mapHookTargets(relTargets, nil)
				if ambigErr == nil {
					ambigErr = mapErr
				}
				appendTargets("scripts."+ref.DelegatedPkgScript+"(--node-options)", mapped, ambigErr)
			} else {
				targets, ambigErr := extractLocalScriptTargetsFromArgs([]string{"node", preload}, pkgDir, pkgDir, true, ref.CaseInsensitive, !ref.CaseInsensitive, false, true)
				appendTargets("scripts."+ref.DelegatedPkgScript+"(--node-options)", targets, ambigErr)
			}
		}
	}

	return resolved, dedupHookRefs(childRefs), budgetHit, covErr
}
