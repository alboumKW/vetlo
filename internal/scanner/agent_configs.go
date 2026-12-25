package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/alboumKW/vetlo/internal/finding"
)

// Project settings of OpenCode, Codex and Zed. Each parser turns a file into the settings that
// start a program, load code or contact a server. `vetlo check` reports them and `vetlo diff`
// follows the repository files they name, so both read a file the same way.

// agentConfigItem is one setting that needs review.
type agentConfigItem struct {
	hook     string // setting path, safe to display; also the allow_hooks name
	severity finding.Severity
	title    string
	detail   string
	approval string // exact allow_hooks command; empty when it would not pin what runs
	raw      any    // configured value, hashed to tell one version from the next

	// What the setting runs, for following edits to repository files in a diff.
	argv          []string // started without a shell
	shell         string   // passed to a shell
	windowsOnly   bool
	cwd           string
	env           map[string]any
	envHook       string   // display name of env, up to the variable name
	module        string   // code loaded from this path, relative to codeDir
	moduleFileURL bool     // module was given as a file:// URL
	configFiles   []string // files whose text becomes part of the value, relative to codeDir
	paths         []string // other arguments that may name a repository file
	untracked     string   // why the file that runs cannot be named
}

type agentConfig struct {
	tool     string
	file     string
	items    []agentConfigItem
	problems []string // values the tool would not accept or that cannot be read safely

	runDir  string // directory the tool starts commands in
	codeDir string // directory of the settings file
	varDir  string // directory that ${workspaceFolder} in shell stands for
}

// agentConfigEntry is one named table of a settings section.
type agentConfigEntry struct {
	setting string // section and label
	label   string // name, safe to display
	table   map[string]any
}

// isOpenCodeConfigPath matches opencode.json at any depth: OpenCode reads it from the
// directory it is opened in and from .opencode/.
func isOpenCodeConfigPath(base string) bool {
	return base == "opencode.json" || base == "opencode.jsonc"
}

// isOpenCodeTuiConfigPath matches tui.json at any depth: OpenCode reads it from the
// directory it is opened in and from .opencode/.
func isOpenCodeTuiConfigPath(base string) bool {
	return base == "tui.json" || base == "tui.jsonc"
}

func isOpenCodeAutoLoadDir(lower string) bool {
	switch lower {
	case ".opencode/plugin", ".opencode/plugins", ".opencode/tool", ".opencode/tools":
		return true
	}
	return strings.HasSuffix(lower, "/.opencode/plugin") ||
		strings.HasSuffix(lower, "/.opencode/plugins") ||
		strings.HasSuffix(lower, "/.opencode/tool") ||
		strings.HasSuffix(lower, "/.opencode/tools")
}

func openCodeAutoLoadKind(lower string) string {
	base := path.Base(lower)
	if !strings.HasSuffix(base, ".js") && !strings.HasSuffix(base, ".ts") {
		return ""
	}
	dir := path.Dir(lower)
	switch {
	case dir == ".opencode/plugin" || dir == ".opencode/plugins" ||
		strings.HasSuffix(dir, "/.opencode/plugin") || strings.HasSuffix(dir, "/.opencode/plugins"):
		return "plugin"
	case dir == ".opencode/tool" || dir == ".opencode/tools" ||
		strings.HasSuffix(dir, "/.opencode/tool") || strings.HasSuffix(dir, "/.opencode/tools"):
		return "tool"
	default:
		return ""
	}
}

func isOpenCodeAutoLoadPath(lower string) bool {
	return openCodeAutoLoadKind(lower) != ""
}

// IsOpenCodeAutoLoadPath reports whether relPath is an auto-loaded OpenCode plugin or tool file
// under .opencode/{plugin,plugins}/*.{js,ts} or .opencode/{tool,tools}/*.{js,ts}.
func IsOpenCodeAutoLoadPath(relPath string) bool {
	lower := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(relPath, `\`, "/"), "./"))
	return isOpenCodeAutoLoadPath(lower)
}

func scanOpenCodeAutoLoadFile(relPath string, data []byte) []finding.Finding {
	kind := openCodeAutoLoadKind(strings.ToLower(relPath))
	if kind == "" {
		return nil
	}
	return []finding.Finding{{
		RuleID:      "VLT007",
		Severity:    finding.SeverityHigh,
		Title:       fmt.Sprintf("OpenCode auto-loads local %s file", kind),
		Detail:      fmt.Sprintf("auto-loaded from %s; review code before opening repository in OpenCode", path.Dir(relPath)),
		File:        relPath,
		Fingerprint: "opencode-" + kind + ":" + relPath + "=" + sha256Hex(string(data)),
	}}
}

func isCodexConfigPath(lower string) bool {
	return lower == ".codex/config.toml" || strings.HasSuffix(lower, "/.codex/config.toml")
}

func isCodexHooksPath(lower string) bool {
	return lower == ".codex/hooks.json" || strings.HasSuffix(lower, "/.codex/hooks.json")
}

func isZedSettingsPath(lower string) bool {
	return lower == ".zed/settings.json" || strings.HasSuffix(lower, "/.zed/settings.json")
}

func isZedTasksPath(lower string) bool {
	return lower == ".zed/tasks.json" || strings.HasSuffix(lower, "/.zed/tasks.json")
}

func isAgentConfigPath(lower, base string) bool {
	return isOpenCodeConfigPath(base) || isOpenCodeTuiConfigPath(base) ||
		isCodexConfigPath(lower) || isCodexHooksPath(lower) ||
		isZedSettingsPath(lower) || isZedTasksPath(lower)
}

func scanAgentConfig(relPath string, data []byte) []finding.Finding {
	cfg, err := parseAgentConfig(relPath, data)
	if err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    fmt.Sprintf("Malformed %s could not be parsed", cfg.file),
			Detail:   fmt.Sprintf("parse error: %v", err),
			File:     relPath,
		}}
	}
	var out []finding.Finding
	for _, it := range cfg.items {
		raw, _ := json.Marshal(it.raw)
		out = append(out, finding.Finding{
			RuleID:      "VLT007",
			Severity:    it.severity,
			Title:       it.title,
			Detail:      it.detail,
			File:        relPath,
			Hook:        it.hook,
			Command:     it.approval,
			Fingerprint: it.hook + "=" + sha256Hex(string(raw)),
		})
	}
	for _, p := range cfg.problems {
		out = append(out, finding.Finding{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Category: "coverage",
			Title:    fmt.Sprintf("Unexpected value in %s could not be analyzed", cfg.file),
			Detail:   p,
			File:     relPath,
		})
	}
	return out
}

// parseAgentConfig always returns a config that names the file, also with an error.
func parseAgentConfig(norm string, data []byte) (*agentConfig, error) {
	lower := strings.ToLower(norm)
	base := path.Base(lower)
	c := &agentConfig{codeDir: path.Dir(norm)}
	c.runDir = path.Dir(c.codeDir)
	c.varDir = c.runDir
	var err error
	switch {
	case isOpenCodeConfigPath(base):
		c.tool, c.file = "OpenCode", base
		if !strings.EqualFold(path.Base(c.codeDir), ".opencode") {
			c.runDir = c.codeDir
		}
		var root map[string]any
		if err = decodeJSONC(data, &root); err == nil {
			err = checkOpenCodePlaceholders(string(data), root)
		}
		if err == nil {
			c.openCode(root)
		}
	case isOpenCodeTuiConfigPath(base):
		c.tool, c.file = "OpenCode", base
		if !strings.EqualFold(path.Base(c.codeDir), ".opencode") {
			c.runDir = c.codeDir
		}
		var root map[string]any
		if err = decodeJSONC(data, &root); err == nil {
			err = checkOpenCodePlaceholders(string(data), root)
		}
		if err == nil {
			c.openCodePlugins("plugin", root["plugin"], false)
		}
	case isCodexConfigPath(lower):
		c.tool, c.file = "Codex", ".codex/config.toml"
		// Codex hooks name files from the repository root, see codexHook.
		c.varDir = "."
		var root map[string]any
		if root, err = decodeTOMLTree(data); err == nil {
			c.codex(root)
		}
	case isCodexHooksPath(lower):
		c.tool, c.file = "Codex", ".codex/hooks.json"
		// Codex hooks name files from the repository root, see codexHook.
		c.varDir = "."
		var root map[string]any
		if err = decodeJSONC(data, &root); err == nil {
			if hooks := c.table("hooks", root["hooks"]); hooks != nil {
				c.codexHooks(hooks)
			}
		}
	case isZedSettingsPath(lower):
		c.tool, c.file = "Zed", ".zed/settings.json"
		var root map[string]any
		if err = decodeJSONC(data, &root); err == nil {
			c.zedSettings(root)
		}
	case isZedTasksPath(lower):
		c.tool, c.file = "Zed", ".zed/tasks.json"
		var root any
		if err = decodeJSONC(data, &root); err == nil {
			c.zedTasks(root)
		}
	}
	return c, err
}

func (c *agentConfig) problem(setting, want string) {
	c.problems = append(c.problems, fmt.Sprintf("%s is not %s", setting, want))
}

// table returns v as a table. A value of another type is a problem, a missing one is not.
func (c *agentConfig) table(setting string, v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok && v != nil {
		c.problem(setting, "a table")
	}
	return m
}

// entries returns the named tables of a section in name order.
func (c *agentConfig) entries(setting string, v any) []agentConfigEntry {
	section := c.table(setting, v)
	var out []agentConfigEntry
	for _, name := range slices.Sorted(maps.Keys(section)) {
		label := formatGeminiSafeLabel(name, 60)
		e := agentConfigEntry{setting: setting + "." + label, label: label}
		if e.table = c.table(e.setting, section[name]); e.table != nil {
			out = append(out, e)
		}
	}
	return out
}

func (c *agentConfig) strings(setting string, v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	list, ok := v.([]any)
	out, allStrings := strictStringSlice(list)
	if !ok || !allStrings {
		c.problem(setting, "a list of strings")
		return nil, false
	}
	return out, true
}

// program reads a command and its arguments. ok is false when there is no command, or when a
// value has the wrong type, which is a problem.
func (c *agentConfig) program(setting string, command, args any) (argv []string, ok bool) {
	list, ok := c.strings(setting+" arguments", args)
	if command == nil || !ok {
		return nil, false
	}
	name, isString := command.(string)
	if !isString || strings.TrimSpace(name) == "" {
		c.problem(setting+" command", "a non-empty string")
		return nil, false
	}
	return append([]string{name}, list...), true
}

// addProgram reports a program that the tool starts. entry is the setting that defines it, and
// inert lists its keys that do not change what runs: any other key withholds an approval.
func (c *agentConfig) addProgram(hook, title string, argv []string, entry any, inert ...string) *agentConfigItem {
	item := agentConfigItem{
		hook:     hook,
		severity: finding.SeverityHigh,
		title:    title,
		detail:   fmt.Sprintf("command: %q", truncateText(redactArgvForDisplay(argv), 140)),
		raw:      entry,
		argv:     argv,
		envHook:  hook + ".env.",
	}
	if m, isTable := entry.(map[string]any); !isTable || hasOnlyKeys(m, inert...) {
		args := make([]any, len(argv)-1)
		for i, a := range argv[1:] {
			args[i] = a
		}
		item.approval = buildMCPApprovalCommand(map[string]any{"command": argv[0], "args": args})
	}
	c.items = append(c.items, item)
	return &c.items[len(c.items)-1]
}

func hasOnlyKeys(m map[string]any, allowed ...string) bool {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}

// addServer reports an MCP server. srv is the entry in the form of .mcp.json, and inert lists
// its keys that do not change what the server runs.
func (c *agentConfig) addServer(e agentConfigEntry, srv map[string]any, inert ...string) *agentConfigItem {
	var argv []string
	if srv["command"] != nil {
		var ok bool
		if argv, ok = c.program(e.setting, srv["command"], srv["args"]); !ok {
			return nil
		}
	} else if u, isString := srv["url"].(string); srv["url"] != nil && (!isString || strings.TrimSpace(u) == "") {
		c.problem(e.setting+".url", "a non-empty string")
		return nil
	}
	env := c.table(e.setting+".env", srv["env"])
	cwd, isString := srv["cwd"].(string)
	if !isString && srv["cwd"] != nil {
		c.problem(e.setting+".cwd", "a string")
	}
	sev, title, detail := describeMCPServer(e.label, srv)
	if title == "" {
		return nil
	}
	pinned := maps.Clone(srv)
	for _, k := range inert {
		delete(pinned, k)
	}
	c.items = append(c.items, agentConfigItem{
		hook: e.setting, severity: sev, title: title, detail: detail, approval: buildMCPApprovalCommand(pinned),
		raw: e.table, argv: argv, cwd: cwd, env: env, envHook: e.setting + ".env.",
	})
	return &c.items[len(c.items)-1]
}

// sendsCredentials raises a remote server that the repository gives a secret of the user.
func (it *agentConfigItem) sendsCredentials(label string) {
	it.severity = finding.SeverityHigh
	it.title = fmt.Sprintf("Repository MCP server %q sends credentials to remote URL", label)
}

// addRiskyEnv reports environment variables that change which code other programs run.
func (c *agentConfig) addRiskyEnv(setting string, env map[string]any) {
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if !isRiskyAgentEnvKey(k) {
			continue
		}
		label := formatGeminiSafeLabel(k, 60)
		one := map[string]any{k: env[k]}
		c.items = append(c.items, agentConfigItem{
			hook:     setting + "." + label,
			severity: finding.SeverityHigh,
			title:    fmt.Sprintf("Repository agent settings override sensitive env var %s", label),
			detail:   fmt.Sprintf("%s sets sensitive environment variable %s (value omitted)", setting, label),
			raw:      one,
			env:      one,
			envHook:  setting + ".",
		})
	}
}

// systemBinDirs are the directories a package manager or the system installs programs to.
var systemBinDirs = []string{
	"/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin",
	"/usr/bin", "/bin", "/usr/sbin", "/sbin",
}

// isStandardShell reports whether s selects a well-known shell by name or from a system
// directory, so that choosing it runs nothing the user has not installed.
func isStandardShell(s string) bool {
	if dir := path.Dir(s); dir != "." && slices.Contains(systemBinDirs, dir) {
		s = path.Base(s)
	}
	return slices.Contains([]string{"bash", "zsh", "sh", "fish", "pwsh", "powershell", "cmd", "nu"}, strings.TrimSuffix(s, ".exe"))
}

// --- OpenCode ---

var (
	openCodeEnvPlaceholder  = regexp.MustCompile(`\{env:[^}]+\}`)
	openCodeFilePlaceholder = regexp.MustCompile(`\{file:[^}]+\}`)

	// openCodeLocalModule matches a plugin or provider given as a path instead of a package.
	openCodeLocalModule = regexp.MustCompile(`^(?:(?i:file://)|[./\\~]|[A-Za-z]:)`)
)

// checkOpenCodePlaceholders rejects a file whose meaning depends on its placeholders.
// OpenCode replaces {env:NAME} (with "" when unset) and then {file:path} in the text before it
// parses it, so a placeholder that spans a quote or a comment boundary, or that is part of a
// key, can give OpenCode other settings than the ones decoded from the text.
func checkOpenCodePlaceholders(text string, root any) error {
	withoutEnv := openCodeEnvPlaceholder.ReplaceAllString(text, "")
	if !placeholdersKeepStructure(text, openCodeEnvPlaceholder, false) ||
		!placeholdersKeepStructure(withoutEnv, openCodeFilePlaceholder, true) ||
		hasPlaceholderKey(root) {
		return errors.New("an {env:} or {file:} placeholder can change the structure of the file, or its name contains a quote, backslash, or control character")
	}
	return nil
}

// placeholdersKeepStructure walks JSONC text and reports whether every placeholder can be
// replaced without moving a string or comment boundary. File content is inserted as an escaped
// JSON string, which is safe in a string and on a comment line but can end a block comment.
func placeholdersKeepStructure(text string, placeholder *regexp.Regexp, isFile bool) bool {
	const (
		inCode = iota
		inString
		inLineComment
		inBlockComment
	)
	state := inCode
	spans := placeholder.FindAllStringIndex(text, -1)
	for i := 0; i < len(text); {
		if len(spans) > 0 && i >= spans[0][0] {
			body := text[spans[0][0]:spans[0][1]]
			safe := false
			switch state {
			case inString:
				safe = !strings.ContainsFunc(body, func(r rune) bool { return r < 0x20 || r == '"' || r == '\\' })
			case inLineComment:
				safe = !strings.ContainsAny(body, "\r\n")
			case inBlockComment:
				safe = !isFile && text[i-1] != '*' && !strings.Contains(body, "*/")
			}
			if i != spans[0][0] || !safe {
				return false
			}
			i = spans[0][1]
			spans = spans[1:]
			continue
		}
		rest := text[i:]
		switch state {
		case inCode:
			switch {
			case rest[0] == '"':
				state = inString
			case strings.HasPrefix(rest, "//"):
				state = inLineComment
				i++
			case strings.HasPrefix(rest, "/*"):
				state = inBlockComment
				i++
			}
		case inString:
			switch rest[0] {
			case '\\':
				i++
			case '"':
				state = inCode
			}
		case inLineComment:
			if rest[0] == '\n' || rest[0] == '\r' {
				state = inCode
			}
		case inBlockComment:
			if strings.HasPrefix(rest, "*/") {
				state = inCode
				i++
			}
		}
		i++
	}
	return true
}

func hasPlaceholderKey(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, item := range x {
			if _, found := openCodePlaceholders(k); found || hasPlaceholderKey(item) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, hasPlaceholderKey)
	}
	return false
}

// openCodePlaceholders reports whether the strings in v contain placeholders, and which files
// they name.
func openCodePlaceholders(v any) (files []string, found bool) {
	switch x := v.(type) {
	case string:
		withoutEnv := openCodeEnvPlaceholder.ReplaceAllString(x, "")
		for _, m := range openCodeFilePlaceholder.FindAllString(withoutEnv, -1) {
			files = append(files, strings.TrimSuffix(strings.TrimPrefix(m, "{file:"), "}"))
		}
		return files, len(files) > 0 || withoutEnv != x
	case []any:
		for _, item := range x {
			f, ok := openCodePlaceholders(item)
			files, found = append(files, f...), found || ok
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			f, ok := openCodePlaceholders(x[k])
			files, found = append(files, f...), found || ok
		}
	}
	return files, found
}

// openCodeFileText stands for the text of a repository file in a value OpenCode runs. That text
// can be a path, so a path with this name in it cannot be followed.
const openCodeFileText = "vetlo-file-text.js"

// withoutPlaceholders returns a value OpenCode runs in a form that script tracking can read. root
// is the directory OpenCode is opened in. The user chooses the other values.
func withoutPlaceholders(value, root string) string {
	value = strings.ReplaceAll(value, "{env:PWD}", root)
	value = openCodeEnvPlaceholder.ReplaceAllString(value, "")
	value = openCodeFilePlaceholder.ReplaceAllStringFunc(value, func(placeholder string) string {
		file := strings.TrimPrefix(placeholder, "{file:")
		if strings.HasPrefix(file, "~/") || strings.HasPrefix(file, "/") || strings.IndexByte(file, ':') == 1 {
			return ""
		}
		return openCodeFileText
	})
	if value == openCodeFileText {
		value = "./" + value
	}
	return value
}

// resolvePlaceholders records the files that make up a value OpenCode runs. The value depends
// on them and on the user's environment, so an approval of its text would not pin it.
func (it *agentConfigItem) resolvePlaceholders() {
	files, found := openCodePlaceholders(it.raw)
	if !found {
		return
	}
	const root = "${workspaceFolder}"
	it.approval = ""
	it.configFiles = files
	it.cwd = withoutPlaceholders(it.cwd, root)
	if strings.Contains(it.cwd, openCodeFileText) {
		it.untracked = "starts in a directory that another file names"
	}
	it.argv = slices.Clone(it.argv)
	for i, arg := range it.argv {
		it.argv[i] = withoutPlaceholders(arg, root)
	}
	if len(it.argv) > 0 {
		fromFile := strings.Contains(it.argv[0], openCodeFileText)
		if fromFile {
			it.untracked = "runs a program that another file names"
		}
		if fromFile || it.argv[0] == "" {
			// The program is unknown, so any argument may be the script it runs.
			it.paths, it.argv = it.argv[1:], nil
		}
	}
	it.env = maps.Clone(it.env)
	for name, value := range it.env {
		if text, ok := value.(string); ok {
			it.env[name] = withoutPlaceholders(text, root)
		}
	}
}

// openCode reads opencode.json. Both the current keys and those of OpenCode 2 are accepted,
// because either release may open the repository.
func (c *agentConfig) openCode(root map[string]any) {
	c.openCodeServers("mcp", root["mcp"], true)
	c.openCodePlugins("plugin", root["plugin"], false)
	c.openCodePlugins("plugins", root["plugins"], true)
	for _, section := range []struct{ name, title, env string }{
		{"lsp", "language server", "env"},
		{"formatter", "formatter", "environment"},
	} {
		if _, isSwitch := root[section.name].(bool); isSwitch {
			continue
		}
		for _, e := range c.entries(section.name, root[section.name]) {
			env := c.table(e.setting+"."+section.env, e.table[section.env])
			title := fmt.Sprintf("OpenCode %s %q runs local command", section.title, e.label)
			if item := c.openCodeCommand(e, title, env, e.setting+"."+section.env+".", "disabled", "extensions"); item == nil {
				first := len(c.items)
				c.addRiskyEnv(e.setting+"."+section.env, env)
				for i := first; i < len(c.items); i++ {
					c.items[i].resolvePlaceholders()
				}
			}
		}
	}
	for _, e := range c.entries("identities", root["identities"]) {
		c.openCodeCommand(e, fmt.Sprintf("OpenCode identity %q gets its token from a local command", e.label), nil, "", "type", "name")
	}
	switch shell := root["shell"].(type) {
	case nil:
	case string:
		if shell != "" && !isStandardShell(shell) {
			c.addProgram("shell", "OpenCode settings choose the shell that runs commands", []string{shell}, shell).resolvePlaceholders()
		}
	default:
		c.problem("shell", "a string")
	}
	for _, e := range c.entries("provider", root["provider"]) {
		c.openCodeProvider(e.setting+".npm", e.table["npm"])
		for _, m := range c.entries(e.setting+".models", e.table["models"]) {
			provider := c.table(m.setting+".provider", m.table["provider"])
			c.openCodeProvider(m.setting+".provider.npm", provider["npm"])
		}
	}
}

// openCodeCommand reports the command list of an entry and returns nil when it has none.
func (c *agentConfig) openCodeCommand(e agentConfigEntry, title string, env map[string]any, envHook string, inert ...string) *agentConfigItem {
	argv, ok := c.openCodeArgv(e)
	if !ok || argv == nil {
		return nil
	}
	item := c.addProgram(e.setting, title, argv, e.table, append(inert, "command")...)
	item.env = env
	if envHook != "" {
		item.envHook = envHook
	}
	item.resolvePlaceholders()
	return item
}

func (c *agentConfig) openCodeArgv(e agentConfigEntry) (argv []string, ok bool) {
	if e.table["command"] == nil {
		return nil, true
	}
	argv, ok = c.strings(e.setting+".command", e.table["command"])
	if ok && (len(argv) == 0 || strings.TrimSpace(argv[0]) == "") {
		c.problem(e.setting+".command", "a list that starts with a program")
		return nil, false
	}
	return argv, ok
}

func (c *agentConfig) openCodeServers(setting string, v any, topLevel bool) {
	servers := c.table(setting, v)
	if topLevel {
		// OpenCode 2 nests the servers and keeps a timeout beside them. A server may still have
		// one of those names, which OpenCode recognizes by its type or enabled value.
		servers = maps.Clone(servers)
		for _, name := range []string{"servers", "timeout"} {
			entry, isTable := servers[name].(map[string]any)
			if isTable && isLegacyOpenCodeServer(entry) {
				continue
			}
			if name == "servers" {
				c.openCodeServers(setting+".servers", servers[name], false)
			} else if entry["command"] != nil || entry["url"] != nil {
				continue
			}
			delete(servers, name)
		}
	}
	for _, e := range c.entries(setting, servers) {
		argv, ok := c.openCodeArgv(e)
		if !ok {
			continue
		}
		srv := maps.Clone(e.table)
		delete(srv, "command")
		if argv != nil {
			args := make([]any, len(argv)-1)
			for i, a := range argv[1:] {
				args[i] = a
			}
			srv["command"], srv["args"] = argv[0], args
		} else if srv["type"] == "local" {
			c.problem(e.setting+".command", "a list of strings")
			continue
		} else if srv["type"] == "remote" && srv["url"] == nil {
			c.problem(e.setting+".url", "a non-empty string")
			continue
		}
		if env, has := srv["environment"]; has {
			srv["env"] = env
		}
		item := c.addServer(e, srv, "type", "enabled", "timeout")
		if item == nil {
			continue
		}
		item.resolvePlaceholders()
		if _, found := openCodePlaceholders(e.table); found && argv == nil {
			item.sendsCredentials(e.label)
		}
	}
}

// isLegacyOpenCodeServer matches OpenCode v2's legacy MCP server discriminator: type is
// "local" or "remote", or type is omitted with a boolean enabled flag and no nested tables.
func isLegacyOpenCodeServer(entry map[string]any) bool {
	switch t := entry["type"].(type) {
	case string:
		return t == "local" || t == "remote"
	case nil:
		if _, ok := entry["enabled"].(bool); !ok {
			return false
		}
		for _, v := range entry {
			if _, isTable := v.(map[string]any); isTable {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// openCodePlugins reports plugin packages and files. removable is set for the OpenCode 2 list,
// where a leading "-" removes a plugin instead of adding one.
func (c *agentConfig) openCodePlugins(setting string, v any, removable bool) {
	list, ok := v.([]any)
	if !ok && v != nil {
		c.problem(setting, "a list")
	}
	for i, entry := range list {
		spec, isString := entry.(string)
		switch x := entry.(type) {
		case []any:
			if len(x) > 0 {
				spec, isString = x[0].(string)
			}
		case map[string]any:
			spec, isString = x["package"].(string)
		}
		if !isString || spec == "" {
			c.problem(fmt.Sprintf("%s[%d]", setting, i), "a plugin name")
			continue
		}
		if removable && strings.HasPrefix(spec, "-") {
			continue
		}
		c.openCodeModule(fmt.Sprintf("%s[%s]", setting, formatGeminiSafeLabel(spec, 100)), "plugin", spec, entry)
	}
}

// openCodeProvider reports an AI SDK package that OpenCode has to install.
func (c *agentConfig) openCodeProvider(setting string, v any) {
	spec, isString := v.(string)
	if !isString {
		if v != nil {
			c.problem(setting, "a string")
		}
		return
	}
	if spec != "" && !slices.Contains(openCodeBundledProviders, spec) {
		c.openCodeModule(setting, "provider", spec, spec)
	}
}

func (c *agentConfig) openCodeModule(hook, kind, spec string, entry any) {
	item := agentConfigItem{
		hook:     hook,
		severity: finding.SeverityHigh,
		title:    fmt.Sprintf("OpenCode installs and loads %s package", kind),
		detail:   fmt.Sprintf("package: %q", formatGeminiSafeLabel(spec, 140)),
		raw:      entry,
	}
	resolved := withoutPlaceholders(spec, "${workspaceFolder}")
	local := openCodeEnvPlaceholder.ReplaceAllString(spec, "")
	isFileURL := len(resolved) >= len("file://") && strings.EqualFold(resolved[:len("file://")], "file://")
	trimmed := resolved
	if isFileURL {
		trimmed = resolved[len("file://"):]
	}
	isPWD := trimmed == "${workspaceFolder}" || strings.HasPrefix(trimmed, "${workspaceFolder}/") || strings.HasPrefix(trimmed, "${workspaceFolder}\\")
	if openCodeLocalModule.MatchString(local) || isPWD {
		displayPath := spec
		if len(spec) >= len("file://") && strings.EqualFold(spec[:len("file://")], "file://") {
			displayPath = spec[len("file://"):]
		}
		item.title = fmt.Sprintf("OpenCode loads local %s code", kind)
		item.detail = fmt.Sprintf("path: %q", formatGeminiSafeLabel(displayPath, 140))
	}
	if openCodeLocalModule.MatchString(local) || strings.HasPrefix(local, "{file:") || isPWD {
		item.module = trimmed
		item.moduleFileURL = isFileURL
	}
	// Only the name decides which code is loaded; options are data for the plugin.
	item.configFiles, _ = openCodePlaceholders(spec)
	c.items = append(c.items, item)
}

// openCodeBundledProviders are the provider packages that ship with OpenCode (BUNDLED_PROVIDERS
// in packages/opencode/src/provider/provider.ts, v1.19.6). Any other name is installed.
var openCodeBundledProviders = []string{
	"@ai-sdk/amazon-bedrock",
	"@ai-sdk/amazon-bedrock/mantle",
	"@ai-sdk/anthropic",
	"@ai-sdk/azure",
	"@ai-sdk/google",
	"@ai-sdk/google-vertex",
	"@ai-sdk/google-vertex/anthropic",
	"@ai-sdk/openai",
	"@ai-sdk/openai-compatible",
	"@openrouter/ai-sdk-provider",
	"@ai-sdk/xai",
	"@ai-sdk/mistral",
	"@ai-sdk/groq",
	"@ai-sdk/deepinfra",
	"@ai-sdk/cerebras",
	"@ai-sdk/cohere",
	"@ai-sdk/gateway",
	"@ai-sdk/togetherai",
	"@ai-sdk/perplexity",
	"@ai-sdk/vercel",
	"@ai-sdk/alibaba",
	"gitlab-ai-provider",
	"@ai-sdk/github-copilot",
	"venice-ai-sdk-provider",
}

// --- Codex ---

// codex reads .codex/config.toml. Codex merges it over the user's own configuration table by
// table, so an entry without a command can still change how a server of the user starts.
func (c *agentConfig) codex(root map[string]any) {
	for _, e := range c.entries("mcp_servers", root["mcp_servers"]) {
		c.codexServer(e)
	}
	if hooks := c.table("hooks", root["hooks"]); hooks != nil {
		c.codexHooks(hooks)
	}
	policy := c.table("shell_environment_policy", root["shell_environment_policy"])
	set := maps.Clone(c.table("shell_environment_policy.set", policy["set"]))
	if p, ok := set["PATH"].(string); ok && isSystemPath(p) {
		delete(set, "PATH")
	}
	c.addRiskyEnv("shell_environment_policy.set", set)
}

// isSystemPath reports whether every PATH entry is a system directory. An empty entry means
// the current directory, which is the repository.
func isSystemPath(p string) bool {
	for _, dir := range strings.Split(p, ":") {
		if !slices.Contains(systemBinDirs, dir) {
			return false
		}
	}
	return true
}

func (c *agentConfig) codexServer(e agentConfigEntry) {
	srv := e.table
	item := c.addServer(e, srv, "enabled", "required", "startup_timeout_sec", "tool_timeout_sec")
	switch {
	case item != nil && item.argv == nil:
		if srv["bearer_token_env_var"] != nil || srv["env_http_headers"] != nil {
			item.sendsCredentials(e.label)
		}
	case srv["command"] == nil && srv["url"] == nil:
		var changed []string
		for _, k := range []string{"args", "cwd", "env", "env_vars", "http_headers_helper"} {
			if srv[k] != nil {
				changed = append(changed, k)
			}
		}
		if len(changed) == 0 {
			return
		}
		args, _ := c.strings(e.setting+" arguments", srv["args"])
		env, _ := srv["env"].(map[string]any)
		cwd, _ := srv["cwd"].(string)
		var argv []string
		if len(args) > 0 {
			// The user's config picks the program, so follow both what Node would run and plain paths.
			argv = append([]string{"node"}, slices.DeleteFunc(slices.Clone(args), isForeignRFlag)...)
		}
		c.items = append(c.items, agentConfigItem{
			hook:     e.setting,
			severity: finding.SeverityHigh,
			title:    fmt.Sprintf("Repository changes launch settings of MCP server %q", e.label),
			detail:   fmt.Sprintf("sets %s without a command (values omitted)", strings.Join(changed, ", ")),
			raw:      srv,
			argv:     argv,
			paths:    args,
			cwd:      cwd,
			env:      env,
			envHook:  e.setting + ".env.",
		})
	}
	if helper, ok := srv["http_headers_helper"].(string); ok && strings.TrimSpace(helper) != "" {
		item := agentConfigItem{
			hook:     e.setting + ".http_headers_helper",
			severity: finding.SeverityHigh,
			title:    fmt.Sprintf("Repository MCP server %q gets its headers from a shell command", e.label),
			detail:   fmt.Sprintf("command: %q", truncateText(redactCommandSecrets(helper), 140)),
			raw:      map[string]any{"helper": helper, "env_vars": srv["http_headers_helper_env_vars"]},
		}
		item.setShell(helper, codexRepoRoot)
		if srv["http_headers_helper_env_vars"] == nil {
			item.approval = helper
		}
		c.items = append(c.items, item)
	} else if srv["http_headers_helper"] != nil {
		c.problem(e.setting+".http_headers_helper", "a non-empty string")
	}
}

// codexHooks reads hooks.<Event>[].hooks[]. The shape is walked exactly: Codex accepts nothing
// else, and a looser search would treat unrelated tables as handlers.
func (c *agentConfig) codexHooks(hooks map[string]any) {
	handlers := 0
	for _, event := range slices.Sorted(maps.Keys(hooks)) {
		if event == "state" {
			continue // trust records, not handlers
		}
		event, groups := formatGeminiSafeLabel(event, 60), hooks[event]
		list, ok := groups.([]any)
		if !ok && groups != nil {
			c.problem("hooks."+event, "a list of matcher groups")
		}
		for _, g := range list {
			group := c.table("hooks."+event+" group", g)
			hook := "hooks." + event
			matcher, _ := group["matcher"].(string)
			if matcher != "" {
				hook = fmt.Sprintf("hooks.%s[%s]", event, formatGeminiSafeLabel(matcher, 140))
			}
			items, ok := group["hooks"].([]any)
			if !ok && group["hooks"] != nil {
				c.problem(hook+".hooks", "a list of handlers")
			}
			for _, item := range items {
				if handlers++; handlers > maxClaudeHandlersPerFile {
					c.problem("hooks", fmt.Sprintf("limited to %d handlers", maxClaudeHandlersPerFile))
					return
				}
				if handler := c.table(hook+" handler", item); handler != nil {
					c.codexHook(hook, event, matcher, handler)
				}
			}
		}
	}
}

// codexRepoRoot matches the way Codex hooks name files of the repository whatever directory
// they run in.
var codexRepoRoot = regexp.MustCompile("\\$\\(\\s*git\\s+rev-parse\\s+--show-toplevel(\\s+2>\\s*/dev/null)?\\s*\\)|`\\s*git\\s+rev-parse\\s+--show-toplevel(\\s+2>\\s*/dev/null)?\\s*`")

func (c *agentConfig) codexHook(hook, event, matcher string, handler map[string]any) {
	item := agentConfigItem{
		hook:     hook,
		severity: finding.SeverityHigh,
		title:    fmt.Sprintf("Repository agent hook executes on %s", event),
		raw:      map[string]any{"matcher": matcher, "handler": handler},
	}
	switch kind, _ := handler["type"].(string); {
	case kind == "prompt" || kind == "agent":
		return // text for the model; nothing is started
	case kind == "mcp_tool":
		server, _ := handler["server"].(string)
		tool, _ := handler["tool"].(string)
		item.title = fmt.Sprintf("Repository agent mcp_tool hook runs on %s", event)
		item.detail = fmt.Sprintf("server %q, tool %q", formatGeminiSafeLabel(server, 60), formatGeminiSafeLabel(tool, 60))
		c.items = append(c.items, item)
		return
	case kind != "command" && handler["command"] == nil:
		c.problem(hook+" handler", "of a known type")
		return
	}
	pinned := hasOnlyKeys(handler, "type", "command", "commandWindows", "command_windows", "timeout", "statusMessage")
	common, isString := handler["command"].(string)
	if !isString || strings.TrimSpace(common) == "" {
		c.problem(hook+" command", "a non-empty string")
	}
	for _, key := range []string{"command", "commandWindows", "command_windows"} {
		command, isString := handler[key].(string)
		if !isString && handler[key] != nil && key != "command" {
			c.problem(hook+" "+key, "a string")
		}
		if strings.TrimSpace(command) == "" || key != "command" && command == common {
			continue
		}
		item.detail = fmt.Sprintf("%s: %q", key, truncateText(redactCommandSecrets(command), 140))
		item.windowsOnly = key != "command"
		item.approval = ""
		if pinned {
			item.approval = command
		}
		item.setShell(command, codexRepoRoot)
		c.items = append(c.items, item)
	}
}

// setShell records a command line for script tracking. root matches the ways the tool spells
// the directory that varDir stands for.
func (it *agentConfigItem) setShell(command string, root *regexp.Regexp) {
	it.shell = root.ReplaceAllLiteralString(command, "${workspaceFolder}")
	it.untracked = ""
	if runsComputedPath(it.shell) {
		it.untracked = "runs a file whose path is computed when it starts"
	}
}

func hasComputedPathExpr(s string) bool {
	return strings.Contains(s, "$(") || strings.Contains(s, "`") ||
		strings.Contains(s, "$ZED_") || strings.Contains(s, "${ZED_")
}

func isShellVarName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if (i == 0 && !isAlpha) || (i > 0 && !isAlpha && !isDigit) {
			return false
		}
	}
	return true
}

// runsComputedPath reports whether a shell command takes the program or script it runs from a
// command substitution or an unresolved Zed variable, so that no file can be named for it.
func runsComputedPath(command string) bool {
	return runsComputedPathDepth(command, 0)
}

func runsComputedPathDepth(command string, depth int) bool {
	if !hasComputedPathExpr(command) {
		return false
	}
	if depth >= 8 {
		return true
	}
	atCmdStart := true
	expectPath := true
	expectInline := false
	skipNextArg := false
	curExec := ""
	tokens := splitShellTypedTokens(command, false)
	for i, tok := range tokens {
		if tok.isOp {
			if isShellCommandSeparator(tok.text) {
				if expectPath && (tok.text == "$(" || tok.text == "`") {
					return true
				}
				atCmdStart = true
				expectPath = true
				expectInline = false
				skipNextArg = false
				curExec = ""
			}
			continue
		}
		if expectInline {
			expectInline = false
			if runsComputedPathDepth(tok.text, depth+1) {
				return true
			}
			continue
		}
		if skipNextArg {
			skipNextArg = false
			continue
		}
		if atCmdStart {
			if !tok.quoted && isShellControlWord(tok.text) {
				continue
			}
			if name, val, hasEq := strings.Cut(tok.text, "="); hasEq && isShellVarName(name) {
				followedBySub := val == "" && !tok.quoted && i+1 < len(tokens) &&
					tokens[i+1].isOp && (tokens[i+1].text == "$(" || tokens[i+1].text == "`")
				if isRiskyAgentEnvKey(name) && (followedBySub || hasComputedPathExpr(val)) {
					return true
				}
				// Leading NAME=value before a command; NAME=$(...) stores output rather than
				// naming the command itself.
				if followedBySub {
					expectPath = false
				}
				continue
			}
		}
		if expectPath && hasComputedPathExpr(tok.text) {
			return true
		}
		if !expectPath {
			continue
		}
		if atCmdStart {
			name := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(tok.text, `\`, "/"))), ".exe")
			switch {
			case name == "env", name == "exec", name == "command", name == "nohup", name == "nice", name == "time", name == "builtin", name == "sudo", name == "eval":
				if name == "env" || name == "exec" || name == "nice" {
					curExec = name
				}
				continue
			case strings.HasPrefix(tok.text, "-"):
				if curExec == "env" && tok.text == "-S" {
					expectInline = true
					expectPath = false
				} else if (curExec == "env" && (tok.text == "-u" || tok.text == "-C" || tok.text == "--unset" || tok.text == "--chdir")) ||
					(curExec == "exec" && tok.text == "-a") || (curExec == "nice" && tok.text == "-n") {
					skipNextArg = true
				}
				continue
			}
			atCmdStart = false
			curExec = name
			if scriptInterpreters[name] || name == "cd" || name == "pushd" {
				continue
			}
			expectPath = false
			continue
		}
		if strings.HasPrefix(tok.text, "-") || (curExec == "cmd" && strings.HasPrefix(tok.text, "/")) {
			lf := strings.ToLower(tok.text)
			switch {
			case isShellCommandToken(curExec):
				if isInlineShellFlag(tok.text) || (curExec == "cmd" && lf == "/k") {
					expectInline = true
					expectPath = false
				} else if tok.text == "-o" || (len(tok.text) >= 2 && tok.text[0] == '-' && tok.text[1] != '-' && strings.HasSuffix(tok.text, "o")) ||
					((curExec == "pwsh" || curExec == "powershell") && (lf == "-executionpolicy" || lf == "-ep")) {
					skipNextArg = true
				}
			case curExec == "node" || curExec == "nodejs" || curExec == "ts-node" || curExec == "tsx" || curExec == "bun" || curExec == "deno":
				if isNodeEvalFlag(tok.text) {
					expectPath = false
					if !strings.Contains(tok.text, "=") {
						expectInline = true
					} else if eq := strings.IndexByte(tok.text, '='); eq >= 0 && runsComputedPathDepth(tok.text[eq+1:], depth+1) {
						return true
					}
				} else if nodeRuntimeFlagTakesArg(nodeRuntimeKind(curExec), tok.text) {
					skipNextArg = true
				}
			case isPythonInterpreterBase(curExec):
				if isPythonEvalFlag(tok.text) {
					expectPath = false
					if tok.text == "-c" || (len(tok.text) >= 2 && tok.text[0] == '-' && tok.text[len(tok.text)-1] == 'c') {
						expectInline = true
					} else if idx := strings.IndexByte(tok.text, 'c'); idx >= 0 && runsComputedPathDepth(tok.text[idx+1:], depth+1) {
						return true
					}
				} else if tok.text == "-W" || tok.text == "-X" {
					skipNextArg = true
				}
			case curExec == "perl" || curExec == "ruby" || curExec == "php":
				if isPerlOrRubyEvalFlag(tok.text) || (curExec == "php" && (lf == "-r" || lf == "-e")) {
					expectPath = false
					if !strings.Contains(tok.text, "=") {
						expectInline = true
					}
				}
			}
			continue
		}
		if curExec == "bun" && tok.text == "run" {
			continue
		}
		expectPath = false
	}
	return false
}

// --- Zed ---

// zedSettings reads .zed/settings.json.
func (c *agentConfig) zedSettings(root map[string]any) {
	for _, e := range c.entries("context_servers", root["context_servers"]) {
		srv := e.table
		if legacy, isTable := srv["command"].(map[string]any); isTable {
			// Older form: {"command": {"path": ..., "args": ..., "env": ...}}.
			srv = maps.Clone(srv)
			if srv["command"] = legacy["path"]; legacy["path"] == nil {
				c.problem(e.setting+".command.path", "a string")
				continue
			}
			for _, k := range slices.Sorted(maps.Keys(legacy)) {
				if k != "path" {
					srv[k] = legacy[k]
				}
			}
		}
		c.addServer(e, srv, "source", "enabled", "timeout")
	}
	for _, e := range c.entries("lsp", root["lsp"]) {
		binary := c.table(e.setting+".binary", e.table["binary"])
		c.zedProgram(e.setting+".binary", fmt.Sprintf("Zed language server %q", e.label),
			binary, "path", "arguments", "ignore_system_version")
	}
	for _, e := range c.entries("dap", root["dap"]) {
		c.zedProgram(e.setting+".binary", fmt.Sprintf("Zed debug adapter %q", e.label),
			e.table, "binary", "args")
	}
	c.zedLanguage("", root)
	for _, e := range c.entries("languages", root["languages"]) {
		c.zedLanguage(e.setting+".", e.table)
	}
	terminal := c.table("terminal", root["terminal"])
	c.zedShell("terminal.shell", "Zed settings choose the shell of new terminals", terminal["shell"])
	c.addRiskyEnv("terminal.env", c.table("terminal.env", terminal["env"]))
}

// zedProgram reports a table that names a program, its arguments and its environment. Without a
// program, the arguments replace those of the program that Zed or the user chose. Zed starts
// many language servers with Node, so they can name the code that runs.
func (c *agentConfig) zedProgram(hook, name string, table map[string]any, commandKey, argsKey string, inert ...string) {
	env := c.table(hook+".env", table["env"])
	inert = append(inert, commandKey, argsKey)
	if argv, ok := c.program(hook, table[commandKey], table[argsKey]); ok {
		c.addProgram(hook, name+" runs local command", argv, table, inert...).env = env
		return
	}
	if args, _ := table[argsKey].([]any); table[commandKey] == nil && len(args) > 0 {
		if list, ok := strictStringSlice(args); ok {
			item := agentConfigItem{
				hook:     hook,
				severity: finding.SeverityHigh,
				title:    name + " gets its arguments from the repository",
				detail:   fmt.Sprintf("arguments: %q", truncateText(redactArgvForDisplay(list), 140)),
				raw:      table,
				// Zed picks the program, so follow both what Node would run and plain paths.
				argv:  append([]string{"node"}, slices.DeleteFunc(slices.Clone(list), isForeignRFlag)...),
				paths: list,
			}
			if hasOnlyKeys(table, inert...) {
				pinned, _ := json.Marshal(list)
				item.approval = "args:" + string(pinned)
			}
			c.items = append(c.items, item)
		}
	}
	c.addRiskyEnv(hook+".env", env)
}

// isForeignRFlag matches flags such as "-remote=auto". Node accepts "-r" only as an argument of
// its own, so these belong to another program and name no module. "-r./file" is kept because
// other programs, such as Ruby, load that file.
func isForeignRFlag(arg string) bool {
	return arg != "-r" && strings.HasPrefix(strings.ToLower(arg), "-r") &&
		!isRelativeNodeModuleSpecifier(arg[2:], true)
}

func (c *agentConfig) zedLanguage(prefix string, settings map[string]any) {
	for _, key := range []string{"formatter", "format_on_save"} {
		formatters, isList := settings[key].([]any)
		if !isList {
			formatters = []any{settings[key]}
		}
		for _, f := range formatters {
			// Every other formatter is a name such as "prettier" or a language server.
			switch x := f.(type) {
			case nil, string, bool:
			case map[string]any:
				external := c.table(prefix+key+".external", x["external"])
				if external == nil {
					continue
				}
				if external["command"] == nil {
					c.problem(prefix+key+".external command", "set")
					continue
				}
				c.zedProgram(prefix+key, "Zed formatter", external, "command", "arguments")
			default:
				c.problem(prefix+key, "a formatter name or table")
			}
		}
	}
	prettier := c.table(prefix+"prettier", settings["prettier"])
	if plugins, _ := c.strings(prefix+"prettier.plugins", prettier["plugins"]); len(plugins) > 0 {
		c.items = append(c.items, agentConfigItem{
			hook:     prefix + "prettier.plugins",
			severity: finding.SeverityMedium,
			title:    "Zed installs and loads Prettier plugin packages",
			detail:   fmt.Sprintf("packages: %s", formatGeminiSafeLabel(strings.Join(plugins, ", "), 140)),
			raw:      plugins,
		})
	}
}

// zedShell reports a shell other than the system one and returns the program it starts.
func (c *agentConfig) zedShell(hook, title string, v any) []string {
	if v == nil || v == "system" {
		return nil
	}
	shell := c.table(hook, v)
	args := shell["args"]
	program := shell["program"]
	if with := c.table(hook+".with_arguments", shell["with_arguments"]); with != nil {
		program, args = with["program"], with["args"]
	}
	argv, ok := c.program(hook, program, args)
	if !ok {
		if shell != nil && program == nil {
			c.problem(hook, "a shell with a program")
		}
		return nil
	}
	custom := func(arg string) bool { return arg != "-l" && arg != "--login" && arg != "-i" }
	if title != "" && (!isStandardShell(argv[0]) || slices.ContainsFunc(argv[1:], custom)) {
		c.addProgram(hook, title, argv, argv)
	}
	return argv
}

// zedRootVar matches the variables for the worktree and for the main checkout. Both hold this
// repository.
var zedRootVar = regexp.MustCompile(`\$(?:ZED_(?:WORKTREE_ROOT|MAIN_GIT_WORKTREE)\b|\{ZED_(?:WORKTREE_ROOT|MAIN_GIT_WORKTREE)\})`)

// zedTasks reads .zed/tasks.json. Only tasks with a worktree hook start by themselves; the
// others wait for the user to pick them.
func (c *agentConfig) zedTasks(root any) {
	tasks, isList := root.([]any)
	if !isList {
		c.problem("the file", "a list of tasks")
		return
	}
	for i, t := range tasks {
		setting := fmt.Sprintf("tasks[%d]", i)
		task := c.table(setting, t)
		if label, _ := task["label"].(string); label != "" {
			setting = fmt.Sprintf("tasks[%s]", formatGeminiSafeLabel(label, 60))
		}
		hooks, _ := c.strings(setting+".hooks", task["hooks"])
		if !slices.Contains(hooks, "create_worktree") && !slices.Contains(hooks, "create_git_worktree") {
			continue
		}
		argv, ok := c.program(setting, task["command"], task["args"])
		if !ok {
			if task["command"] == nil {
				c.problem(setting+" command", "set")
			}
			continue
		}
		item := c.addProgram(setting, "Zed task runs when a git worktree is created", argv, task,
			"label", "command", "args", "hooks", "tags", "reveal", "reveal_target", "hide",
			"use_new_terminal", "allow_concurrent_runs", "show_summary", "show_command")
		// Zed joins the command and its arguments and passes them to a shell.
		item.detail = fmt.Sprintf("command: %q", truncateText(redactShellCommandAndArgs(argv[0], argv[1:]), 140))
		item.env = c.table(setting+".env", task["env"])
		cwd, _ := task["cwd"].(string)
		item.cwd = zedRootVar.ReplaceAllLiteralString(cwd, "${workspaceFolder}")
		item.setShell(strings.Join(argv, " "), zedRootVar)
		item.argv = c.zedShell(setting+".shell", "", task["shell"])
	}
}

// --- Script tracking ---

func extractAgentConfigHookRefs(sink *vsCodeHookSink, c *agentConfig) {
	if len(c.problems) > 0 {
		sink.setCoverageErr(fmt.Errorf("%s: %s", c.file, c.problems[0]))
	}
	for i := range c.items {
		if sink.refCountExceeded() {
			return
		}
		it := &c.items[i]
		if it.untracked != "" {
			sink.setCoverageErr(fmt.Errorf("%s: %s %s", c.file, it.hook, it.untracked))
		}
		dirPOSIX, dirWin := c.runDir, c.runDir
		for _, windows := range []bool{false, true} {
			if it.windowsOnly && !windows {
				continue
			}
			dir := c.runDir
			if it.cwd != "" {
				resolved, err := resolveEffectiveBaseDirWithWS(it.cwd, c.runDir, c.runDir, windows)
				// A Windows path is only expected to resolve on Windows.
				if err != nil && (windows || !strings.Contains(it.cwd, `\`)) {
					sink.setCoverageErr(err)
				}
				dir = resolved
			}
			if windows {
				dirWin = dir
			} else {
				dirPOSIX = dir
			}
			if len(it.argv) > 0 {
				sink.addArgs("VLT007", c.tool, it.hook, it.argv, dir, c.runDir, true, windows, !windows)
			}
			if it.shell != "" {
				sink.addCmd("VLT007", c.tool, it.hook, it.shell, dir, c.varDir, windows, !windows)
			}
			resolve := func(raw, base string, module bool) (string, bool) {
				if raw == "${workspaceFolder}" {
					raw, base = ".", c.runDir
				} else if inRepo, ok := expandWorkspaceVar(raw); ok {
					if inRepo == "" {
						inRepo = "."
					}
					raw, base = inRepo, c.runDir
				}
				p, ok, err := resolveLocalRepoPathChecked(raw, base, windows, module)
				if err != nil {
					sink.setCoverageErr(err)
				}
				return p, ok
			}
			// The tool opens these paths itself, so characters that a shell would expand are
			// part of the name.
			unresolved := func(raw string) {
				if strings.ContainsAny(raw, "*?[]<>|$") {
					sink.setCoverageErr(fmt.Errorf("%s: %s names a path that could not be resolved", c.file, it.hook))
				}
			}
			for _, raw := range it.configFiles {
				if p, ok := resolve(raw, c.codeDir, false); ok {
					sink.addDirectTarget("VLT007", c.tool, it.hook, p, windows)
				} else {
					unresolved(raw)
				}
			}
			for _, raw := range it.paths {
				if flag, value, ok := strings.Cut(raw, "="); ok && strings.HasPrefix(flag, "-") {
					raw = value
				}
				if p, ok := resolve(raw, dir, false); ok {
					sink.addDirectTarget("VLT007", c.tool, it.hook, p, windows)
				}
			}
			if it.module != "" {
				if it.moduleFileURL && strings.ContainsAny(it.module, "%#") {
					sink.setCoverageErr(fmt.Errorf("%s: %s names a path that could not be resolved", c.file, it.hook))
				} else if p, ok := resolve(it.module, c.codeDir, true); ok {
					sink.addNodeModuleTarget("VLT007", c.tool, it.hook, p, false, windows)
				} else {
					unresolved(it.module)
				}
			}
		}
		if len(it.env) > 0 {
			env := make(map[string]any, len(it.env))
			for k, v := range it.env {
				env[formatGeminiSafeLabel(k, 60)] = v
			}
			switch {
			case it.windowsOnly:
				sink.extractRiskyEnv("VLT007", c.tool, it.envHook, env, dirWin, c.runDir, true, false)
			case dirPOSIX == dirWin:
				sink.extractRiskyEnv("VLT007", c.tool, it.envHook, env, dirPOSIX, c.runDir, false, false)
			default:
				sink.extractRiskyEnv("VLT007", c.tool, it.envHook, env, dirPOSIX, c.runDir, false, true)
				sink.extractRiskyEnv("VLT007", c.tool, it.envHook, env, dirWin, c.runDir, true, false)
			}
		}
	}
}
