package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/alboumKW/vetlo/internal/finding"
)

// installLifecycleHooks lists every root script an installer runs by itself on a plain
// install, as read from the installers (npm 11 `install`/`ci` and arborist reify, pnpm 9 to
// 12, yarn 1, bun 1.3). npm runs `predependencies`, `dependencies` and `postdependencies`
// whenever the install changed node_modules, so on the first install of any project that
// has a dependency.
var installLifecycleHooks = []string{
	"preinstall",
	"install",
	"postinstall",
	"preprepare",
	"prepare",
	"postprepare",
	"prepublish",
	"predependencies",
	"dependencies",
	"postdependencies",
	"pnpm:devPreinstall",
}

var suspiciousScriptTokens = []string{
	"curl ",
	"wget ",
	"powershell",
	"pwsh",
	"invoke-webrequest",
	"invoke-expression",
	"iwr ",
	"iex ",
	"base64",
	"eval(",
	"http://",
	"https://",
}

func scanPackageJSON(relPath string, data []byte) []finding.Finding {
	trimmed := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed package.json could not be parsed",
			Detail:   fmt.Sprintf("JSON parse error: %v", err),
			File:     relPath,
		}}
	}

	scriptsRaw, ok := root["scripts"]
	if !ok || scriptsRaw == nil {
		return nil
	}
	scripts, ok := scriptsRaw.(map[string]any)
	if !ok {
		return []finding.Finding{{
			RuleID:   "VLT014",
			Severity: finding.SeverityHigh,
			Title:    "Malformed scripts block in package.json",
			Detail:   "expected scripts to be a JSON object",
			File:     relPath,
		}}
	}

	var out []finding.Finding
	for _, hook := range installLifecycleHooks {
		val, exists := scripts[hook]
		if !exists || val == nil {
			continue
		}
		cmd, ok := val.(string)
		if !ok {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Title:    fmt.Sprintf("Non-string npm %s lifecycle script", hook),
				Detail:   fmt.Sprintf("scripts.%s has unexpected JSON type %T", hook, val),
				File:     relPath,
			})
			continue
		}
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			continue
		}
		delMap := map[string]delegatedNPMScript{}
		var delegated []delegatedNPMScript
		var scriptShells, nodeOpts []string
		hasDynamic := false
		var badDelErr error
		for _, winMode := range []bool{false, true} {
			dels, shs, nos, dyn, err := resolveDelegatedNPMScripts(cmd, scripts, winMode)
			for _, d := range dels {
				if _, ok := delMap[d.dedupKey]; !ok {
					delMap[d.dedupKey] = d
				}
			}
			scriptShells = append(scriptShells, shs...)
			nodeOpts = append(nodeOpts, nos...)
			if dyn {
				hasDynamic = true
			}
			if err != nil && badDelErr == nil {
				badDelErr = err
			}
		}
		if len(delMap) > 0 {
			keys := make([]string, 0, len(delMap))
			for k := range delMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				delegated = append(delegated, delMap[k])
			}
		}
		if badDelErr != nil {
			out = append(out, finding.Finding{
				RuleID:   "VLT014",
				Severity: finding.SeverityHigh,
				Category: "coverage",
				Title:    fmt.Sprintf("Delegated npm script analysis incomplete for %s lifecycle hook", hook),
				Detail:   badDelErr.Error(),
				File:     relPath,
			})
		}
		sev := finding.SeverityMedium
		title := fmt.Sprintf("npm %s lifecycle script executes automatically on install", hook)
		suspicious := isSuspiciousCommand(cmd)
		for _, d := range delegated {
			if isSuspiciousCommand(d.body) {
				suspicious = true
				break
			}
		}
		if len(scriptShells) > 0 || len(nodeOpts) > 0 {
			suspicious = true
		}
		if suspicious {
			sev = finding.SeverityHigh
			title = fmt.Sprintf("Suspicious npm %s lifecycle script", hook)
		}
		safeDisplay := redactCommandSecrets(cmd)
		fp := hook + "=" + cmd
		approvalCmd := cmd
		if len(delegated) > 0 || hasDynamic {
			// Include every resolved delegated script body in Fingerprint so editing a
			// delegated script surfaces in `vetlo diff`, and clear Command so static
			// command-only `allow_hooks` cannot silently approve delegated script edits.
			var sb strings.Builder
			for _, d := range delegated {
				sb.WriteString(d.dedupKey)
				sb.WriteByte('=')
				sb.WriteString(d.body)
				sb.WriteByte('\x00')
			}
			if hasDynamic {
				sb.WriteString("dynamic=1")
			}
			fp = hook + "=" + cmd + "|delegated=" + sha256Hex(sb.String())
			approvalCmd = ""
		}
		out = append(out, finding.Finding{
			RuleID:      "VLT008",
			Severity:    sev,
			Title:       title,
			Detail:      fmt.Sprintf("scripts.%s = %q", hook, truncateText(safeDisplay, 140)),
			File:        relPath,
			Hook:        hook,
			Command:     approvalCmd,
			Fingerprint: fp,
		})
	}
	return out
}

const (
	maxDelegatedNPMCalls = 64
	maxDelegatedNPMBytes = 256 * 1024
)

type delegatedNPMScript struct {
	name     string // script name only (never includes forwarded args/credentials)
	dedupKey string // boundary-preserving encoding of (name, forwarded args)
	body     string // effective command body for internal target extraction & fingerprinting
}

type delegatedNPMCall struct {
	manager   string
	name      string
	extraArgs []string
}

func encodeDelegatedKey(name string, args []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d:%s", len(name), name)
	for _, a := range args {
		fmt.Fprintf(&b, "|%d:%s", len(a), a)
	}
	return b.String()
}

// resolveDelegatedNPMScripts transitively follows statically named package scripts invoked
// via `npm run`/`rum`/`urn`/`t`/`tst`/`test`/`start`, `pnpm run`, `yarn run`, or `bun run`
// (including implicit `pre<name>`/`post<name>` hooks, forwarded arguments, configured
// `--script-shell` executables, `--node-options` preload options, and npm's documented
// `start` fallback to `node server.js`), preserving platform quoting/separators with
// active-chain cycle detection and bounded call/byte budgets.
func resolveDelegatedNPMScripts(rootCmd string, scripts map[string]any, windowsSep bool) ([]delegatedNPMScript, []string, []string, bool, error) {
	initial, scriptShells, nodeOpts, hasDynamic := extractDelegatedNPMScripts(rootCmd, scripts, 0, windowsSep)
	shellSeen := map[string]bool{}
	var allShells []string
	addShell := func(sh string) {
		if sh != "" && !shellSeen[sh] {
			shellSeen[sh] = true
			allShells = append(allShells, sh)
		}
	}
	for _, sh := range scriptShells {
		addShell(sh)
	}
	nodeOptSeen := map[string]bool{}
	var allNodeOpts []string
	addNodeOpt := func(opt string) {
		if opt != "" && !nodeOptSeen[opt] {
			nodeOptSeen[opt] = true
			allNodeOpts = append(allNodeOpts, opt)
		}
	}
	for _, opt := range nodeOpts {
		addNodeOpt(opt)
	}
	if len(initial) == 0 {
		sort.Strings(allShells)
		sort.Strings(allNodeOpts)
		return nil, allShells, allNodeOpts, hasDynamic, nil
	}

	seenCalls := map[string]bool{}
	collected := map[string]delegatedNPMScript{}
	activeStack := map[string]bool{}
	totalCalls := 0
	totalBytes := 0
	var firstErr error

	appendExtra := func(body string, extraArgs []string) (string, bool) {
		if len(extraArgs) == 0 {
			return body, true
		}
		quotedArgs := make([]string, len(extraArgs))
		estLen := len(body)
		for i, arg := range extraArgs {
			q := quoteShellArg(arg, windowsSep, false)
			quotedArgs[i] = q
			estLen += len(q) + 1
		}
		if totalBytes+estLen > maxDelegatedNPMBytes {
			return "", false
		}
		var b strings.Builder
		b.Grow(estLen)
		b.WriteString(body)
		for _, q := range quotedArgs {
			b.WriteByte(' ')
			b.WriteString(q)
		}
		return b.String(), true
	}

	var visit func(call delegatedNPMCall)
	visit = func(call delegatedNPMCall) {
		if call.name == "" {
			return
		}
		visitKey := encodeDelegatedKey(call.name, call.extraArgs)
		if seenCalls[visitKey] {
			return
		}
		if activeStack[call.name] {
			// A recursive script cycle that accumulates new arguments cannot be expanded
			// finitely; stop immediately and report incomplete coverage.
			if len(call.extraArgs) > 0 && firstErr == nil {
				firstErr = fmt.Errorf("delegated npm script %q recurses with accumulating arguments", call.name)
			}
			return
		}
		totalCalls++
		if totalCalls > maxDelegatedNPMCalls {
			if firstErr == nil {
				firstErr = fmt.Errorf("delegated npm script expansion exceeded call budget (%d)", maxDelegatedNPMCalls)
			}
			return
		}
		seenCalls[visitKey] = true
		activeStack[call.name] = true
		defer delete(activeStack, call.name)

		for _, effName := range []string{"pre" + call.name, call.name, "post" + call.name} {
			var body string
			displayName := effName
			val, exists := scripts[effName]
			if !exists || val == nil {
				// Per npm's documented `npm start` behavior, invoking `npm start` when no
				// `start` script is defined still runs `prestart`, `node server.js`, and `poststart`.
				if effName == "start" {
					body = "node server.js"
					displayName = "start(default)"
				} else {
					continue
				}
			} else {
				s, ok := val.(string)
				if !ok {
					if firstErr == nil {
						firstErr = fmt.Errorf("scripts.%s has unexpected JSON type %T", effName, val)
					}
					continue
				}
				body = strings.TrimSpace(s)
				if body == "" {
					continue
				}
			}

			var extraForThis []string
			if effName == call.name && len(call.extraArgs) > 0 {
				extraForThis = call.extraArgs
			}
			effectiveBody, ok := appendExtra(body, extraForThis)
			if !ok {
				if firstErr == nil {
					firstErr = fmt.Errorf("delegated npm script expansion exceeded byte budget (%d)", maxDelegatedNPMBytes)
				}
				return
			}
			dedupKey := encodeDelegatedKey(effName, extraForThis)
			if _, seen := collected[dedupKey]; !seen {
				if totalBytes+len(effectiveBody) > maxDelegatedNPMBytes {
					if firstErr == nil {
						firstErr = fmt.Errorf("delegated npm script expansion exceeded byte budget (%d)", maxDelegatedNPMBytes)
					}
					return
				}
				totalBytes += len(effectiveBody)
				collected[dedupKey] = delegatedNPMScript{
					name:     displayName,
					dedupKey: dedupKey,
					body:     effectiveBody,
				}
				nextCalls, nextShells, nextNodeOpts, nextDyn := extractDelegatedNPMScripts(effectiveBody, scripts, 0, windowsSep)
				for _, sh := range nextShells {
					addShell(sh)
				}
				for _, opt := range nextNodeOpts {
					addNodeOpt(opt)
				}
				if nextDyn {
					hasDynamic = true
				}
				for _, nc := range nextCalls {
					visit(nc)
				}
			}
		}
	}

	for _, c := range initial {
		visit(c)
	}

	sort.Strings(allShells)
	sort.Strings(allNodeOpts)
	if len(collected) == 0 {
		return nil, allShells, allNodeOpts, hasDynamic, firstErr
	}
	keys := make([]string, 0, len(collected))
	for k := range collected {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]delegatedNPMScript, 0, len(keys))
	for _, k := range keys {
		out = append(out, collected[k])
	}
	return out, allShells, allNodeOpts, hasDynamic, firstErr
}

func isWorkspaceRedirectFlag(tok string) (isRedirect bool, takesSeparateVal bool) {
	lf := strings.ToLower(tok)
	switch lf {
	case "--prefix", "-c", "--cwd", "--dir", "-w", "--workspace", "--filter", "-f":
		return true, true
	case "--workspaces", "--ws", "-r", "--recursive":
		return true, false
	}
	if strings.HasPrefix(lf, "--prefix=") || strings.HasPrefix(lf, "--cwd=") || strings.HasPrefix(lf, "--dir=") ||
		strings.HasPrefix(lf, "--workspace=") || strings.HasPrefix(lf, "--filter=") {
		return true, false
	}
	return false, false
}

func isKnownNPMBooleanFlag(tok string) bool {
	lf := strings.ToLower(tok)
	if strings.HasPrefix(lf, "--no-") || strings.Contains(lf, "=") {
		return true
	}
	switch lf {
	case "-s", "--silent", "-q", "--quiet", "-d", "-dd", "-ddd", "--verbose", "--if-present",
		"--json", "--parseable", "-p", "-l", "--long", "--foreground-scripts", "--timing",
		"--offline", "--prefer-offline", "--prefer-online", "--ignore-scripts", "--no-color",
		"--color", "--strict-peer-deps", "--frozen-lockfile":
		return true
	}
	return false
}

func isKnownNPMValueFlag(tok string) bool {
	switch strings.ToLower(tok) {
	case "--loglevel", "--registry", "--userconfig", "--cache", "--script-shell", "--node-options",
		"--shell", "--tag", "--otp", "--maxsockets", "--fetch-retries":
		return true
	}
	return false
}

func extractScriptShellOption(tok string) (val string, inline bool, takesNext bool) {
	lf := strings.ToLower(tok)
	if lf == "--script-shell" || lf == "--shell" {
		return "", false, true
	}
	if strings.HasPrefix(lf, "--script-shell=") {
		return tok[len("--script-shell="):], true, false
	}
	if strings.HasPrefix(lf, "--shell=") {
		return tok[len("--shell="):], true, false
	}
	return "", false, false
}

func extractNodeOptionsOption(tok string) (val string, inline bool, takesNext bool) {
	lf := strings.ToLower(tok)
	if lf == "--node-options" {
		return "", false, true
	}
	if strings.HasPrefix(lf, "--node-options=") {
		return tok[len("--node-options="):], true, false
	}
	return "", false, false
}

// extractNodePreloadTargets extracts static `--require`/`-r`/`--import`/`--loader`
// targets from a `--node-options` string, reporting unresolvable=true when a preload
// target is dynamic, uses a URI scheme (e.g. file://), or cannot be resolved statically.
func extractNodePreloadTargets(nodeOptsVal string, windowsSep bool) ([]string, bool) {
	tokens := splitShellTokens(nodeOptsVal, windowsSep)
	var targets []string
	unresolvable := false
	addTarget := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "#") || strings.Contains(p, "$") || strings.HasPrefix(p, "~") || strings.Contains(p, "://") || strings.HasPrefix(strings.ToLower(p), "file:") || strings.HasPrefix(strings.ToLower(p), "data:") {
			unresolvable = true
			return
		}
		if !isRelativeNodeModuleSpecifier(p, windowsSep) {
			if !windowsSep && isRelativeNodeModuleSpecifier(p, true) {
				// Windows-only relative backslash specifier handled by the Windows pass.
				return
			}
			// Bare package/workspace specifier (e.g. `@org/bootstrap`) or absolute path.
			unresolvable = true
			return
		}
		targets = append(targets, p)
	}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		lf := strings.ToLower(tok)
		// Node.js accepts underscores interchangeably with dashes in `--` options
		// (e.g. `--experimental_loader` == `--experimental-loader`).
		normFlag := lf
		if strings.HasPrefix(normFlag, "--") {
			if eq := strings.IndexByte(normFlag, '='); eq >= 0 {
				normFlag = "--" + strings.ReplaceAll(normFlag[2:eq], "_", "-") + normFlag[eq:]
			} else {
				normFlag = "--" + strings.ReplaceAll(normFlag[2:], "_", "-")
			}
		}
		if normFlag == "-r" || normFlag == "--require" || normFlag == "--import" || normFlag == "--loader" || normFlag == "--experimental-loader" {
			if i+1 >= len(tokens) {
				unresolvable = true
				break
			}
			addTarget(tokens[i+1])
			i++
			continue
		}
		for _, pfx := range []string{"--require=", "--import=", "--loader=", "--experimental-loader=", "-r="} {
			if strings.HasPrefix(normFlag, pfx) {
				addTarget(tok[len(pfx):])
				goto nextTok
			}
		}
		if len(tok) > 2 && strings.HasPrefix(tok, "-r") {
			addTarget(tok[2:])
		}
	nextTok:
	}
	return targets, unresolvable
}

func stripWinExecExt(base string) string {
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		if strings.HasSuffix(base, ext) {
			return strings.TrimSuffix(base, ext)
		}
	}
	return base
}

func normalizeNPMAlias(sub string) string {
	switch strings.ToLower(sub) {
	case "run", "run-script", "rum", "urn":
		return "run"
	case "t", "tst", "test":
		return "test"
	case "start":
		return "start"
	case "stop":
		return "stop"
	case "restart":
		return "restart"
	default:
		return strings.ToLower(sub)
	}
}

func extractDelegatedNPMScripts(cmd string, scripts map[string]any, depth int, windowsSep bool, inheritedDirChanged ...bool) ([]delegatedNPMCall, []string, []string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return nil, nil, nil, false
	}
	if depth > 3 {
		return nil, nil, nil, true
	}
	tokens := splitShellTypedTokens(cmd, windowsSep)
	var out []delegatedNPMCall
	var shells []string
	var nodeOpts []string
	seen := map[string]bool{}
	hasDynamic := false
	dirChanged := len(inheritedDirChanged) > 0 && inheritedDirChanged[0]
	add := func(manager, name string, extraArgs []string) {
		if name == "" {
			return
		}
		if strings.Contains(name, "$") {
			hasDynamic = true
			return
		}
		k := manager + "|" + encodeDelegatedKey(name, extraArgs)
		if !seen[k] {
			seen[k] = true
			out = append(out, delegatedNPMCall{manager: manager, name: name, extraArgs: append([]string(nil), extraArgs...)})
		}
	}

	// Split token stream into individual shell commands.
	var cur []shellToken
	processCmd := func(rawArgs []shellToken) {
		typedArgs := stripShellRedirectionTokens(rawArgs)
		i := 0
		for i < len(typedArgs) {
			st := typedArgs[i]
			tok := st.text
			if !st.quoted && isShellControlWord(tok) {
				i++
				continue
			}
			if !st.isOp && strings.Contains(tok, "=") && !strings.HasPrefix(tok, ".") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, "$") {
				i++
				continue
			}
			base := stripWinExecExt(strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/"))))
			if base == "env" {
				i++
				for i < len(typedArgs) && (strings.HasPrefix(typedArgs[i].text, "-") || strings.Contains(typedArgs[i].text, "=")) {
					i++
				}
				continue
			}
			if base == "exec" || base == "command" || base == "nohup" || base == "nice" || base == "time" || base == "builtin" {
				i++
				for i < len(typedArgs) && strings.HasPrefix(typedArgs[i].text, "-") {
					flag := typedArgs[i].text
					i++
					if flag == "--" {
						break
					}
					if (base == "exec" && flag == "-a") || (base == "nice" && flag == "-n") {
						if i < len(typedArgs) {
							i++
						}
					}
				}
				continue
			}
			break
		}
		if i >= len(typedArgs) {
			return
		}
		args := make([]string, len(typedArgs))
		for k, st := range typedArgs {
			args[k] = st.text
		}
		base := stripWinExecExt(strings.ToLower(path.Base(strings.ReplaceAll(args[i], `\`, "/"))))
		if base == "cd" || base == "pushd" || base == "popd" {
			dirChanged = true
			return
		}
		// Recurse into inline `sh -c` / `bash -lc` bodies, carrying dirChanged state.
		if isShellCommandToken(base) {
			for j := i + 1; j < len(args)-1; j++ {
				if isInlineShellFlag(args[j]) {
					subs, subShells, subNodeOpts, subDyn := extractDelegatedNPMScripts(args[j+1], scripts, depth+1, windowsSep, dirChanged)
					shells = append(shells, subShells...)
					nodeOpts = append(nodeOpts, subNodeOpts...)
					if subDyn {
						hasDynamic = true
					}
					for _, s := range subs {
						add(s.manager, s.name, s.extraArgs)
					}
					return
				}
			}
			return
		}
		if base != "npm" && base != "pnpm" && base != "yarn" && base != "bun" {
			return
		}
		// If a prior `cd`/`pushd` changed working directory, npm/pnpm/yarn/bun may resolve
		// a different nested package.json; fail closed instead of looking up in the root manifest.
		if dirChanged {
			hasDynamic = true
			return
		}

		rest := args[i+1:]
		if base == "npm" {
			// npm parses CLI options (including --workspace, --script-shell, --node-options,
			// --loglevel) anywhere before "--", even after the subcommand or script name.
			var pmPositional []string
			var forwarded []string
			afterDashDash := false
			for idx := 0; idx < len(rest); idx++ {
				tok := rest[idx]
				if afterDashDash {
					forwarded = append(forwarded, tok)
					continue
				}
				if tok == "--" {
					afterDashDash = true
					continue
				}
				if strings.HasPrefix(tok, "-") {
					if shVal, inline, takesNext := extractScriptShellOption(tok); inline {
						shells = append(shells, shVal)
						continue
					} else if takesNext {
						if idx+1 < len(rest) {
							shells = append(shells, rest[idx+1])
							idx++
						}
						continue
					}
					if noVal, inline, takesNext := extractNodeOptionsOption(tok); inline {
						nodeOpts = append(nodeOpts, noVal)
						continue
					} else if takesNext {
						if idx+1 < len(rest) {
							nodeOpts = append(nodeOpts, rest[idx+1])
							idx++
						}
						continue
					}
					if isRedir, _ := isWorkspaceRedirectFlag(tok); isRedir {
						hasDynamic = true
						return
					}
					if isKnownNPMValueFlag(tok) {
						idx++
						continue
					}
					if isKnownNPMBooleanFlag(tok) {
						continue
					}
					if len(pmPositional) == 0 || (len(pmPositional) == 1 && normalizeNPMAlias(pmPositional[0]) == "run") {
						hasDynamic = true
						return
					}
					continue
				}
				pmPositional = append(pmPositional, tok)
			}
			if len(pmPositional) == 0 {
				return
			}
			sub := normalizeNPMAlias(pmPositional[0])
			switch sub {
			case "run":
				if len(pmPositional) < 2 {
					return
				}
				extra := append([]string(nil), pmPositional[2:]...)
				extra = append(extra, forwarded...)
				add("npm", pmPositional[1], extra)
			case "start":
				extra := append([]string(nil), pmPositional[1:]...)
				extra = append(extra, forwarded...)
				add("npm", "start", extra)
			case "test", "stop", "restart":
				if scripts == nil {
					extra := append([]string(nil), pmPositional[1:]...)
					extra = append(extra, forwarded...)
					add("npm", sub, extra)
				} else if _, exists := scripts[sub]; exists {
					extra := append([]string(nil), pmPositional[1:]...)
					extra = append(extra, forwarded...)
					add("npm", sub, extra)
				}
			}
			return
		}

		// pnpm / yarn / bun parse manager options only BEFORE the script name; options after
		// the script name (e.g. `pnpm run build --filter backend`) are forwarded to the script.
		idx := 0
		for idx < len(rest) && strings.HasPrefix(rest[idx], "-") {
			tok := rest[idx]
			if tok == "--" {
				idx++
				break
			}
			if shVal, inline, takesNext := extractScriptShellOption(tok); inline {
				shells = append(shells, shVal)
				idx++
				continue
			} else if takesNext {
				if idx+1 < len(rest) {
					shells = append(shells, rest[idx+1])
					idx += 2
				} else {
					idx++
				}
				continue
			}
			if noVal, inline, takesNext := extractNodeOptionsOption(tok); inline {
				nodeOpts = append(nodeOpts, noVal)
				idx++
				continue
			} else if takesNext {
				if idx+1 < len(rest) {
					nodeOpts = append(nodeOpts, rest[idx+1])
					idx += 2
				} else {
					idx++
				}
				continue
			}
			if isRedir, _ := isWorkspaceRedirectFlag(tok); isRedir {
				hasDynamic = true
				return
			}
			if isKnownNPMValueFlag(tok) {
				idx += 2
				continue
			}
			if isKnownNPMBooleanFlag(tok) {
				idx++
				continue
			}
			hasDynamic = true
			return
		}
		if idx >= len(rest) {
			return
		}
		sub := strings.ToLower(rest[idx])
		var scriptName string
		var extraStart int
		if sub == "run" || sub == "run-script" {
			idx++
			for idx < len(rest) && strings.HasPrefix(rest[idx], "-") {
				tok := rest[idx]
				if tok == "--" {
					idx++
					break
				}
				if shVal, inline, takesNext := extractScriptShellOption(tok); inline {
					shells = append(shells, shVal)
					idx++
					continue
				} else if takesNext {
					if idx+1 < len(rest) {
						shells = append(shells, rest[idx+1])
						idx += 2
					} else {
						idx++
					}
					continue
				}
				if noVal, inline, takesNext := extractNodeOptionsOption(tok); inline {
					nodeOpts = append(nodeOpts, noVal)
					idx++
					continue
				} else if takesNext {
					if idx+1 < len(rest) {
						nodeOpts = append(nodeOpts, rest[idx+1])
						idx += 2
					} else {
						idx++
					}
					continue
				}
				if isRedir, _ := isWorkspaceRedirectFlag(tok); isRedir {
					hasDynamic = true
					return
				}
				if isKnownNPMValueFlag(tok) {
					idx += 2
					continue
				}
				if isKnownNPMBooleanFlag(tok) {
					idx++
					continue
				}
				hasDynamic = true
				return
			}
			if idx >= len(rest) {
				return
			}
			scriptName = rest[idx]
			extraStart = idx + 1
		} else if sub == "start" || sub == "test" || sub == "stop" || sub == "restart" {
			if sub == "start" || scripts == nil {
				scriptName = sub
				extraStart = idx + 1
			} else if _, exists := scripts[sub]; exists {
				scriptName = sub
				extraStart = idx + 1
			} else {
				return
			}
		} else if scripts != nil {
			if _, exists := scripts[rest[idx]]; exists {
				scriptName = rest[idx]
				extraStart = idx + 1
			} else {
				return
			}
		} else if !isKnownPackageManagerBuiltin(base, sub) && !isLocalExecutablePath(rest[idx], windowsSep) && !strings.HasPrefix(rest[idx], "/") {
			scriptName = rest[idx]
			extraStart = idx + 1
		} else {
			return
		}
		extra := rest[extraStart:]
		if len(extra) > 0 && extra[0] == "--" {
			extra = extra[1:]
		}
		add(base, scriptName, extra)
	}

	for _, st := range tokens {
		if !st.quoted && st.isOp && isShellCommandSeparator(st.text) {
			processCmd(cur)
			cur = cur[:0]
			continue
		}
		cur = append(cur, st)
	}
	processCmd(cur)
	return out, shells, nodeOpts, hasDynamic
}

func stripShellRedirectionTokens(args []shellToken) []shellToken {
	if len(args) == 0 {
		return nil
	}
	out := make([]shellToken, 0, len(args))
	for i := 0; i < len(args); i++ {
		if !args[i].quoted && args[i].isOp {
			if isRedir, takesTarget, _ := classifyShellRedir(args[i].text); isRedir {
				if takesTarget && i+1 < len(args) {
					i++
				}
				continue
			}
		}
		out = append(out, args[i])
	}
	return out
}

func isKnownPackageManagerBuiltin(manager, sub string) bool {
	if manager == "bun" {
		switch sub {
		case "build", "pm", "repl", "x", "upgrade", "create", "init", "install", "i", "add", "remove", "rm", "link", "unlink", "outdated", "update", "patch", "help", "completions":
			return true
		}
		return false
	}
	switch sub {
	case "install", "i", "ci", "add", "remove", "rm", "uninstall", "un",
		"update", "up", "upgrade", "dlx", "exec", "create", "init",
		"config", "publish", "login", "logout", "pack", "audit", "outdated",
		"link", "unlink", "list", "ls", "why", "info", "view", "cache",
		"store", "env", "version", "help", "patch", "dedupe", "prune",
		"rebuild", "fetch", "deploy", "setup":
		return true
	}
	return false
}

// quoteShellArg wraps an argument so splitShellTypedTokens preserves it as a single
// literal token (never splitting on separators, redirections, subshells, or control words).
func quoteShellArg(arg string, windowsSep, quoteControlWord bool) string {
	if windowsSep {
		if arg == "" || strings.ContainsAny(arg, " \t\n\r'\";&|<>()$`{}!#") || (quoteControlWord && isShellControlWord(arg)) {
			if !strings.ContainsRune(arg, '"') {
				return `"` + arg + `"`
			}
			if !strings.ContainsRune(arg, '\'') {
				return "'" + arg + "'"
			}
			// Contains both `'` and `"`: close `"`, emit single-quoted `"`, reopen `"`.
			return `"` + strings.ReplaceAll(arg, `"`, `"'`+`"`+`'"`) + `"`
		}
		return arg
	}
	if arg == "" || strings.ContainsAny(arg, " \t\n\r'\"\\;&|<>()$`{}!#") || (quoteControlWord && isShellControlWord(arg)) {
		return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return arg
}

// extractDelegatedNPMScriptsFromArgs invokes extractDelegatedNPMScripts on an argv slice
// (such as VS Code tasks or devcontainer exec-form arrays). When execForm is false (e.g.
// a VS Code shell task with `command: "bun run build", args: []`), args[0] is parsed using
// shell semantics rather than quoted as one literal executable name.
func extractDelegatedNPMScriptsFromArgs(args []string, scripts map[string]any, execForm, windowsSep bool) ([]delegatedNPMCall, []string, []string, bool) {
	if len(args) == 0 {
		return nil, nil, nil, false
	}
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if i == 0 && !execForm && strings.ContainsAny(a, " \t\n\r;&|<>()$`") {
			b.WriteString(a)
			continue
		}
		b.WriteString(quoteShellArg(a, windowsSep, execForm))
	}
	return extractDelegatedNPMScripts(b.String(), scripts, 0, windowsSep)
}

// scanBindingGyp reports the install script that npm and pnpm add on their own: a package
// with a binding.gyp and no install or preinstall script gets `node-gyp rebuild`. gyp runs
// every `<!(command)` expansion while it reads the file and every `actions` command during
// the build, so the file is an install script even when package.json has no scripts at all.
func scanBindingGyp(relPath string, data []byte) []finding.Finding {
	sev := finding.SeverityMedium
	title := "binding.gyp makes npm and pnpm run node-gyp rebuild automatically on install"
	code := stripGypComments(data)
	if isSuspiciousCommand(code) {
		sev = finding.SeverityHigh
		title = "Suspicious command text in binding.gyp (runs on install through node-gyp rebuild)"
	}
	detail := "a package with binding.gyp and no install or preinstall script gets `node-gyp rebuild` as its install script; gyp executes the actions in this file"
	if n := strings.Count(code, "<!"); n > 0 {
		detail += fmt.Sprintf(" and its %d `<!(command)` expansion(s)", n)
	}
	sum := sha256.Sum256(data)
	return []finding.Finding{{
		RuleID:      "VLT008",
		Severity:    sev,
		Title:       title,
		Detail:      detail,
		File:        relPath,
		Fingerprint: "binding.gyp=" + hex.EncodeToString(sum[:]),
	}}
}

// stripGypComments drops `#` comments (gyp files use Python literal syntax) so that a URL in
// a comment does not read as a download command. A `#` inside a quoted string is kept.
func stripGypComments(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	var quote byte
	escaped := false
	inComment := false
	for _, c := range data {
		if inComment {
			if c == '\n' {
				inComment = false
				b.WriteByte(c)
			}
			continue
		}
		if quote != 0 {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == quote || c == '\n' {
				quote = 0
			}
			continue
		}
		if c == '#' {
			inComment = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		}
		b.WriteByte(c)
	}
	return b.String()
}

// scanAltPNPMManifest fails closed on package.yaml and package.json5. pnpm reads them as the
// project manifest when package.json is absent and runs their lifecycle scripts exactly like
// those of package.json. vetlo has no YAML or JSON5 parser, so a file that can hold a
// `scripts` key is reported instead of being trusted.
func scanAltPNPMManifest(relPath string, data []byte) []finding.Finding {
	if !altManifestMayDefineScripts(data) {
		return nil
	}
	sum := sha256.Sum256(data)
	return []finding.Finding{{
		RuleID:      "VLT014",
		Severity:    finding.SeverityHigh,
		Title:       "pnpm manifest in YAML or JSON5 form cannot be inspected for install scripts",
		Detail:      "pnpm reads this file as the project manifest when package.json is absent and runs its preinstall, install, postinstall and prepare scripts; review its scripts by hand",
		File:        relPath,
		Fingerprint: "manifest=" + hex.EncodeToString(sum[:]),
	}}
}

// altManifestMayDefineScripts over-approximates "the parsed document has a `scripts` key".
// In YAML and in JSON5 a key equal to `scripts` needs those seven bytes or a backslash
// escape. Text that is not plain UTF-8 (UTF-16 has NUL bytes) is not understood at all.
func altManifestMayDefineScripts(data []byte) bool {
	return bytes.Contains(data, []byte("scripts")) ||
		bytes.IndexByte(data, '\\') >= 0 ||
		bytes.IndexByte(data, 0) >= 0 ||
		!utf8.Valid(data)
}

func isSuspiciousCommand(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, tok := range suspiciousScriptTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if hasSuspiciousShellTokens(splitShellTypedTokens(cmd, false)) {
		return true
	}
	if strings.ContainsRune(cmd, '\\') && hasSuspiciousShellTokens(splitShellTypedTokens(cmd, true)) {
		return true
	}
	return false
}

func isSuspiciousEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	switch strings.ToLower(tok[:eq]) {
	case "node_options", "ld_preload", "ld_library_path",
		"dyld_insert_libraries", "dyld_library_path",
		"bash_env", "pythonstartup", "git_ssh_command",
		"npm_config_onload_script", "npm_config_script_shell",
		"rustc_wrapper", "cargo_build_rustc_wrapper":
		return true
	}
	return false
}

func isPythonInterpreterBase(base string) bool {
	if base == "python" || base == "python3" || base == "python2" || base == "py" {
		return true
	}
	if strings.HasPrefix(base, "python") && len(base) > len("python") {
		c := base[len("python")]
		return c >= '0' && c <= '9'
	}
	return false
}

func isNodeEvalFlag(tok string) bool {
	lf := strings.ToLower(tok)
	return lf == "-e" || lf == "--eval" || lf == "-p" || lf == "--print" ||
		lf == "-pe" || lf == "-ep" ||
		strings.HasPrefix(lf, "--eval=") || strings.HasPrefix(lf, "--print=")
}

func isPythonEvalFlag(tok string) bool {
	if tok == "-c" || (len(tok) > 2 && tok[0] == '-' && tok[1] == 'c') {
		return true
	}
	if len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
		for i := 1; i < len(tok); i++ {
			ch := tok[i]
			if ch == 'c' {
				return true
			}
			// -m, -W, and -X consume the remainder of the option token as their value,
			// so a 'c' inside e.g. -mcoverage or -Wonce is never Python's -c eval flag.
			if ch == 'm' || ch == 'W' || ch == 'X' {
				return false
			}
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return false
			}
		}
	}
	return false
}

func isPythonModuleFlag(tok string) bool {
	if tok == "-m" || (len(tok) > 2 && tok[0] == '-' && tok[1] == 'm') {
		return true
	}
	if len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
		for i := 1; i < len(tok); i++ {
			ch := tok[i]
			if ch == 'm' {
				return true
			}
			if ch == 'c' || ch == 'W' || ch == 'X' {
				return false
			}
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return false
			}
		}
	}
	return false
}

func isPerlOrRubyEvalFlag(tok string) bool {
	lf := strings.ToLower(tok)
	if lf == "-e" || lf == "--eval" || strings.HasPrefix(lf, "--eval=") {
		return true
	}
	if len(tok) > 2 && tok[0] == '-' && (tok[1] == 'e' || tok[1] == 'E') {
		return true
	}
	// Combined short flags like -pe, -ne, -pE, -nE.
	if len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
		hasE := false
		for i := 1; i < len(tok); i++ {
			ch := tok[i]
			if ch == 'e' || ch == 'E' {
				hasE = true
				continue
			}
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
				return false
			}
		}
		return hasE
	}
	return false
}

func isShellControlWord(tok string) bool {
	switch tok {
	case "{", "}", "!", "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "coproc":
		return true
	default:
		return false
	}
}

func hasSuspiciousShellTokens(tokens []shellToken) bool {
	atCmdStart := true
	afterPipe := false
	curExec := ""
	curWrapper := ""
	seenPositional := false
	expectRedirTarget := false
	skipNextFlagArg := false

	for _, st := range tokens {
		tok := st.text
		if !st.quoted && st.isOp && isShellCommandSeparator(tok) {
			afterPipe = tok == "|"
			atCmdStart = true
			curExec = ""
			curWrapper = ""
			seenPositional = false
			expectRedirTarget = false
			skipNextFlagArg = false
			continue
		}
		if expectRedirTarget {
			expectRedirTarget = false
			continue
		}
		if !st.quoted && st.isOp {
			if isRedir, takesTarget, _ := classifyShellRedir(tok); isRedir {
				expectRedirTarget = takesTarget
				continue
			}
		}
		if skipNextFlagArg {
			skipNextFlagArg = false
			continue
		}

		if atCmdStart {
			if !st.quoted && isShellControlWord(tok) {
				continue
			}
			if !st.isOp && strings.Contains(tok, "=") && !strings.HasPrefix(tok, ".") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, "$") && !strings.HasPrefix(tok, "-") {
				if isSuspiciousEnvAssignment(tok) {
					return true
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				if curWrapper == "env" && (tok == "-u" || tok == "-C" || tok == "-S" || tok == "--unset" || tok == "--chdir") {
					skipNextFlagArg = true
				} else if (curWrapper == "exec" && tok == "-a") || (curWrapper == "nice" && tok == "-n") {
					skipNextFlagArg = true
				}
				continue
			}
			rawBase := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
			if rawBase == "cmd.exe" {
				return true
			}
			base := stripWinExecExt(rawBase)
			if base == "env" || base == "cross-env" || base == "export" || base == "exec" || base == "command" || base == "nohup" || base == "nice" || base == "time" || base == "builtin" || base == "sudo" {
				curWrapper = base
				continue
			}
			if afterPipe && isShellCommandToken(base) {
				return true
			}
			atCmdStart = false
			afterPipe = false
			curWrapper = ""
			curExec = base
			seenPositional = false
			continue
		}

		if seenPositional {
			continue
		}
		lf := strings.ToLower(tok)
		if isShellCommandToken(curExec) {
			if isInlineShellFlag(tok) || (curExec == "cmd" && lf == "/k") {
				return true
			}
			if curExec == "cmd" && strings.HasPrefix(tok, "/") {
				continue
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				seenPositional = true
			}
			continue
		}

		switch {
		case curExec == "node" || curExec == "nodejs":
			if isNodeEvalFlag(tok) {
				return true
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				seenPositional = true
			} else if tok == "-r" || tok == "--require" || tok == "--import" || tok == "--loader" || tok == "--experimental-loader" || tok == "--env-file" {
				skipNextFlagArg = true
			}
		case curExec == "bun":
			if isNodeEvalFlag(tok) || lf == "eval" {
				return true
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				seenPositional = true
			} else if tok == "-r" || tok == "--preload" || tok == "--cwd" || tok == "--env-file" {
				skipNextFlagArg = true
			}
		case curExec == "deno":
			if lf == "eval" || lf == "-e" || lf == "--eval" || strings.HasPrefix(lf, "--eval=") {
				return true
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				seenPositional = true
			}
		case isPythonInterpreterBase(curExec):
			if isPythonEvalFlag(tok) {
				return true
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") || isPythonModuleFlag(tok) {
				seenPositional = true
			} else if tok == "-W" || tok == "-X" {
				skipNextFlagArg = true
			}
		case curExec == "perl" || curExec == "ruby":
			if isPerlOrRubyEvalFlag(tok) {
				return true
			}
			if tok == "--" || !strings.HasPrefix(tok, "-") {
				seenPositional = true
			} else if tok == "-I" || tok == "-r" || tok == "-C" || tok == "-M" || tok == "-m" {
				skipNextFlagArg = true
			}
		default:
			seenPositional = true
		}
	}
	return false
}

func truncateText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}
