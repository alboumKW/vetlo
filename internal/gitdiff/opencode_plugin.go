package gitdiff

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

// openCodePluginEntries are the names of the parts of an OpenCode plugin, as file names and as
// exports keys.
var openCodePluginEntries = []string{"server", "tui", "rpc", "gui-experimental"}

// openCodePackageEntries returns the repository paths that the package.json of an OpenCode
// plugin names as its entry points. besideFile is set when the plugin is a single file in dir,
// for which only `main` and exports["./server"] count. An error means that the list is incomplete.
func openCodePackageEntries(meta nodeDirPkgMeta, dir string, besideFile, windowsSep bool) ([]string, error) {
	const maxEntries = 64
	var targets []string
	if meta.hasMain {
		targets = append(targets, strings.TrimSpace(meta.mainRaw))
	}
	var unsupported error
	var collect func(v any, pattern, star string)
	collect = func(v any, pattern, star string) {
		switch x := v.(type) {
		case nil: // null hides a path
		case string:
			switch {
			case strings.HasSuffix(pattern, "/"):
				x += star
			case pattern != "":
				x = strings.ReplaceAll(x, "*", star)
			}
			if len(targets) <= maxEntries {
				targets = append(targets, x)
			}
		case []any:
			for _, item := range x {
				collect(item, pattern, star)
			}
		case map[string]any:
			for _, condition := range slices.Sorted(maps.Keys(x)) {
				if condition != "types" { // read by TypeScript only
					collect(x[condition], pattern, star)
				}
			}
		default:
			unsupported = errors.New("exports has a value of an unexpected type")
		}
	}
	if len(meta.exports) > 0 {
		var exports any
		if err := json.Unmarshal(meta.exports, &exports); err != nil {
			return nil, err
		}
		subpaths, _ := exports.(map[string]any)
		hasSubpaths := false
		for key := range subpaths {
			hasSubpaths = hasSubpaths || strings.HasPrefix(key, ".")
		}
		switch {
		case besideFile:
			subpaths = map[string]any{"./server": subpaths["./server"]}
		case !hasSubpaths:
			subpaths = map[string]any{".": exports}
		}
		for _, key := range slices.Sorted(maps.Keys(subpaths)) {
			if key == "." {
				collect(subpaths[key], "", "")
				continue
			}
			for _, name := range openCodePluginEntries {
				name = "./" + name
				prefix, suffix, isPattern := strings.Cut(key, "*")
				switch {
				case key == name:
					collect(subpaths[key], "", "")
				case (isPattern || strings.HasSuffix(key, "/")) && len(name) >= len(prefix)+len(suffix) &&
					strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix):
					collect(subpaths[key], key, name[len(prefix):len(name)-len(suffix)])
				}
			}
		}
	}
	if len(targets) > maxEntries {
		unsupported = fmt.Errorf("package.json names more than %d entry points", maxEntries)
		targets = targets[:maxEntries]
	}
	var entries []string
	for _, target := range targets {
		if windowsSep {
			target = strings.ReplaceAll(target, `\`, "/")
		}
		// Node decodes % in an exports target and OpenCode 1 does not.
		entry, ok := lexicalCleanRepoSpec(dir + "/" + target)
		if !ok || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "%\x00\r\n") || lockfile.IsURIReference(target) {
			unsupported = errors.New("an entry path cannot be resolved inside the repository")
			continue
		}
		if !slices.Contains(entries, entry) {
			entries = append(entries, entry)
		}
	}
	return entries, unsupported
}
