package gitdiff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

var (
	// openCodePluginEntries are the names of the parts of an OpenCode plugin, as file names and
	// as exports keys.
	openCodePluginEntries = []string{"server", "tui", "rpc", "gui-experimental"}

	// openCodeModuleFields are the package.json fields besides `main` and `exports` that can
	// name the entry file of a plugin.
	openCodeModuleFields = []string{"module", "jsnext:main"}
)

// openCodePluginResolver selects the files that OpenCode loads for a local plugin. Releases
// choose the entry file in different ways, so it selects every file that one of them could load:
//
//   - OpenCode 1 takes exports["./server"] / exports["./tui"], then `main`, and does so even for
//     the package.json beside a plugin that is a single file. Otherwise it imports the path itself.
//   - OpenCode 2 reads the exports or, without them, files with fixed names.
//   - Any of these paths can be a directory with a package.json of its own.
type openCodePluginResolver struct {
	windowsSep bool
	file       func(p string) (files, links []string) // looks up an exact path
	isDir      func(p string) bool
	loadMeta   func(pkgPath, dir string) nodeDirPkgMeta

	files, links []string
	packages     []nodePackageScope // package.json files that selected an entry
	unresolved   map[string]string  // reason by package.json, when its entries are incomplete
}

type openCodePackageRole int

const (
	openCodePluginPackage   openCodePackageRole = iota // of the plugin directory
	openCodeBesidePackage                              // beside a plugin that is a single file
	openCodeImportedPackage                            // of a directory that an entry names
)

func (r *openCodePluginResolver) selectPlugin(spec string) {
	r.selectPath(spec)
	if r.isDir(spec) {
		for _, entry := range r.packageEntries(spec, openCodePluginPackage) {
			r.importPath(entry)
		}
		for _, name := range append([]string{"index"}, openCodePluginEntries...) {
			r.importPath(path.Join(spec, name))
		}
		return
	}
	// The file itself may be missing: OpenCode 1 looks at the package.json first.
	for _, entry := range r.packageEntries(path.Dir(spec), openCodeBesidePackage) {
		r.importPath(entry)
	}
}

// importPath selects what OpenCode loads for an import of p.
func (r *openCodePluginResolver) importPath(p string) {
	r.selectPath(p)
	if r.isDir(p) {
		for _, entry := range r.packageEntries(p, openCodeImportedPackage) {
			r.selectPath(entry)
		}
	}
}

// selectPath selects p as a file, with any extension that the import adds or replaces, and the
// index files of p.
func (r *openCodePluginResolver) selectPath(p string) {
	for _, ext := range bunEntryFileExts {
		r.selectFile(p + ext)
	}
	for _, replaced := range bunReplacementTargets(p) {
		r.selectFile(replaced)
	}
	if stem, ok := strings.CutSuffix(p, ".cjs"); ok {
		r.selectFile(stem + ".cts")
	}
	if r.isDir(p) {
		for _, name := range bunEntryIndexExts {
			r.selectFile(path.Join(p, name))
		}
	}
}

func (r *openCodePluginResolver) selectFile(p string) {
	files, links := r.file(p)
	for _, f := range files {
		if !slices.Contains(r.files, f) {
			r.files = append(r.files, f)
		}
	}
	for _, l := range links {
		if !slices.Contains(r.links, l) {
			r.links = append(r.links, l)
		}
	}
}

// packageEntries returns the entry paths that dir/package.json names.
func (r *openCodePluginResolver) packageEntries(dir string, role openCodePackageRole) []string {
	files, links := r.file(path.Join(dir, "package.json"))
	if len(files) == 0 {
		return nil
	}
	entries, err := openCodePackageEntries(r.loadMeta(files[0], dir), dir, role, r.windowsSep)
	if err != nil {
		if r.unresolved == nil {
			r.unresolved = map[string]string{}
		}
		r.unresolved[files[0]] = err.Error()
	}
	if len(entries) > 0 {
		r.packages = append(r.packages, nodePackageScope{pkgPath: files[0], links: links, scopeSig: strings.Join(entries, "\x00")})
	}
	return entries
}

// openCodePackageEntries returns the repository paths that a package.json in dir names as entry
// points. An error means that the list is incomplete.
func openCodePackageEntries(meta nodeDirPkgMeta, dir string, role openCodePackageRole, windowsSep bool) ([]string, error) {
	const maxEntries = 256
	var targets []string
	var unsupported error
	add := func(target string) {
		if len(targets) <= maxEntries && !slices.Contains(targets, target) {
			targets = append(targets, target)
		}
	}
	if meta.repeatedKey != "" {
		unsupported = fmt.Errorf("package.json sets %q more than once", meta.repeatedKey)
	}
	if meta.hasMain {
		// OpenCode trims `main`, but not when it imports a directory.
		add(strings.TrimSpace(meta.mainRaw))
		add(meta.mainRaw)
	}
	if role != openCodeBesidePackage {
		for _, field := range openCodeModuleFields {
			var target any
			if raw := meta.entryFields[field]; raw != nil {
				if err := json.Unmarshal(raw, &target); err != nil {
					return nil, err
				}
			}
			switch x := target.(type) {
			case nil:
			case string:
				if x != "" {
					add(x)
				}
			default:
				unsupported = fmt.Errorf("%s has a value of an unexpected type", field)
			}
		}
	}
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
			add(x)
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
	if raw := meta.entryFields["exports"]; raw != nil && role != openCodeImportedPackage {
		var exports any
		if err := json.Unmarshal(raw, &exports); err != nil {
			return nil, err
		}
		subpaths, _ := exports.(map[string]any)
		hasSubpaths := false
		for key := range subpaths {
			hasSubpaths = hasSubpaths || strings.HasPrefix(key, ".")
		}
		switch {
		case role == openCodeBesidePackage:
			subpaths = map[string]any{"./server": subpaths["./server"], "./tui": subpaths["./tui"]}
		case !hasSubpaths:
			subpaths = map[string]any{".": exports}
		}
		for _, key := range slices.Sorted(maps.Keys(subpaths)) {
			if key == "." {
				collect(subpaths[key], "", "")
				continue
			}
			prefix, suffix, isPattern := strings.Cut(key, "*")
			for _, name := range openCodePluginEntries {
				// On Node, OpenCode 2 tries the name again with each extension.
				for _, ext := range bunEntryFileExts {
					name := "./" + name + ext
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
		// Node decodes % in an exports target and OpenCode 1 does not. JavaScript and Go disagree
		// on whether the last two characters are white space.
		entry, ok := lexicalCleanRepoSpec(dir + "/" + target)
		if !ok || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "%\x00\r\n\uFEFF\u0085") || lockfile.IsURIReference(target) {
			unsupported = errors.New("an entry path cannot be resolved inside the repository")
			continue
		}
		if !slices.Contains(entries, entry) {
			entries = append(entries, entry)
		}
	}
	return entries, unsupported
}

// repeatedEntryKey returns a key that a package.json sets twice where it selects an entry file.
// JSON readers do not agree on which of the values counts. data has to be valid JSON.
func repeatedEntryKey(data []byte) string {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func(top, inExports bool) string
	walk = func(top, inExports bool) (repeated string) {
		open, _ := dec.Token()
		if open != json.Delim('{') && open != json.Delim('[') {
			return ""
		}
		seen := map[string]bool{}
		for repeated == "" && dec.More() {
			entersExports := inExports
			if open == json.Delim('{') {
				token, _ := dec.Token()
				key, _ := token.(string)
				if seen[key] && (inExports || top && (key == "main" || key == "exports" || slices.Contains(openCodeModuleFields, key))) {
					return key
				}
				seen[key] = true
				entersExports = inExports || top && key == "exports"
			}
			repeated = walk(false, entersExports)
		}
		_, _ = dec.Token()
		return repeated
	}
	return walk(true, false)
}
