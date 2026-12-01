package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var (
	errVSCodeConfigConflict = errors.New("conflicting dotted and nested VS Code configuration keys")
)

var vsCodeSecuritySettingNamespaces = map[string]bool{
	"git":           true,
	"php":           true,
	"python":        true,
	"eslint":        true,
	"prettier":      true,
	"typescript":    true,
	"terminal":      true,
	"go":            true,
	"rust-analyzer": true,
	"mcp":           true,
	"tasks":         true,
}

func isVSCodeSettingsUserLeafPath(parts []string) bool {
	if len(parts) >= 4 && parts[0] == "terminal" && parts[1] == "integrated" &&
		(parts[2] == "env" || parts[2] == "profiles") {
		return true
	}
	if len(parts) >= 2 && parts[0] == "go" && parts[1] == "alternateTools" {
		return true
	}
	if len(parts) >= 2 && parts[0] == "mcp" && (parts[1] == "servers" || parts[1] == "mcpServers") {
		return true
	}
	if len(parts) >= 2 && parts[0] == "tasks" && parts[len(parts)-1] == "env" {
		return true
	}
	return false
}

// normalizeVSCodeSettingsTree expands dotted keys into a nested value tree matching
// VS Code's configuration parser (addToValueTree) so dotted and nested spellings
// produce the exact same detection, approval, and hook-extraction view. Conflicting
// representations for security namespaces fail closed; non-security conflicts are
// ignored unless later referenced by a ${config:...} variable.
func normalizeVSCodeSettingsTree(raw map[string]any) (map[string]any, error) {
	tree, _, err := normalizeVSCodeSettingsTreeWithConflicts(raw)
	return tree, err
}

func normalizeVSCodeSettingsTreeWithConflicts(raw map[string]any) (map[string]any, map[string]bool, error) {
	if raw == nil {
		return nil, nil, nil
	}
	tree := make(map[string]any, len(raw))
	conflicts := map[string]bool{}
	rec := &vsCodeConflictRecorder{paths: conflicts}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		val := raw[k]
		var parts []string
		if strings.HasPrefix(k, "[") && strings.HasSuffix(k, "]") {
			parts = []string{k}
			if strings.Contains(k, ".") {
				// VS Code's toValuesTree splits every key on '.', bracket keys included.
				if err := rec.add([]string{k}); err != nil {
					return nil, nil, err
				}
			}
		} else if strings.Contains(k, ".") {
			split := strings.Split(k, ".")
			hasEmpty := false
			for _, seg := range split {
				if seg == "" {
					hasEmpty = true
					break
				}
			}
			if hasEmpty {
				// Empty segment inside a security-relevant dotted key is ambiguous; fail closed.
				for _, seg := range split {
					if vsCodeSecuritySettingNamespaces[seg] {
						return nil, nil, fmt.Errorf("%w: invalid empty key segment", errVSCodeConfigConflict)
					}
				}
				parts = []string{k}
				// VS Code splits empty segments too (myapp..cmd -> myapp[""].cmd); any
				// ${config:} lookup overlapping this key must fail closed.
				if err := rec.add([]string{k}); err != nil {
					return nil, nil, err
				}
			} else {
				parts = split
			}
		} else {
			parts = []string{k}
		}
		if err := insertVSCodeTreeValue(tree, nil, parts, val, true, 0, rec); err != nil {
			return nil, nil, err
		}
	}
	if len(conflicts) == 0 {
		conflicts = nil
	}
	return tree, conflicts, nil
}

// maxVSCodeConflictPathBytes caps the total bytes of joined conflict paths. A merged
// object under a long key records one full dotted path per conflicting child, so recorded
// bytes can otherwise grow as len(prefix) * children (quadratic in file size).
const maxVSCodeConflictPathBytes = 4 << 20

type vsCodeConflictRecorder struct {
	paths map[string]bool
	bytes int
}

func (r *vsCodeConflictRecorder) add(path []string) error {
	if len(path) == 0 {
		return nil
	}
	n := len(path) - 1
	for _, s := range path {
		n += len(s)
	}
	r.bytes += n
	if r.bytes > maxVSCodeConflictPathBytes {
		return fmt.Errorf("%w: conflict paths exceeded safety limit", errVSCodeConfigConflict)
	}
	r.paths[strings.Join(path, ".")] = true
	return nil
}

// vsCodeConflictIndex is a segment trie of recorded non-security conflict paths, split on
// '.' matching VS Code's toValuesTree/getConfigurationValue key splitting. Building it and
// querying a key both hash each key byte once, keeping cost O(len(key)) regardless of
// conflict count or dot density.
type vsCodeConflictIndex struct {
	edges     map[vsCodeConflictEdge]int32
	conflict  []bool
	saturated bool // build hit the work limit: every ${config:} lookup fails closed
}

type vsCodeConflictEdge struct {
	parent int32
	seg    string
}

func newVSCodeConflictIndex(paths map[string]bool) *vsCodeConflictIndex {
	if len(paths) == 0 {
		return nil
	}
	idx := &vsCodeConflictIndex{edges: make(map[vsCodeConflictEdge]int32), conflict: []bool{false}}
	steps := 0
	for p, isConflict := range paths {
		if !isConflict {
			continue
		}
		node := int32(0)
		start := 0
		for i := 0; i <= len(p); i++ {
			if i < len(p) && p[i] != '.' {
				continue
			}
			steps++
			if steps > maxVSCodeConfigWorkSteps {
				return &vsCodeConflictIndex{saturated: true}
			}
			e := vsCodeConflictEdge{parent: node, seg: p[start:i]}
			child, ok := idx.edges[e]
			if !ok {
				child = int32(len(idx.conflict))
				idx.conflict = append(idx.conflict, false)
				idx.edges[e] = child
			}
			node = child
			start = i + 1
		}
		idx.conflict[node] = true
	}
	return idx
}

func insertVSCodeTreeValue(dst map[string]any, prefix, parts []string, val any, isSettings bool, depth int, conflicts *vsCodeConflictRecorder) error {
	if depth > maxJSONCDepth {
		return errJSONCNestingExceeded
	}
	if len(parts) == 0 {
		return nil
	}
	head := parts[0]
	curPath := append(append([]string(nil), prefix...), head)
	failClosedConflict := !isSettings || (len(curPath) > 0 && vsCodeSecuritySettingNamespaces[curPath[0]])

	if len(parts) > 1 {
		nextMap, exists := dst[head]
		if !exists {
			child := make(map[string]any)
			dst[head] = child
			return insertVSCodeTreeValue(child, curPath, parts[1:], val, isSettings, depth+1, conflicts)
		}
		child, ok := nextMap.(map[string]any)
		if !ok {
			if failClosedConflict {
				return errVSCodeConfigConflict
			}
			// Record ignored non-security prefix conflict so any ${config:...} reference
			// to this key or its sub-keys still fails closed without causing FPs on
			// unrelated extensions such as oxc.enable + oxc.enable.oxfmt.
			if conflicts != nil {
				if err := conflicts.add(curPath); err != nil {
					return err
				}
				fullPath := append(append([]string(nil), curPath...), parts[1:]...)
				if err := conflicts.add(fullPath); err != nil {
					return err
				}
			}
			return nil
		}
		return insertVSCodeTreeValue(child, curPath, parts[1:], val, isSettings, depth+1, conflicts)
	}

	// Leaf segment of `parts`.
	valMap, valIsMap := val.(map[string]any)
	if !valIsMap {
		if _, exists := dst[head]; exists {
			if failClosedConflict {
				return errVSCodeConfigConflict
			}
			if conflicts != nil {
				return conflicts.add(curPath)
			}
			return nil
		}
		dst[head] = val
		return nil
	}

	// Determine whether child keys inside valMap should also be split on '.'.
	splitChildren := false
	if isSettings {
		if len(curPath) >= 1 && vsCodeSecuritySettingNamespaces[curPath[0]] && !isVSCodeSettingsUserLeafPath(curPath) {
			splitChildren = true
		}
	} else {
		// Task container / task object mode: split dotted keys except inside `env` maps.
		if head != "env" {
			splitChildren = true
		}
	}

	existing, exists := dst[head]
	var targetMap map[string]any
	if !exists {
		targetMap = make(map[string]any, len(valMap))
		dst[head] = targetMap
	} else {
		m, ok := existing.(map[string]any)
		if !ok {
			if failClosedConflict {
				return errVSCodeConfigConflict
			}
			if conflicts != nil {
				return conflicts.add(curPath)
			}
			return nil
		}
		targetMap = m
	}

	childKeys := make([]string, 0, len(valMap))
	for ck := range valMap {
		childKeys = append(childKeys, ck)
	}
	sort.Strings(childKeys)
	for _, ck := range childKeys {
		cv := valMap[ck]
		var childParts []string
		if splitChildren && strings.Contains(ck, ".") && !strings.Contains(ck, "${") {
			split := strings.Split(ck, ".")
			hasEmpty := false
			for _, seg := range split {
				if seg == "" {
					hasEmpty = true
					break
				}
			}
			if hasEmpty {
				return fmt.Errorf("%w: invalid empty key segment", errVSCodeConfigConflict)
			}
			childParts = split
		} else {
			childParts = []string{ck}
		}
		if err := insertVSCodeTreeValue(targetMap, curPath, childParts, cv, isSettings, depth+1, conflicts); err != nil {
			return err
		}
	}
	return nil
}

// vsCodeKeyHitsConflict reports whether a ${config:<key>} lookup touches any recorded
// non-security setting prefix/leaf conflict (exact key, an ancestor prefix, or a descendant)
// in O(len(key)) time using the segment trie.
func vsCodeKeyHitsConflict(idx *vsCodeConflictIndex, key string) bool {
	if idx == nil || key == "" {
		return false
	}
	if idx.saturated {
		return true
	}
	node := int32(0)
	start := 0
	for i := 0; i <= len(key); i++ {
		if i < len(key) && key[i] != '.' {
			continue
		}
		child, ok := idx.edges[vsCodeConflictEdge{parent: node, seg: key[start:i]}]
		if !ok {
			return false
		}
		if idx.conflict[child] {
			return true
		}
		node = child
		start = i + 1
	}
	return true
}

// lookupVSCodeSettingValue resolves a dotted VS Code setting key (e.g.
// "terminal.integrated.env.linux" or "myApp.script") inside a normalized settings tree.
func lookupVSCodeSettingValue(tree map[string]any, dottedKey string) (any, bool) {
	if tree == nil || dottedKey == "" {
		return nil, false
	}
	parts := strings.Split(dottedKey, ".")
	var cur any = tree
	for i, seg := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			// Fallback to literal remaining dotted key for non-security submaps.
			rem := strings.Join(parts[i:], ".")
			if lit, litOK := m[rem]; litOK {
				return lit, true
			}
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// normalizeVSCodeTaskContainer expands dotted keys on a VS Code tasks container
// (e.g. tasks.json root or workspace.tasks) while leaving task-array elements intact
// (VS Code's taskConfiguration.ts reads nested properties like runOptions/options directly
// from array elements and does not run dotted-key expansion inside JSON arrays).
func normalizeVSCodeTaskContainer(doc map[string]any) (map[string]any, error) {
	if doc == nil {
		return nil, nil
	}
	out := make(map[string]any, len(doc))
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	isTaskContainerField := func(top string) bool {
		switch top {
		case "tasks", "options", "windows", "osx", "linux", "command", "args", "type", "script", "path":
			return true
		default:
			return false
		}
	}

	for _, k := range keys {
		val := doc[k]
		top := k
		if dot := strings.IndexByte(k, '.'); dot >= 0 {
			top = k[:dot]
		}
		if !isTaskContainerField(top) {
			if _, exists := out[k]; exists {
				return nil, errVSCodeConfigConflict
			}
			out[k] = val
			continue
		}
		parts := []string{k}
		if strings.Contains(k, ".") {
			split := strings.Split(k, ".")
			for _, seg := range split {
				if seg == "" {
					return nil, fmt.Errorf("%w: invalid empty task container key segment", errVSCodeConfigConflict)
				}
			}
			parts = split
		}
		if err := insertVSCodeTreeValue(out, nil, parts, val, false, 0, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// vsCodeDepRef represents one entry in a VS Code task's `dependsOn` field:
// a string (matching label or identifier), a structured task identifier object,
// or an invalid non-string/non-object value.
type vsCodeDepRef struct {
	label      string
	structured map[string]any
	rawJSON    string
	invalid    bool
}

func extractTaskDependsOnRefs(task map[string]any) []vsCodeDepRef {
	if task == nil {
		return nil
	}
	var out []vsCodeDepRef
	seen := map[string]bool{}
	addVal := func(v any) {
		if v == nil {
			return
		}
		addOne := func(item any) {
			if item == nil {
				return
			}
			b, _ := json.Marshal(item)
			raw := string(b)
			if seen[raw] {
				return
			}
			seen[raw] = true
			switch x := item.(type) {
			case string:
				s := strings.TrimSpace(x)
				if s == "" {
					out = append(out, vsCodeDepRef{rawJSON: raw, invalid: true})
				} else {
					out = append(out, vsCodeDepRef{label: s, rawJSON: raw})
				}
			case map[string]any:
				if len(x) == 0 {
					out = append(out, vsCodeDepRef{rawJSON: raw, invalid: true})
				} else {
					out = append(out, vsCodeDepRef{structured: x, rawJSON: raw})
				}
			default:
				out = append(out, vsCodeDepRef{rawJSON: raw, invalid: true})
			}
		}
		if arr, ok := v.([]any); ok {
			for _, item := range arr {
				addOne(item)
			}
			return
		}
		addOne(v)
	}
	addVal(task["dependsOn"])
	for _, osKey := range []string{"windows", "linux", "osx"} {
		if osBlock, ok := task[osKey].(map[string]any); ok {
			addVal(osBlock["dependsOn"])
		}
	}
	return out
}

const maxStructuredDepChecks = 100000

type vsCodeTaskIndex struct {
	tasks            []map[string]any
	byName           map[string][]int
	byField          map[string][]int
	structuredChecks int
}

func vsCodeFieldIndexKey(k string, v any, isNPM bool) (string, bool) {
	if k == "type" {
		s, ok := v.(string)
		if !ok {
			return "", false
		}
		return "type\x00" + strings.ToLower(strings.TrimSpace(s)), true
	}
	if k == "path" && isNPM {
		norm, ok := normalizeVSCodeTaskPathAttr(v)
		if !ok {
			return "", false
		}
		return "npmpath\x00" + norm, true
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return k + "\x00" + string(b), true
}

func newVSCodeTaskIndex(tasks []map[string]any) *vsCodeTaskIndex {
	idx := &vsCodeTaskIndex{
		tasks:   tasks,
		byName:  make(map[string][]int),
		byField: make(map[string][]int),
	}
	// tasks are iterated in strictly ascending index order i=0..len(tasks)-1, so
	// checking only the last element avoids O(n^2) duplicate scans on repeated labels.
	addName := func(k string, taskIdx int) {
		k = strings.TrimSpace(k)
		if k == "" {
			return
		}
		list := idx.byName[k]
		if len(list) > 0 && list[len(list)-1] == taskIdx {
			return
		}
		idx.byName[k] = append(list, taskIdx)
	}
	addField := func(fk string, taskIdx int) {
		list := idx.byField[fk]
		if len(list) > 0 && list[len(list)-1] == taskIdx {
			return
		}
		idx.byField[fk] = append(list, taskIdx)
	}
	for i, m := range tasks {
		if lbl, ok := m["label"].(string); ok {
			addName(lbl, i)
		}
		if id, ok := m["identifier"].(string); ok {
			addName(id, i)
		}
		isNPM := false
		if typ, ok := m["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "npm") {
			isNPM = true
			if fk, ok := vsCodeFieldIndexKey("path", m["path"], true); ok {
				addField(fk, i)
			}
		}
		// Index every field on the task (bounded overall by the 2 MiB file size cap)
		// so structured dependsOn matching never silently omits a matching task.
		for k, v := range m {
			if fk, ok := vsCodeFieldIndexKey(k, v, isNPM); ok {
				addField(fk, i)
			}
		}
		if _, hasTask := m["task"]; !hasTask {
			if lbl, ok := m["label"]; ok {
				if fk, ok := vsCodeFieldIndexKey("task", lbl, false); ok {
					addField(fk, i)
				}
			} else if id, ok := m["identifier"]; ok {
				if fk, ok := vsCodeFieldIndexKey("task", id, false); ok {
					addField(fk, i)
				}
			}
		}
		if _, hasName := m["name"]; !hasName {
			if lbl, ok := m["label"]; ok {
				if fk, ok := vsCodeFieldIndexKey("name", lbl, false); ok {
					addField(fk, i)
				}
			} else if id, ok := m["identifier"]; ok {
				if fk, ok := vsCodeFieldIndexKey("name", id, false); ok {
					addField(fk, i)
				}
			}
		}
	}
	return idx
}

func normalizeVSCodeTaskPathAttr(v any) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(strings.ReplaceAll(s, `\`, "/"))
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimRight(s, "/")
	if s == "." {
		s = ""
	}
	return s, true
}

func taskMatchesStructuredIdentifier(task, ident map[string]any) bool {
	if len(ident) == 0 || task == nil {
		return false
	}
	// VS Code's npm task provider distinguishes tasks by package directory (`path`).
	// An identifier omitting `path` targets the workspace root package.json and must
	// not match a task with a non-root `path` (or vice versa).
	if typ, ok := ident["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "npm") {
		wantPath, wOK := normalizeVSCodeTaskPathAttr(ident["path"])
		gotPath, gOK := normalizeVSCodeTaskPathAttr(task["path"])
		if !wOK || !gOK || wantPath != gotPath {
			return false
		}
	}
	for k, want := range ident {
		if k == "path" {
			if typ, ok := ident["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "npm") {
				continue
			}
		}
		got, exists := task[k]
		if !exists && (k == "task" || k == "name") {
			if lbl, ok := task["label"]; ok {
				got, exists = lbl, true
			} else if id, ok := task["identifier"]; ok {
				got, exists = id, true
			}
		}
		if !exists {
			return false
		}
		if k == "type" {
			ws, wok := want.(string)
			gs, gok := got.(string)
			if !wok || !gok || !strings.EqualFold(strings.TrimSpace(ws), strings.TrimSpace(gs)) {
				return false
			}
			continue
		}
		wb, _ := json.Marshal(want)
		gb, _ := json.Marshal(got)
		if string(wb) != string(gb) {
			return false
		}
	}
	return true
}

func (idx *vsCodeTaskIndex) resolveDep(ref vsCodeDepRef) ([]int, bool) {
	if idx == nil || ref.invalid {
		return nil, false
	}
	if ref.label != "" {
		matches := idx.byName[ref.label]
		return matches, len(matches) > 0
	}
	if ref.structured != nil {
		isNPM := false
		if typ, ok := ref.structured["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "npm") {
			isNPM = true
		}
		var best []int
		haveBest := false
		considerKey := func(k string, v any) bool {
			fk, ok := vsCodeFieldIndexKey(k, v, isNPM)
			if !ok {
				return false
			}
			cand := idx.byField[fk]
			if len(cand) == 0 {
				best = nil
				haveBest = true
				return true
			}
			if !haveBest || len(cand) < len(best) {
				best = cand
				haveBest = true
			}
			return false
		}
		if isNPM {
			if empty := considerKey("path", ref.structured["path"]); empty {
				return nil, false
			}
		}
		for k, v := range ref.structured {
			if k == "path" && isNPM {
				continue
			}
			if empty := considerKey(k, v); empty {
				return nil, false
			}
		}
		if !haveBest {
			// Unindexable identifier keys: bound fallback scan so graph construction stays bounded.
			if idx.structuredChecks+len(idx.tasks) > maxStructuredDepChecks {
				return nil, false
			}
			idx.structuredChecks += len(idx.tasks)
			var matches []int
			for i, t := range idx.tasks {
				if taskMatchesStructuredIdentifier(t, ref.structured) {
					matches = append(matches, i)
				}
			}
			return matches, len(matches) > 0
		}
		if idx.structuredChecks+len(best) > maxStructuredDepChecks {
			return nil, false
		}
		idx.structuredChecks += len(best)
		var matches []int
		for _, candIdx := range best {
			if taskMatchesStructuredIdentifier(idx.tasks[candIdx], ref.structured) {
				matches = append(matches, candIdx)
			}
		}
		return matches, len(matches) > 0
	}
	return nil, false
}

type vsCodeTaskDepSummary struct {
	ownDigest         map[int]string
	ownCfgDigest      map[int]string
	ownHasCfgKeys     map[int]bool
	ownHasExecVar     map[int]bool
	ownCfgOverflow    map[int]bool
	ownCfgConflict    map[int]bool
	depDigest         map[int]string
	depConfigDigest   map[int]string
	hasUnresolved     map[int]bool
	hasExecVar        map[int]bool
	hasConfigOverflow map[int]bool
	hasConfigConflict map[int]bool
}

type vsCodeSettingEntry struct {
	found     bool
	keyDigest string
	valDigest string
	nextKeys  []string
	otherExec bool
}

const maxVSCodeConfigWorkSteps = 500000

// vsCodeSettingsCache lazily computes and caches per-key setting digests, nested
// variable references, and the canonical settings SHA-256 digest at most once per
// scanned file so many tasks referencing a large setting never re-marshal or re-walk it.
type vsCodeSettingsCache struct {
	tree       map[string]any
	raw        map[string]any
	conflicts  *vsCodeConflictIndex
	entries    map[string]vsCodeSettingEntry
	fullDigest string
	computed   bool
	workSteps  int
}

func newVSCodeSettingsCache(tree map[string]any) *vsCodeSettingsCache {
	return newVSCodeSettingsCacheWithConflicts(tree, nil, nil)
}

func newVSCodeSettingsCacheWithConflicts(tree, raw map[string]any, conflicts map[string]bool) *vsCodeSettingsCache {
	if tree == nil {
		return nil
	}
	return &vsCodeSettingsCache{
		tree:      tree,
		raw:       raw,
		conflicts: newVSCodeConflictIndex(conflicts),
		entries:   make(map[string]vsCodeSettingEntry),
	}
}

func (c *vsCodeSettingsCache) lookupEntry(key string) vsCodeSettingEntry {
	if c == nil || c.tree == nil {
		return vsCodeSettingEntry{keyDigest: sha256Hex(key)}
	}
	if ent, ok := c.entries[key]; ok {
		return ent
	}
	kd := sha256Hex(key)
	val, found := lookupVSCodeSettingValue(c.tree, key)
	if !found {
		ent := vsCodeSettingEntry{found: false, keyDigest: kd}
		c.entries[key] = ent
		return ent
	}
	b, _ := json.Marshal(val)
	nextKeys, other := extractVSCodeVarRefs(val)
	ent := vsCodeSettingEntry{
		found:     true,
		keyDigest: kd,
		valDigest: sha256Hex(string(b)),
		nextKeys:  nextKeys,
		otherExec: other,
	}
	c.entries[key] = ent
	return ent
}

func (c *vsCodeSettingsCache) digest() string {
	if c == nil {
		return sha256Hex("null")
	}
	if !c.computed {
		src := c.raw
		if src == nil {
			src = c.tree
		}
		b, _ := json.Marshal(src)
		c.fullDigest = sha256Hex(string(b))
		c.computed = true
	}
	return c.fullDigest
}

// computeVSCodeTaskDepDigests runs Tarjan's SCC algorithm ONCE over reachable task
// indices in O(V + E) time and memory, propagating transitive dependency digests,
// referenced ${config:...} digests, execution-affecting variable flags, config-closure
// overflow flags, and unresolved-dependency flags without per-root graph traversals.
func computeVSCodeTaskDepDigests(idx *vsCodeTaskIndex, seedIndices []int, settingsCache *vsCodeSettingsCache) vsCodeTaskDepSummary {
	res := vsCodeTaskDepSummary{
		ownDigest:         make(map[int]string, len(seedIndices)),
		ownCfgDigest:      make(map[int]string, len(seedIndices)),
		ownHasCfgKeys:     make(map[int]bool, len(seedIndices)),
		ownHasExecVar:     make(map[int]bool, len(seedIndices)),
		ownCfgOverflow:    make(map[int]bool),
		ownCfgConflict:    make(map[int]bool),
		depDigest:         make(map[int]string, len(seedIndices)),
		depConfigDigest:   make(map[int]string, len(seedIndices)),
		hasUnresolved:     make(map[int]bool),
		hasExecVar:        make(map[int]bool),
		hasConfigOverflow: make(map[int]bool),
		hasConfigConflict: make(map[int]bool),
	}
	if idx == nil || len(seedIndices) == 0 {
		return res
	}

	ownDigest := res.ownDigest
	ownCfgDigest := res.ownCfgDigest
	ownHasExecVar := res.ownHasExecVar
	ownCfgOverflow := res.ownCfgOverflow
	ownCfgConflict := res.ownCfgConflict
	adjIdx := make(map[int][]int)
	adjUnres := make(map[int][]vsCodeDepRef)

	ensureNode := func(v int) {
		if _, done := ownDigest[v]; done {
			return
		}
		b, _ := json.Marshal(idx.tasks[v])
		ownDigest[v] = sha256Hex(string(b))
		cfgKeys, otherExec := extractVSCodeVarRefs(idx.tasks[v])
		cfgDig, cfgOtherExec, cfgOverflow, cfgConflict := computeVSCodeConfigRefsDigest(settingsCache, cfgKeys)
		ownCfgDigest[v] = cfgDig
		res.ownHasCfgKeys[v] = len(cfgKeys) > 0
		ownHasExecVar[v] = len(cfgKeys) > 0 || otherExec || cfgOtherExec
		ownCfgOverflow[v] = cfgOverflow
		ownCfgConflict[v] = cfgConflict

		seenIdx := map[int]bool{}
		for _, ref := range extractTaskDependsOnRefs(idx.tasks[v]) {
			matches, ok := idx.resolveDep(ref)
			if !ok {
				adjUnres[v] = append(adjUnres[v], ref)
				continue
			}
			for _, m := range matches {
				if !seenIdx[m] {
					seenIdx[m] = true
					adjIdx[v] = append(adjIdx[v], m)
				}
			}
		}
		sort.Ints(adjIdx[v])
	}

	nextIndex := 1
	index := make(map[int]int)
	lowlink := make(map[int]int)
	onStack := make(map[int]bool)
	var stack []int
	var sccs [][]int

	var strongConnect func(v int)
	strongConnect = func(v int) {
		ensureNode(v)
		index[v] = nextIndex
		lowlink[v] = nextIndex
		nextIndex++
		stack = append(stack, v)
		onStack[v] = true

		for _, w := range adjIdx[v] {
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
			var comp []int
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			sort.Ints(comp)
			sccs = append(sccs, comp)
		}
	}

	for _, seed := range seedIndices {
		ensureNode(seed)
		for _, w := range adjIdx[seed] {
			if index[w] == 0 {
				strongConnect(w)
			}
		}
	}

	sccDigest := make(map[int]string, len(ownDigest))
	sccCfgDigest := make(map[int]string, len(ownDigest))
	sccHasUnres := make(map[int]bool, len(ownDigest))
	sccHasExec := make(map[int]bool, len(ownDigest))
	sccCfgOverflow := make(map[int]bool, len(ownDigest))
	sccCfgConflict := make(map[int]bool, len(ownDigest))

	for _, comp := range sccs {
		inComp := make(map[int]bool, len(comp))
		for _, m := range comp {
			inComp[m] = true
		}
		memberParts := make([]string, 0, len(comp))
		var cfgParts []string
		outSeen := map[int]bool{}
		var outParts []string
		unresFlag := false
		execFlag := false
		overflowFlag := false
		conflictFlag := false

		for _, m := range comp {
			memberParts = append(memberParts, fmt.Sprintf("%d=%s", m, ownDigest[m]))
			if ownCfgDigest[m] != "" {
				cfgParts = append(cfgParts, fmt.Sprintf("%d=%s", m, ownCfgDigest[m]))
			}
			if ownHasExecVar[m] {
				execFlag = true
			}
			if ownCfgOverflow[m] {
				overflowFlag = true
			}
			if ownCfgConflict[m] {
				conflictFlag = true
			}
			if len(adjUnres[m]) > 0 {
				unresFlag = true
			}
			for _, dep := range adjIdx[m] {
				if inComp[dep] || outSeen[dep] {
					continue
				}
				outSeen[dep] = true
				outParts = append(outParts, fmt.Sprintf("%d=%s", dep, sccDigest[dep]))
				if sccCfgDigest[dep] != "" {
					cfgParts = append(cfgParts, fmt.Sprintf("dep:%d=%s", dep, sccCfgDigest[dep]))
				}
				if sccHasUnres[dep] {
					unresFlag = true
				}
				if sccHasExec[dep] {
					execFlag = true
				}
				if sccCfgOverflow[dep] {
					overflowFlag = true
				}
				if sccCfgConflict[dep] {
					conflictFlag = true
				}
			}
			for _, ur := range adjUnres[m] {
				outParts = append(outParts, "unresolved="+ur.rawJSON)
			}
		}
		sort.Strings(outParts)
		d := sha256Hex(strings.Join(memberParts, "\x00") + "|out|" + strings.Join(outParts, "\x00"))
		var cd string
		if len(cfgParts) > 0 {
			sort.Strings(cfgParts)
			cd = sha256Hex(strings.Join(cfgParts, "\x00"))
		}
		for _, m := range comp {
			sccDigest[m] = d
			sccCfgDigest[m] = cd
			sccHasUnres[m] = unresFlag
			sccHasExec[m] = execFlag
			sccCfgOverflow[m] = overflowFlag
			sccCfgConflict[m] = conflictFlag
		}
	}

	for _, seed := range seedIndices {
		var parts []string
		var cfgParts []string
		unresFlag := len(adjUnres[seed]) > 0
		execFlag := false
		overflowFlag := false
		conflictFlag := false
		for _, w := range adjIdx[seed] {
			parts = append(parts, fmt.Sprintf("%d=%s", w, sccDigest[w]))
			if sccCfgDigest[w] != "" {
				cfgParts = append(cfgParts, fmt.Sprintf("%d=%s", w, sccCfgDigest[w]))
			}
			if sccHasUnres[w] {
				unresFlag = true
			}
			if sccHasExec[w] {
				execFlag = true
			}
			if sccCfgOverflow[w] {
				overflowFlag = true
			}
			if sccCfgConflict[w] {
				conflictFlag = true
			}
		}
		for _, ur := range adjUnres[seed] {
			parts = append(parts, "unresolved="+ur.rawJSON)
		}
		if len(parts) > 0 {
			sort.Strings(parts)
			res.depDigest[seed] = sha256Hex(strings.Join(parts, "\x00"))
		}
		if len(cfgParts) > 0 {
			sort.Strings(cfgParts)
			res.depConfigDigest[seed] = sha256Hex(strings.Join(cfgParts, "\x00"))
		}
		if unresFlag {
			res.hasUnresolved[seed] = true
		}
		if execFlag {
			res.hasExecVar[seed] = true
		}
		if overflowFlag {
			res.hasConfigOverflow[seed] = true
		}
		if conflictFlag {
			res.hasConfigConflict[seed] = true
		}
	}
	return res
}

// extractVSCodeVarRefs inspects all string keys and values inside v for VS Code
// variable references (matching VS Code's configurationResolverExpression.ts which
// expands both map keys and map values). It returns sorted unique `${config:<key>}`
// keys and whether any other variable expression besides bare `${workspaceFolder}` /
// `${workspaceRoot}` is present.
func extractVSCodeVarRefs(v any) (configKeys []string, hasOtherExecVar bool) {
	seenCfg := map[string]bool{}
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > maxJSONCDepth || node == nil {
			return
		}
		switch x := node.(type) {
		case string:
			scanVSCodeStringVars(x, seenCfg, &hasOtherExecVar)
		case []any:
			for _, item := range x {
				walk(item, depth+1)
			}
		case map[string]any:
			for k, val := range x {
				scanVSCodeStringVars(k, seenCfg, &hasOtherExecVar)
				walk(val, depth+1)
			}
		}
	}
	walk(v, 0)
	if len(seenCfg) > 0 {
		configKeys = make([]string, 0, len(seenCfg))
		for k := range seenCfg {
			configKeys = append(configKeys, k)
		}
		sort.Strings(configKeys)
	}
	return configKeys, hasOtherExecVar
}

func scanVSCodeStringVars(s string, seenCfg map[string]bool, hasOtherExecVar *bool) {
	if !strings.Contains(s, "${") {
		return
	}
	var ends []int32
	for i := 0; i < len(s); {
		idx := strings.Index(s[i:], "${")
		if idx < 0 {
			return
		}
		start := i + idx
		rest := s[start+2:]
		end := vsCodeVarTokenEndAt(s, start, &ends)
		if end < 0 {
			// VS Code treats an unbalanced `${` as literal text and keeps scanning after it.
			*hasOtherExecVar = true
			i = start + 2
			continue
		}
		body := rest[:end]
		switch {
		case strings.HasPrefix(body, "config:"):
			key := strings.TrimPrefix(body, "config:")
			if key != "" {
				seenCfg[key] = true
			} else {
				*hasOtherExecVar = true
			}
		case body == "workspaceFolder" || body == "workspaceRoot":
			// Handled explicitly by workspace folder binding.
		default:
			*hasOtherExecVar = true
		}
		i = start + 2 + end + 1
	}
}

// vsCodeVarTokenEndAt returns the token end relative to s[start+2:] for the "${" at start,
// or -1 when unbalanced. Balanced tokens scan directly (total work stays linear because the
// caller skips past them); after the first unbalanced "${" it builds a one-pass brace-match
// table so repeated unbalanced openers never rescan the string.
func vsCodeVarTokenEndAt(s string, start int, ends *[]int32) int {
	if *ends == nil {
		end := vsCodeVarTokenEnd(s[start+2:])
		if end >= 0 {
			return end
		}
		*ends = vsCodeBraceEnds(s)
	}
	e := (*ends)[start+1]
	if e < 0 {
		return -1
	}
	return int(e) - (start + 2)
}

// vsCodeBraceEnds maps every '{' in s to its matching '}' under VS Code's nested-brace
// counting (-1 when unbalanced) in one O(len(s)) stack pass.
func vsCodeBraceEnds(s string) []int32 {
	ends := make([]int32, len(s))
	stack := make([]int32, 0, 16)
	for j := 0; j < len(s); j++ {
		switch s[j] {
		case '{':
			ends[j] = -1
			stack = append(stack, int32(j))
		case '}':
			if n := len(stack); n > 0 {
				ends[stack[n-1]] = int32(j)
				stack = stack[:n-1]
			}
		}
	}
	return ends
}

// vsCodeVarTokenEnd mirrors VS Code's variable token scan (configurationResolverExpression):
// braces nest, so `${config:a{b}.c}` is one token. rest starts right after "${".
func vsCodeVarTokenEnd(rest string) int {
	depth := 1
	for j := 0; j < len(rest); j++ {
		switch rest[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

const maxVSCodeConfigClosureKeys = 64

// computeVSCodeConfigRefsDigest resolves `${config:<key>}` references transitively
// through settingsTree (matching recursive `${config:...}` expansion in extraction)
// and returns a fixed-size digest of all reached setting values, whether any reached
// value contains an additional execution-affecting variable, whether the closure
// cap was exceeded, and whether a referenced key hit a setting conflict.
func computeVSCodeConfigRefsDigest(settingsCache *vsCodeSettingsCache, keys []string) (digest string, hasOtherExec bool, overflowed bool, conflicted bool) {
	if len(keys) == 0 {
		return "", false, false, false
	}
	visited := map[string]bool{}
	queue := make([]string, 0, len(keys))
	for _, k := range keys {
		if k == "" || visited[k] {
			continue
		}
		if len(visited) >= maxVSCodeConfigClosureKeys {
			hasOtherExec = true
			overflowed = true
			break
		}
		visited[k] = true
		queue = append(queue, k)
	}
	var parts []string
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if settingsCache != nil {
			settingsCache.workSteps += 1 + len(k)/64
			if settingsCache.workSteps > maxVSCodeConfigWorkSteps {
				hasOtherExec = true
				overflowed = true
				parts = append(parts, "<config-work-limit>")
				break
			}
			if vsCodeKeyHitsConflict(settingsCache.conflicts, k) {
				hasOtherExec = true
				conflicted = true
				parts = append(parts, "<config-conflict>")
				continue
			}
		}
		ent := settingsCache.lookupEntry(k)
		if !ent.found {
			parts = append(parts, ent.keyDigest+"=<unset>")
			continue
		}
		parts = append(parts, ent.keyDigest+"="+ent.valDigest)
		if ent.otherExec {
			hasOtherExec = true
		}
		for _, nk := range ent.nextKeys {
			if nk == "" || visited[nk] {
				continue
			}
			if len(visited) >= maxVSCodeConfigClosureKeys {
				hasOtherExec = true
				overflowed = true
				parts = append(parts, "<config-closure-limit>")
				break
			}
			visited[nk] = true
			queue = append(queue, nk)
		}
	}
	if overflowed || conflicted {
		// Reuse the lazily cached full-tree/raw digest so many tasks sharing an
		// overflowing or conflicting config never re-serialize settings per task.
		parts = append(parts, "<settings-digest>="+settingsCache.digest())
	}
	sort.Strings(parts)
	return sha256Hex(strings.Join(parts, "\x00")), hasOtherExec, overflowed, conflicted
}
