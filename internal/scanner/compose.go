package scanner

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// DevcontainerComposeMount represents a bind or volume mount resolved from a Docker Compose
// service definition referenced by devcontainer.json.
type DevcontainerComposeMount struct {
	Target     string
	RepoSource string
	IsRepo     bool
	Unmappable bool
}

// HookExtractOptions supplies optional snapshot-backed metadata (such as resolved Docker
// Compose service mounts for a devcontainer.json) to ExtractHookRefsWithOptions.
type HookExtractOptions struct {
	ComposeMounts          []DevcontainerComposeMount
	ComposeMountErr        error
	HasComposeMounts       bool
	DeferDelegatedBunCheck bool
}

// ExtractDevcontainerComposeConfig returns the repo-relative Docker Compose file path(s)
// and selected service name declared in a devcontainer.json manifest, if any.
func ExtractDevcontainerComposeConfig(manifestRelPath string, data []byte) ([]string, string, bool, error) {
	norm := filepath.ToSlash(strings.TrimPrefix(manifestRelPath, "./"))
	lower := strings.ToLower(norm)
	base := strings.ToLower(filepath.Base(norm))
	if !isDevcontainerPath(lower, base) {
		return nil, "", false, nil
	}
	var raw map[string]any
	if err := decodeJSONC(data, &raw); err != nil {
		return nil, "", false, fmt.Errorf("parse %s: %w", norm, err)
	}
	cfRaw, hasCF := raw["dockerComposeFile"]
	if !hasCF || cfRaw == nil {
		return nil, "", false, nil
	}
	service, _ := raw["service"].(string)
	service = strings.TrimSpace(service)
	if service == "" {
		return nil, "", true, fmt.Errorf("devcontainer %s declares dockerComposeFile without service", norm)
	}
	var rawFiles []string
	switch x := cfRaw.(type) {
	case string:
		if strings.TrimSpace(x) != "" {
			rawFiles = append(rawFiles, strings.TrimSpace(x))
		}
	case []any:
		for _, item := range x {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return nil, service, true, fmt.Errorf("devcontainer %s dockerComposeFile contains non-string entry", norm)
			}
			rawFiles = append(rawFiles, strings.TrimSpace(s))
		}
	default:
		return nil, service, true, fmt.Errorf("devcontainer %s dockerComposeFile has unsupported type", norm)
	}
	if len(rawFiles) == 0 {
		return nil, service, true, fmt.Errorf("devcontainer %s dockerComposeFile is empty", norm)
	}
	manifestDir := path.Dir(norm)
	if manifestDir == "." {
		manifestDir = ""
	}
	var resolved []string
	for _, rf := range rawFiles {
		cleanRF := strings.ReplaceAll(rf, `\`, "/")
		if strings.HasPrefix(cleanRF, "/") || strings.Contains(cleanRF, "$") || (len(cleanRF) >= 2 && cleanRF[1] == ':') {
			return nil, service, true, fmt.Errorf("devcontainer %s dockerComposeFile %q points outside repository or is dynamic", norm, rf)
		}
		joined := cleanRF
		if manifestDir != "" {
			joined = manifestDir + "/" + cleanRF
		}
		cleaned := path.Clean(joined)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return nil, service, true, fmt.Errorf("devcontainer %s dockerComposeFile %q escapes repository", norm, rf)
		}
		resolved = append(resolved, cleaned)
	}
	return resolved, service, true, nil
}

// ParseComposeServiceMounts extracts volume/bind mounts for the named service from a Docker
// Compose YAML file, resolving relative host bind paths against baseComposeDir (the
// directory of the first Compose file in dockerComposeFile, matching Docker Compose merge
// rules). Fails closed on YAML anchors/aliases or merge keys affecting the selected service.
func ParseComposeServiceMounts(composeRelPath string, data []byte, serviceName string, baseDirOpt ...string) ([]DevcontainerComposeMount, error) {
	composeDir := path.Dir(filepath.ToSlash(strings.TrimPrefix(composeRelPath, "./")))
	if len(baseDirOpt) > 0 {
		composeDir = filepath.ToSlash(strings.TrimPrefix(baseDirOpt[0], "./"))
	}
	if composeDir == "." {
		composeDir = ""
	}
	normalized := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")

	inServices := false
	servicesIndent := -1
	inTargetService := false
	serviceIndent := -1
	inVolumes := false
	volumesIndent := -1

	var mounts []DevcontainerComposeMount
	// State for multi-line long-syntax volume item (`- type: bind`, `source: ..`, `target: /workspace`).
	inLongItem := false
	longItemIndent := -1
	var longType, longSrc, longTarget string

	flushLongItem := func() error {
		if !inLongItem {
			return nil
		}
		inLongItem = false
		longItemIndent = -1
		t, src, dst := longType, longSrc, longTarget
		longType, longSrc, longTarget = "", "", ""
		m, err := buildComposeMount(composeDir, t, src, dst)
		if err != nil {
			return err
		}
		mounts = append(mounts, m)
		return nil
	}

	for _, rawLine := range lines {
		clean := stripYAMLInlineComment(rawLine)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}
		indent := countLeadingSpaces(rawLine)

		// Detect top-level sections.
		if inServices && indent <= servicesIndent && !strings.HasPrefix(trimmed, "-") {
			if err := flushLongItem(); err != nil {
				return nil, err
			}
			inServices = false
			inTargetService = false
			inVolumes = false
		}
		if !inServices {
			if k, rest, ok := splitYAMLKeyValue(trimmed); ok && k == "services" && strings.TrimSpace(rest) == "" {
				inServices = true
				servicesIndent = indent
			}
			continue
		}

		// Inside `services:`.
		if inTargetService && indent <= serviceIndent && !strings.HasPrefix(trimmed, "-") {
			if err := flushLongItem(); err != nil {
				return nil, err
			}
			inTargetService = false
			inVolumes = false
		}
		if !inTargetService {
			if k, rest, ok := splitYAMLKeyValue(trimmed); ok && k == serviceName {
				restTrim := strings.TrimSpace(rest)
				if restTrim != "" && !strings.HasPrefix(restTrim, "&") {
					return nil, fmt.Errorf("compose service %q uses unsupported YAML alias/inline form (fail-closed)", serviceName)
				}
				inTargetService = true
				serviceIndent = indent
			}
			continue
		}

		// Inside `services.<serviceName>:`.
		if inVolumes && indent <= volumesIndent && !strings.HasPrefix(trimmed, "-") {
			if err := flushLongItem(); err != nil {
				return nil, err
			}
			inVolumes = false
		}
		if !inVolumes {
			if k, rest, ok := splitYAMLKeyValue(trimmed); ok {
				if k == "<<" || k == "extends" {
					return nil, fmt.Errorf("compose service %q uses YAML merge/extends key %q (fail-closed)", serviceName, k)
				}
				if k == "volumes" {
					restTrim := strings.TrimSpace(rest)
					if restTrim == "" || strings.HasPrefix(restTrim, "&") {
						inVolumes = true
						volumesIndent = indent
					} else if strings.HasPrefix(restTrim, "[") && strings.HasSuffix(restTrim, "]") {
						inner := strings.TrimSpace(restTrim[1 : len(restTrim)-1])
						for _, part := range splitYAMLFlowItems(inner) {
							part = strings.TrimSpace(part)
							if part == "" {
								continue
							}
							if strings.HasPrefix(part, "*") {
								return nil, fmt.Errorf("compose service %q volumes uses YAML alias (fail-closed)", serviceName)
							}
							if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
								m, err := parseComposeInlineMapMount(composeDir, part)
								if err != nil {
									return nil, err
								}
								mounts = append(mounts, m)
							} else {
								m, err := parseComposeShortVolume(composeDir, unquoteYAMLValue(part))
								if err != nil {
									return nil, err
								}
								mounts = append(mounts, m)
							}
						}
					} else {
						// E.g. `volumes: *shared_volumes` (YAML alias) or unsupported scalar.
						return nil, fmt.Errorf("compose service %q volumes uses unsupported YAML alias or scalar syntax (fail-closed)", serviceName)
					}
				}
			}
			continue
		}

		// Inside `services.<serviceName>.volumes:`.
		if strings.HasPrefix(trimmed, "-") && (len(trimmed) == 1 || trimmed[1] == ' ' || trimmed[1] == '\t') {
			if err := flushLongItem(); err != nil {
				return nil, err
			}
			itemText := strings.TrimSpace(trimmed[1:])
			if itemText == "" {
				inLongItem = true
				longItemIndent = indent
				continue
			}
			if strings.HasPrefix(itemText, "*") {
				return nil, fmt.Errorf("compose service %q volumes item uses YAML alias (fail-closed)", serviceName)
			}
			if strings.HasPrefix(itemText, "{") && strings.HasSuffix(itemText, "}") {
				m, err := parseComposeInlineMapMount(composeDir, itemText)
				if err != nil {
					return nil, err
				}
				mounts = append(mounts, m)
				continue
			}
			if k, v, ok := splitYAMLKeyValue(itemText); ok && (isComposeLongVolumeKey(k) || k == "<<") {
				if k == "<<" {
					return nil, fmt.Errorf("compose service %q volumes item uses YAML merge key (fail-closed)", serviceName)
				}
				if err := checkComposeYAMLScalarAlias(serviceName, k, v); err != nil {
					return nil, err
				}
				inLongItem = true
				longItemIndent = indent
				assignComposeLongField(k, unquoteYAMLValue(v), &longType, &longSrc, &longTarget)
				continue
			}
			m, err := parseComposeShortVolume(composeDir, unquoteYAMLValue(itemText))
			if err != nil {
				return nil, err
			}
			mounts = append(mounts, m)
			continue
		}

		if inLongItem && indent > longItemIndent {
			if k, v, ok := splitYAMLKeyValue(trimmed); ok {
				if k == "<<" {
					return nil, fmt.Errorf("compose service %q volumes item uses YAML merge key (fail-closed)", serviceName)
				}
				if isComposeLongVolumeKey(k) {
					if err := checkComposeYAMLScalarAlias(serviceName, k, v); err != nil {
						return nil, err
					}
					assignComposeLongField(k, unquoteYAMLValue(v), &longType, &longSrc, &longTarget)
				}
			}
		}
	}
	if err := flushLongItem(); err != nil {
		return nil, err
	}
	return mounts, nil
}

func checkComposeYAMLScalarAlias(serviceName, key, rawVal string) error {
	s := strings.TrimSpace(rawVal)
	if strings.HasPrefix(s, "*") || strings.HasPrefix(s, "&") {
		return fmt.Errorf("compose service %q volume field %q uses YAML alias/anchor syntax (fail-closed)", serviceName, key)
	}
	return nil
}

func isComposeLongVolumeKey(k string) bool {
	switch strings.ToLower(k) {
	case "type", "source", "target", "read_only", "consistency", "bind", "volume", "tmpfs":
		return true
	}
	return false
}

func assignComposeLongField(k, v string, typ, src, dst *string) {
	switch strings.ToLower(k) {
	case "type":
		*typ = strings.ToLower(strings.TrimSpace(v))
	case "source":
		*src = strings.TrimSpace(v)
	case "target":
		*dst = strings.TrimSpace(v)
	}
}

func parseComposeInlineMapMount(composeDir, flow string) (DevcontainerComposeMount, error) {
	inner := strings.TrimSpace(flow[1 : len(flow)-1])
	var typ, src, dst string
	for _, entry := range splitYAMLFlowItems(inner) {
		if k, v, ok := splitYAMLKeyValue(strings.TrimSpace(entry)); ok {
			if k == "<<" {
				return DevcontainerComposeMount{}, fmt.Errorf("compose inline volume mapping uses YAML merge key (fail-closed)")
			}
			if isComposeLongVolumeKey(k) {
				if err := checkComposeYAMLScalarAlias("inline", k, v); err != nil {
					return DevcontainerComposeMount{}, err
				}
				assignComposeLongField(k, unquoteYAMLValue(v), &typ, &src, &dst)
			}
		}
	}
	return buildComposeMount(composeDir, typ, src, dst)
}

func parseComposeShortVolume(composeDir, spec string) (DevcontainerComposeMount, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return DevcontainerComposeMount{}, fmt.Errorf("empty compose volume entry")
	}
	parts := strings.Split(s, ":")
	if len(parts) == 1 {
		// Anonymous container volume (e.g. "/var/lib/data").
		if !strings.HasPrefix(parts[0], "/") {
			return DevcontainerComposeMount{}, fmt.Errorf("compose volume %q lacks absolute target", s)
		}
		return DevcontainerComposeMount{Target: path.Clean(parts[0]), IsRepo: false, Unmappable: false}, nil
	}
	src := strings.TrimSpace(parts[0])
	dst := strings.TrimSpace(parts[1])
	// Handle Windows drive letter in host source (e.g. "C:\foo:/workspace") as external/unmappable.
	if len(parts) >= 3 && len(src) == 1 && ((src[0] >= 'A' && src[0] <= 'Z') || (src[0] >= 'a' && src[0] <= 'z')) && strings.HasPrefix(parts[1], `\`) {
		src = src + ":" + parts[1]
		dst = strings.TrimSpace(parts[2])
	}
	typ := "bind"
	if !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, "~") && !strings.ContainsAny(src, `/\$:`) {
		// Named Docker volume (e.g. `cargo-cache:/usr/local/cargo`).
		typ = "volume"
	}
	return buildComposeMount(composeDir, typ, src, dst)
}

func buildComposeMount(composeDir, typ, src, dst string) (DevcontainerComposeMount, error) {
	dst = strings.TrimSpace(dst)
	if dst == "" || !strings.HasPrefix(dst, "/") {
		return DevcontainerComposeMount{}, fmt.Errorf("compose volume target %q is not an absolute container path", dst)
	}
	if strings.Contains(dst, "$") {
		return DevcontainerComposeMount{}, fmt.Errorf("compose volume target contains unresolved variable")
	}
	cleanDst := path.Clean(dst)
	if typ == "volume" || typ == "tmpfs" {
		return DevcontainerComposeMount{Target: cleanDst, IsRepo: false, Unmappable: false}, nil
	}
	if src == "" || strings.Contains(src, "$") || strings.HasPrefix(src, "/") || strings.HasPrefix(src, "~") || (len(src) >= 2 && src[1] == ':') {
		return DevcontainerComposeMount{Target: cleanDst, IsRepo: false, Unmappable: true}, nil
	}
	normSrc := strings.ReplaceAll(src, `\`, "/")
	joined := normSrc
	if composeDir != "" {
		joined = composeDir + "/" + normSrc
	}
	cleaned := path.Clean(joined)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return DevcontainerComposeMount{Target: cleanDst, IsRepo: false, Unmappable: true}, nil
	}
	return DevcontainerComposeMount{Target: cleanDst, RepoSource: cleaned, IsRepo: true}, nil
}

func countLeadingSpaces(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			n++
		} else if line[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripYAMLInlineComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func splitYAMLKeyValue(trimmed string) (string, string, bool) {
	var quote byte
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(trimmed) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ':' && (i+1 == len(trimmed) || trimmed[i+1] == ' ' || trimmed[i+1] == '\t') {
			k := unquoteYAMLValue(strings.TrimSpace(trimmed[:i]))
			v := strings.TrimSpace(trimmed[i+1:])
			return k, v, k != ""
		}
	}
	return "", "", false
}

func unquoteYAMLValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func splitYAMLFlowItems(inner string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(inner) {
				cur.WriteByte(c)
				cur.WriteByte(inner[i+1])
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '{' || c == '[' {
			depth++
		} else if c == '}' || c == ']' {
			depth--
		} else if c == ',' && depth == 0 {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
