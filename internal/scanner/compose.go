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
	TreatAsYarnDotEnv      bool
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

// ParseComposeServiceMounts resolves bind paths against the directory of the
// first Compose file. A parse error invalidates all mounts from the stream.
func ParseComposeServiceMounts(composeRelPath string, data []byte, serviceName string, baseDirOpt ...string) ([]DevcontainerComposeMount, error) {
	composeDir := path.Dir(filepath.ToSlash(strings.TrimPrefix(composeRelPath, "./")))
	if len(baseDirOpt) > 0 {
		composeDir = filepath.ToSlash(strings.TrimPrefix(baseDirOpt[0], "./"))
	}
	reader, err := newComposeYAML(data)
	if err != nil {
		return nil, err
	}
	var mounts []DevcontainerComposeMount
	byTarget := make(map[string]int)
	for {
		root, err := reader.document()
		if err != nil {
			return nil, fmt.Errorf("compose %s line %d: %w", composeRelPath, reader.row+1, err)
		}
		if root == nil {
			return mounts, nil
		}
		if root.kind == yamlLiteral {
			continue
		}
		if root.kind != yamlMap || root.flow {
			return nil, fmt.Errorf("compose document requires a block mapping")
		}
		if _, hasMerge := root.fields["<<"]; hasMerge {
			return nil, fmt.Errorf("unsupported Compose YAML merge key")
		}
		services, ok := root.fields["services"]
		if !ok {
			continue
		}
		if services.kind != yamlMap || services.flow && len(services.fields) != 0 {
			return nil, fmt.Errorf("compose services requires a block mapping")
		}
		if _, hasMerge := services.fields["<<"]; hasMerge {
			return nil, fmt.Errorf("unsupported Compose YAML merge key")
		}
		service, ok := services.fields[serviceName]
		if !ok {
			continue
		}
		if service.kind != yamlMap || service.flow {
			return nil, fmt.Errorf("compose service %q requires a block mapping", serviceName)
		}
		if _, hasMerge := service.fields["<<"]; hasMerge {
			return nil, fmt.Errorf("unsupported Compose YAML merge key")
		}
		if _, hasExtends := service.fields["extends"]; hasExtends {
			return nil, fmt.Errorf("unsupported Compose service extends")
		}
		volumes, ok := service.fields["volumes"]
		if !ok {
			continue
		}
		if volumes.kind != yamlSeq || volumes.flow && volumes.multiline {
			return nil, fmt.Errorf("compose service %q requires a block or single-line flow volume list", serviceName)
		}
		if err := validateComposeVolumeNodes(volumes); err != nil {
			return nil, err
		}
		for _, item := range volumes.items {
			m, err := composeMount(composeDir, item)
			if err != nil {
				return nil, fmt.Errorf("compose service %q volume: %w", serviceName, err)
			}
			if index, exists := byTarget[m.Target]; exists {
				mounts[index] = m
			} else {
				byTarget[m.Target] = len(mounts)
				mounts = append(mounts, m)
			}
		}
	}
}

func validateComposeVolumeNodes(n composeYAMLNode) error {
	if n.kind == yamlAlias {
		return fmt.Errorf("unsupported Compose YAML alias")
	}
	for key, value := range n.fields {
		if key == "<<" {
			return fmt.Errorf("unsupported Compose YAML merge key")
		}
		if err := validateComposeVolumeNodes(value); err != nil {
			return err
		}
	}
	for _, value := range n.items {
		if err := validateComposeVolumeNodes(value); err != nil {
			return err
		}
	}
	return nil
}

func composeMount(dir string, item composeYAMLNode) (DevcontainerComposeMount, error) {
	if item.kind == yamlScalar {
		return parseComposeShortVolume(dir, item.value)
	}
	if item.kind != yamlMap || item.flow && item.detached {
		return DevcontainerComposeMount{}, fmt.Errorf("unsupported volume entry")
	}
	for key, value := range item.fields {
		switch key {
		case "type", "source", "target":
			if value.kind != yamlScalar || value.detached || value.multiline && !value.quoted {
				return DevcontainerComposeMount{}, fmt.Errorf("unsupported YAML value for volume field %q", key)
			}
		case "read_only", "consistency", "bind", "volume", "tmpfs", "image":
		default:
			if !strings.HasPrefix(key, "x-") {
				return DevcontainerComposeMount{}, fmt.Errorf("unknown volume field %q", key)
			}
		}
	}
	return buildComposeMount(dir, item.fields["type"].value, item.fields["source"].value, item.fields["target"].value)
}

func parseComposeShortVolume(composeDir, spec string) (DevcontainerComposeMount, error) {
	if strings.TrimSpace(spec) == "" {
		return DevcontainerComposeMount{}, fmt.Errorf("empty compose volume entry")
	}
	// A Windows drive colon belongs to the host path even when it uses
	// forward slashes. The remaining colons delimit target and mode.
	start := 0
	if len(spec) >= 3 && spec[1] == ':' && (spec[2] == '/' || spec[2] == '\\') &&
		(spec[0] >= 'A' && spec[0] <= 'Z' || spec[0] >= 'a' && spec[0] <= 'z') {
		start = 2
	}
	colon := strings.IndexByte(spec[start:], ':')
	if colon < 0 {
		return buildComposeMount(composeDir, "volume", "", spec)
	}
	colon += start
	src := spec[:colon]
	dst, mode, hasMode := strings.Cut(spec[colon+1:], ":")
	if src == "" || hasMode && (mode == "" || strings.Contains(mode, ":")) {
		return DevcontainerComposeMount{}, fmt.Errorf("invalid compose volume %q", spec)
	}
	typ := "bind"
	if !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, "~") && !strings.ContainsAny(src, `/\$:`) {
		// Named Docker volume (e.g. `cargo-cache:/usr/local/cargo`).
		typ = "volume"
	}
	return buildComposeMount(composeDir, typ, src, dst)
}

func buildComposeMount(composeDir, typ, src, dst string) (DevcontainerComposeMount, error) {
	if dst == "" || !strings.HasPrefix(dst, "/") {
		return DevcontainerComposeMount{}, fmt.Errorf("compose volume target %q is not an absolute container path", dst)
	}
	if strings.Contains(dst, "$") {
		return DevcontainerComposeMount{}, fmt.Errorf("compose volume target contains unresolved variable")
	}
	cleanDst := path.Clean(dst)
	switch typ {
	case "volume", "tmpfs", "cluster", "image":
		return DevcontainerComposeMount{Target: cleanDst}, nil
	case "npipe":
		return DevcontainerComposeMount{Target: cleanDst, Unmappable: true}, nil
	case "bind":
	default:
		return DevcontainerComposeMount{}, fmt.Errorf("unsupported compose mount type %q", typ)
	}
	normSrc := strings.ReplaceAll(src, `\`, "/")
	if src == "" || strings.Contains(src, "$") || strings.HasPrefix(normSrc, "/") || strings.HasPrefix(src, "~") || (len(src) >= 2 && src[1] == ':') {
		return DevcontainerComposeMount{Target: cleanDst, IsRepo: false, Unmappable: true}, nil
	}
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
