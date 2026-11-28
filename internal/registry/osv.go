package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

const (
	defaultOSVURL = "https://api.osv.dev/v1/querybatch"
	osvBatchLimit = 500
)

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

func osvEcosystem(eco lockfile.Ecosystem) string {
	switch eco {
	case lockfile.EcosystemNPM:
		return "npm"
	case lockfile.EcosystemCargo:
		return "crates.io"
	case lockfile.EcosystemPyPI:
		return "PyPI"
	case lockfile.EcosystemGo:
		return "Go"
	default:
		return ""
	}
}

func (c *Client) queryOSV(ctx context.Context, pkgs []lockfile.Package) (map[string][]string, error) {
	out := make(map[string][]string)
	var publicPkgs []lockfile.Package
	seenKeys := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		// Do not send private/non-standard or URL-valued package identities to public OSV API.
		if isUnsafePublicLookup(p) {
			continue
		}
		if osvEcosystem(p.Ecosystem) == "" {
			continue
		}
		key := p.Key()
		if seenKeys[key] {
			continue
		}
		seenKeys[key] = true
		publicPkgs = append(publicPkgs, p)
	}
	if len(publicPkgs) == 0 {
		return out, nil
	}

	var firstErr error
	for start := 0; start < len(publicPkgs); start += osvBatchLimit {
		end := start + osvBatchLimit
		if end > len(publicPkgs) {
			end = len(publicPkgs)
		}
		batch := publicPkgs[start:end]

		queries := make([]osvQuery, 0, len(batch))
		keys := make([]string, 0, len(batch))
		for _, p := range batch {
			queries = append(queries, osvQuery{
				Package: osvPackage{Name: p.Name, Ecosystem: osvEcosystem(p.Ecosystem)},
				Version: p.Version,
			})
			keys = append(keys, p.Key())
		}

		body, err := json.Marshal(osvBatchRequest{Queries: queries})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.OSVURL, bytes.NewReader(body))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			if firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
			}
			continue
		}

		var parsed osvBatchResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("decode OSV response: %w", err)
			}
			continue
		}
		// OSV answers one result per query, in order. A short answer, or a result that carries
		// next_page_token, means advisories are missing: vetlo does not page, so fail closed.
		if len(parsed.Results) != len(keys) {
			if firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned %d results for %d queries", len(parsed.Results), len(keys))
			}
		}
		for i, r := range parsed.Results {
			if i < len(keys) && r.NextPageToken != "" && firstErr == nil {
				firstErr = fmt.Errorf("OSV API returned a partial advisory list for %s (paged results are not supported)", keys[i])
			}
			if i >= len(keys) || len(r.Vulns) == 0 {
				continue
			}
			ids := make([]string, 0, len(r.Vulns))
			for _, v := range r.Vulns {
				if v.ID != "" {
					ids = append(ids, v.ID)
				}
			}
			if len(ids) > 0 {
				out[keys[i]] = ids
			}
		}
	}
	return out, firstErr
}
