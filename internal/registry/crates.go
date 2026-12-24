package registry

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/alboumKW/vetlo/internal/lockfile"
)

type crateVersion struct {
	Crate     string `json:"crate"`
	Num       string `json:"num"`
	CreatedAt string `json:"created_at"`
	Yanked    *bool  `json:"yanked"`
}

func (c *Client) fetchCrateVersion(ctx context.Context, p lockfile.Package) crateVersion {
	u := fmt.Sprintf("%s/%s/%s", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name), url.PathEscape(p.Version))
	var resp struct {
		Version crateVersion `json:"version"`
	}
	if !c.paceCratesRequest(ctx) || !c.getJSON(ctx, u, 2*1024*1024, &resp) {
		return crateVersion{}
	}
	// This endpoint is scoped to the exact version. Reject conflicting identities.
	v := resp.Version
	if (v.Crate != "" && v.Crate != p.Name) || (v.Num != "" && v.Num != p.Version) {
		return crateVersion{}
	}
	return v
}

func (c *Client) fetchCrateMetadata(ctx context.Context, p lockfile.Package) (time.Time, *bool) {
	// Ask for the default release alongside the crate to avoid downloading
	// every historical release. A lockfile can select a different version.
	u := fmt.Sprintf("%s/%s?include=default_version", strings.TrimRight(c.CratesURL, "/"), url.PathEscape(p.Name))
	var resp struct {
		Crate struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			CreatedAt string `json:"created_at"`
		} `json:"crate"`
		Versions []crateVersion `json:"versions"`
	}
	if !c.paceCratesRequest(ctx) || !c.getJSON(ctx, u, 2*1024*1024, &resp) {
		return time.Time{}, nil
	}
	crate := resp.Crate
	if (crate.Name != "" && crate.Name != p.Name) || (crate.ID != "" && crate.ID != p.Name) {
		return time.Time{}, nil
	}
	created, _ := time.Parse(time.RFC3339, crate.CreatedAt)
	// Only a unique, explicitly identified release in the top-level versions
	// array can establish its yank status. The crate-wide flag covers all releases.
	var target *crateVersion
	for i := range resp.Versions {
		v := &resp.Versions[i]
		if v.Num != p.Version {
			continue
		}
		if target != nil || v.Crate != p.Name {
			return created, nil
		}
		target = v
	}
	if target == nil {
		return created, nil
	}
	return created, target.Yanked
}

func (c *Client) inspectRecentCrate(ctx context.Context, p lockfile.Package, minAge time.Duration, now time.Time) recentPackageRisk {
	created, yanked := c.fetchCrateMetadata(ctx, p)
	if yanked == nil {
		yanked = c.fetchCrateVersion(ctx, p).Yanked
	}
	risk := recentPackageRisk{Inspected: !created.IsZero() && yanked != nil}
	if yanked != nil && *yanked {
		risk.HighRisk = true
		risk.Reasons = append(risk.Reasons, "yanked on crates.io")
	}
	if !created.IsZero() {
		age := max(now.Sub(created), 0)
		if age < minAge {
			risk.HighRisk = true
			risk.Reasons = append(risk.Reasons, fmt.Sprintf("brand-new crate created %s ago", formatAge(age)))
		}
	}
	if risk.Inspected && !risk.HighRisk {
		risk.SummaryNote = "inspected crates.io metadata (established crate, not yanked)"
	}
	return risk
}
