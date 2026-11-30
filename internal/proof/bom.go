package proof

import (
	"crypto/sha256"
	"fmt"
	"strings"

	kjson "sigs.k8s.io/json"
)

type component struct {
	Group      string      `json:"group"`
	PURL       string      `json:"purl"`
	Type       string      `json:"type"`
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	Scope      string      `json:"scope"`
	Components []component `json:"components"`
}

type packageCheck struct {
	affected bool
	gap      string
}

func checkPackage(p Policy, image string, data []byte) packageCheck {
	pin, ok := p.Artifacts[image]
	if !ok {
		return packageCheck{gap: "runtime image has no trusted SBOM pin"}
	}
	if len(data) == 0 {
		return packageCheck{gap: "pinned SBOM is missing"}
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != pin {
		return packageCheck{gap: "SBOM bytes differ from trusted pin"}
	}
	var bom struct {
		Format     string      `json:"bomFormat"`
		Spec       string      `json:"specVersion"`
		Components []component `json:"components"`
		Metadata   struct {
			Component component `json:"component"`
		} `json:"metadata"`
		Compositions []struct {
			Aggregate string `json:"aggregate"`
		} `json:"compositions"`
	}
	strict, err := kjson.UnmarshalStrict(data, &bom, kjson.DisallowDuplicateFields)
	if err != nil || len(strict) != 0 || bom.Format != "CycloneDX" || (bom.Spec != "1.4" && bom.Spec != "1.5" && bom.Spec != "1.6") {
		return packageCheck{gap: "invalid or unsupported CycloneDX JSON"}
	}
	result := packageCheck{}
	for _, composition := range bom.Compositions {
		if composition.Aggregate != "complete" {
			result.gap = "SBOM declares incomplete or unknown coverage"
		}
	}
	fixed := false
	name := strings.TrimPrefix(p.Package, "pkg:npm/")
	// Metadata identifies the image itself. Its nested components also belong to the inventory.
	pending := append(bom.Components, bom.Metadata.Component.Components...)
	for len(pending) > 0 {
		c := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if c.Scope == "excluded" {
			continue
		}
		if c.Scope != "" && c.Scope != "required" {
			for i := range c.Components {
				if c.Components[i].Scope != "excluded" {
					c.Components[i].Scope = "optional"
				}
			}
		}
		pending = append(pending, c.Components...)
		if c.Name != name && c.PURL != p.Package && !strings.HasPrefix(c.PURL, p.Package+"@") {
			continue
		}
		if c.Name != name || c.Group != "" || c.Version == "" || c.PURL != p.Package+"@"+c.Version {
			result.gap = "target package has missing or conflicting PURL, name, group or version"
			continue
		}
		if c.Type != "library" || (c.Scope != "" && c.Scope != "required") {
			result.gap = "target package has ambiguous type or scope"
			continue
		}
		switch c.Version {
		case p.AffectedVersion:
			result.affected = true
		case p.FixedVersion:
			fixed = true
		default:
			result.gap = "target package has an unrecognized or missing version"
		}
	}
	if !fixed && !result.affected && result.gap == "" {
		result.gap = "SBOM does not establish a fixed package version"
	}
	return result
}
