package proof

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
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
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
	Evidence struct {
		Occurrences []struct {
			Location string `json:"location"`
		} `json:"occurrences"`
	} `json:"evidence"`
}

var syftLocation = regexp.MustCompile(`^syft:location:(0|[1-9][0-9]*):path$`)

// Scope describes intended use. Installation must be established on this
// component itself, including when a scanner omits scope.
func (c component) installed(spec string) bool {
	if spec == "1.5" || spec == "1.6" {
		for _, occurrence := range c.Evidence.Occurrences {
			if installedPath(occurrence.Location, c.Name) {
				return true
			}
		}
	}
	for _, property := range c.Properties {
		if syftLocation.MatchString(property.Name) && installedPath(property.Value, c.Name) {
			return true
		}
	}
	return false
}

// Only the package directory or its own manifest identifies an installation.
func installedPath(location, name string) bool {
	if strings.HasPrefix(location, ".//") {
		return false
	}
	location = strings.TrimPrefix(location, "./")
	if path.Clean(location) != location || strings.HasPrefix(location, "../") ||
		strings.TrimSpace(location) != location || strings.ContainsAny(location, ":\\?#*[]\x00\n\r\t") {
		return false
	}
	directory := "/node_modules/" + name
	if !path.IsAbs(location) {
		location = "/" + location
	}
	return strings.HasSuffix(location, directory) || strings.HasSuffix(location, directory+"/package.json")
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
	pending := append(bom.Components, bom.Metadata.Component)
	for len(pending) > 0 {
		c := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		pending = append(pending, c.Components...)
		target := c.Name == name || c.PURL == p.Package || strings.HasPrefix(c.PURL, p.Package+"@")
		// An invalid scope on a parent leaves coverage uncertain. Still visit
		// its children so an installed affected copy can keep the finding open.
		switch c.Scope {
		case "", "required", "optional", "excluded":
		default:
			if target || len(c.Components) > 0 {
				result.gap = "SBOM component has unrecognized scope"
			}
			continue
		}
		if !target {
			continue
		}
		if c.Name != name || c.Group != "" || c.Version == "" || c.PURL != p.Package+"@"+c.Version {
			result.gap = "target package has missing or conflicting PURL, name, group or version"
			continue
		}
		if c.Type != "library" {
			result.gap = "target package has ambiguous type"
			continue
		}
		if !c.installed(bom.Spec) {
			result.gap = "target package lacks an installed node_modules directory or package.json path"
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
