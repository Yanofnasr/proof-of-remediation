package proof

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

var (
	digestPattern     = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	npmLibraryPattern = regexp.MustCompile("^pkg:npm/[a-z0-9][a-z0-9._-]{0,213}$")
	versionPattern    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]*$")
	labelPattern      = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
)

//go:embed decision.rego
var decisionPolicy string

var decisionQuery = sync.OnceValues(func() (rego.PreparedEvalQuery, error) {
	return rego.New(rego.Query("data.remediation.decision"), rego.Module("decision.rego", decisionPolicy)).
		PrepareForEval(context.Background())
})

// IsDigest recognizes the lowercase SHA-256 form used by image and SBOM pins.
func IsDigest(value string) bool { return digestPattern.MatchString(value) }

func ValidatePolicy(p Policy) error {
	for _, field := range []struct{ name, value string }{
		{"advisory", p.Advisory}, {"clusterUID", p.ClusterUID}, {"package", p.Package},
		{"affectedVersion", p.AffectedVersion}, {"fixedVersion", p.FixedVersion},
	} {
		if field.value == "" || strings.TrimSpace(field.value) != field.value {
			return fmt.Errorf("policy %s must be nonempty and trimmed", field.name)
		}
	}
	if len(p.Namespace) > 63 || !labelPattern.MatchString(p.Namespace) {
		return fmt.Errorf("invalid policy namespace %q", p.Namespace)
	}
	if !npmLibraryPattern.MatchString(p.Package) {
		return fmt.Errorf("package must be a canonical versionless PURL for an unscoped npm library")
	}
	if !versionPattern.MatchString(p.AffectedVersion) || !versionPattern.MatchString(p.FixedVersion) {
		return fmt.Errorf("package versions must be unescaped PURL version strings using letters, digits, dot or hyphen")
	}
	if p.AffectedVersion == p.FixedVersion {
		return fmt.Errorf("affected and fixed versions must be distinct")
	}
	if p.MaxAgeSeconds <= 0 || uint64(p.MaxAgeSeconds) > uint64((1<<63-1)/time.Second) {
		return fmt.Errorf("maxAgeSeconds must be a positive representable duration")
	}
	if len(p.Deployments) == 0 {
		return fmt.Errorf("policy must name at least one deployment")
	}
	seen := make(map[string]bool)
	for _, name := range p.Deployments {
		if seen[name] || len(name) > 253 {
			return fmt.Errorf("invalid or duplicate deployment %q", name)
		}
		for _, label := range strings.Split(name, ".") {
			if !labelPattern.MatchString(label) {
				return fmt.Errorf("invalid deployment %q", name)
			}
		}
		seen[name] = true
	}
	for image, bom := range p.Artifacts {
		if !IsDigest(image) || !IsDigest(bom) {
			return fmt.Errorf("artifact pins must be lowercase SHA-256 digests with a sha256: prefix")
		}
	}
	indexes := make(map[string]bool)
	for _, index := range p.Indexes {
		if !IsDigest(index) || indexes[index] || p.Artifacts[index] != "" {
			return fmt.Errorf("OCI indexes must be unique SHA-256 digests without a direct SBOM pin")
		}
		indexes[index] = true
	}
	return nil
}

func snapshotIssues(p Policy, s Snapshot, now time.Time) ([]string, bool) {
	invalid := []string{}
	if s.ClusterUID != p.ClusterUID || s.Namespace != p.Namespace {
		invalid = append(invalid, "snapshot cluster or namespace differs from policy")
	}
	intervalValid := !s.StartedAt.IsZero() && !s.ObservedAt.IsZero() && !s.StartedAt.After(s.ObservedAt) && !s.ObservedAt.After(now)
	if !intervalValid {
		invalid = append(invalid, "snapshot observation interval is missing, inverted or in the future")
	} else if now.Sub(s.StartedAt) > time.Duration(p.MaxAgeSeconds)*time.Second {
		invalid = append(invalid, "snapshot exceeds the policy freshness window")
	}
	return invalid, intervalValid
}

// Evaluate applies the reviewer's policy to authenticated observations.
// readSBOM receives a trusted SBOM or OCI index digest and returns nil bytes for an absent document.
func Evaluate(p Policy, s Snapshot, readSBOM func(string) ([]byte, error), clock func() time.Time) (Result, error) {
	if err := ValidatePolicy(p); err != nil {
		return Result{}, err
	}
	invalid, intervalValid := snapshotIssues(p, s, clock())
	affected, gaps := []string{}, []string{}
	if len(invalid) == 0 {
		var err error
		affected, gaps, err = observations(p, s.Workloads, readSBOM)
		if err != nil {
			return Result{}, err
		}
		// Loading and checking package evidence can cross the freshness deadline.
		invalid, intervalValid = snapshotIssues(p, s, clock())
	}
	query, err := decisionQuery()
	if err != nil {
		return Result{}, fmt.Errorf("prepare decision policy: %w", err)
	}
	input := map[string][]string{"invalid": invalid, "affected": affected, "gaps": gaps}
	results, err := query.Eval(context.Background(), rego.EvalInput(input))
	if err != nil {
		return Result{}, fmt.Errorf("evaluate decision policy: %w", err)
	}
	if len(results) != 1 || len(results[0].Expressions) != 1 {
		return Result{}, fmt.Errorf("decision policy produced no unique result")
	}
	// The embedded policy returns a JSON object; preserve the CLI's typed wire contract.
	raw, err := json.Marshal(results[0].Expressions[0].Value)
	if err != nil {
		return Result{}, err
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return Result{}, err
	}
	if result.State != "open" && result.State != "verified" && result.State != "unknown" {
		return Result{}, fmt.Errorf("invalid decision policy state %q", result.State)
	}
	result.Advisory, result.ClusterUID, result.Namespace = p.Advisory, p.ClusterUID, p.Namespace
	result.PolicyRevision, result.AdvisoryRevision, result.PolicyDigest = p.PolicyRevision, p.AdvisoryRevision, PolicyDigest(p)
	result.Deployments = p.Deployments
	if intervalValid {
		result.StartedAt = s.StartedAt
		result.ObservedAt = s.ObservedAt
		result.ValidUntil = s.StartedAt.Add(time.Duration(p.MaxAgeSeconds) * time.Second)
	}
	return result, nil
}

func observations(p Policy, workloads []Workload, readSBOM func(string) ([]byte, error)) ([]string, []string, error) {
	affected, gaps := []string{}, []string{}
	scoped := make(map[string]bool)
	for _, name := range p.Deployments {
		scoped[name] = true
	}
	seenWorkloads, seenUIDs, seenPods := map[string]bool{}, map[string]bool{}, map[string]bool{}
	checks := map[string]packageCheck{}
	indexes := make(indexCache, len(p.Indexes))
	for _, index := range p.Indexes {
		indexes[index] = nil
	}
	for _, w := range workloads {
		if !scoped[w.Name] {
			continue
		}
		path := "deployment/" + w.Name
		if seenWorkloads[w.Name] {
			gaps = append(gaps, path+": duplicate deployment observation")
		}
		seenWorkloads[w.Name] = true
		if w.UID == "" || seenUIDs[w.UID] {
			gaps = append(gaps, path+": missing or duplicate deployment UID")
		}
		seenUIDs[w.UID] = true
		for _, gap := range w.Gaps {
			gaps = append(gaps, path+": "+gap)
		}
		if w.UID != "" && (w.Desired <= 0 || len(w.Pods) != w.Desired) {
			gaps = append(gaps, fmt.Sprintf("%s: observed %d pods for %d desired replicas", path, len(w.Pods), w.Desired))
		}
		for _, pod := range w.Pods {
			podPath := path + " pod/" + pod.Name
			if pod.Name == "" || pod.UID == "" || seenPods[pod.Name] || seenUIDs[pod.UID] {
				gaps = append(gaps, podPath+": missing or duplicate pod identity")
			}
			seenPods[pod.Name], seenUIDs[pod.UID] = true, true
			expected := map[string]bool{}
			for _, name := range pod.Expected {
				if name == "" || expected[name] {
					gaps = append(gaps, podPath+": missing or duplicate container name in pod spec")
				}
				expected[name] = true
			}
			if len(expected) == 0 {
				gaps = append(gaps, podPath+": empty pod container spec")
			}
			seen := map[string]bool{}
			for _, c := range pod.Containers {
				containerPath := podPath + " container/" + c.Name
				if !expected[c.Name] || c.Name == "" {
					gaps = append(gaps, containerPath+": unexpected container status")
					continue
				}
				if seen[c.Name] {
					gaps = append(gaps, containerPath+": duplicate container status")
				}
				seen[c.Name] = true
				manifest, gap, err := indexes.resolve(c, readSBOM)
				if err != nil {
					return nil, nil, err
				}
				if gap != "" {
					gaps = append(gaps, fmt.Sprintf("%s: %s (%s)", containerPath, gap, c.Digest))
					continue
				}
				if manifest != c.Digest {
					containerPath += " index/" + c.Digest + " " + c.Platform
				}
				pin := p.Artifacts[manifest]
				check, ok := checks[pin]
				if !ok {
					var data []byte
					if pin != "" {
						data, err = readSBOM(pin)
						if err != nil {
							return nil, nil, err
						}
					}
					check = checkPackage(p, pin, data)
					checks[pin] = check
				}
				if check.affected {
					affected = append(affected, fmt.Sprintf("%s: %s contains affected %s %s", containerPath, manifest, p.Package, p.AffectedVersion))
				}
				if check.gap != "" {
					gaps = append(gaps, fmt.Sprintf("%s: %s (%s)", containerPath, check.gap, manifest))
				}
			}
			for name := range expected {
				if !seen[name] {
					gaps = append(gaps, podPath+" container/"+name+": missing runtime status")
				}
			}
		}
	}
	for name := range scoped {
		if !seenWorkloads[name] {
			gaps = append(gaps, "deployment/"+name+": missing deployment observation")
		}
	}
	return affected, gaps, nil
}
