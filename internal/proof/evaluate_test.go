package proof

import (
	"crypto/sha256"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const image = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const installedManifest = `"evidence":{"occurrences":[{"location":"/app/node_modules/receipt-template/package.json"}]}`

func library(version string, fields ...string) string {
	entry := fmt.Sprintf(`{"type":"library","name":"receipt-template","version":%q,"purl":%q`, version, "pkg:npm/receipt-template@"+version)
	for _, field := range fields {
		entry += "," + field
	}
	return entry + "}"
}

func inventory(version string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + library(version, installedManifest) + `]}`
}

func pinned(p *Policy, boms map[string][]byte, content string) {
	pin := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(content)))
	p.Artifacts[image] = pin
	boms[pin] = []byte(content)
}

func evaluateWithFixtures(p Policy, s Snapshot, documents map[string][]byte, now time.Time) (Result, error) {
	return Evaluate(p, s, func(pin string) ([]byte, error) { return documents[pin], nil }, func() time.Time { return now })
}

func TestFreshnessAfterReadingEvidence(t *testing.T) {
	p, s, documents, now := scenario()
	otherImage := "sha256:" + strings.Repeat("a", 64)
	p.Artifacts[otherImage] = p.Artifacts[image]
	pod := &s.Workloads[0].Pods[0]
	pod.Expected = append(pod.Expected, "sidecar")
	pod.Containers = append(pod.Containers, Container{Name: "sidecar", Digest: otherImage})
	calls := 0
	read := func(pin string) ([]byte, error) {
		calls++
		now = now.Add(time.Hour)
		return documents[pin], nil
	}
	result, err := Evaluate(p, s, read, func() time.Time { return now })
	if err != nil || calls != 1 || result.State != "unknown" || !strings.Contains(strings.Join(result.Reasons, " "), "freshness window") {
		t.Fatalf("got %+v after %d reads, %v", result, calls, err)
	}
}

func scenario() (Policy, Snapshot, map[string][]byte, time.Time) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p := Policy{
		Advisory: "DEMO-1", ClusterUID: "cluster-1", Namespace: "sales",
		Deployments: []string{"worker"}, MaxAgeSeconds: 30,
		Package: "pkg:npm/receipt-template", AffectedVersion: "1.0", FixedVersion: "1.1",
		Artifacts: map[string]string{},
	}
	s := Snapshot{ClusterUID: p.ClusterUID, Namespace: p.Namespace,
		StartedAt: now.Add(-time.Second), ObservedAt: now,
		Workloads: []Workload{{Name: "worker", UID: "deployment-1", Desired: 1,
			Pods: []Pod{{Name: "worker-1", UID: "pod-1", Expected: []string{"main"},
				Containers: []Container{{Name: "main", Digest: image}},
			}},
		}},
	}
	boms := map[string][]byte{}
	pinned(&p, boms, inventory("1.1"))
	return p, s, boms, now
}

func TestDecisions(t *testing.T) {
	tests := []struct {
		name, state, reason string
		mutate              func(*Policy, *Snapshot, map[string][]byte)
	}{
		{"complete", "verified", "", nil},
		{"absent deployment", "unknown", "missing deployment", func(p *Policy, _ *Snapshot, _ map[string][]byte) { p.Deployments = append(p.Deployments, "api") }},
		{"missing replica", "unknown", "observed 1 pods", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.Workloads[0].Desired = 2 }},
		{"surge", "unknown", "desired replicas", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			s.Workloads[0].Pods = append(s.Workloads[0].Pods, Pod{Name: "surge", UID: "pod-2"})
		}},
		{"zero replicas", "unknown", "0 desired", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			s.Workloads[0].Desired = 0
			s.Workloads[0].Pods = nil
		}},
		{"missing container", "unknown", "missing runtime status", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			s.Workloads[0].Pods[0].Expected = append(s.Workloads[0].Pods[0].Expected, "metrics")
		}},
		{"unexpected container", "unknown", "unexpected container", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.Workloads[0].Pods[0].Expected = []string{"other"} }},
		{"empty spec", "unknown", "empty pod container spec", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.Workloads[0].Pods[0].Expected = nil }},
		{"duplicate replica", "unknown", "duplicate pod identity", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			w := &s.Workloads[0]
			w.Desired = 2
			w.Pods = append(w.Pods, w.Pods[0])
		}},
		{"duplicate workload", "unknown", "duplicate deployment observation", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.Workloads = append(s.Workloads, s.Workloads[0]) }},
		{"wrong cluster", "unknown", "differs from policy", func(p *Policy, s *Snapshot, b map[string][]byte) {
			s.ClusterUID = "other"
			pinned(p, b, inventory("1.0"))
		}},
		{"wrong namespace", "unknown", "differs from policy", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.Namespace = "other" }},
		{"stale collection start", "unknown", "freshness", func(p *Policy, s *Snapshot, b map[string][]byte) {
			s.StartedAt = s.ObservedAt.Add(-31 * time.Second)
			pinned(p, b, inventory("1.0"))
		}},
		{"fresh boundary", "verified", "", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.StartedAt = s.ObservedAt.Add(-30 * time.Second) }},
		{"future snapshot", "unknown", "future", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.ObservedAt = s.ObservedAt.Add(time.Nanosecond) }},
		{"inverted interval", "unknown", "inverted", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.ObservedAt = s.StartedAt.Add(-time.Second) }},
		{"unsigned artifact mapping", "unknown", "no trusted SBOM", func(p *Policy, _ *Snapshot, _ map[string][]byte) { delete(p.Artifacts, image) }},
		{"absent SBOM", "unknown", "SBOM is missing", func(p *Policy, _ *Snapshot, b map[string][]byte) { delete(b, p.Artifacts[image]) }},
		{"altered SBOM", "unknown", "differ from trusted pin", func(p *Policy, _ *Snapshot, b map[string][]byte) { b[p.Artifacts[image]] = []byte(inventory("1.0")) }},
		{"unrecognized version", "unknown", "unrecognized", func(p *Policy, _ *Snapshot, b map[string][]byte) { pinned(p, b, inventory("2.0")) }},
		{"affected beats partial coverage", "open", "worker-1 container/main", func(p *Policy, s *Snapshot, b map[string][]byte) {
			s.Workloads[0].Gaps = []string{"list incomplete"}
			p.Deployments = append(p.Deployments, "api")
			pinned(p, b, inventory("1.0"))
		}},
		{"out of scope", "verified", "", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			s.Workloads = append(s.Workloads, Workload{Name: "unrelated", Gaps: []string{"missing"}})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, s, b, now := scenario()
			if tc.mutate != nil {
				tc.mutate(&p, &s, b)
			}
			result, err := evaluateWithFixtures(p, s, b, now)
			if err != nil {
				t.Fatal(err)
			}
			if result.Advisory != p.Advisory || result.State != tc.state || !strings.Contains(strings.Join(result.Reasons, "\n"), tc.reason) || !slices.IsSorted(result.Reasons) {
				t.Fatalf("got %+v, want %s containing %q", result, tc.state, tc.reason)
			}
			again, err := evaluateWithFixtures(p, s, b, now)
			if err != nil || !reflect.DeepEqual(result, again) {
				t.Fatalf("unstable decision: %+v, %v", again, err)
			}
		})
	}
}

func TestCycloneDXProfile(t *testing.T) {
	fixed := library("1.1", installedManifest)
	affected := library("1.0", installedManifest)
	for _, tc := range []struct{ name, fields, state string }{
		{"nested", `"components":[{"type":"framework","name":"wrapper","components":[` + fixed + `]}]`, "verified"},
		{"metadata child", `"metadata":{"component":{"type":"container","name":"image","components":[` + fixed + `]}}`, "verified"},
		{"no package", `"components":[]`, "unknown"},
		{"duplicate key", `"components":[` + affected + `],"components":[` + fixed + `]`, "unknown"},
		{"wrong type", `"components":[` + strings.Replace(fixed, "library", "file", 1) + `]`, "unknown"},
		{"unsupported scope", `"components":[` + library("1.1", installedManifest, `"scope":"other"`) + `]`, "unknown"},
		{"optional parent", `"components":[{"type":"framework","name":"wrapper","scope":"optional","components":[` + library("1.1") + `]}]`, "unknown"},
		{"incomplete", `"compositions":[{"aggregate":"incomplete"}],"components":[` + fixed + `]`, "unknown"},
		{"foreign ecosystem", `"components":[` + strings.Replace(fixed, "pkg:npm/", "pkg:pypi/", 1) + `]`, "unknown"},
		{"missing purl", `"components":[{"name":"receipt-template","type":"library","version":"1.1"}]`, "unknown"},
		{"conflicting component name", `"components":[` + strings.Replace(fixed, `"name":"receipt-template"`, `"name":"unrelated"`, 1) + `]`, "unknown"},
		{"missing component name", `"components":[` + strings.Replace(fixed, `"name":"receipt-template",`, "", 1) + `]`, "unknown"},
		{"missing component version", `"components":[` + strings.Replace(fixed, `"version":"1.1",`, "", 1) + `]`, "unknown"},
		{"conflicting group", `"components":[` + strings.Replace(fixed, "{", `{"group":"different",`, 1) + `]`, "unknown"},
		{"scoped name collision", `"components":[` + strings.Replace(fixed, "pkg:npm/", "pkg:npm/%40acme/", 1) + `]`, "unknown"},
		{"purl version mismatch", `"components":[` + strings.Replace(fixed, "@1.1", "@1.0", 1) + `]`, "unknown"},
		{"purl qualifier", `"components":[` + strings.Replace(fixed, "@1.1", "@1.1?arch=amd64", 1) + `]`, "unknown"},
		{"multiple versions", `"components":[` + fixed + "," + affected + `]`, "open"},
		{"affected despite incomplete", `"compositions":[{"aggregate":"incomplete"}],"components":[` + affected + `]`, "open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s, b, now := scenario()
			pinned(&p, b, `{"bomFormat":"CycloneDX","specVersion":"1.6",`+tc.fields+"}")
			got, err := evaluateWithFixtures(p, s, b, now)
			if err != nil || got.State != tc.state {
				t.Fatalf("got %+v, %v; want %s", got, err, tc.state)
			}
		})
	}
}

func TestScopedInventoryEvidence(t *testing.T) {
	fixed := library("1.1")
	affected := library("1.0")
	with := func(component, fields string) string {
		return strings.TrimSuffix(component, "}") + "," + fields + "}"
	}
	occurrence := func(location string) string {
		return fmt.Sprintf(`"evidence":{"occurrences":[{"location":%q}]}`, location)
	}
	withScope := func(component, scope string) string {
		return with(component, fmt.Sprintf(`"scope":%q`, scope))
	}
	excluded := withScope(affected, "excluded")
	installed := installedManifest
	lockfile := occurrence("/app/node_modules/receipt-template/examples/package-lock.json")
	example := occurrence("/app/node_modules/receipt-template/examples/package.json")
	parent := func(scope, child string) string {
		return fmt.Sprintf(`{"type":"application","name":"wrapper","scope":%q,"components":[%s]}`, scope, child)
	}
	list := func(other string) string { return `"components":[` + with(fixed, installed) + "," + other + "]" }
	for _, tc := range []struct{ name, fields, state string }{
		{"affected root overrides fixed inventory", `"components":[` + with(fixed, installed) + `],"metadata":{"component":` + with(affected, installed) + "}", "open"},
		{"affected root overrides fixed child", `"metadata":{"component":` + library("1.0", installed, `"components":[`+with(fixed, installed)+"]") + "}", "open"},
		{"unplaced root cannot borrow child location", `"metadata":{"component":` + with(affected, `"components":[`+with(fixed, installed)+"]") + "}", "unknown"},
		{"installed affected overrides ambiguous fixed", `"components":[` + fixed + "," + with(affected, installed) + "]", "open"},
		{"installed excluded copy", list(with(excluded, installed)), "open"},
		{"excluded copy with no location", list(excluded), "unknown"},
		{"installed fixed occurrence", `"components":[` + with(withScope(fixed, "optional"), installed) + "]", "verified"},
		{"occurrence reference only", list(with(excluded, `"evidence":{"occurrences":[{"bom-ref":"installed"}]}`)), "unknown"},
		{"blank location", list(with(excluded, occurrence(" "))), "unknown"},
		{"logical location", list(with(excluded, occurrence("com.example.Receipt"))), "unknown"},
		{"lockfile location", list(with(excluded, occurrence("/app/package-lock.json"))), "unknown"},
		{"nested lockfile for affected copy", list(with(excluded, lockfile)), "unknown"},
		{"nested lockfile for fixed copy", `"components":[` + with(withScope(fixed, "optional"), lockfile) + "]", "unknown"},
		{"example manifest for affected copy", list(with(excluded, example)), "unknown"},
		{"example manifest for fixed copy", `"components":[` + with(withScope(fixed, "optional"), example) + "]", "unknown"},
		{"nested installation manifest", list(with(excluded, occurrence("./node_modules/parent/node_modules/receipt-template/package.json"))), "open"},
		{"nested package directory", list(with(excluded, occurrence("/app/node_modules/parent/node_modules/receipt-template"))), "open"},
		{"duplicate fixed with unplaced conditional entry", list(withScope(fixed, "optional")), "unknown"},
		{"URL location", list(with(excluded, occurrence("https://example.test/node_modules/receipt-template/package.json"))), "unknown"},
		{"different installed package", list(with(excluded, occurrence("/app/node_modules/unrelated/package.json"))), "unknown"},
		{"nested dependency location", list(with(excluded, occurrence("/app/node_modules/receipt-template/node_modules/unrelated/index.js"))), "unknown"},
		{"traversal location", list(with(excluded, occurrence("/app/node_modules/receipt-template/../other.js"))), "unknown"},
		{"installed optional copy", list(with(withScope(affected, "optional"), installed)), "open"},
		{"excluded ancestor with installed child", list(parent("excluded", with(affected, installed))), "open"},
		{"unknown parent scope blocks closure", list(parent("other", with(fixed, installed))), "unknown"},
		{"unknown parent scope preserves affected child", list(parent("other", with(affected, installed))), "open"},
		{"nested optional ancestor with unplaced child", list(parent("optional", parent("required", affected))), "unknown"},
		{"parent occurrence cannot place child", list(with(parent("excluded", affected), installed)), "unknown"},
		{"foreign PURL cannot establish affected", list(strings.Replace(with(excluded, installed), "pkg:npm/", "pkg:pypi/", 1)), "unknown"},
		{"wrong type cannot establish affected", list(strings.Replace(with(excluded, installed), `"library"`, `"file"`, 1)), "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s, b, now := scenario()
			pinned(&p, b, `{"bomFormat":"CycloneDX","specVersion":"1.6",`+tc.fields+"}")
			r, err := evaluateWithFixtures(p, s, b, now)
			if err != nil || r.State != tc.state {
				t.Fatalf("got %+v, %v; want %s", r, err, tc.state)
			}
		})
	}
}

func TestInstallationEvidence(t *testing.T) {
	const manifest = "/app/node_modules/receipt-template/package.json"
	property := func(key, location string) string {
		return fmt.Sprintf(`"properties":[{"name":%q,"value":%q}]`, key, location)
	}
	syft := property("syft:location:0:path", manifest)
	for _, scope := range []string{"", "required", "optional", "excluded"} {
		for _, tc := range []struct{ name, spec, evidence, fixed, affected string }{
			{"missing", "1.6", "", "unknown", "unknown"},
			{"lockfile only", "1.6", `"evidence":{"occurrences":[{"location":"/app/package-lock.json"}]}`, "unknown", "unknown"},
			{"installed manifest", "1.6", installedManifest, "verified", "open"},
			{"Syft package path", "1.6", syft, "verified", "open"},
			{"Syft on 1.4", "1.4", syft, "verified", "open"},
			{"Syft lockfile only", "1.6", property("syft:location:0:path", "/app/package-lock.json"), "unknown", "unknown"},
			{"Syft unrelated property", "1.6", property("syft:location:0:layerID", manifest), "unknown", "unknown"},
			{"Syft malformed index", "1.6", property("syft:location:x:path", manifest), "unknown", "unknown"},
			{"Syft wrong package", "1.6", property("syft:location:0:path", "/app/node_modules/other/package.json"), "unknown", "unknown"},
			{"Syft example manifest", "1.6", property("syft:location:0:path", "/app/node_modules/receipt-template/examples/package.json"), "unknown", "unknown"},
			{"Syft traversal", "1.6", property("syft:location:0:path", "/app/../node_modules/receipt-template"), "unknown", "unknown"},
			{"Syft repeated separator", "1.6", property("syft:location:0:path", ".//node_modules/receipt-template"), "unknown", "unknown"},
			{"Syft multiple locations", "1.6", `"properties":[{"name":"syft:location:0:path","value":"/app/package-lock.json"},{"name":"syft:location:12:path","value":"./node_modules/receipt-template"}]`, "verified", "open"},
		} {
			t.Run("scope="+scope+"/"+tc.name, func(t *testing.T) {
				var fields []string
				if scope != "" {
					fields = append(fields, `"scope":"`+scope+`"`)
				}
				if tc.evidence != "" {
					fields = append(fields, tc.evidence)
				}
				p, s, b, now := scenario()
				for version, want := range map[string]string{p.FixedVersion: tc.fixed, p.AffectedVersion: tc.affected} {
					doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"components":[%s]}`, tc.spec, library(version, fields...))
					pinned(&p, b, doc)
					got, err := evaluateWithFixtures(p, s, b, now)
					if err != nil || got.State != want {
						t.Errorf("version %s: got %s, %v; want %s", version, got.State, err, want)
					}
				}
			})
		}
	}
}

func TestOccurrenceSpecVersions(t *testing.T) {
	const document = `{"bomFormat":"CycloneDX","specVersion":%q,"components":[{"type":"library","name":"receipt-template","version":"1.0","purl":"pkg:npm/receipt-template@1.0","scope":"optional","evidence":{"occurrences":[{"location":"/app/node_modules/receipt-template/package.json"}]}}]}`
	for _, tc := range []struct{ spec, state string }{{"1.4", "unknown"}, {"1.5", "open"}, {"1.6", "open"}} {
		t.Run(tc.spec, func(t *testing.T) {
			p, s, b, now := scenario()
			pinned(&p, b, fmt.Sprintf(document, tc.spec))
			r, err := evaluateWithFixtures(p, s, b, now)
			if err != nil || r.State != tc.state {
				t.Fatalf("got %+v, %v; want %s", r, err, tc.state)
			}
		})
	}
}

func TestInvalidPolicy(t *testing.T) {
	for _, fn := range []func(*Policy){
		func(p *Policy) { p.MaxAgeSeconds = 0 }, func(p *Policy) { p.Advisory = "" },
		func(p *Policy) { p.Deployments = nil }, func(p *Policy) { p.Deployments = []string{"worker", "worker"} },
		func(p *Policy) { p.Namespace = "../restricted" },
		func(p *Policy) { p.Package = "receipt-template" }, func(p *Policy) { p.Package = "pkg:pypi/receipt-template" },
		func(p *Policy) { p.Package = "pkg:npm/%40acme/receipt-template" }, func(p *Policy) { p.Package = "pkg:npm/receipt-template@1.1" },
		func(p *Policy) { p.FixedVersion = "1.0?arch=other" }, func(p *Policy) { p.Deployments = []string{"bad/name"} },
		func(p *Policy) { p.FixedVersion = p.AffectedVersion }, func(p *Policy) { p.Artifacts[image] = "digest" },
	} {
		p, s, b, now := scenario()
		fn(&p)
		if _, err := evaluateWithFixtures(p, s, b, now); err == nil {
			t.Fatalf("accepted invalid policy %+v", p)
		}
	}
}

func TestDecisionScopeAndTimes(t *testing.T) {
	p, s, b, now := scenario()
	for _, clock := range []time.Time{now, now.Add(time.Hour)} {
		r, err := evaluateWithFixtures(p, s, b, clock)
		if err != nil {
			t.Fatal(err)
		}
		if r.ClusterUID != p.ClusterUID || r.Namespace != p.Namespace || !r.StartedAt.Equal(s.StartedAt) || !r.ObservedAt.Equal(s.ObservedAt) || !r.ValidUntil.Equal(s.StartedAt.Add(30*time.Second)) {
			t.Fatalf("scope or observation interval missing from verdict: %+v", r)
		}
	}
	s.ObservedAt = s.StartedAt.Add(-time.Hour)
	r, err := evaluateWithFixtures(p, s, b, now)
	if err != nil || !r.StartedAt.IsZero() || !r.ObservedAt.IsZero() || !r.ValidUntil.IsZero() {
		t.Fatalf("invalid interval reported: %+v, %v", r, err)
	}
}

func TestUnreadableDeploymentDoesNotReportZeroDesiredReplicas(t *testing.T) {
	p, s, boms, now := scenario()
	s.Workloads = []Workload{{Name: "worker", Gaps: []string{"cannot get Deployment (Forbidden)"}}}
	r, err := evaluateWithFixtures(p, s, boms, now)
	if err != nil || r.State != "unknown" || strings.Contains(strings.Join(r.Reasons, " "), "0 desired") {
		t.Fatalf("unreadable replica target: %+v, %v", r, err)
	}
}
