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

func inventory(version string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"receipt-template","version":%q,"purl":%q}]}`, version, "pkg:npm/receipt-template@"+version)
}

func pinned(p *Policy, boms map[string][]byte, content string) {
	boms[image] = []byte(content)
	p.Artifacts[image] = fmt.Sprintf("sha256:%x", sha256.Sum256(boms[image]))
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
		{"complete", "closed", "", nil},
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
		{"fresh boundary", "closed", "", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.StartedAt = s.ObservedAt.Add(-30 * time.Second) }},
		{"future snapshot", "unknown", "future", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.ObservedAt = s.ObservedAt.Add(time.Nanosecond) }},
		{"inverted interval", "unknown", "inverted", func(_ *Policy, s *Snapshot, _ map[string][]byte) { s.ObservedAt = s.StartedAt.Add(-time.Second) }},
		{"unsigned artifact mapping", "unknown", "no trusted SBOM", func(p *Policy, _ *Snapshot, _ map[string][]byte) { delete(p.Artifacts, image) }},
		{"absent SBOM", "unknown", "SBOM is missing", func(_ *Policy, _ *Snapshot, b map[string][]byte) { delete(b, image) }},
		{"altered SBOM", "unknown", "differ from trusted pin", func(_ *Policy, _ *Snapshot, b map[string][]byte) { b[image] = []byte(inventory("1.0")) }},
		{"unrecognized version", "unknown", "unrecognized", func(p *Policy, _ *Snapshot, b map[string][]byte) { pinned(p, b, inventory("2.0")) }},
		{"affected beats partial coverage", "open", "worker-1 container/main", func(p *Policy, s *Snapshot, b map[string][]byte) {
			s.Workloads[0].Gaps = []string{"list incomplete"}
			p.Deployments = append(p.Deployments, "api")
			pinned(p, b, inventory("1.0"))
		}},
		{"out of scope", "closed", "", func(_ *Policy, s *Snapshot, _ map[string][]byte) {
			s.Workloads = append(s.Workloads, Workload{Name: "unrelated", Gaps: []string{"missing"}})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, s, b, now := scenario()
			if tc.mutate != nil {
				tc.mutate(&p, &s, b)
			}
			result, err := Evaluate(p, s, b, now)
			if err != nil {
				t.Fatal(err)
			}
			if result.Advisory != p.Advisory || result.State != tc.state || !strings.Contains(strings.Join(result.Reasons, "\n"), tc.reason) || !slices.IsSorted(result.Reasons) {
				t.Fatalf("got %+v, want %s containing %q", result, tc.state, tc.reason)
			}
			again, err := Evaluate(p, s, b, now)
			if err != nil || !reflect.DeepEqual(result, again) {
				t.Fatalf("unstable decision: %+v, %v", again, err)
			}
		})
	}
}

func TestCycloneDXProfile(t *testing.T) {
	fixed := `{"type":"library","name":"receipt-template","version":"1.1","purl":"pkg:npm/receipt-template@1.1"}`
	affected := `{"type":"library","name":"receipt-template","version":"1.0","purl":"pkg:npm/receipt-template@1.0"}`
	for _, tc := range []struct{ name, fields, state string }{
		{"nested", `"components":[{"type":"framework","name":"wrapper","components":[` + fixed + `]}]`, "closed"},
		{"metadata child", `"metadata":{"component":{"type":"container","name":"image","components":[` + fixed + `]}}`, "closed"},
		{"no package", `"components":[]`, "unknown"},
		{"duplicate key", `"components":[` + affected + `],"components":[` + fixed + `]`, "unknown"},
		{"wrong type", `"components":[` + strings.Replace(fixed, "library", "file", 1) + `]`, "unknown"},
		{"optional", `"components":[` + strings.Replace(fixed, "{", `{"scope":"optional",`, 1) + `]`, "unknown"},
		{"optional parent", `"components":[{"type":"framework","name":"wrapper","scope":"optional","components":[` + fixed + `]}]`, "unknown"},
		{"excluded", `"components":[` + strings.Replace(fixed, "{", `{"scope":"excluded",`, 1) + `]`, "unknown"},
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
			got, err := Evaluate(p, s, b, now)
			if err != nil || got.State != tc.state {
				t.Fatalf("got %+v, %v; want %s", got, err, tc.state)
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
		if _, err := Evaluate(p, s, b, now); err == nil {
			t.Fatalf("accepted invalid policy %+v", p)
		}
	}
}

func TestDecisionScopeAndTimes(t *testing.T) {
	p, s, b, now := scenario()
	for _, clock := range []time.Time{now, now.Add(time.Hour)} {
		r, err := Evaluate(p, s, b, clock)
		if err != nil {
			t.Fatal(err)
		}
		if r.ClusterUID != p.ClusterUID || r.Namespace != p.Namespace || !r.StartedAt.Equal(s.StartedAt) || !r.ObservedAt.Equal(s.ObservedAt) || !r.ValidUntil.Equal(s.StartedAt.Add(30*time.Second)) {
			t.Fatalf("scope or observation interval missing from verdict: %+v", r)
		}
	}
	s.ObservedAt = s.StartedAt.Add(-time.Hour)
	r, err := Evaluate(p, s, b, now)
	if err != nil || !r.StartedAt.IsZero() || !r.ObservedAt.IsZero() || !r.ValidUntil.IsZero() {
		t.Fatalf("invalid interval reported: %+v, %v", r, err)
	}
}

func TestUnreadableDeploymentDoesNotReportZeroDesiredReplicas(t *testing.T) {
	p, s, boms, now := scenario()
	s.Workloads = []Workload{{Name: "worker", Gaps: []string{"cannot get Deployment (Forbidden)"}}}
	r, err := Evaluate(p, s, boms, now)
	if err != nil || r.State != "unknown" || strings.Contains(strings.Join(r.Reasons, " "), "0 desired") {
		t.Fatalf("unreadable replica target: %+v, %v", r, err)
	}
}
