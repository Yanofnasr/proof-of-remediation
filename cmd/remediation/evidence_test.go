package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/attest"
	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
)

func TestBoundEvidence(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	private, public, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	image := "sha256:" + strings.Repeat("c", 64)
	doc := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"example","version":"2","purl":"pkg:npm/example@2","properties":[{"name":"syft:location:0:path","value":"/app/node_modules/example/package.json"}]}]}`)
	hash := fmt.Sprintf("%x", sha256.Sum256(doc))
	pin := "sha256:" + hash
	write(hash+".json", doc)
	p := proof.Policy{Advisory: "LOCAL-2", AdvisoryRevision: "release-1", PolicyRevision: "policy-1", ClusterUID: "cluster", Namespace: "shop", Deployments: []string{"web"}, Package: "pkg:npm/example", AffectedVersion: "1", FixedVersion: "2", MaxAgeSeconds: 60, Artifacts: map[string]string{image: pin}}
	at := time.Now().UTC().Add(-time.Second)
	pod := proof.Pod{Name: "web-1", UID: "pod", Expected: []string{"main"}, Containers: []proof.Container{{Name: "main", Digest: image}}}
	s := proof.Snapshot{ClusterUID: p.ClusterUID, Namespace: p.Namespace, StartedAt: at, ObservedAt: at, Workloads: []proof.Workload{{Name: "web", UID: "dep", Desired: 1, Pods: []proof.Pod{pod}}}}
	path := filepath.Join(dir, "signed.dsse.json")
	got, err := record(p, s, private, dir, path)
	if err != nil || got.State != "verified" {
		t.Fatalf("record: %+v %v", got, err)
	}
	t.Run("documents must stay inside the evidence directory", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Symlink(filepath.Join(dir, hash+".json"), filepath.Join(root, hash+".json")); err != nil {
			t.Fatal(err)
		}
		if _, err := record(p, s, private, root, filepath.Join(root, "escaped.json")); err == nil {
			t.Fatal("signed a document outside the supplied root")
		}
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := attest.Verify(raw, public)
	if err != nil || signed.Manifest == nil || signed.Manifest.Documents[pin] != pin || signed.Manifest.Decision.PolicyDigest != proof.PolicyDigest(p) {
		t.Fatalf("manifest: %+v %v", signed.Manifest, err)
	}
	for _, historical := range []bool{false, true} {
		r, err := checkBundle(p, public, path, dir, historical, false)
		if err != nil || r.State != "verified" {
			t.Fatalf("check: %+v %v", r, err)
		}
	}
	// A valid signature alone cannot authorize an altered verdict, expiry, or policy.
	for _, tc := range []struct {
		name string
		edit func(*proof.Manifest)
	}{
		{"decision", func(m *proof.Manifest) { m.Decision.State = "open" }},
		{"deadline", func(m *proof.Manifest) { m.Decision.ValidUntil = m.Decision.ValidUntil.Add(time.Hour) }},
		{"policy revision", func(m *proof.Manifest) { m.Policy.PolicyRevision = "policy-2" }},
		{"advisory revision", func(m *proof.Manifest) { m.Policy.AdvisoryRevision = "release-2" }},
		{"changed artifact", func(m *proof.Manifest) { delete(m.Policy.Artifacts, image) }},
		{"changed scope", func(m *proof.Manifest) { m.Policy.Deployments = []string{"api"} }},
		{"extra document", func(m *proof.Manifest) { m.Documents[image] = pin }},
		{"missing document", func(m *proof.Manifest) { delete(m.Documents, pin) }},
		{"rules", func(m *proof.Manifest) { m.RulesDigest = image }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, err := attest.Verify(raw, public)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(changed.Manifest)
			bundle := filepath.Join(t.TempDir(), "resigned.json")
			if err := signTo(changed, private, bundle); err != nil {
				t.Fatal(err)
			}
			for _, historical := range []bool{true, false} {
				if _, err := checkBundle(p, public, bundle, dir, historical, false); err == nil {
					t.Fatal("accepted inconsistent signed evidence")
				}
			}
		})
	}
	other := p
	other.MaxAgeSeconds++
	if _, err := checkBundle(other, public, path, dir, true, false); err == nil {
		t.Fatal("accepted different reviewer policy")
	}
	if _, err := checkBundle(p, public, path, dir, true, true); err == nil {
		t.Fatal("accepted v2 in legacy mode")
	}
	old := filepath.Join(dir, "legacy.json")
	if err := signTo(s, private, old); err != nil {
		t.Fatal(err)
	}
	if _, err := checkBundle(p, public, old, dir, true, false); err == nil {
		t.Fatal("silent downgrade to v1")
	}
	policyData, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"metrics", "--policy", write("policy.json", policyData), "--key", write("public", public), "--sboms", dir, path, path}
	var out bytes.Buffer
	if err := run(t.Context(), args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var metrics proof.Metrics
	if err := json.Unmarshal(out.Bytes(), &metrics); err != nil || metrics.Observations != 1 || metrics.LastState != "verified" {
		t.Fatalf("metrics: %s %v", out.String(), err)
	}
	if err := run(t.Context(), append(args, old), io.Discard, io.Discard); err == nil {
		t.Fatal("metrics accepted unbound evidence")
	}
	t.Run("a trusted signature cannot turn missing evidence into verification", func(t *testing.T) {
		empty := t.TempDir()
		m, err := evaluateEvidence(p, s, empty, time.Now)
		if err != nil || m.Decision.State != "unknown" || m.Documents[pin] != "missing" {
			t.Fatalf("missing evidence: %+v %v", m, err)
		}
		m.Decision = got
		falseClaim := s
		falseClaim.Manifest = &m
		bundle := filepath.Join(empty, "claim.dsse.json")
		if err := signTo(falseClaim, private, bundle); err != nil {
			t.Fatal(err)
		}
		for _, historical := range []bool{false, true} {
			if _, err := checkBundle(p, public, bundle, empty, historical, false); err == nil || !strings.Contains(err.Error(), "independent evaluation") {
				t.Fatalf("expected decision mismatch, got %v", err)
			}
		}
	})
	s.StartedAt = at.Add(-time.Hour)
	s.ObservedAt = s.StartedAt
	stale := filepath.Join(dir, "expired.dsse.json")
	if _, err := record(p, s, private, dir, stale); err != nil {
		t.Fatal(err)
	}
	past, err := checkBundle(p, public, stale, dir, true, false)
	if err != nil || past.State != "verified" {
		t.Fatalf("replay: %+v %v", past, err)
	}
	write(hash+".json", append(doc, ' '))
	if _, err := checkBundle(p, public, path, dir, true, false); err == nil {
		t.Fatal("accepted changed evidence bytes")
	}
	now, err := checkBundle(p, public, stale, dir, false, false)
	if err != nil || now.State != "unknown" || !strings.Contains(now.Reasons[0], "freshness") {
		t.Fatalf("expired: %+v %v", now, err)
	}
}
