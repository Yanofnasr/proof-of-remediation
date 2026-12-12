package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

func TestKeygenPreservesExistingFiles(t *testing.T) {
	dir := t.TempDir()
	private, public := filepath.Join(dir, "private"), filepath.Join(dir, "public")
	runKeygen := func() error {
		return run(t.Context(), []string{"keygen", "--public", public, "--private", private}, io.Discard, io.Discard)
	}
	if err := runKeygen(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(private)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(private)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal(fi, err)
	}
	if err := runKeygen(); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected collision, got %v", err)
	}
	if err := os.Remove(public); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen(); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected private collision, got %v", err)
	}
	after, _ := os.ReadFile(private)
	if !bytes.Equal(before, after) {
		t.Fatal("existing private key changed")
	}
	if _, err := os.Stat(public); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphaned mismatched public key", err)
	}
}

func TestOfflineCLI(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	private, public, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	bom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"example","version":"2.0.0","purl":"pkg:npm/example@2.0.0","evidence":{"occurrences":[{"location":"/app/node_modules/example/package.json"}]}}]}`)
	pin := fmt.Sprintf("%x", sha256.Sum256(bom))
	sbomPath := write(pin+".json", bom)
	p := proof.Policy{Advisory: "LOCAL-1", ClusterUID: "cluster", Namespace: "demo", Deployments: []string{"worker"}, Package: "pkg:npm/example", AffectedVersion: "1.0.0", FixedVersion: "2.0.0", MaxAgeSeconds: 60, Artifacts: map[string]string{digest: "sha256:" + pin}}
	otherImage := "sha256:" + strings.Repeat("b", 64)
	largeBOM := append(bytes.Repeat([]byte(" "), 16<<20), bom...)
	largePin := fmt.Sprintf("%x", sha256.Sum256(largeBOM))
	write(largePin+".json", largeBOM)
	p.Artifacts[otherImage] = "sha256:" + largePin
	workload := func(name, image string) proof.Workload {
		pod := proof.Pod{Name: name + "-1", UID: name + "-pod", Expected: []string{"app"},
			Containers: []proof.Container{{Name: "app", Digest: image}}}
		return proof.Workload{Name: name, UID: name, Desired: 1, Pods: []proof.Pod{pod}}
	}
	now := time.Now().UTC()
	s := proof.Snapshot{ClusterUID: p.ClusterUID, Namespace: p.Namespace, StartedAt: now, ObservedAt: now,
		Workloads: []proof.Workload{workload("worker", digest), workload("api", otherImage)}}
	data, err := attest.Sign(s, private)
	if err != nil {
		t.Fatal(err)
	}
	policyBytes, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	policy := write("policy.json", policyBytes)
	bundle := write("bundle.json", data)
	args := []string{"verify", "--legacy", "--key", write("public", public), "--policy", policy, "--bundle", bundle, "--sboms", dir}
	verify := func(want string) {
		t.Helper()
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var result proof.Result
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.State != want || len(result.Deployments) != 1 || result.Deployments[0] != "worker" {
			t.Fatal(out.String(), err)
		}
	}
	verify("verified")
	t.Run("oversized SBOM fails when its workload enters scope", func(t *testing.T) {
		broader := p
		broader.Deployments = []string{"worker", "api"}
		policy, err := json.Marshal(broader)
		if err != nil {
			t.Fatal(err)
		}
		both := write("both.json", policy)
		for _, command := range []string{"verify", "replay"} {
			args := []string{command, "--legacy", "--policy", both, "--bundle", bundle, "--sboms", dir, "--key", filepath.Join(dir, "public")}
			if err := run(t.Context(), args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("%s should enforce the in-scope SBOM size limit, got %v", command, err)
			}
		}
		for _, tc := range []struct {
			name, reason string
			change       func(*proof.Snapshot)
		}{
			{"wrong cluster", "differs from policy", func(s *proof.Snapshot) { s.ClusterUID = "other" }},
			{"wrong namespace", "differs from policy", func(s *proof.Snapshot) { s.Namespace = "other" }},
			{"stale", "freshness window", func(s *proof.Snapshot) { s.StartedAt = now.Add(-time.Hour) }},
			{"future", "in the future", func(s *proof.Snapshot) { s.ObservedAt = now.Add(time.Hour) }},
			{"inverted", "inverted", func(s *proof.Snapshot) { s.ObservedAt = s.StartedAt.Add(-time.Second) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				invalid := s
				tc.change(&invalid)
				signed, err := attest.Sign(invalid, private)
				if err != nil {
					t.Fatal(err)
				}
				var output bytes.Buffer
				args := []string{"verify", "--legacy", "--policy", both, "--bundle", write("ineligible.json", signed), "--sboms", dir, "--key", filepath.Join(dir, "public")}
				if err := run(t.Context(), args, &output, io.Discard); err != nil {
					t.Fatal(err)
				}
				var result proof.Result
				if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.State != "unknown" || !strings.Contains(strings.Join(result.Reasons, " "), tc.reason) {
					t.Fatalf("got %s, %v; want unknown due to %s", output.String(), err, tc.reason)
				}
			})
		}
	})
	s.StartedAt, s.ObservedAt = now.Add(-time.Hour), now.Add(-time.Hour)
	expired, err := attest.Sign(s, private)
	if err != nil {
		t.Fatal(err)
	}
	write("bundle.json", expired)
	verify("unknown")
	replay := append([]string{"replay"}, args[1:]...)
	var archived bytes.Buffer
	if err := run(t.Context(), replay, &archived, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Decision proof.Result `json:"decisionAtObservation"`
		State    string       `json:"state"`
	}
	if err := json.Unmarshal(archived.Bytes(), &report); err != nil || report.State != "" || report.Decision.State != "verified" {
		t.Fatal(archived.String(), err)
	}

	s.ObservedAt = now.Add(time.Hour)
	future, err := attest.Sign(s, private)
	if err != nil {
		t.Fatal(err)
	}
	write("bundle.json", future)
	if err := run(t.Context(), replay, io.Discard, io.Discard); err == nil {
		t.Fatal("future historical replay")
	}
	write("bundle.json", data)
	if err := os.Remove(sbomPath); err != nil {
		t.Fatal(err)
	}
	verify("unknown")
	write(pin+".json", append(bom, ' '))
	verify("unknown")
	// Duplicate trust inputs must fail even if they contain identical values.
	write("policy.json", bytes.Replace(policyBytes, []byte(`"namespace":"demo"`), []byte(`"namespace":"demo","namespace":"demo"`), 1))
	if err := run(t.Context(), args, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted duplicate namespace")
	}
}

type eventSink struct {
	events []event
	stop   context.CancelFunc
}

func (s *eventSink) Write(data []byte) (int, error) {
	var e event
	if err := json.Unmarshal(data, &e); err != nil {
		return 0, err
	}
	s.events = append(s.events, e)
	if len(s.events) == 2 {
		s.stop()
	}
	return len(data), nil
}

func TestWatchReportsLossOfClusterIdentity(t *testing.T) {
	dir := t.TempDir()
	key, pub, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p := proof.Policy{PolicyRevision: "rev-1", AdvisoryRevision: "release-1", Advisory: "SYN-1", ClusterUID: "cluster", Namespace: "demo", Deployments: []string{"worker"}, Package: "pkg:npm/example", AffectedVersion: "1.0.0", FixedVersion: "2.0.0", MaxAgeSeconds: 60}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := 0
	collect := func(context.Context) (proof.Snapshot, error) {
		count++
		if count > 1 {
			return proof.Snapshot{}, errors.New("identity endpoint unavailable")
		}
		now := time.Now().UTC()
		return proof.Snapshot{ClusterUID: p.ClusterUID, Namespace: p.Namespace, StartedAt: now, ObservedAt: now}, nil
	}
	out := &eventSink{stop: cancel}
	if err := watch(ctx, collect, p, key, dir, dir, time.Millisecond, out); err != nil {
		t.Fatal(err)
	}
	if len(out.events) != 2 {
		t.Fatal(out.events)
	}
	first, last := out.events[0], out.events[1]
	if last.State != "unknown" || last.Bundle != "" || last.Previous != first.State || len(last.Reasons) != 1 || last.Reasons[0] != "identity endpoint unavailable" {
		t.Fatal(last)
	}
	data, err := os.ReadFile(first.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attest.Verify(data, pub); err != nil {
		t.Fatal(err)
	}
}

func TestOversizedObservationCannotPublishUnverifiableEvidence(t *testing.T) {
	key, _, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := proof.Snapshot{Workloads: []proof.Workload{{Gaps: []string{strings.Repeat("x", maxEnvelopeBytes*3/4)}}}}
	path := filepath.Join(t.TempDir(), "evidence")
	if err := signTo(s, key, path); err == nil {
		t.Fatal("oversized envelope published")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no publication, got %v", err)
	}
}
