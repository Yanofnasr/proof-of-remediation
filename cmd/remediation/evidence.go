package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/attest"
	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
)

// Only the evaluator selects documents, after checking eligibility and scope.
// Capture the bytes actually read, even when a missing or incorrect pin prevents verification.
func evaluateEvidence(p proof.Policy, s proof.Snapshot, dir string, clock func() time.Time) (proof.Manifest, error) {
	m := proof.Manifest{Policy: p, RulesDigest: proof.RulesDigest(), Documents: make(map[string]string)}
	total := 0
	read := func(pin string) ([]byte, error) {
		if !proof.IsDigest(pin) {
			return nil, errors.New("invalid evidence digest")
		}
		name := strings.TrimPrefix(pin, "sha256:") + ".json"
		f, err := os.OpenInRoot(dir, name)
		if errors.Is(err, os.ErrNotExist) {
			m.Documents[pin] = "missing"
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("expected a regular evidence document")
		}
		data, err := readFileLimited(f, 16<<20)
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > 128<<20 {
			return nil, errors.New("evidence input exceeds 128 MiB")
		}
		m.Documents[pin] = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
		return data, nil
	}
	r, err := proof.Evaluate(p, s, read, clock)
	m.Decision = r
	return m, err
}

// Sign a reproducible decision at the observation time. A slow publication must
// never extend its lifetime in the live watch stream.
func record(p proof.Policy, s proof.Snapshot, key []byte, dir, path string) (proof.Result, error) {
	if err := proof.ValidateRevisions(p); err != nil {
		return proof.Result{}, err
	}
	if s.StartedAt.IsZero() || s.ObservedAt.Before(s.StartedAt) || s.ObservedAt.After(time.Now()) {
		return proof.Result{}, errors.New("invalid collection interval")
	}
	m, err := evaluateEvidence(p, s, dir, func() time.Time { return s.ObservedAt })
	if err != nil {
		return proof.Result{}, err
	}
	s.Manifest = &m
	if err := signTo(s, key, path); err != nil {
		return proof.Result{}, err
	}
	if time.Now().After(m.Decision.ValidUntil) {
		live, err := evaluateEvidence(p, s, dir, time.Now)
		return live.Decision, err
	}
	return m.Decision, nil
}

func checkBundle(p proof.Policy, key []byte, path, dir string, replay, legacy bool) (proof.Result, error) {
	var zero proof.Result
	data, err := readLimited(path, maxEnvelopeBytes)
	if err != nil {
		return zero, err
	}
	s, err := attest.Verify(data, key)
	if err != nil {
		return zero, err
	}
	signed := s.Manifest
	if legacy != (signed == nil) {
		return zero, errors.New("expected signed v2 evidence by default; --legacy accepts only v1 observations")
	}
	if signed != nil {
		digest := proof.PolicyDigest(p)
		if proof.PolicyDigest(signed.Policy) != digest || signed.Decision.PolicyDigest != digest {
			return zero, errors.New("signed policy differs from reviewer policy")
		}
		if signed.RulesDigest != proof.RulesDigest() {
			return zero, errors.New("signed rules differ from this verifier")
		}
	}
	clock := time.Now
	if replay {
		if s.ObservedAt.IsZero() || s.ObservedAt.After(time.Now()) || s.StartedAt.IsZero() || s.StartedAt.After(s.ObservedAt) {
			return zero, errors.New("historical replay requires a valid observation ending in the past")
		}
		clock = func() time.Time { return s.ObservedAt }
	}
	m, err := evaluateEvidence(p, s, dir, clock)
	if err != nil {
		return zero, err
	}
	r := m.Decision
	// An expired observation cannot authorize a current verdict. Preserve the
	// evaluator's no-read path for stale and otherwise ineligible observations.
	if !replay && !r.ValidUntil.IsZero() && time.Now().After(r.ValidUntil) {
		if r.State == "unknown" {
			return r, nil
		}
		expired, err := evaluateEvidence(p, s, dir, time.Now)
		return expired.Decision, err
	}
	if signed != nil {
		if !reflect.DeepEqual(signed.Documents, m.Documents) {
			return zero, errors.New("documents differ from signed evidence manifest")
		}
		if !reflect.DeepEqual(signed.Decision, r) {
			return zero, errors.New("signed decision differs from independent evaluation")
		}
	}
	return r, nil
}
