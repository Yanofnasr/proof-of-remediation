package main

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
)

type observation func(context.Context) (proof.Snapshot, error)

type event struct {
	proof.Result
	CheckedAt time.Time `json:"checkedAt"`
	Previous  string    `json:"previous,omitempty"`
	Bundle    string    `json:"bundle,omitempty"`
}

// Each successful poll publishes an independently verifiable observation, including unchanged decisions.
func watch(ctx context.Context, collect observation, p proof.Policy, key []byte, sboms, dir string, interval time.Duration, out io.Writer) error {
	previous := ""
	for ctx.Err() == nil {
		s, err := collect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		e := event{Previous: previous, CheckedAt: time.Now().UTC()}
		if err != nil {
			e.Result = proof.Result{PolicyRevision: p.PolicyRevision, AdvisoryRevision: p.AdvisoryRevision, PolicyDigest: proof.PolicyDigest(p), Advisory: p.Advisory, ClusterUID: p.ClusterUID, Namespace: p.Namespace, Deployments: p.Deployments, State: "unknown", Reasons: []string{err.Error()}}
		} else {
			e.Bundle = filepath.Join(dir, s.ObservedAt.UTC().Format("20060102T150405.000000000Z")+".dsse.json")
			e.Result, err = record(p, s, key, sboms, e.Bundle)
			if err != nil {
				return err
			}
		}
		if err := json.NewEncoder(out).Encode(e); err != nil {
			return err
		}
		previous = e.State
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}
