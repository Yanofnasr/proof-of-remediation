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
	Trigger   string    `json:"trigger"`
	CheckedAt time.Time `json:"checkedAt"`
	Previous  string    `json:"previous,omitempty"`
	Bundle    string    `json:"bundle,omitempty"`
}

// Every reconciliation publishes a fresh observation, including unchanged decisions.
func watch(ctx context.Context, collect observation, p proof.Policy, key []byte, sboms, dir string, interval time.Duration, out io.Writer, triggers ...<-chan struct{}) error {
	var changes <-chan struct{}
	if len(triggers) != 0 {
		changes = triggers[0]
	}
	previous, trigger := "", "initial"
	for ctx.Err() == nil {
		s, err := collect(ctx)
		if ctx.Err() != nil {
			return nil
		}
		e := event{Previous: previous, Trigger: trigger, CheckedAt: time.Now().UTC()}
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
		trigger = nextTrigger(ctx, changes, interval)
	}
	return nil
}

func nextTrigger(ctx context.Context, changes <-chan struct{}, interval time.Duration) string {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	// Leave at most one wakeup queued during a burst. The periodic deadline
	// remains fixed even when updates arrive continuously.
	if changes != nil {
		select {
		case <-ctx.Done():
			return ""
		case <-timer.C:
			return "periodic"
		case <-time.After(250 * time.Millisecond):
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-timer.C:
			return "periodic"
		case _, ok := <-changes:
			if ok {
				return "event"
			}
			changes = nil
		}
	}
}
