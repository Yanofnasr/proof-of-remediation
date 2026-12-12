package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/attest"
	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
)

func TestWatchTriggers(t *testing.T) {
	dir := t.TempDir()
	key, _, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p := proof.Policy{
		PolicyRevision: "1", AdvisoryRevision: "1", Advisory: "DEMO-1",
		ClusterUID: "cluster", Namespace: "shop", Deployments: []string{"web"},
		Package: "pkg:npm/example", AffectedVersion: "1.0", FixedVersion: "1.1", MaxAgeSeconds: 60,
	}
	for _, tc := range []struct {
		name, trigger string
		delay         time.Duration
	}{
		{"change", "event", 250 * time.Millisecond},
		{"quiet", "periodic", time.Minute},
		{"closed", "periodic", time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				out := &eventSink{stop: cancel}
				ch := make(chan struct{}, 1)
				switch tc.name {
				case "change":
					ch <- struct{}{}
				case "closed":
					close(ch)
				}
				collect := func(context.Context) (proof.Snapshot, error) {
					now := time.Now().UTC()
					return proof.Snapshot{ClusterUID: p.ClusterUID, Namespace: p.Namespace, StartedAt: now, ObservedAt: now}, nil
				}
				start := time.Now()
				if err := watch(ctx, collect, p, key, dir, t.TempDir(), time.Minute, out, ch); err != nil {
					t.Fatal(err)
				}
				if len(out.events) != 2 || out.events[0].Trigger != "initial" || out.events[1].Trigger != tc.trigger || time.Since(start) != tc.delay {
					t.Fatalf("unexpected events after %s: %+v", time.Since(start), out.events)
				}
			})
		})
	}
}
