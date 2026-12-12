package proof

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func metricObservation(second int, state string) Result {
	at := time.Date(2026, 1, 1, 0, 0, second, 0, time.UTC)
	return Result{
		Advisory: "DEMO-1", ClusterUID: "cluster-1", Namespace: "sales", Deployments: []string{"worker"},
		AdvisoryRevision: "2026-01-01", PolicyRevision: "1", PolicyDigest: "sha256:" + strings.Repeat("a", 64),
		StartedAt: at.Add(-time.Second), ObservedAt: at, ValidUntil: at.Add(10 * time.Second), State: state,
	}
}

func TestSummarizeEpisodes(t *testing.T) {
	// The first open survives both a repeat observation and a visibility gap.
	// The first regression is resolved. The second is still outstanding.
	history := []Result{
		metricObservation(0, "open"), metricObservation(3, "open"),
		metricObservation(5, "unknown"), metricObservation(20, "verified"),
		metricObservation(35, "open"), metricObservation(37, "unknown"),
		metricObservation(38, "open"), metricObservation(40, "verified"),
		metricObservation(42, "verified"), metricObservation(44, "unknown"),
		metricObservation(46, "open"), metricObservation(50, "unknown"),
	}
	history = append(history, history[0])
	slices.Reverse(history)
	m, err := Summarize(history)
	if err != nil {
		t.Fatal(err)
	}
	if m.Observations != 12 || !m.WindowStart.Equal(history[0].ObservedAt) ||
		!m.WindowEnd.Equal(history[1].ObservedAt) || m.LastState != "unknown" {
		t.Fatalf("wrong window or input reordered: %+v", m)
	}
	if m.CompletedEpisodes != 2 || m.FirstVerifiedSeconds == nil || *m.FirstVerifiedSeconds != 20 ||
		m.MeanTimeToVerifiedRemediationSeconds == nil || *m.MeanTimeToVerifiedRemediationSeconds != 12.5 {
		t.Fatalf("wrong completed episode times: %+v", m)
	}
	if !m.Outstanding || m.OutstandingSeconds != 4 || m.Regressions != 2 || m.RegressionSeconds != 9 {
		t.Fatalf("wrong regression or outstanding time: %+v", m)
	}
	// Explicit unknown from [5,20), [37,38), [44,46) and expiry from [30,35).
	if m.UnknownSeconds != 23 {
		t.Fatalf("unknown time = %v, want 23", m.UnknownSeconds)
	}
}

func TestSummarizeNoCompletedEpisode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		history     []Result
		outstanding bool
		regressions int
		unknown     float64
	}{
		{"single verified", []Result{metricObservation(0, "verified")}, false, 0, 0},
		{"single open", []Result{metricObservation(0, "open")}, true, 0, 0},
		{"unconfirmed", []Result{metricObservation(0, "unknown"), metricObservation(20, "verified")}, false, 0, 20},
		{"expired open", []Result{metricObservation(0, "open"), metricObservation(20, "unknown")}, true, 0, 10},
		{"previously verified", []Result{metricObservation(0, "verified"), metricObservation(10, "open")}, true, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Summarize(tc.history)
			if err != nil || m.FirstVerifiedSeconds != nil || m.MeanTimeToVerifiedRemediationSeconds != nil ||
				m.CompletedEpisodes != 0 || m.Outstanding != tc.outstanding || m.Regressions != tc.regressions || m.UnknownSeconds != tc.unknown {
				t.Fatalf("got %+v, %v", m, err)
			}
		})
	}
}

func TestSummarizeRejectsInconsistentHistory(t *testing.T) {
	if _, err := Summarize(nil); err == nil {
		t.Fatal("empty history accepted")
	}
	unversioned := metricObservation(0, "verified")
	unversioned.PolicyRevision = ""
	if _, err := Summarize([]Result{unversioned}); err == nil {
		t.Fatal("unversioned history accepted")
	}
	unpinned := metricObservation(0, "verified")
	unpinned.PolicyDigest = ""
	if _, err := Summarize([]Result{unpinned}); err == nil {
		t.Fatal("unpinned history accepted")
	}
	ancient := metricObservation(0, "open")
	ancient.StartedAt = ancient.StartedAt.AddDate(-400, 0, 0)
	ancient.ObservedAt = ancient.ObservedAt.AddDate(-400, 0, 0)
	ancient.ValidUntil = ancient.ValidUntil.AddDate(-400, 0, 0)
	if _, err := Summarize([]Result{ancient, metricObservation(20, "verified")}); err == nil {
		t.Fatal("unrepresentable window accepted")
	}
	for name, change := range map[string]func(*Result){
		"advisory":          func(r *Result) { r.Advisory = "DEMO-2" },
		"cluster":           func(r *Result) { r.ClusterUID = "other" },
		"namespace":         func(r *Result) { r.Namespace = "other" },
		"deployments":       func(r *Result) { r.Deployments = []string{"api"} },
		"policy revision":   func(r *Result) { r.PolicyRevision = "2" },
		"advisory revision": func(r *Result) { r.AdvisoryRevision = "2" },
		"policy digest":     func(r *Result) { r.PolicyDigest = "sha256:" + strings.Repeat("b", 64) },
		"invalid state":     func(r *Result) { r.State = "other" },
		"missing start":     func(r *Result) { r.StartedAt = time.Time{} },
		"inverted interval": func(r *Result) { r.StartedAt = r.ObservedAt.Add(time.Second) },
		"invalid deadline":  func(r *Result) { r.ValidUntil = r.StartedAt },
		"expired verified":  func(r *Result) { r.ValidUntil = r.ObservedAt.Add(-time.Millisecond) },
		"conflicting state": func(r *Result) { *r = metricObservation(0, "verified") },
		"conflicting evidence": func(r *Result) {
			*r = metricObservation(0, "open")
			r.Reasons = []string{"different"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			next := metricObservation(2, "verified")
			change(&next)
			if _, err := Summarize([]Result{metricObservation(0, "open"), next}); err == nil {
				t.Fatal("accepted inconsistent history")
			}
		})
	}
}
