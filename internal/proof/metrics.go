package proof

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Metrics covers one finding under one policy. A nil time to verification
// means no open episode completed during the supplied observation window.
type Metrics struct {
	Advisory                             string    `json:"advisory"`
	AdvisoryRevision                     string    `json:"advisoryRevision"`
	PolicyRevision                       string    `json:"policyRevision"`
	PolicyDigest                         string    `json:"policyDigest"`
	ClusterUID                           string    `json:"clusterUID"`
	Namespace                            string    `json:"namespace"`
	Deployments                          []string  `json:"deployments"`
	WindowStart                          time.Time `json:"windowStart"`
	WindowEnd                            time.Time `json:"windowEnd"`
	Observations                         int       `json:"observations"`
	LastState                            string    `json:"lastState"`
	CompletedEpisodes                    int       `json:"completedEpisodes"`
	FirstVerifiedSeconds                 *float64  `json:"firstVerifiedSeconds"`
	MeanTimeToVerifiedRemediationSeconds *float64  `json:"meanTimeToVerifiedRemediationSeconds"`
	Outstanding                          bool      `json:"outstanding"`
	OutstandingSeconds                   float64   `json:"outstandingSeconds"`
	Regressions                          int       `json:"regressions"`
	RegressionSeconds                    float64   `json:"regressionSeconds"`
	UnknownSeconds                       float64   `json:"unknownSeconds"`
}

// Summarize requires independently authenticated and replayed results. It
// orders observations by collection end and never projects past the last one.
// Unknown intervals (including expiry) count toward elapsed remediation time.
func Summarize(results []Result) (Metrics, error) {
	if len(results) == 0 {
		return Metrics{}, errors.New("metrics require at least one observation")
	}
	history := slices.Clone(results)
	slices.SortFunc(history, func(a, b Result) int { return a.ObservedAt.Compare(b.ObservedAt) })
	first, last := history[0], history[len(history)-1]
	if err := ValidateRevisions(Policy{PolicyRevision: first.PolicyRevision, AdvisoryRevision: first.AdvisoryRevision}); err != nil {
		return Metrics{}, err
	}
	if first.Advisory == "" || !IsDigest(first.PolicyDigest) ||
		first.ClusterUID == "" || first.Namespace == "" || len(first.Deployments) == 0 {
		return Metrics{}, errors.New("metrics require an explicit scope and versioned policy")
	}
	if !first.ObservedAt.Add(last.ObservedAt.Sub(first.ObservedAt)).Equal(last.ObservedAt) {
		return Metrics{}, errors.New("observation window exceeds duration range")
	}
	m := Metrics{
		Advisory: first.Advisory, AdvisoryRevision: first.AdvisoryRevision,
		PolicyRevision: first.PolicyRevision, PolicyDigest: first.PolicyDigest,
		ClusterUID: first.ClusterUID, Namespace: first.Namespace, Deployments: slices.Clone(first.Deployments),
		WindowStart: first.ObservedAt, WindowEnd: last.ObservedAt, LastState: last.State,
	}
	var opened time.Time
	var completed, unknown, regression time.Duration
	seenVerified := false
	for i, r := range history {
		if r.Advisory != m.Advisory || r.AdvisoryRevision != m.AdvisoryRevision || r.PolicyRevision != m.PolicyRevision ||
			r.PolicyDigest != m.PolicyDigest || r.ClusterUID != m.ClusterUID || r.Namespace != m.Namespace ||
			!slices.Equal(r.Deployments, m.Deployments) {
			return Metrics{}, errors.New("cannot combine different findings, scopes or policy revisions")
		}
		if r.StartedAt.IsZero() || r.ObservedAt.IsZero() || r.ValidUntil.IsZero() || r.StartedAt.After(r.ObservedAt) ||
			!r.ValidUntil.After(r.StartedAt) || (r.State != "unknown" && r.ValidUntil.Before(r.ObservedAt)) {
			return Metrics{}, fmt.Errorf("invalid observation or expiry at %s", r.ObservedAt)
		}
		if i > 0 {
			prev := history[i-1]
			if prev.ObservedAt.Equal(r.ObservedAt) {
				if prev.State != r.State || !prev.StartedAt.Equal(r.StartedAt) || !prev.ValidUntil.Equal(r.ValidUntil) ||
					!slices.Equal(prev.Reasons, r.Reasons) {
					return Metrics{}, fmt.Errorf("conflicting decisions at %s", r.ObservedAt)
				}
				continue
			}
			if prev.State == "unknown" {
				unknown += r.ObservedAt.Sub(prev.ObservedAt)
			} else if prev.ValidUntil.Before(r.ObservedAt) {
				unknown += r.ObservedAt.Sub(prev.ValidUntil)
			}
			if !opened.IsZero() && seenVerified {
				regression += r.ObservedAt.Sub(prev.ObservedAt)
			}
		}
		m.Observations++
		switch r.State {
		case "open":
			if opened.IsZero() {
				opened = r.ObservedAt
				if seenVerified {
					m.Regressions++
				}
			}
		case "verified":
			seenVerified = true
			if !opened.IsZero() {
				elapsed := r.ObservedAt.Sub(opened)
				if m.CompletedEpisodes == 0 {
					m.FirstVerifiedSeconds = new(elapsed.Seconds())
				}
				completed += elapsed
				m.CompletedEpisodes++
				opened = time.Time{}
			}
		case "unknown":
			// A loss of visibility cannot resolve an open episode.
		default:
			return Metrics{}, fmt.Errorf("unsupported historical state %q", r.State)
		}
	}
	if m.CompletedEpisodes > 0 {
		m.MeanTimeToVerifiedRemediationSeconds = new(completed.Seconds() / float64(m.CompletedEpisodes))
	}
	if !opened.IsZero() {
		m.Outstanding = true
		m.OutstandingSeconds = m.WindowEnd.Sub(opened).Seconds()
	}
	m.RegressionSeconds, m.UnknownSeconds = regression.Seconds(), unknown.Seconds()
	return m, nil
}
