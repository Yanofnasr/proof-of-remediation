// Package proof models the observations and trust inputs used to decide one finding.
package proof

import "time"

// Policy is supplied independently by the reviewer. Digests use sha256:<hex>.
type Policy struct {
	Indexes         []string          `json:"indexes,omitempty"`
	Advisory        string            `json:"advisory"`
	ClusterUID      string            `json:"clusterUID"`
	Namespace       string            `json:"namespace"`
	Deployments     []string          `json:"deployments"`
	Package         string            `json:"package"` // Canonical versionless PURL of the unscoped npm library.
	AffectedVersion string            `json:"affectedVersion"`
	FixedVersion    string            `json:"fixedVersion"`
	MaxAgeSeconds   int               `json:"maxAgeSeconds"`
	Artifacts       map[string]string `json:"artifacts"` // Runtime image digest -> SHA-256 of exact CycloneDX document.
}

type Snapshot struct {
	ClusterUID string     `json:"clusterUID"`
	Namespace  string     `json:"namespace"`
	StartedAt  time.Time  `json:"startedAt"`
	ObservedAt time.Time  `json:"observedAt"`
	Workloads  []Workload `json:"workloads"`
}
type Workload struct {
	Name    string   `json:"name"`
	UID     string   `json:"uid"`
	Desired int      `json:"desired"`
	Gaps    []string `json:"gaps,omitempty"`
	Pods    []Pod    `json:"pods"`
}
type Pod struct {
	Name       string      `json:"name"`
	UID        string      `json:"uid"`
	Expected   []string    `json:"expected"` // Regular container names from the actual Pod spec.
	Containers []Container `json:"containers"`
}
type Container struct {
	Platform string `json:"platform,omitempty"`
	Name     string `json:"name"`
	Digest   string `json:"digest"`
}
type Result struct {
	Deployments []string  `json:"deployments"`
	Advisory    string    `json:"advisory"`
	ClusterUID  string    `json:"clusterUID"`
	Namespace   string    `json:"namespace"`
	StartedAt   time.Time `json:"startedAt,omitzero"`
	ObservedAt  time.Time `json:"observedAt,omitzero"`
	ValidUntil  time.Time `json:"validUntil,omitzero"`
	State       string    `json:"state"` // open, verified, unknown
	Reasons     []string  `json:"reasons"`
}
