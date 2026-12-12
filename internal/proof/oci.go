package proof

import (
	"crypto/sha256"
	"fmt"

	kjson "sigs.k8s.io/json"
)

// Each reviewer-pinned OCI index is read lazily once per evaluation. Keep
// every selection keyed by platform even when Pods share a runtime digest.
type indexCache map[string]*imageIndex

type imageIndex struct {
	manifests map[string]string
	gap       string
}

func (indexes indexCache) resolve(c Container, read func(string) ([]byte, error)) (string, string, error) {
	index, declared := indexes[c.Digest]
	if !declared {
		return c.Digest, "", nil
	}
	if c.Platform != "linux/amd64" && c.Platform != "linux/arm64" {
		return "", "OCI index has no supported observed platform", nil
	}
	if index == nil {
		data, err := read(c.Digest)
		if err != nil {
			return "", "", err
		}
		index = parseIndex(c.Digest, data)
		indexes[c.Digest] = index
	}
	if index.gap != "" {
		return "", index.gap, nil
	}
	manifest := index.manifests[c.Platform]
	if manifest == "" {
		return "", "OCI index has no unique unqualified manifest for " + c.Platform, nil
	}
	return manifest, "", nil
}

// This profile accepts one level of OCI image manifests. The verifier
// never follows descriptor URLs or guesses between CPU or OS variants.
func parseIndex(pin string, data []byte) *imageIndex {
	if len(data) == 0 {
		return &imageIndex{gap: "pinned OCI index is missing"}
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != pin {
		return &imageIndex{gap: "OCI index bytes differ from trusted pin"}
	}
	var doc struct {
		SchemaVersion int               `json:"schemaVersion"`
		MediaType     string            `json:"mediaType"`
		Annotations   map[string]string `json:"annotations"`
		Manifests     []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Size        int64             `json:"size"`
			Annotations map[string]string `json:"annotations"`
			Platform    struct {
				OS           string   `json:"os"`
				Architecture string   `json:"architecture"`
				Variant      string   `json:"variant"`
				OSVersion    string   `json:"os.version"`
				OSFeatures   []string `json:"os.features"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	strict, err := kjson.UnmarshalStrict(data, &doc)
	if err != nil || len(strict) != 0 || doc.SchemaVersion != 2 || doc.MediaType != "application/vnd.oci.image.index.v1+json" || len(doc.Manifests) == 0 {
		return &imageIndex{gap: "invalid or unsupported OCI image index"}
	}
	index := &imageIndex{manifests: make(map[string]string)}
	for _, d := range doc.Manifests {
		p := d.Platform
		if d.MediaType != "application/vnd.oci.image.manifest.v1+json" || !IsDigest(d.Digest) || d.Size <= 0 || !labelPattern.MatchString(p.OS) || !labelPattern.MatchString(p.Architecture) {
			return &imageIndex{gap: "invalid or unsupported OCI manifest descriptor"}
		}
		platform := p.OS + "/" + p.Architecture
		if _, exists := index.manifests[platform]; exists || p.Variant != "" || p.OSVersion != "" || len(p.OSFeatures) > 0 {
			index.manifests[platform] = ""
			continue
		}
		index.manifests[platform] = d.Digest
	}
	return index
}
