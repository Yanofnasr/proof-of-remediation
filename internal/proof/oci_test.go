package proof

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func indexDescriptor(manifest, arch string) string {
	return fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":128,"platform":{"os":"linux","architecture":%q}}`, manifest, arch)
}

func indexDocument(descriptors ...string) string {
	return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + strings.Join(descriptors, ",") + "]}"
}

func indexFixture(doc, platform string) (Policy, Snapshot, map[string][]byte, time.Time) {
	p, s, docs, now := scenario()
	pin := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(doc)))
	docs[pin] = []byte(doc)
	p.Indexes = []string{pin}
	s.Workloads[0].Pods[0].Containers[0] = Container{Name: "main", Digest: pin, Platform: platform}
	return p, s, docs, now
}

func TestIndexRequiresExactPlatformEvidence(t *testing.T) {
	amd := indexDescriptor(image, "amd64")
	arm := indexDescriptor("sha256:"+strings.Repeat("a", 64), "arm64")
	variant := strings.Replace(amd, `"os"`, `"variant":"v3","os"`, 1)
	both := indexDocument(amd, arm)
	for _, tc := range []struct{ name, doc, platform, want string }{
		{"fixed", both, "linux/amd64", "verified"},
		{"platform unavailable", both, "", "unknown"},
		{"unsupported platform", both, "linux/ppc64le", "unknown"},
		{"platform has no descriptor", indexDocument(amd), "linux/arm64", "unknown"},
		{"descriptor missing SBOM", both, "linux/arm64", "unknown"},
		{"ambiguous platform", indexDocument(amd, amd), "linux/amd64", "unknown"},
		{"variant", indexDocument(variant), "linux/amd64", "unknown"},
		{"variant plus default", indexDocument(variant, amd), "linux/amd64", "unknown"},
		{"other architecture variant", indexDocument(amd, strings.Replace(arm, `"os"`, `"variant":"v8","os"`, 1)), "linux/amd64", "verified"},
		{"duplicate key", strings.Replace(both, `"schemaVersion"`, `"schemaVersion":2,"schemaVersion"`, 1), "linux/amd64", "unknown"},
		{"wrong schema", strings.Replace(both, `"schemaVersion":2`, `"schemaVersion":1`, 1), "linux/amd64", "unknown"},
		{"wrong media type", strings.Replace(both, "image.index", "image.manifest", 1), "linux/amd64", "unknown"},
		{"non-image descriptor", strings.Replace(both, "image.manifest", "image.index", 1), "linux/amd64", "unknown"},
		{"missing OS", strings.Replace(both, `"os":"linux",`, "", 1), "linux/amd64", "unknown"},
		{"missing size", strings.Replace(both, `"size":128,`, "", 1), "linux/amd64", "unknown"},
		{"malformed digest", strings.Replace(both, image, "sha256:foo", 1), "linux/amd64", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s, docs, now := indexFixture(tc.doc, tc.platform)
			r, err := evaluateWithFixtures(p, s, docs, now)
			if err != nil || r.State != tc.want {
				t.Fatalf("got %+v, %v; want %s", r, err, tc.want)
			}
		})
	}
}

func TestIndexBinding(t *testing.T) {
	p, s, docs, now := indexFixture(indexDocument(indexDescriptor(image, "amd64")), "linux/amd64")
	pin := p.Indexes[0]
	for _, content := range [][]byte{nil, append(docs[pin], ' ')} {
		docs[pin] = content
		r, err := evaluateWithFixtures(p, s, docs, now)
		if err != nil || r.State != "unknown" {
			t.Fatalf("accepted missing or corrupt index: %+v, %v", r, err)
		}
	}
	for _, invalid := range [][]string{{""}, {pin, pin}, {image}} {
		p.Indexes = invalid
		if err := ValidatePolicy(p); err == nil {
			t.Fatalf("accepted conflicting policy indexes: %v", invalid)
		}
	}
}

func TestIndexCachesDocumentWithoutSharingPlatformSelection(t *testing.T) {
	arm := "sha256:" + strings.Repeat("b", 64)
	p, s, docs, now := indexFixture(indexDocument(indexDescriptor(image, "amd64"), indexDescriptor(arm, "arm64")), "linux/amd64")
	affected := []byte(inventory("1.0"))
	armPin := fmt.Sprintf("sha256:%x", sha256.Sum256(affected))
	p.Artifacts[arm], docs[armPin] = armPin, affected
	w := &s.Workloads[0]
	for i, platform := range []string{"linux/amd64", "linux/arm64", ""} {
		pod := w.Pods[0]
		pod.Name = fmt.Sprintf("pod-%d", i+2)
		pod.UID = pod.Name
		pod.Containers = []Container{{Name: "main", Digest: p.Indexes[0], Platform: platform}}
		w.Pods = append(w.Pods, pod)
		w.Desired++
	}
	reads := map[string]int{}
	r, err := Evaluate(p, s, func(pin string) ([]byte, error) { reads[pin]++; return docs[pin], nil }, func() time.Time { return now })
	reasons := strings.Join(r.Reasons, " ")
	if err != nil || r.State != "open" || !strings.Contains(reasons, arm) || !strings.Contains(reasons, "pod-3") || !strings.Contains(reasons, "pod-4") || len(r.Reasons) != 2 {
		t.Fatalf("incorrect affected or missing platform evidence: %+v %v", r, err)
	}
	if len(reads) != 3 || reads[p.Indexes[0]] != 1 || reads[p.Artifacts[image]] != 1 || reads[armPin] != 1 {
		t.Fatalf("unexpected reads: %v", reads)
	}
}
