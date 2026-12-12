package cluster

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/attest"
	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func TestSignedIndexObservationResolvesNativeManifest(t *testing.T) {
	ns, d, rs, pod := objects()
	node := testNode()
	pod.Spec.NodeName = node.Name
	documents := make(map[string][]byte)
	store := func(document string) string {
		pin := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(document)))
		documents[pin] = []byte(document)
		return pin
	}
	index := store(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
		{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":128,"platform":{"os":"linux","architecture":"amd64"}},
		{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":128,"platform":{"os":"linux","architecture":"arm64"}}]}`, newDigest, oldDigest))
	pod.Status.ContainerStatuses[0].ImageID = index
	affected := store(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"widget","type":"library","version":"1.0","purl":"pkg:npm/widget@1.0","evidence":{"occurrences":[{"location":"/app/node_modules/widget"}]}}]}`)
	p := scope()
	p.Advisory, p.Package, p.AffectedVersion, p.FixedVersion = "TEST-1", "pkg:npm/widget", "1.0", "1.1"
	p.MaxAgeSeconds = 120
	p.Indexes = []string{index}
	p.Artifacts = map[string]string{oldDigest: affected}
	snapshot, err := Collect(t.Context(), fake.NewSimpleClientset(ns, d, rs, pod, node), p)
	if err != nil {
		t.Fatal(err)
	}
	private, public, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := attest.Sign(snapshot, private)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := attest.Verify(bundle, public)
	if err != nil {
		t.Fatal(err)
	}
	got, err := proof.Evaluate(p, observation, func(pin string) ([]byte, error) { return documents[pin], nil }, time.Now)
	if err != nil || got.State != "open" || len(got.Reasons) != 1 || !strings.Contains(got.Reasons[0], oldDigest) || !strings.Contains(got.Reasons[0], "linux/arm64") {
		t.Fatalf("wrong platform selected: %+v, %v", got, err)
	}
}

func testNode() *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a", UID: "node-uid"},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "arm64"}},
	}
}

func TestNodePlatformCollectedOnlyForIndexedContainers(t *testing.T) {
	ns, d, rs, pod := objects()
	node := testNode()
	pod.Spec.NodeName = node.Name
	for _, name := range []string{"sidecar", "logger"} {
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
		status := pod.Status.ContainerStatuses[0]
		status.Name = name
		if name == "logger" {
			status.ImageID = newDigest
		}
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, status)
	}
	for _, indexed := range []bool{false, true} {
		client := fake.NewSimpleClientset(ns, d, rs, pod, node)
		p := scope()
		wantReads, wantPlatform := 0, ""
		if indexed {
			p.Indexes = []string{oldDigest}
			wantReads, wantPlatform = 2, "linux/arm64"
		}
		s, err := Collect(t.Context(), client, p)
		if err != nil {
			t.Fatal(err)
		}
		reads := 0
		for _, action := range client.Actions() {
			if action.GetResource().Resource == "nodes" {
				if action.GetVerb() != "get" || action.(ktest.GetAction).GetName() != node.Name {
					t.Fatalf("unexpected Node request: %+v", action)
				}
				reads++
			}
		}
		if reads != wantReads || len(s.Workloads[0].Gaps) != 0 {
			t.Fatalf("got %d node reads and %+v", reads, s)
		}
		for _, container := range s.Workloads[0].Pods[0].Containers {
			want := wantPlatform
			if container.Digest == newDigest {
				want = ""
			}
			if container.Platform != want {
				t.Fatalf("unexpected platform: %+v, want %q", container, want)
			}
		}
	}
}

func TestUnavailableNodeDoesNotDiscardRuntimeDigest(t *testing.T) {
	ns, d, rs, pod := objects()
	pod.Spec.NodeName = "restricted"
	client := fake.NewSimpleClientset(ns, d, rs, pod)
	client.PrependReactor("get", "nodes", func(ktest.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, pod.Spec.NodeName, errors.New("denied"))
	})
	p := scope()
	p.Indexes = []string{oldDigest}
	s, err := Collect(t.Context(), client, p)
	if err != nil {
		t.Fatal(err)
	}
	work := s.Workloads[0]
	c := work.Pods[0].Containers[0]
	if c.Digest != oldDigest || c.Platform != "" || !strings.Contains(strings.Join(work.Gaps, " "), "Forbidden") {
		t.Fatalf("unexpected evidence: %+v", work)
	}
}

func TestIndexDetectsNodeReplacementBetweenPasses(t *testing.T) {
	ns, d, rs, pod := objects()
	node := testNode()
	pod.Spec.NodeName = node.Name
	client := fake.NewSimpleClientset(ns, d, rs, pod)
	calls := 0
	client.PrependReactor("get", "nodes", func(ktest.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 2 {
			node.UID = "new-uid"
		}
		return true, node.DeepCopy(), nil
	})
	p := scope()
	p.Indexes = []string{oldDigest}
	s, err := Collect(t.Context(), client, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(s.Workloads[0].Gaps, " "), "inventory changed") {
		t.Fatalf("node replacement not detected: %+v", s)
	}
}
