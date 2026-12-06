package cluster

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

var (
	oldDigest = "sha256:" + strings.Repeat("a", 64)
	newDigest = "sha256:" + strings.Repeat("b", 64)
)

func controller(kind, name string, uid types.UID) []metav1.OwnerReference {
	isController := true
	return []metav1.OwnerReference{{Kind: kind, Name: name, UID: uid, APIVersion: "apps/v1", Controller: &isController}}
}

func objects() (*corev1.Namespace, *appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod) {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "cluster-1"}}
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: "shop", UID: types.UID(name + "-uid"), ResourceVersion: "1"}
	}
	one := int32(1)
	d := &appsv1.Deployment{ObjectMeta: meta("web"), Spec: appsv1.DeploymentSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
		Status: appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}}
	d.Generation = 1
	rs := &appsv1.ReplicaSet{ObjectMeta: meta("web-rs")}
	rs.OwnerReferences = controller("Deployment", d.Name, d.UID)
	pod := &corev1.Pod{ObjectMeta: meta("web-pod"), Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "api", Image: "example/web@" + newDigest}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "api", ImageID: "docker-pullable://example/web@" + oldDigest, Ready: true,
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}}}
	pod.Labels = map[string]string{"app": "web"}
	pod.OwnerReferences = controller("ReplicaSet", rs.Name, rs.UID)
	return ns, d, rs, pod
}

func scope() proof.Policy {
	return proof.Policy{Namespace: "shop", ClusterUID: "cluster-1", Deployments: []string{"web"}}
}

func TestCollectorUsesActualImageIDAndControllerUIDs(t *testing.T) {
	ns, d, rs, pod := objects()
	foreign := pod.DeepCopy()
	foreign.Name, foreign.UID = "other", "other-uid"
	foreign.Labels = map[string]string{"app": "other"}
	foreign.OwnerReferences = controller("ReplicaSet", rs.Name, "replaced-rs-uid")
	terminal := pod.DeepCopy()
	terminal.Name, terminal.UID, terminal.Status.Phase = "finished", "finished-uid", corev1.PodSucceeded
	client := fake.NewSimpleClientset(ns, d, rs, pod, foreign, terminal)
	s, err := Collect(context.Background(), client, scope())
	if err != nil {
		t.Fatal(err)
	}
	w := s.Workloads[0]
	if s.StartedAt.IsZero() || s.ObservedAt.Before(s.StartedAt) || w.UID != string(d.UID) || w.Desired != 1 || len(w.Gaps) != 0 || len(w.Pods) != 1 {
		t.Fatalf("unexpected scope: %+v", s)
	}
	if p := w.Pods[0]; p.Name != pod.Name || len(p.Expected) != 1 || len(p.Containers) != 1 || p.Containers[0].Digest != oldDigest {
		t.Fatalf("wrong runtime evidence: %+v", p)
	}
}

func TestPartialCoverageStillReportsRunningAffectedContainer(t *testing.T) {
	ns, d, rs, pod := objects()
	now := metav1.Now()
	pod.DeletionTimestamp = &now
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "sidecar", Image: "example/sidecar@" + newDigest})
	pod.Spec.InitContainers = []corev1.Container{{Name: "init"}}
	pod.Status.ContainerStatuses[0].Ready = false
	d.Status.ReadyReplicas = 0
	client := fake.NewSimpleClientset(ns, d, rs, pod)
	p := scope()
	p.Deployments = append(p.Deployments, "missing")
	s, err := Collect(context.Background(), client, p)
	if err != nil {
		t.Fatal(err)
	}
	w := s.Workloads[0]
	if len(w.Gaps) < 3 || len(w.Pods[0].Expected) != 2 || len(w.Pods[0].Containers) != 1 || w.Pods[0].Containers[0].Digest != oldDigest {
		t.Fatalf("expected positive image evidence and incomplete coverage: %+v", w)
	}
	if missing := s.Workloads[1]; missing.Name != "missing" || len(missing.Gaps) == 0 || len(missing.Pods) != 0 {
		t.Fatalf("missing deployment not accounted for: %+v", missing)
	}
}

func TestSecondReadDetectsChurnAndVisibilityLoss(t *testing.T) {
	for _, failure := range []bool{false, true} {
		ns, d, rs, pod := objects()
		client := fake.NewSimpleClientset(ns, d, rs, pod)
		calls := 0
		client.PrependReactor("list", "pods", func(action ktest.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				return false, nil, nil
			}
			if failure {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("access revoked"))
			}
			copy := pod.DeepCopy()
			copy.ResourceVersion = "2"
			return true, &corev1.PodList{Items: []corev1.Pod{*copy}}, nil
		})
		s, err := Collect(context.Background(), client, scope())
		if err != nil {
			t.Fatal(err)
		}
		w := s.Workloads[0]
		if calls != 2 || !strings.Contains(strings.Join(w.Gaps, " "), "changed during collection") || len(w.Pods) != 1 || w.Pods[0].Containers[0].Digest != oldDigest {
			t.Fatalf("failure=%v; unstable inventory: %+v", failure, w)
		}
	}
}

func TestCollectorRejectsWrongClusterBeforeReadingWorkloads(t *testing.T) {
	ns, d, rs, pod := objects()
	client := fake.NewSimpleClientset(ns, d, rs, pod)
	p := scope()
	p.ClusterUID = "wrong"
	if _, err := Collect(context.Background(), client, p); err == nil || len(client.Actions()) != 1 {
		t.Fatalf("expected identity failure before workload lookup, err=%v actions=%v", err, client.Actions())
	}
}

func TestRuntimeDigest(t *testing.T) {
	for id, want := range map[string]string{
		oldDigest: oldDigest, "docker-pullable://example.test:5000/repo@" + oldDigest: oldDigest,
		"containerd://" + oldDigest: oldDigest, "example.test/repo@" + oldDigest: oldDigest,
		"docker://myrepo:latest": "", "example.test/repo@" + oldDigest + "extra": "", "@" + oldDigest: "",
		"https://unrelated@" + oldDigest: "", "example.test/repo@@" + oldDigest: "", "": "", "sha256:0123": "",
	} {
		if got := runtimeDigest(id); got != want {
			t.Errorf("runtimeDigest(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestSelectorMatchWithoutOwnerChainIsOnlyAGap(t *testing.T) {
	ns, d, rs, healthy := objects()
	orphan := healthy.DeepCopy()
	orphan.Name, orphan.UID = "orphan", "orphan-pod"
	orphan.OwnerReferences = controller("ReplicaSet", "already-deleted", "missing-uid")
	foreignRS := rs.DeepCopy()
	foreignRS.Name, foreignRS.UID = "foreign", "foreign-set"
	foreignRS.OwnerReferences = controller("Deployment", "other", "other-deployment")
	foreignPod := healthy.DeepCopy()
	foreignPod.Name, foreignPod.UID = "foreign-pod", "foreign-pod"
	foreignPod.OwnerReferences = controller("ReplicaSet", foreignRS.Name, foreignRS.UID)
	client := fake.NewSimpleClientset(ns, d, rs, healthy, orphan, foreignRS, foreignPod)
	s, err := Collect(context.Background(), client, scope())
	if err != nil {
		t.Fatal(err)
	}
	w := s.Workloads[0]
	if len(w.Gaps) != 1 || !strings.Contains(w.Gaps[0], orphan.Name) || len(w.Pods) != 1 || w.Pods[0].Name != healthy.Name {
		t.Fatalf("selector must neither establish ownership nor hide unresolvable pods: %+v", w)
	}
}

func TestPreservePositiveEvidenceOnDigestChangeOrDisappearance(t *testing.T) {
	for _, move := range []string{"same-pod", "replacement", "removed"} {
		ns, d, rs, old := objects()
		client := fake.NewSimpleClientset(ns, d, rs, old)
		calls := 0
		client.PrependReactor("list", "pods", func(action ktest.Action) (bool, runtime.Object, error) {
			calls++
			if calls == 1 {
				return false, nil, nil
			}
			pods := &corev1.PodList{}
			if move != "removed" {
				next := old.DeepCopy()
				next.ResourceVersion = "2"
				next.Status.ContainerStatuses[0].ImageID = newDigest
				if move == "replacement" {
					next.Name, next.UID = "replacement", "replacement-pod-uid"
				}
				pods.Items = []corev1.Pod{*next}
			}
			return true, pods, nil
		})
		s, err := Collect(context.Background(), client, scope())
		if err != nil {
			t.Fatal(err)
		}
		w := s.Workloads[0]
		seen := map[string]bool{}
		for _, pod := range w.Pods {
			for _, c := range pod.Containers {
				seen[c.Digest] = true
			}
		}
		if len(w.Gaps) == 0 || !seen[oldDigest] || (move != "removed" && !seen[newDigest]) {
			t.Fatalf("%s discarded interval evidence: %+v", move, w)
		}
	}
}

func TestSecondPassDeadlinePreservesEvidenceAndPreventsClosure(t *testing.T) {
	for _, tc := range []struct{ version, digest, want string }{
		{"1.0", oldDigest, "open"},
		{"1.1", newDigest, "unknown"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			p := scope()
			p.Advisory, p.Package, p.AffectedVersion, p.FixedVersion = "DEMO-1", "pkg:npm/widget", "1.0", "1.1"
			p.MaxAgeSeconds = 120
			bom := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"widget","type":"library","version":%q,"purl":%q,"evidence":{"occurrences":[{"location":"/app/node_modules/widget/package.json"}]}}]}`, tc.version, p.Package+"@"+tc.version))
			p.Artifacts = map[string]string{tc.digest: fmt.Sprintf("sha256:%x", sha256.Sum256(bom))}
			var s proof.Snapshot
			synctest.Test(t, func(t *testing.T) {
				ns, d, rs, pod := objects()
				pod.Status.ContainerStatuses[0].ImageID = tc.digest
				client := fake.NewSimpleClientset(ns, d, rs, pod)
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				calls := 0
				client.PrependReactor("list", "pods", func(ktest.Action) (bool, runtime.Object, error) {
					calls++
					if calls == 2 {
						<-ctx.Done()
						if tc.want == "open" {
							return true, nil, ctx.Err()
						}
						// A response can arrive as the collection budget expires.
					}
					return false, nil, nil
				})
				var err error
				s, err = Collect(ctx, client, p)
				if err != nil {
					t.Fatal(err)
				}
			})
			if len(s.Workloads) != 1 || !strings.Contains(strings.Join(s.Workloads[0].Gaps, " "), "deadline") {
				t.Fatalf("missing collection deadline gap: %+v", s)
			}
			result, err := proof.Evaluate(p, s, func(string) ([]byte, error) { return bom, nil }, func() time.Time { return s.ObservedAt })
			if err != nil || result.State != tc.want {
				t.Fatalf("got %+v, %v; want %s", result, err, tc.want)
			}
		})
	}
}

func TestUserCancellationDiscardsCollection(t *testing.T) {
	ns, d, rs, pod := objects()
	client := fake.NewSimpleClientset(ns, d, rs, pod)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	client.PrependReactor("list", "pods", func(ktest.Action) (bool, runtime.Object, error) {
		calls++
		if calls == 2 {
			cancel()
			return true, nil, ctx.Err()
		}
		return false, nil, nil
	})
	s, err := Collect(ctx, client, scope())
	if !errors.Is(err, context.Canceled) || s.ClusterUID != "" || len(s.Workloads) != 0 {
		t.Fatalf("user cancellation produced %+v, %v", s, err)
	}
}

func TestDeadlineWithoutClusterIdentityIsAnError(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("get", "namespaces", func(ktest.Action) (bool, runtime.Object, error) {
		return true, nil, context.DeadlineExceeded
	})
	s, err := Collect(context.Background(), client, scope())
	if !errors.Is(err, context.DeadlineExceeded) || s.ClusterUID != "" || len(client.Actions()) != 1 {
		t.Fatalf("unverified cluster produced %+v, %v", s, err)
	}
}
