// Package cluster collects runtime image identities from explicitly scoped Deployments.
package cluster

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

type inventory struct {
	work proof.Workload
	// Compare object versions rather than the list version, which may change for unrelated objects.
	versions map[types.UID]string
}

// Collect makes two independent API passes and records a gap if scoped objects change.
// Identity failures abort collection because even positive findings must belong to the requested cluster.
func Collect(ctx context.Context, client kubernetes.Interface, p proof.Policy) (proof.Snapshot, error) {
	out := proof.Snapshot{StartedAt: time.Now().UTC(), Namespace: p.Namespace}
	identity, err := client.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return proof.Snapshot{}, fmt.Errorf("read cluster identity: %w", err)
	}
	out.ClusterUID = string(identity.UID)
	if out.ClusterUID == "" || out.ClusterUID != p.ClusterUID {
		return proof.Snapshot{}, fmt.Errorf("cluster identity %q does not match policy %q", out.ClusterUID, p.ClusterUID)
	}
	first := read(ctx, client, p)
	last := read(ctx, client, p)
	for i, current := range last {
		prior := first[i]
		if !reflect.DeepEqual(prior, current) {
			const changed = "inventory changed during collection"
			current.work.Gaps = append(current.work.Gaps, changed)
			if current.work.UID == "" {
				current.work.UID, current.work.Desired = prior.work.UID, prior.work.Desired
			}
			if prior.work.UID != "" && prior.work.UID != current.work.UID {
				prior.work.Gaps = append(prior.work.Gaps, changed)
				out.Workloads = append(out.Workloads, prior.work)
			} else {
				// A running image observed anywhere in the signed interval remains evidence.
				byUID := make(map[string]proof.Pod, len(current.work.Pods))
				for _, pod := range current.work.Pods {
					byUID[pod.UID] = pod
				}
				for _, old := range prior.work.Pods {
					if latest, ok := byUID[old.UID]; !ok || !reflect.DeepEqual(latest, old) {
						current.work.Pods = append(current.work.Pods, old)
					}
				}
				current.work.Gaps = append(current.work.Gaps, prior.work.Gaps...)
				sort.Strings(current.work.Gaps)
				current.work.Gaps = slices.Compact(current.work.Gaps)
			}
		}
		out.Workloads = append(out.Workloads, current.work)
	}
	out.ObservedAt = time.Now().UTC()
	switch ctx.Err() {
	case context.Canceled:
		return proof.Snapshot{}, context.Canceled
	case context.DeadlineExceeded:
		// A timeout limits coverage but does not erase images already observed.
		for i := range out.Workloads {
			out.Workloads[i].Gaps = append(out.Workloads[i].Gaps, "collection deadline exceeded")
		}
	}
	return out, nil
}

func read(ctx context.Context, client kubernetes.Interface, p proof.Policy) []inventory {
	items := make([]inventory, len(p.Deployments))
	deps := make(map[string]int)
	selectors := make([]labels.Selector, len(items))
	for i, name := range p.Deployments {
		item := &items[i]
		item.work.Name = name
		deps[name] = i
		item.versions = make(map[types.UID]string)
		d, err := client.AppsV1().Deployments(p.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			item.work.Gaps = append(item.work.Gaps, fmt.Sprintf("cannot get Deployment (%s)", apierrors.ReasonForError(err)))
			continue
		}
		if d.UID == "" {
			item.work.Gaps = append(item.work.Gaps, "Deployment has no UID")
			continue
		}
		item.work.UID = string(d.UID)
		item.versions[d.UID] = d.ResourceVersion
		selector, err := metav1.LabelSelectorAsSelector(d.Spec.Selector)
		if err != nil || d.Spec.Selector == nil {
			item.work.Gaps = append(item.work.Gaps, "Deployment selector is missing or invalid")
		} else {
			selectors[i] = selector
		}
		if d.Spec.Replicas != nil {
			item.work.Desired = int(*d.Spec.Replicas)
		}
		if !settled(d) {
			item.work.Gaps = append(item.work.Gaps, "Deployment has no settled, available rollout")
		}
	}

	sets, rsErr := client.AppsV1().ReplicaSets(p.Namespace).List(ctx, metav1.ListOptions{})
	pods, podErr := client.CoreV1().Pods(p.Namespace).List(ctx, metav1.ListOptions{})
	var gaps []string
	if rsErr != nil {
		gaps = append(gaps, fmt.Sprintf("cannot list ReplicaSets (%s)", apierrors.ReasonForError(rsErr)))
	} else if sets.Continue != "" {
		gaps = append(gaps, "incomplete ReplicaSet list")
	}
	if podErr != nil {
		gaps = append(gaps, fmt.Sprintf("cannot list Pods (%s)", apierrors.ReasonForError(podErr)))
	} else if pods.Continue != "" {
		gaps = append(gaps, "incomplete Pod list")
	}
	for i := range items {
		items[i].work.Gaps = append(items[i].work.Gaps, gaps...)
	}
	if rsErr != nil || podErr != nil {
		return items
	}
	type setOwner struct {
		deployment int
		name       string
	}
	owners := make(map[types.UID]setOwner)
	knownSets := make(map[types.UID]string)
	for i := range sets.Items {
		rs := &sets.Items[i]
		owner := metav1.GetControllerOfNoCopy(rs)
		if owner == nil || owner.UID == "" {
			continue
		}
		index, scoped := deps[owner.Name]
		if owner.Kind == "Deployment" && scoped && (owner.APIVersion != "apps/v1" || string(owner.UID) != items[index].work.UID) {
			continue
		}
		knownSets[rs.UID] = rs.Name
		if !scoped || owner.Kind != "Deployment" || rs.UID == "" {
			continue
		}
		items[index].versions[rs.UID] = rs.ResourceVersion
		owners[rs.UID] = setOwner{deployment: index, name: rs.Name}
	}
	indexes := make(map[string]bool, len(p.Indexes))
	for _, digest := range p.Indexes {
		indexes[digest] = true
	}
	nodes := make(map[string]nodePlatform)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		owner := metav1.GetControllerOfNoCopy(pod)
		if owner == nil || (owner.Kind == "ReplicaSet" && knownSets[owner.UID] != owner.Name) {
			// A replacement can be healthy while an old Pod's owner has disappeared.
			for i, selector := range selectors {
				if selector != nil && selector.Matches(labels.Set(pod.Labels)) {
					items[i].work.Gaps = append(items[i].work.Gaps, pod.Name+": cannot resolve ownership of a selector-matching Pod")
				}
			}
			continue
		}
		set, ok := owners[owner.UID]
		if owner.Kind != "ReplicaSet" || owner.APIVersion != "apps/v1" || !ok || owner.Name != set.name {
			continue
		}
		item := &items[set.deployment]
		item.versions[pod.UID] = pod.ResourceVersion
		observed := observePod(&item.work, pod)
		for i, c := range observed.Containers {
			if !indexes[c.Digest] {
				continue
			}
			name := pod.Spec.NodeName
			node, ok := nodes[name]
			if !ok {
				node = readNodePlatform(ctx, client, name)
				nodes[name] = node
			}
			if node.gap != "" {
				item.work.Gaps = append(item.work.Gaps, pod.Name+"/"+c.Name+": "+node.gap)
				continue
			}
			// Compare node identity and platform across passes, ignoring heartbeat changes.
			item.versions[node.uid] = name
			observed.Containers[i].Platform = node.platform
		}
		item.work.Pods = append(item.work.Pods, observed)
	}
	for i := range items {
		w := &items[i].work
		sort.Strings(w.Gaps)
		sort.Slice(w.Pods, func(i, j int) bool { return w.Pods[i].Name < w.Pods[j].Name })
	}
	return items
}

func settled(d *appsv1.Deployment) bool {
	if d.Generation <= 0 || d.Spec.Replicas == nil || *d.Spec.Replicas <= 0 || d.DeletionTimestamp != nil {
		return false
	}
	replicas := *d.Spec.Replicas
	st := d.Status
	return st.ObservedGeneration == d.Generation && st.Replicas == replicas && st.UpdatedReplicas == replicas &&
		st.ReadyReplicas == replicas && st.AvailableReplicas == replicas && st.UnavailableReplicas == 0 &&
		(st.TerminatingReplicas == nil || *st.TerminatingReplicas == 0)
}

func observePod(w *proof.Workload, pod *corev1.Pod) proof.Pod {
	p := proof.Pod{Name: pod.Name, UID: string(pod.UID)}
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		w.Gaps = append(w.Gaps, pod.Name+": Pod is terminating or not running")
	}
	ready := false
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			ready = condition.Status == corev1.ConditionTrue
			break
		}
	}
	if !ready {
		w.Gaps = append(w.Gaps, pod.Name+": Pod readiness is unconfirmed")
	}
	if len(pod.Spec.InitContainers) > 0 || len(pod.Spec.EphemeralContainers) > 0 {
		w.Gaps = append(w.Gaps, pod.Name+": init or ephemeral containers are outside supported coverage")
	}
	for _, spec := range pod.Spec.Containers {
		p.Expected = append(p.Expected, spec.Name)
	}
	for _, status := range pod.Status.ContainerStatuses {
		if status.State.Running == nil {
			w.Gaps = append(w.Gaps, pod.Name+"/"+status.Name+": container is not running")
			continue
		}
		digest := runtimeDigest(status.ImageID)
		if digest == "" {
			w.Gaps = append(w.Gaps, pod.Name+"/"+status.Name+": runtime supplied no SHA-256 image identity")
			continue
		}
		if !status.Ready {
			w.Gaps = append(w.Gaps, pod.Name+"/"+status.Name+": container is not ready")
		}
		p.Containers = append(p.Containers, proof.Container{Name: status.Name, Digest: digest})
	}
	sort.Strings(p.Expected)
	sort.Slice(p.Containers, func(i, j int) bool { return p.Containers[i].Name < p.Containers[j].Name })
	return p
}

var sha256ID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func runtimeDigest(id string) string {
	if transport, identity, ok := strings.Cut(id, "://"); ok {
		switch transport {
		case "docker-pullable", "docker", "containerd", "cri-o":
			id = identity
		default:
			return ""
		}
	}
	if name, digest, ok := strings.Cut(id, "@"); ok {
		if name == "" || strings.Contains(name, "://") || strings.ContainsAny(name, " \t\r\n") {
			return ""
		}
		id = digest
	}
	if sha256ID.MatchString(id) {
		return id
	}
	return ""
}
