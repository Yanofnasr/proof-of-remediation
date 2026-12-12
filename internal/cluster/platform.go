package cluster

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

type nodePlatform struct {
	uid      types.UID
	platform string
	gap      string
}

// Native image selection uses the assigned node's reported OS and architecture.
func readNodePlatform(ctx context.Context, client kubernetes.Interface, name string) nodePlatform {
	if name == "" {
		return nodePlatform{gap: "Pod has no assigned node for OCI index selection"}
	}
	node, err := client.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nodePlatform{gap: fmt.Sprintf("cannot get Node platform (%s)", apierrors.ReasonForError(err))}
	}
	info := node.Status.NodeInfo
	if node.Name != name || node.UID == "" || node.DeletionTimestamp != nil || info.OperatingSystem == "" || info.Architecture == "" {
		return nodePlatform{gap: "Node identity or platform is incomplete"}
	}
	return nodePlatform{uid: node.UID, platform: info.OperatingSystem + "/" + info.Architecture}
}
