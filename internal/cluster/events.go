package cluster

import (
	"context"
	"sync"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
)

// Changes supplies coalesced hints to recollect. Only a fresh Collect can
// establish coverage, even if a watch is healthy and has never dropped events.
func Changes(ctx context.Context, client kubernetes.Interface, p proof.Policy) <-chan struct{} {
	changes := make(chan struct{}, 1)
	go func() {
		defer close(changes)
		for {
			ns, err := client.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
			if err == nil && ns.UID != "" && string(ns.UID) == p.ClusterUID {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
		var streams sync.WaitGroup
		streams.Go(func() { follow(ctx, changes, client.CoreV1().Pods(p.Namespace), "") })
		streams.Go(func() { follow(ctx, changes, client.AppsV1().ReplicaSets(p.Namespace), "") })
		for _, name := range p.Deployments {
			streams.Go(func() {
				selector := fields.OneTermEqualSelector("metadata.name", name).String()
				follow(ctx, changes, client.AppsV1().Deployments(p.Namespace), selector)
			})
		}
		streams.Wait()
	}()
	return changes
}

type changeSource[T metav1.ListInterface] interface {
	List(context.Context, metav1.ListOptions) (T, error)
	Watch(context.Context, metav1.ListOptions) (watch.Interface, error)
}

func follow[T metav1.ListInterface](ctx context.Context, changes chan<- struct{}, source changeSource[T], selector string) {
	delay := time.Second
	for ctx.Err() == nil {
		// The collection version on the first page anchors the stream. Objects
		// from this page and the watch are never used as inventory evidence.
		page, err := source.List(ctx, metav1.ListOptions{FieldSelector: selector, Limit: 1})
		if err == nil {
			stream, err := source.Watch(ctx, metav1.ListOptions{FieldSelector: selector, ResourceVersion: page.GetResourceVersion()})
			if err == nil {
				started := time.Now()
				consume(ctx, changes, stream)
				if time.Since(started) >= 10*time.Second {
					delay = time.Second
				}
			}
		}
		// Re-list after disconnects, expired resource versions and API errors.
		// Denied watch access leaves the independent periodic timer running.
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(2*delay, 30*time.Second)
		}
	}
}

func consume(ctx context.Context, changes chan<- struct{}, stream watch.Interface) {
	defer stream.Stop()
	notify := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}
	notify() // Close the gap between the last collection and subscription.
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-stream.ResultChan():
			if !ok || event.Type == watch.Error {
				notify()
				return
			}
			if event.Type != watch.Bookmark {
				notify()
			}
		}
	}
}
