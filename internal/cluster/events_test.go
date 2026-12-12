package cluster

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	ktest "k8s.io/client-go/testing"
)

func TestChangesScopesWatchesAndCoalescesBursts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ns, d, rs, pod := objects()
		client := fake.NewSimpleClientset(ns, d, rs, pod)
		streams := map[string]*watch.RaceFreeFakeWatcher{}
		client.PrependWatchReactor("*", func(a ktest.Action) (bool, watch.Interface, error) {
			s := watch.NewRaceFreeFake()
			streams[a.GetResource().Resource] = s
			return true, s, nil
		})
		ch := Changes(ctx, client, scope())
		synctest.Wait()
		if len(streams) != 3 || len(ch) != 1 {
			t.Fatalf("got %d streams, %d pending hints", len(streams), len(ch))
		}
		<-ch
		for _, action := range client.Actions() {
			if action.GetVerb() == "get" {
				continue
			}
			if action.GetNamespace() != scope().Namespace {
				t.Fatalf("unscoped action: %v", action)
			}
			if action.GetResource().Resource == "deployments" {
				var selector string
				switch a := action.(type) {
				case ktest.ListAction:
					selector = a.GetListRestrictions().Fields.String()
				case ktest.WatchAction:
					selector = a.GetWatchRestrictions().Fields.String()
				}
				if selector != "metadata.name=web" {
					t.Fatalf("%s selector %q", action.GetVerb(), selector)
				}
			}
		}
		for resource, object := range map[string]runtime.Object{"deployments": d, "replicasets": rs, "pods": pod} {
			s := streams[resource]
			s.Action(watch.Bookmark, object)
			synctest.Wait()
			if len(ch) != 0 {
				t.Fatalf("bookmark triggered %s", resource)
			}
			s.Add(object)
			s.Modify(object)
			s.Delete(object)
			synctest.Wait()
			if len(ch) != 1 {
				t.Fatalf("expected one pending hint for %s", resource)
			}
			<-ch
		}
		cancel()
		synctest.Wait()
		if _, ok := <-ch; ok {
			t.Fatal("notification channel not closed")
		}
		for resource, stream := range streams {
			if !stream.IsStopped() {
				t.Fatalf("leaked %s watch", resource)
			}
		}
	})
}

func TestChangesChecksClusterIdentityBeforeWatching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ns, _, _, _ := objects()
		ns.UID = "other-cluster"
		client := fake.NewSimpleClientset(ns)
		ch := Changes(ctx, client, scope())
		time.Sleep(6 * time.Second)
		if len(ch) != 0 || len(client.Actions()) != 2 {
			t.Fatal(client.Actions())
		}
		for _, a := range client.Actions() {
			if a.GetResource().Resource != "namespaces" {
				t.Fatalf("unexpected access %v", a)
			}
		}
	})
}

func TestFollowRelistsAfterExpirationDisconnectAndDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client := fake.NewSimpleClientset()
		var lists, watches int
		streams := []*watch.RaceFreeFakeWatcher{watch.NewRaceFreeFake(), watch.NewRaceFreeFake(), nil, watch.NewRaceFreeFake()}
		client.PrependReactor("list", "pods", func(a ktest.Action) (bool, runtime.Object, error) {
			lists++
			return true, &corev1.PodList{ListMeta: metav1.ListMeta{ResourceVersion: fmt.Sprint(lists)}}, nil
		})
		client.PrependWatchReactor("pods", func(a ktest.Action) (bool, watch.Interface, error) {
			watches++
			if got := a.(ktest.WatchAction).GetWatchRestrictions().ResourceVersion; got != fmt.Sprint(watches) {
				t.Errorf("watch %d started at %q", watches, got)
			}
			if watches == 3 {
				return true, nil, errors.New("forbidden")
			}
			return true, streams[watches-1], nil
		})
		ch := make(chan struct{}, 1)
		go follow(ctx, ch, client.CoreV1().Pods("shop"), "")
		synctest.Wait()
		<-ch
		streams[0].Error(&metav1.Status{Code: 410, Reason: metav1.StatusReasonExpired})
		synctest.Wait()
		if !streams[0].IsStopped() || len(ch) != 1 {
			t.Fatal("expired watch did not stop and signal a gap")
		}
		<-ch
		time.Sleep(time.Second)
		synctest.Wait()
		<-ch
		streams[1].Stop()
		synctest.Wait()
		<-ch
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if len(client.Actions()) != 6 || len(ch) != 0 {
			t.Fatalf("expected denied watch, got %d actions, %d hints", len(client.Actions()), len(ch))
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if len(ch) != 1 || lists != 4 || watches != 4 {
			t.Fatalf("recovery failed: %d lists, %d watches, %d hints", lists, watches, len(ch))
		}
	})
}
