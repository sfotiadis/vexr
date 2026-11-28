package engine

import (
	"context"
	"slices"
	"sort"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/workload"
)

// unscanned returns running containers without a VulnerabilityReport. Without this check, a
// workload that Trivy failed to scan would look exactly like a workload without findings.
func (e *Engine) unscanned(ctx context.Context, cfg *config.Config, now time.Time) []UnscannedContainer {
	scanned := make(map[string]bool, len(e.tracked))
	for _, t := range e.tracked {
		scanned[t.resourceNS+"/"+t.resourceKind+"/"+t.resourceName+"/"+t.container] = true
	}
	var pods corev1.PodList
	if err := e.Client.List(ctx, &pods, client.UnsafeDisableDeepCopy); err != nil {
		e.Log.Error(err, "listing pods for the coverage check")
		return nil
	}

	cov := cfg.Reports.Coverage
	owners := map[string]workload.Ref{}
	seen := map[string]bool{}
	var out []UnscannedContainer
	for i := range pods.Items {
		p := &pods.Items[i]
		switch {
		case p.DeletionTimestamp != nil,
			p.Status.Phase != corev1.PodRunning && p.Status.Phase != corev1.PodPending,
			now.Sub(p.CreationTimestamp.Time) < cov.GracePeriod.Duration,
			!cfg.Reports.Namespaces.Matches(p.Namespace),
			slices.Contains(cov.ExcludeNamespaces, p.Namespace):
			continue
		}
		res := e.scanTarget(ctx, p)
		resKey := p.Namespace + "/" + res.Kind + "/" + res.Name
		for _, c := range append(slices.Clone(p.Spec.InitContainers), p.Spec.Containers...) {
			key := resKey + "/" + c.Name
			if scanned[key] || seen[key] {
				continue
			}
			seen[key] = true
			owner, ok := owners[resKey]
			if !ok {
				owner = res
				if w, err := e.resolver.Resolve(ctx, p.Namespace, res.Kind, res.Name); err == nil {
					owner = w.Owner
				}
				owners[resKey] = owner
			}
			out = append(out, UnscannedContainer{
				Namespace: p.Namespace, WorkloadKind: owner.Kind, Workload: owner.Name,
				Resource: res, Container: c.Name,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Namespace+a.WorkloadKind+a.Workload+a.Container < b.Namespace+b.WorkloadKind+b.Workload+b.Container
	})
	return out
}

// scanTarget returns the resource the Trivy Operator scans for a pod: the controller for the
// built-in workload kinds (a CronJob for Jobs created by a CronJob), otherwise the pod itself.
func (e *Engine) scanTarget(ctx context.Context, p *corev1.Pod) workload.Ref {
	ref := metav1.GetControllerOf(p)
	if ref == nil {
		return workload.Ref{Kind: "Pod", Name: p.Name}
	}
	switch ref.Kind {
	case "ReplicaSet", "StatefulSet", "DaemonSet", "ReplicationController":
		return workload.Ref{Kind: ref.Kind, Name: ref.Name}
	case "Job":
		var job batchv1.Job
		if err := e.Client.Get(ctx, types.NamespacedName{Namespace: p.Namespace, Name: ref.Name}, &job); err == nil {
			if cj := metav1.GetControllerOf(&job); cj != nil && cj.Kind == "CronJob" {
				return workload.Ref{Kind: "CronJob", Name: cj.Name}
			}
		}
		return workload.Ref{Kind: "Job", Name: ref.Name}
	}
	return workload.Ref{Kind: "Pod", Name: p.Name}
}
