// Package workload resolves the resource scanned by Trivy to its top-level owner,
// determines whether it is active and evaluates the blast radius of its pod spec.
package workload

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sfotiadis/vexr/internal/config"
)

// PodOwnerIndex is the field index on pods holding the UIDs of their owners.
const PodOwnerIndex = "vexr.ownerUID"

// PodOwnerIndexFunc extracts owner UIDs for PodOwnerIndex.
func PodOwnerIndexFunc(o client.Object) []string {
	var out []string
	for _, ref := range o.GetOwnerReferences() {
		out = append(out, string(ref.UID))
	}
	return out
}

// Ref references an object by kind and name.
type Ref struct {
	Kind string
	Name string
}

func (r Ref) String() string { return r.Kind + "/" + r.Name }

// Workload is the resolved context of a scanned resource.
type Workload struct {
	Namespace string
	// Resource is the resource scanned by Trivy.
	Resource Ref
	// Owner is the top-level controller (e.g. Deployment, CNPG Cluster) or Resource itself.
	Owner Ref
	// Chain lists Resource and all its controllers up to Owner.
	Chain []Ref
	// Active is false if the resource has no running or desired replicas.
	Active bool
	// Labels are the pod (template) labels.
	Labels map[string]string
	// PodSpec is the pod (template) spec.
	PodSpec *corev1.PodSpec
	// PodNames lists current pods of the resource (for flow matching).
	PodNames []string
}

// Resolver reads workloads from a (cached) client.
type Resolver struct {
	Reader client.Reader
}

// Resolve resolves a scanned resource. It returns nil, nil if the resource no longer exists.
func (r *Resolver) Resolve(ctx context.Context, ns, kind, name string) (*Workload, error) {
	w := &Workload{Namespace: ns, Resource: Ref{Kind: kind, Name: name}}
	var (
		obj  client.Object
		uid  types.UID
		pods = true
	)
	switch kind {
	case "Pod":
		p := &corev1.Pod{}
		if err := r.get(ctx, ns, name, p); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = p, p.Labels, &p.Spec
		w.Active = p.DeletionTimestamp == nil && (p.Status.Phase == corev1.PodRunning || p.Status.Phase == corev1.PodPending)
		w.PodNames = []string{p.Name}
		pods = false
	case "ReplicaSet":
		rs := &appsv1.ReplicaSet{}
		if err := r.get(ctx, ns, name, rs); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = rs, rs.Spec.Template.Labels, &rs.Spec.Template.Spec
		w.Active = deref(rs.Spec.Replicas, 1) > 0 || rs.Status.Replicas > 0
	case "ReplicationController":
		rc := &corev1.ReplicationController{}
		if err := r.get(ctx, ns, name, rc); err != nil {
			return nil, err
		}
		if rc.Spec.Template == nil {
			return nil, fmt.Errorf("replicationcontroller %s/%s has no template", ns, name)
		}
		obj, w.Labels, w.PodSpec = rc, rc.Spec.Template.Labels, &rc.Spec.Template.Spec
		w.Active = deref(rc.Spec.Replicas, 1) > 0 || rc.Status.Replicas > 0
	case "StatefulSet":
		sts := &appsv1.StatefulSet{}
		if err := r.get(ctx, ns, name, sts); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = sts, sts.Spec.Template.Labels, &sts.Spec.Template.Spec
		w.Active = deref(sts.Spec.Replicas, 1) > 0 || sts.Status.Replicas > 0
	case "DaemonSet":
		ds := &appsv1.DaemonSet{}
		if err := r.get(ctx, ns, name, ds); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = ds, ds.Spec.Template.Labels, &ds.Spec.Template.Spec
		w.Active = ds.Status.DesiredNumberScheduled > 0 || ds.Status.CurrentNumberScheduled > 0
	case "Deployment":
		dep := &appsv1.Deployment{}
		if err := r.get(ctx, ns, name, dep); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = dep, dep.Spec.Template.Labels, &dep.Spec.Template.Spec
		w.Active = deref(dep.Spec.Replicas, 1) > 0
	case "Job":
		job := &batchv1.Job{}
		if err := r.get(ctx, ns, name, job); err != nil {
			return nil, err
		}
		obj, w.Labels, w.PodSpec = job, job.Spec.Template.Labels, &job.Spec.Template.Spec
		w.Active = job.Status.Active > 0 || !jobFinished(job)
	case "CronJob":
		cj := &batchv1.CronJob{}
		if err := r.get(ctx, ns, name, cj); err != nil {
			return nil, err
		}
		t := cj.Spec.JobTemplate.Spec.Template
		obj, w.Labels, w.PodSpec = cj, t.Labels, &t.Spec
		w.Active = !deref(cj.Spec.Suspend, false)
		pods = false
	default:
		return nil, fmt.Errorf("unsupported resource kind %q", kind)
	}
	if obj == nil {
		return nil, nil
	}
	uid = obj.GetUID()

	w.Chain = []Ref{w.Resource}
	w.Owner = w.Resource
	cur := obj
	for range 5 {
		ref := metav1.GetControllerOf(cur)
		if ref == nil {
			break
		}
		next := Ref{Kind: ref.Kind, Name: ref.Name}
		w.Chain = append(w.Chain, next)
		w.Owner = next
		// Only intermediate kinds are fetched; other owners (Deployment, CronJob, custom
		// resources like a CNPG Cluster) are taken from the owner reference as is.
		var parent client.Object
		switch {
		case ref.Kind == "ReplicaSet" && strings.HasPrefix(ref.APIVersion, "apps/"):
			parent = &appsv1.ReplicaSet{}
		case ref.Kind == "Job" && strings.HasPrefix(ref.APIVersion, "batch/"):
			parent = &batchv1.Job{}
		}
		if parent == nil || r.get(ctx, ns, ref.Name, parent) != nil || parent.GetName() == "" {
			break
		}
		cur = parent
	}

	if pods && uid != "" {
		var list corev1.PodList
		if err := r.Reader.List(ctx, &list, client.InNamespace(ns), client.MatchingFields{PodOwnerIndex: string(uid)}); err == nil {
			for _, p := range list.Items {
				w.PodNames = append(w.PodNames, p.Name)
			}
		}
	}
	return w, nil
}

// get fetches an object; a missing object leaves obj with an empty name and returns nil.
func (r *Resolver) get(ctx context.Context, ns, name string, obj client.Object) error {
	err := r.Reader.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, obj)
	if apierrors.IsNotFound(err) {
		return errNotFound
	}
	return err
}

var errNotFound = errors.New("not found")

// IsNotFound reports whether Resolve failed because the resource does not exist.
func IsNotFound(err error) bool { return errors.Is(err, errNotFound) }

func jobFinished(job *batchv1.Job) bool {
	for _, c := range job.Status.Conditions {
		if (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func deref[T any](p *T, def T) T {
	if p == nil {
		return def
	}
	return *p
}

// BlastRadius evaluates the privileges of a container and its pod.
func BlastRadius(spec *corev1.PodSpec, container string, cfg config.BlastRadiusConfig) (level string, reasons []string) {
	if spec == nil {
		return "normal", nil
	}
	if spec.HostNetwork {
		reasons = append(reasons, "hostNetwork")
	}
	if spec.HostPID {
		reasons = append(reasons, "hostPID")
	}
	if spec.HostIPC {
		reasons = append(reasons, "hostIPC")
	}

	c := findContainer(spec, container)
	if c != nil {
		sc := c.SecurityContext
		if sc != nil && deref(sc.Privileged, false) {
			reasons = append(reasons, "privileged container")
		}
		if sc != nil && sc.Capabilities != nil {
			for _, capa := range sc.Capabilities.Add {
				name := strings.TrimPrefix(strings.ToUpper(string(capa)), "CAP_")
				if slices.Contains(cfg.DangerousCapabilities, name) {
					reasons = append(reasons, "capability "+name)
				}
			}
		}
		if cfg.RunAsRootIsHigh && runsAsRoot(spec.SecurityContext, sc) {
			reasons = append(reasons, "runs as root")
		}
		if cfg.HostPathIsHigh {
			hostPaths := map[string]string{}
			for _, v := range spec.Volumes {
				if v.HostPath != nil {
					hostPaths[v.Name] = v.HostPath.Path
				}
			}
			for _, m := range c.VolumeMounts {
				if p, ok := hostPaths[m.Name]; ok && !m.ReadOnly {
					reasons = append(reasons, "writable hostPath "+p)
				}
			}
		}
	}
	if len(reasons) > 0 {
		return "high", reasons
	}
	return "normal", nil
}

func runsAsRoot(pod *corev1.PodSecurityContext, c *corev1.SecurityContext) bool {
	if c != nil && c.RunAsNonRoot != nil {
		return !*c.RunAsNonRoot && (c.RunAsUser == nil || *c.RunAsUser == 0)
	}
	if c != nil && c.RunAsUser != nil {
		return *c.RunAsUser == 0
	}
	if pod != nil && pod.RunAsNonRoot != nil && *pod.RunAsNonRoot {
		return false
	}
	if pod != nil && pod.RunAsUser != nil {
		return *pod.RunAsUser == 0
	}
	return false // unknown: depends on the image's USER; don't guess
}

func findContainer(spec *corev1.PodSpec, name string) *corev1.Container {
	for i := range spec.Containers {
		if spec.Containers[i].Name == name {
			return &spec.Containers[i]
		}
	}
	for i := range spec.InitContainers {
		if spec.InitContainers[i].Name == name {
			return &spec.InitContainers[i]
		}
	}
	return nil
}
