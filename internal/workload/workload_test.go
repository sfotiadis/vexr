package workload

import (
	"context"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/sfotiadis/vexr/internal/config"
)

func ctrlRef(apiVersion, kind, name string) []metav1.OwnerReference {
	t := true
	return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: name, UID: types.UID("uid-" + name), Controller: &t}}
}

func newClient(objs ...client.Object) client.Client {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithIndex(&corev1.Pod{}, PodOwnerIndex, PodOwnerIndexFunc).Build()
}

func TestResolveReplicaSet(t *testing.T) {
	one := int32(1)
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: "shop", UID: "uid-web-abc", OwnerReferences: ctrlRef("apps/v1", "Deployment", "web")},
		Spec: appsv1.ReplicaSetSpec{Replicas: &one, Template: corev1.PodTemplateSpec{
			ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
		}},
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-abc-1", Namespace: "shop", OwnerReferences: ctrlRef("apps/v1", "ReplicaSet", "web-abc")}}
	r := &Resolver{Reader: newClient(rs, pod)}
	w, err := r.Resolve(context.Background(), "shop", "ReplicaSet", "web-abc")
	if err != nil {
		t.Fatal(err)
	}
	if w.Owner != (Ref{"Deployment", "web"}) || !w.Active || w.Labels["app"] != "web" {
		t.Errorf("unexpected workload %+v", w)
	}
	if !slices.Equal(w.PodNames, []string{"web-abc-1"}) {
		t.Errorf("pods = %v", w.PodNames)
	}
}

func TestResolvePodWithCustomOwner(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "batch-postgres-1", Namespace: "batch", OwnerReferences: ctrlRef("postgresql.cnpg.io/v1", "Cluster", "batch-postgres")},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	r := &Resolver{Reader: newClient(pod)}
	w, err := r.Resolve(context.Background(), "batch", "Pod", "batch-postgres-1")
	if err != nil {
		t.Fatal(err)
	}
	if w.Owner != (Ref{"Cluster", "batch-postgres"}) || !w.Active {
		t.Errorf("unexpected workload %+v", w)
	}
}

func TestResolveInactiveAndMissing(t *testing.T) {
	zero := int32(0)
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: "shop"}, Spec: appsv1.ReplicaSetSpec{Replicas: &zero}}
	r := &Resolver{Reader: newClient(rs)}
	w, err := r.Resolve(context.Background(), "shop", "ReplicaSet", "old")
	if err != nil || w.Active {
		t.Errorf("expected inactive workload, got %+v, %v", w, err)
	}
	if _, err := r.Resolve(context.Background(), "shop", "ReplicaSet", "gone"); !IsNotFound(err) {
		t.Errorf("expected not found, got %v", err)
	}
}

func TestBlastRadius(t *testing.T) {
	cfg := config.Default().Scoring.BlastRadius
	priv := true
	spec := &corev1.PodSpec{
		Volumes: []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run"}}}},
		Containers: []corev1.Container{
			{Name: "safe"},
			{Name: "bad", SecurityContext: &corev1.SecurityContext{
				Privileged:   &priv,
				Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN", "CHOWN"}},
			}, VolumeMounts: []corev1.VolumeMount{{Name: "host", MountPath: "/x"}}},
		},
	}
	if lvl, _ := BlastRadius(spec, "safe", cfg); lvl != "normal" {
		t.Errorf("safe container: %s", lvl)
	}
	lvl, reasons := BlastRadius(spec, "bad", cfg)
	if lvl != "high" || len(reasons) != 3 {
		t.Errorf("bad container: %s %v", lvl, reasons)
	}
}
