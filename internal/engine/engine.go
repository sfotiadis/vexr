// Package engine ties everything together: it watches the cluster, evaluates all
// VulnerabilityReports and publishes the results as a snapshot (for metrics) and as
// VulnerabilityAssessment resources.
//
// Every relevant change (reports, workloads, services, routes, policies, feeds, Hubble
// observations, configuration) triggers a debounced full evaluation from the informer
// cache. This keeps the state consistent without incremental bookkeeping.
package engine

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/feeds"
	"github.com/sfotiadis/vexr/internal/hubble"
	trivyv1alpha1 "github.com/sfotiadis/vexr/internal/trivy/v1alpha1"
	"github.com/sfotiadis/vexr/internal/vex"
	"github.com/sfotiadis/vexr/internal/workload"
)

// +kubebuilder:rbac:groups=aquasecurity.github.io,resources=vulnerabilityreports,verbs=get;list;watch
// +kubebuilder:rbac:groups=vexr.io,resources=vulnerabilityassessments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods;services;namespaces;replicationcontrollers;configmaps,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=replicasets;statefulsets;daemonsets;deployments,verbs=get;list;watch
// +kubebuilder:rbac:groups=batch,resources=jobs;cronjobs,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses;ingressclasses;networkpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=traefik.io;traefik.containo.us,resources=ingressroutes;ingressroutetcps;ingressrouteudps;traefikservices,verbs=get;list;watch
// +kubebuilder:rbac:groups=gateway.networking.k8s.io,resources=gateways;httproutes;grpcroutes;tlsroutes;tcproutes;udproutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=cilium.io,resources=ciliumnetworkpolicies;ciliumclusterwidenetworkpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Deps are the dependencies of the engine. Feeds and Hubble may be nil if disabled.
type Deps struct {
	Client client.Client
	Cache  cache.Cache
	Mapper meta.RESTMapper
	Config *config.Holder
	KEV    *feeds.KEV
	EPSS   *feeds.EPSS
	CVE    *feeds.CVEClient
	Hubble *hubble.Observations
	Log    logr.Logger
}

// Engine evaluates reports. It implements manager.Runnable and runs on the leader only.
type Engine struct {
	Deps

	resolver workload.Resolver
	vex      *vex.Store
	vexCache map[string]vexCacheEntry
	trigger  chan struct{}
	snapshot atomic.Pointer[Snapshot]
	tracked  map[types.NamespacedName]*tracked

	gateways    []schema.GroupVersionKind
	routes      []schema.GroupVersionKind
	cilium      []schema.GroupVersionKind
	traefik     []schema.GroupVersionKind // IngressRoute, IngressRouteTCP, IngressRouteUDP
	traefikSvcs []schema.GroupVersionKind // TraefikService
	started     time.Time
	feedsWarned bool
	assessments bool
}

// New creates an engine.
func New(d Deps) *Engine {
	e := &Engine{
		Deps:     d,
		resolver: workload.Resolver{Reader: d.Client},
		vex:      vex.NewStore(),
		vexCache: map[string]vexCacheEntry{},
		trigger:  make(chan struct{}, 1),
		tracked:  map[types.NamespacedName]*tracked{},
	}
	e.snapshot.Store(&Snapshot{})
	return e
}

// Snapshot returns the latest evaluation result.
func (e *Engine) Snapshot() *Snapshot { return e.snapshot.Load() }

// SetSnapshot replaces the current snapshot (used by tests of consumers).
func (e *Engine) SetSnapshot(s *Snapshot) { e.snapshot.Store(s) }

// VEXStatements returns the number of loaded VEX statements.
func (e *Engine) VEXStatements() int { return e.vex.Statements() }

// Trigger requests a (debounced) evaluation. It never blocks.
func (e *Engine) Trigger() {
	select {
	case e.trigger <- struct{}{}:
	default:
	}
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (e *Engine) NeedLeaderElection() bool { return true }

// Start runs the evaluation loop.
func (e *Engine) Start(ctx context.Context) error {
	e.started = time.Now()
	if err := e.setup(ctx); err != nil {
		return err
	}
	e.Trigger()

	resync := time.NewTicker(e.Config.Get().Engine.ResyncInterval.Duration)
	defer resync.Stop()
	var (
		timer   *time.Timer
		timerC  <-chan time.Time
		lastRun time.Time
	)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-resync.C:
			e.Trigger()
		case <-e.trigger:
			if timer != nil {
				continue // already scheduled
			}
			cfg := e.Config.Get().Engine
			delay := cfg.Debounce.Duration
			if wait := time.Until(lastRun.Add(cfg.MinInterval.Duration)); wait > delay {
				delay = wait
			}
			timer = time.NewTimer(delay)
			timerC = timer.C
		case <-timerC:
			timer, timerC = nil, nil
			if err := e.evaluate(ctx); err != nil && ctx.Err() == nil {
				e.Log.Error(err, "evaluation failed")
			}
			lastRun = time.Now()
		}
	}
}

// setup discovers optional APIs and registers event handlers.
func (e *Engine) setup(ctx context.Context) error {
	if _, err := e.Mapper.RESTMapping(schema.GroupKind{Group: trivyv1alpha1.GroupVersion.Group, Kind: "VulnerabilityReport"}); err != nil {
		return fmt.Errorf("VulnerabilityReport CRD not found, is the Trivy Operator installed? %w", err)
	}
	if _, err := e.Mapper.RESTMapping(schema.GroupKind{Group: vexrv1alpha1.GroupVersion.Group, Kind: "VulnerabilityAssessment"}); err != nil {
		e.Log.Info("VulnerabilityAssessment CRD not installed, assessments will not be written")
	} else {
		e.assessments = true
	}

	discover := func(group string, kinds ...string) []schema.GroupVersionKind {
		var out []schema.GroupVersionKind
		for _, k := range kinds {
			m, err := e.Mapper.RESTMapping(schema.GroupKind{Group: group, Kind: k})
			if err != nil {
				e.Log.V(1).Info("optional API not available", "group", group, "kind", k)
				continue
			}
			out = append(out, m.GroupVersionKind)
		}
		return out
	}
	e.gateways = discover("gateway.networking.k8s.io", "Gateway")
	e.routes = discover("gateway.networking.k8s.io", "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute")
	e.cilium = discover("cilium.io", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy")
	for _, group := range []string{"traefik.io", "traefik.containo.us"} {
		e.traefik = append(e.traefik, discover(group, "IngressRoute", "IngressRouteTCP", "IngressRouteUDP")...)
		e.traefikSvcs = append(e.traefikSvcs, discover(group, "TraefikService")...)
	}
	e.Log.Info("discovered optional APIs", "gateways", len(e.gateways), "routes", len(e.routes),
		"ciliumPolicies", len(e.cilium), "traefikRoutes", len(e.traefik), "traefikServices", len(e.traefikSvcs))

	watched := []client.Object{
		&trivyv1alpha1.VulnerabilityReport{},
		&appsv1.ReplicaSet{}, &appsv1.StatefulSet{}, &appsv1.DaemonSet{}, &appsv1.Deployment{},
		&batchv1.Job{}, &batchv1.CronJob{}, &corev1.ReplicationController{},
		&corev1.Namespace{}, &corev1.Service{},
		&networkingv1.Ingress{}, &networkingv1.IngressClass{}, &networkingv1.NetworkPolicy{},
	}
	if e.Config.Get().VEX.Enabled {
		// The ConfigMap cache is restricted to vex.configMapSelector (see cmd/vexr).
		watched = append(watched, &corev1.ConfigMap{})
	}
	optional := slices.Concat(e.gateways, e.routes, e.cilium, e.traefik, e.traefikSvcs)
	for _, gvk := range optional {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gvk)
		watched = append(watched, u)
	}
	for _, obj := range watched {
		if err := e.watch(ctx, obj, e.anyChange); err != nil {
			return err
		}
	}
	if err := e.watch(ctx, &corev1.Pod{}, podChange); err != nil {
		return err
	}
	if e.assessments {
		// Start the informer so that listing assessments is served from the cache.
		if _, err := e.Cache.GetInformer(ctx, &vexrv1alpha1.VulnerabilityAssessment{}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) watch(ctx context.Context, obj client.Object, relevant func(oldObj, newObj any) bool) error {
	inf, err := e.Cache.GetInformer(ctx, obj)
	if err != nil {
		return fmt.Errorf("creating informer for %T: %w", obj, err)
	}
	_, err = inf.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc: func(any) { e.Trigger() },
		UpdateFunc: func(o, n any) {
			if relevant(o, n) {
				e.Trigger()
			}
		},
		DeleteFunc: func(any) { e.Trigger() },
	})
	return err
}

func (e *Engine) anyChange(o, n any) bool {
	oo, ok1 := o.(client.Object)
	no, ok2 := n.(client.Object)
	return !ok1 || !ok2 || oo.GetResourceVersion() != no.GetResourceVersion()
}

// podChange ignores the frequent pod status updates that do not affect the evaluation.
func podChange(o, n any) bool {
	op, ok1 := o.(*corev1.Pod)
	np, ok2 := n.(*corev1.Pod)
	if !ok1 || !ok2 {
		return true
	}
	return op.Status.Phase != np.Status.Phase ||
		!reflect.DeepEqual(op.Labels, np.Labels) ||
		(op.DeletionTimestamp == nil) != (np.DeletionTimestamp == nil)
}
