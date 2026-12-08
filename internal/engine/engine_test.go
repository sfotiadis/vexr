package engine

import (
	"context"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/feeds"
	"github.com/sfotiadis/vexr/internal/hubble"
	trivyv1alpha1 "github.com/sfotiadis/vexr/internal/trivy/v1alpha1"
	"github.com/sfotiadis/vexr/internal/workload"
)

func owner(apiVersion, kind, name string) []metav1.OwnerReference {
	t := true
	return []metav1.OwnerReference{{APIVersion: apiVersion, Kind: kind, Name: name, UID: types.UID("uid-" + name), Controller: &t}}
}

func report(ns, name, kind, resource, container, repo string, vulns ...trivyv1alpha1.Vulnerability) *trivyv1alpha1.VulnerabilityReport {
	return &trivyv1alpha1.VulnerabilityReport{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{
			trivyv1alpha1.LabelResourceKind: kind, trivyv1alpha1.LabelResourceName: resource,
			trivyv1alpha1.LabelResourceNamespace: ns, trivyv1alpha1.LabelContainerName: container,
		}},
		Report: trivyv1alpha1.Report{
			Registry:        trivyv1alpha1.Registry{Server: "ghcr.io"},
			Artifact:        trivyv1alpha1.Artifact{Repository: repo, Tag: "1.0", Digest: "sha256:abc"},
			Vulnerabilities: vulns,
		},
	}
}

func vuln(id, pkg, sev, fixed string, score float64) trivyv1alpha1.Vulnerability {
	v := trivyv1alpha1.Vulnerability{VulnerabilityID: id, Resource: pkg, InstalledVersion: "1.0", FixedVersion: fixed, Severity: sev, Title: "title of " + id}
	if score > 0 {
		v.Score = &score
	}
	return v
}

const vexDoc = `{
  "@id": "test", "timestamp": "2026-11-01T00:00:00Z",
  "statements": [{"vulnerability": {"name": "CVE-2026-0003"}, "products": [{"@id": "ghcr.io/acme/web"}],
                  "status": "not_affected", "justification": "vulnerable_code_not_present"}]
}`

func setup(t *testing.T) (*Engine, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, trivyv1alpha1.AddToScheme, vexrv1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	one := int32(1)
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "batch", Labels: map[string]string{"vexr.io/criticality": "low"}}},
		&appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-abc", UID: "uid-web-abc", OwnerReferences: owner("apps/v1", "Deployment", "web")},
			Spec: appsv1.ReplicaSetSpec{Replicas: &one, Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "nginx"}}},
			}},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Selector: map[string]string{"app": "web"}},
			Status:     corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "203.0.113.5"}}}},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "vex", Labels: map[string]string{"vexr.io/vex": "true"}},
			Data:       map[string]string{"web.json": vexDoc},
		},
		report("shop", "replicaset-web-abc-nginx", "ReplicaSet", "web-abc", "nginx", "acme/web",
			vuln("CVE-2026-0001", "openssl", "HIGH", "3.0.1", 8.1),
			vuln("CVE-2026-0002", "bsdutils", "UNKNOWN", "", 7.8),
			vuln("CVE-2026-0003", "libfoo", "MEDIUM", "", 5),
		),
	}
	old := metav1.NewTime(time.Now().Add(-2 * time.Hour))
	running := corev1.PodStatus{Phase: corev1.PodRunning}
	objs = append(objs,
		// scanned: the ReplicaSet has a report for container nginx
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-abc-1", CreationTimestamp: old, OwnerReferences: owner("apps/v1", "ReplicaSet", "web-abc")},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "nginx"}}},
			Status:     running,
		},
		// not scanned: no report at all, plus an unscanned sidecar of a scanned workload
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "orphan", CreationTimestamp: old},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     running,
		},
		// too young: Trivy has not had time to scan it
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "fresh", CreationTimestamp: metav1.Now()},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     running,
		},
	)
	for _, pod := range []string{"batch-postgres-1", "batch-postgres-2"} {
		objs = append(objs,
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: pod, CreationTimestamp: old, OwnerReferences: owner("postgresql.cnpg.io/v1", "Cluster", "batch-postgres")},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "postgres"}}},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			report("batch", "pod-"+pod+"-postgres", "Pod", pod, "postgres", "cloudnative-pg/postgresql",
				vuln("CVE-2026-0001", "openssl", "HIGH", "3.0.1", 8.1)),
		)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).
		WithIndex(&corev1.Pod{}, workload.PodOwnerIndex, workload.PodOwnerIndexFunc).Build()

	cfg := config.Default()
	cfg.Exposure.NodePort = config.ExposureCluster

	kev := feeds.NewKEV("", nil, "")
	kev.SetEntries(map[string]feeds.KEVEntry{"CVE-2026-0001": {CVE: "CVE-2026-0001"}})
	epss := feeds.NewEPSS("", nil, "")
	epss.Set("CVE-2026-0001", feeds.EPSSScore{Score: 0.9, Percentile: 0.99})
	cve := feeds.NewCVEClient(feeds.CVEOptions{RequestsPerSecond: 1, CacheTTL: time.Hour, NegativeCacheTTL: time.Hour, OSVBaseURL: "http://osv.invalid/"}, nil, logr.Discard())
	cve.Set("CVE-2026-0001", feeds.CVEInfo{AttackVector: "network"})
	cve.Set("CVE-2026-0002", feeds.CVEInfo{AttackVector: "local"})

	cve.Set("GHSA-test-0001", feeds.CVEInfo{Aliases: []string{"CVE-2026-0001"}})

	e := New(Deps{Client: c, Config: config.NewStaticHolder(cfg), KEV: kev, EPSS: epss, CVE: cve, Log: logr.Discard()})
	e.started = time.Now()
	e.assessments = true
	return e, c
}

func find(snap *Snapshot, workloadName, cve string) *Finding {
	for _, f := range snap.Findings {
		if f.Workload == workloadName && f.CVE == cve {
			return f
		}
	}
	return nil
}

func TestEvaluate(t *testing.T) {
	ctx := context.Background()
	e, c := setup(t)
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	snap := e.Snapshot()

	if snap.Reports.Active != 3 {
		t.Errorf("active reports = %d, want 3 (%+v)", snap.Reports.Active, snap.Reports)
	}

	f := find(snap, "web", "CVE-2026-0001")
	if f == nil || f.Priority != config.P1 || f.Rule != "kev-internet-remote" || f.Exposure != config.ExposureInternet || f.WorkloadKind != "Deployment" {
		t.Errorf("web CVE-2026-0001: %+v", f)
	}
	f = find(snap, "web", "CVE-2026-0002")
	if f == nil || f.Severity != "HIGH" || f.AttackVector != "local" || f.Priority != config.P4 {
		t.Errorf("web CVE-2026-0002 (UNKNOWN severity, score 7.8, local): %+v", f)
	}
	f = find(snap, "web", "CVE-2026-0003")
	if f == nil || !f.Suppressed {
		t.Errorf("web CVE-2026-0003 should be suppressed by VEX: %+v", f)
	}

	// CNPG: two pods with one report each are deduplicated into one Cluster finding.
	n := 0
	for _, f := range snap.Findings {
		if f.Workload == "batch-postgres" {
			n++
			// kev-internal (P2) shifted by namespace criticality "low" → P3
			if f.WorkloadKind != "Cluster" || f.Priority != config.P3 || f.Rule != "kev-internal" {
				t.Errorf("batch finding: %+v", f)
			}
		}
	}
	if n != 1 {
		t.Errorf("batch findings = %d, want 1 (deduplicated)", n)
	}

	var list vexrv1alpha1.VulnerabilityAssessmentList
	if err := c.List(ctx, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 {
		t.Fatalf("assessments = %d, want 3", len(list.Items))
	}
	web := &vexrv1alpha1.VulnerabilityAssessment{}
	key := types.NamespacedName{Namespace: "shop", Name: "replicaset-web-abc-nginx"}
	if err := c.Get(ctx, key, web); err != nil {
		t.Fatal(err)
	}
	if web.Labels[LabelHighest] != "P1" || web.Assessment.Summary.P1 != 1 || web.Assessment.Summary.Suppressed != 1 ||
		web.Assessment.Workload.Name != "web" || web.Assessment.Context.Exposure != config.ExposureInternet {
		t.Errorf("web assessment: labels=%v %+v", web.Labels, web.Assessment)
	}

	// A second evaluation without changes must not update the assessments.
	rv := web.ResourceVersion
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, web); err != nil {
		t.Fatal(err)
	}
	if web.ResourceVersion != rv {
		t.Error("assessment was updated although nothing changed")
	}

	// Deleting the report (Trivy TTL) keeps the findings during the grace period ...
	if err := c.Delete(ctx, &trivyv1alpha1.VulnerabilityReport{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}); err != nil {
		t.Fatal(err)
	}
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if find(e.Snapshot(), "web", "CVE-2026-0001") == nil || e.Snapshot().Reports.Stale != 1 {
		t.Error("findings of a deleted report should be kept during the grace period")
	}
	if err := c.Get(ctx, key, web); err != nil || !web.Assessment.Stale {
		t.Errorf("assessment should be marked stale: %v %+v", err, web.Assessment)
	}

	// ... and drops them afterwards.
	e.tracked[key].lastSeen = time.Now().Add(-3 * time.Hour)
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if find(e.Snapshot(), "web", "CVE-2026-0001") != nil {
		t.Error("findings should be dropped after the grace period")
	}
	if err := c.Get(ctx, key, web); err == nil {
		t.Error("assessment should be deleted after the grace period")
	}
}

func TestExceptions(t *testing.T) {
	ctx := context.Background()
	e, _ := setup(t)
	cfg := config.Default()
	cfg.Exceptions = []config.Exception{
		{CVE: "CVE-2026-0001", Namespace: "shop", Action: "setPriority", Priority: config.P3, Reason: "WAF rule in place", Until: "2099-01-01"},
		{CVE: "CVE-2026-0001", Namespace: "batch", Action: "suppress", Reason: "expired", Until: "2020-01-01"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Config = config.NewStaticHolder(cfg)
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if f := find(e.Snapshot(), "web", "CVE-2026-0001"); f == nil || f.Priority != config.P3 || f.Rule != "exception" {
		t.Errorf("exception not applied: %+v", f)
	}
	if f := find(e.Snapshot(), "batch-postgres", "CVE-2026-0001"); f == nil || f.Suppressed {
		t.Errorf("expired exception must not apply: %+v", f)
	}
}

// Traffic from private addresses outside the cluster raises a cluster-only workload to network-observed.
func TestEvaluateNetworkObserved(t *testing.T) {
	e, _ := setup(t)
	obs := hubble.NewObservations(time.Hour)
	obs.Record(hubble.IngressNetwork, []hubble.Ref{{Namespace: "batch", Kind: "Pod", Name: "batch-postgres-1"}}, time.Now())
	e.Hubble = obs
	if err := e.evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := find(e.Snapshot(), "batch-postgres", "CVE-2026-0001")
	if f == nil || f.Exposure != config.ExposureNetworkObserved || f.Rule != "kev-internal" {
		t.Errorf("finding: %+v", f)
	}
	for _, w := range e.Snapshot().Workloads {
		if w.Name == "batch-postgres" && (w.StaticExposure != config.ExposureCluster || w.Exposure != config.ExposureNetworkObserved) {
			t.Errorf("workload summary: %+v", w)
		}
	}
}

func TestCoverage(t *testing.T) {
	e, _ := setup(t)
	if err := e.evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := e.Snapshot().Unscanned
	if len(got) != 1 || got[0].Namespace != "shop" || got[0].Resource != (workload.Ref{Kind: "Pod", Name: "orphan"}) || got[0].Container != "app" {
		t.Errorf("unscanned = %+v, want only shop/orphan/app", got)
	}
}

func TestWaitForFeeds(t *testing.T) {
	ctx := context.Background()
	e, _ := setup(t)
	e.KEV = feeds.NewKEV("", nil, "") // never loaded
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.Snapshot().EvaluatedAt.IsZero() {
		t.Fatal("must not evaluate before KEV is loaded")
	}
	e.KEV.SetEntries(map[string]feeds.KEVEntry{"CVE-2026-0001": {CVE: "CVE-2026-0001"}})
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Snapshot().EvaluatedAt.IsZero() {
		t.Fatal("must evaluate once KEV is loaded")
	}

	// After the timeout, evaluate even without the feed.
	e2, _ := setup(t)
	e2.KEV = feeds.NewKEV("", nil, "")
	e2.started = time.Now().Add(-time.Hour)
	if err := e2.evaluate(ctx); err != nil || e2.Snapshot().EvaluatedAt.IsZero() {
		t.Fatalf("must evaluate after feedWaitTimeout: %v", err)
	}
}

func TestAliasEnrichment(t *testing.T) {
	ctx := context.Background()
	e, c := setup(t)
	r := report("shop", "replicaset-web-abc-sidecar", "ReplicaSet", "web-abc", "sidecar", "acme/sidecar",
		vuln("GHSA-test-0001", "log4j-core", "HIGH", "2.17.1", 9.0))
	if err := c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	f := find(e.Snapshot(), "web", "GHSA-test-0001")
	if f == nil || !f.KEV || f.Priority != config.P1 || len(f.Aliases) != 1 {
		t.Errorf("GHSA finding not enriched via its CVE alias: %+v", f)
	}
}

// IDs that cannot be mapped to a CVE (e.g. BDSA) get no exploitation data; critical ones that are
// reachable from outside the cluster are P2.
func TestNoExploitationData(t *testing.T) {
	ctx := context.Background()
	e, c := setup(t)
	obs := hubble.NewObservations(time.Hour)
	obs.Record(hubble.IngressNetwork, []hubble.Ref{{Namespace: "batch", Kind: "Cluster", Name: "batch-postgres"}}, time.Now())
	e.Hubble = obs
	r := report("batch", "pod-batch-postgres-1-bootstrap", "Pod", "batch-postgres-1", "bootstrap", "cloudnative-pg/cloudnative-pg",
		vuln("BDSA-2026-37211", "curl", "CRITICAL", "8.23.0-1.ph5", 0),
		vuln("BDSA-2026-37212", "curl", "HIGH", "8.23.0-1.ph5", 0))
	if err := c.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	snap := e.Snapshot()
	// P2 from the rule, shifted to P3 by the namespace criticality "low" of the test namespace.
	if f := find(snap, "batch-postgres", "BDSA-2026-37211"); f == nil || f.ExploitationData != "unavailable" ||
		f.Priority != config.P3 || f.Rule != "critical-no-exploitation-data" {
		t.Errorf("critical BDSA: %+v", f)
	}
	if f := find(snap, "batch-postgres", "BDSA-2026-37212"); f == nil || f.Rule == "critical-no-exploitation-data" {
		t.Errorf("high BDSA must not match the critical rule: %+v", f)
	}
	if f := find(snap, "batch-postgres", "CVE-2026-0001"); f == nil || f.ExploitationData != "available" {
		t.Errorf("CVE finding: %+v", f)
	}
	for _, w := range snap.Workloads {
		if w.Name == "batch-postgres" && w.NoExploitationData != 2 {
			t.Errorf("NoExploitationData = %d, want 2", w.NoExploitationData)
		}
	}
}

// An image on an operating system past its end of service life becomes a finding of its own,
// prioritized by exposure.
func TestEndOfLife(t *testing.T) {
	ctx := context.Background()
	e, c := setup(t)
	cfg := config.Default()
	cfg.Exposure.NodePort = config.ExposureCluster
	cfg.Exceptions = []config.Exception{
		{CVE: "EOSL-debian-11.7", Namespace: "batch", Workload: "batch-postgres", Action: "suppress", Reason: "migration planned"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Config = config.NewStaticHolder(cfg)
	for _, key := range []client.ObjectKey{
		{Namespace: "shop", Name: "replicaset-web-abc-nginx"},
		{Namespace: "batch", Name: "pod-batch-postgres-1-postgres"},
	} {
		var r trivyv1alpha1.VulnerabilityReport
		if err := c.Get(ctx, key, &r); err != nil {
			t.Fatal(err)
		}
		r.Report.OS = trivyv1alpha1.OS{Family: "Debian", Name: "11.7", EOSL: true}
		if err := c.Update(ctx, &r); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	snap := e.Snapshot()

	f := find(snap, "web", "EOSL-debian-11.7")
	if f == nil || f.Kind != config.KindEndOfLife || f.Priority != config.P2 || f.Rule != "end-of-life-internet" ||
		f.Package != "Debian" || f.InstalledVersion != "11.7" || f.ExploitationData != "" {
		t.Fatalf("internet-exposed EOSL image: %+v", f)
	}
	if v := find(snap, "web", "CVE-2026-0001"); v == nil || v.Kind != config.KindVulnerability {
		t.Errorf("vulnerability kind: %+v", v)
	}

	// Exceptions refer to the finding ID; the namespace criticality applies as for vulnerabilities.
	var batch []*Finding
	for _, g := range snap.Findings {
		if g.Workload == "batch-postgres" && g.Kind == config.KindEndOfLife {
			batch = append(batch, g)
		}
	}
	if len(batch) != 1 || batch[0].Priority != config.P4 || batch[0].Rule != "end-of-life" || !batch[0].Suppressed {
		t.Errorf("one finding (P3 shifted to P4), suppressed by the exception: %+v", batch)
	}
	for _, w := range snap.Workloads {
		if w.NoExploitationData != 0 {
			t.Errorf("%s: an EOSL finding must not count as missing exploitation data", w.Name)
		}
	}

	web := &vexrv1alpha1.VulnerabilityAssessment{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: "shop", Name: "replicaset-web-abc-nginx"}, web); err != nil {
		t.Fatal(err)
	}
	var api *vexrv1alpha1.Finding
	for i, g := range web.Assessment.Findings {
		switch {
		case g.ID == "EOSL-debian-11.7":
			api = &web.Assessment.Findings[i]
		case g.Kind != "":
			t.Errorf("vulnerability findings keep an empty kind: %+v", g)
		}
	}
	if api == nil || api.Kind != config.KindEndOfLife || api.Priority != "P2" {
		t.Errorf("assessment finding: %+v", api)
	}

	cfg.Scoring.EndOfLife = false
	if err := e.evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if f := find(e.Snapshot(), "web", "EOSL-debian-11.7"); f != nil {
		t.Errorf("scoring.endOfLife=false must not create findings: %+v", f)
	}
}
