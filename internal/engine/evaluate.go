package engine

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/exposure"
	"github.com/sfotiadis/vexr/internal/feeds"
	"github.com/sfotiadis/vexr/internal/hubble"
	"github.com/sfotiadis/vexr/internal/scoring"
	trivyv1alpha1 "github.com/sfotiadis/vexr/internal/trivy/v1alpha1"
	"github.com/sfotiadis/vexr/internal/vex"
	"github.com/sfotiadis/vexr/internal/workload"
)

func (e *Engine) evaluate(ctx context.Context) error {
	start := time.Now()
	cfg := e.Config.Get()

	// Without KEV/EPSS, actively exploited vulnerabilities would be rated too low. Wait for the
	// first successful refresh (the feed runner triggers an evaluation), at most feedWaitTimeout.
	if !e.feedsReady() {
		if wait := cfg.Engine.FeedWaitTimeout.Duration - time.Since(e.started); wait > 0 {
			e.Log.Info("waiting for the KEV and EPSS feeds before evaluating", "maxWait", wait.Round(time.Second))
			time.AfterFunc(wait, e.Trigger)
			return nil
		}
		if !e.feedsWarned {
			e.Log.Error(nil, "KEV or EPSS feed still unavailable, evaluating without it: exploitation may be rated too low")
			e.feedsWarned = true
		}
	}

	if cfg.VEX.Enabled {
		e.refreshVEX(ctx, cfg)
	} else {
		e.vex.Replace(nil)
	}

	var nsList corev1.NamespaceList
	if err := e.Client.List(ctx, &nsList, client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("listing namespaces: %w", err)
	}
	nsLabels := make(map[string]map[string]string, len(nsList.Items))
	for _, ns := range nsList.Items {
		nsLabels[ns.Name] = ns.Labels
	}

	var ix *exposure.Index
	if cfg.Exposure.Enabled {
		snap, err := e.exposureSnapshot(ctx, nsLabels)
		if err != nil {
			return err
		}
		ix = exposure.NewIndex(&cfg.Exposure, snap)
	}

	if err := e.trackReports(ctx, cfg, start); err != nil {
		return err
	}

	var (
		results []*ReportResult
		counts  ReportCounts
	)
	for key, t := range e.tracked {
		w, err := e.resolver.Resolve(ctx, t.resourceNS, t.resourceKind, t.resourceName)
		switch {
		case workload.IsNotFound(err):
			if t.stale {
				delete(e.tracked, key) // deleted report of a deleted workload: nothing to keep
			}
			counts.Inactive++
			continue
		case err != nil:
			e.Log.V(1).Info("cannot resolve workload", "report", key, "error", err.Error())
			counts.Errors++
			continue
		case !w.Active && cfg.Reports.SkipInactiveWorkloads:
			counts.Inactive++
			continue
		}
		if t.stale {
			counts.Stale++
		} else {
			counts.Active++
		}
		wc := e.workloadContext(cfg, w, t.container, ix, nsLabels, start)
		rr := &ReportResult{Key: key, Stale: t.stale, Workload: w, Container: t.container, Image: t.image, Context: wc}
		for i := range t.vulns {
			rr.Findings = append(rr.Findings, e.evaluateFinding(cfg, t, w, &wc, &t.vulns[i], start))
		}
		if cfg.Scoring.EndOfLife && t.os.EOSL {
			rr.Findings = append(rr.Findings, evaluateEndOfLife(cfg, t, w, &wc, start))
		}
		results = append(results, rr)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Key.String() < results[j].Key.String() })

	snap := buildSnapshot(results)
	snap.Reports = counts
	if cfg.Reports.Coverage.Enabled {
		snap.Unscanned = e.unscanned(ctx, cfg, start)
	}
	snap.EvaluatedAt = start
	snap.Duration = time.Since(start)
	e.snapshot.Store(snap)

	if cfg.Assessments.Enabled && e.assessments {
		if err := e.syncAssessments(ctx, cfg, results); err != nil {
			e.Log.Error(err, "syncing assessments")
		}
	}
	e.Log.V(1).Info("evaluation finished", "reports", len(results), "findings", len(snap.Findings), "duration", snap.Duration)
	return nil
}

// trackReports updates the tracked report set from the cache and expires deleted reports.
func (e *Engine) trackReports(ctx context.Context, cfg *config.Config, now time.Time) error {
	var list trivyv1alpha1.VulnerabilityReportList
	if err := e.Client.List(ctx, &list, client.UnsafeDisableDeepCopy); err != nil {
		return fmt.Errorf("listing vulnerability reports: %w", err)
	}
	seen := make(map[types.NamespacedName]bool, len(list.Items))
	for i := range list.Items {
		r := &list.Items[i]
		if !cfg.Reports.Namespaces.Matches(r.Namespace) {
			continue
		}
		key := types.NamespacedName{Namespace: r.Namespace, Name: r.Name}
		seen[key] = true
		t := e.tracked[key]
		if t == nil || t.resourceVersion != r.ResourceVersion {
			t = parseReport(r)
			e.tracked[key] = t
		}
		t.lastSeen, t.stale = now, false
	}
	for key, t := range e.tracked {
		if seen[key] {
			continue
		}
		t.stale = true
		if now.Sub(t.lastSeen) > cfg.Reports.DeletionGracePeriod.Duration || !cfg.Reports.Namespaces.Matches(key.Namespace) {
			delete(e.tracked, key)
		}
	}
	return nil
}

func parseReport(r *trivyv1alpha1.VulnerabilityReport) *tracked {
	l := r.Labels
	ns := l[trivyv1alpha1.LabelResourceNamespace]
	if ns == "" {
		ns = r.Namespace
	}
	t := &tracked{
		key:             types.NamespacedName{Namespace: r.Namespace, Name: r.Name},
		resourceVersion: r.ResourceVersion,
		resourceKind:    l[trivyv1alpha1.LabelResourceKind],
		resourceName:    l[trivyv1alpha1.LabelResourceName],
		resourceNS:      ns,
		container:       l[trivyv1alpha1.LabelContainerName],
		image: Image{
			Registry:   r.Report.Registry.Server,
			Repository: r.Report.Artifact.Repository,
			Tag:        r.Report.Artifact.Tag,
			Digest:     r.Report.Artifact.Digest,
		},
		os: r.Report.OS,
		// Copy: the list was read from the cache without deep copy.
		vulns: slices.Clone(r.Report.Vulnerabilities),
	}
	return t
}

func (e *Engine) exposureSnapshot(ctx context.Context, nsLabels map[string]map[string]string) (*exposure.Snapshot, error) {
	snap := &exposure.Snapshot{NamespaceLabels: nsLabels}
	var svcs corev1.ServiceList
	if err := e.Client.List(ctx, &svcs, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing services: %w", err)
	}
	snap.Services = svcs.Items
	var ings networkingv1.IngressList
	if err := e.Client.List(ctx, &ings, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing ingresses: %w", err)
	}
	snap.Ingresses = ings.Items
	var nps networkingv1.NetworkPolicyList
	if err := e.Client.List(ctx, &nps, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing networkpolicies: %w", err)
	}
	snap.NetworkPolicies = nps.Items
	var classes networkingv1.IngressClassList
	if err := e.Client.List(ctx, &classes, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("listing ingressclasses: %w", err)
	}
	snap.IngressClasses = classes.Items

	var err error
	if snap.IngressRoutes, err = e.listUnstructured(ctx, e.traefik); err != nil {
		return nil, err
	}
	if snap.TraefikServices, err = e.listUnstructured(ctx, e.traefikSvcs); err != nil {
		return nil, err
	}
	if snap.Gateways, err = e.listUnstructured(ctx, e.gateways); err != nil {
		return nil, err
	}
	if snap.Routes, err = e.listUnstructured(ctx, e.routes); err != nil {
		return nil, err
	}
	if snap.CiliumPolicies, err = e.listUnstructured(ctx, e.cilium); err != nil {
		return nil, err
	}
	return snap, nil
}

func (e *Engine) listUnstructured(ctx context.Context, gvks []schema.GroupVersionKind) ([]unstructured.Unstructured, error) {
	var out []unstructured.Unstructured
	for _, gvk := range gvks {
		l := &unstructured.UnstructuredList{}
		l.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		if err := e.Client.List(ctx, l, client.UnsafeDisableDeepCopy); err != nil {
			return nil, fmt.Errorf("listing %s: %w", gvk.Kind, err)
		}
		out = append(out, l.Items...)
	}
	return out, nil
}

func (e *Engine) workloadContext(cfg *config.Config, w *workload.Workload, container string, ix *exposure.Index,
	nsLabels map[string]map[string]string, now time.Time) WorkloadContext {
	var wc WorkloadContext

	static := exposure.Result{Level: config.ExposureInternet, Reasons: []string{"exposure analysis disabled, assuming internet"}}
	if ix != nil {
		static = ix.Evaluate(exposure.Target{Namespace: w.Namespace, Labels: w.Labels, PodSpec: w.PodSpec})
	}
	wc.StaticExposure = static.Level
	wc.Exposure, wc.ExposureReasons = static.Level, static.Reasons

	wc.EgressInternet = "unknown"
	if e.Hubble != nil {
		refs := make([]hubble.Ref, 0, len(w.Chain)+len(w.PodNames))
		for _, r := range w.Chain {
			refs = append(refs, hubble.Ref{Namespace: w.Namespace, Kind: r.Kind, Name: r.Name})
		}
		for _, p := range w.PodNames {
			refs = append(refs, hubble.Ref{Namespace: w.Namespace, Kind: "Pod", Name: p})
		}
		switch {
		case e.Hubble.Seen(hubble.IngressInternet, refs, now):
			wc.Exposure = config.ExposureInternetObserved
			wc.ExposureReasons = append(wc.ExposureReasons, "Hubble: ingress from the internet observed")
		case static.ViaProxy && e.Hubble.Seen(hubble.IngressProxy, refs, now):
			wc.Exposure = config.ExposureInternetObserved
			wc.ExposureReasons = append(wc.ExposureReasons, "Hubble: traffic from the ingress proxy observed")
		case exposureRank[wc.Exposure] < exposureRank[config.ExposureNetworkObserved] &&
			e.Hubble.Seen(hubble.IngressNetwork, refs, now):
			wc.Exposure = config.ExposureNetworkObserved
			wc.ExposureReasons = append(wc.ExposureReasons, "Hubble: ingress from the internal network (private source IPs) observed")
		}
		wc.EgressInternet = "not-observed"
		if e.Hubble.Seen(hubble.EgressInternet, refs, now) {
			wc.EgressInternet = "observed"
		}
	}

	wc.BlastRadius, wc.BlastReasons = workload.BlastRadius(w.PodSpec, container, cfg.Scoring.BlastRadius)

	wc.Criticality = cfg.Scoring.Criticality.Default
	if v := nsLabels[w.Namespace][cfg.Scoring.Criticality.Label]; v != "" {
		wc.Criticality = v
	}
	return wc
}

func (e *Engine) evaluateFinding(cfg *config.Config, t *tracked, w *workload.Workload, wc *WorkloadContext,
	v *trivyv1alpha1.Vulnerability, now time.Time) *Finding {
	f := &Finding{
		Namespace: w.Namespace, WorkloadKind: w.Owner.Kind, Workload: w.Owner.Name,
		Container: t.container, Image: t.image, Kind: config.KindVulnerability,
		CVE: feeds.NormalizeID(v.VulnerabilityID), Package: v.Resource,
		InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion, PURL: v.PackagePURL, Title: v.Title,
		Exposure: wc.Exposure, EgressInternet: wc.EgressInternet, BlastRadius: wc.BlastRadius, Criticality: wc.Criticality,
		Automatable: "unknown", Exploitation: "none",
	}
	in := scoring.Input{
		Exposure: wc.Exposure, EgressInternet: wc.EgressInternet, BlastRadius: wc.BlastRadius,
		Criticality: wc.Criticality, FixAvailable: v.FixedVersion != "",
		Automatable: "unknown", TechnicalImpact: "unknown", Exploitation: "none",
	}

	if v.Score != nil && *v.Score > 0 {
		f.Score, f.HasScore = *v.Score, true
		in.Score, in.HasScore = *v.Score, true
	}

	// Non-CVE IDs (GHSA, GO, …): use the CVE alias from OSV for KEV, EPSS and the CVE record.
	lookupID := f.CVE
	if !strings.HasPrefix(f.CVE, "CVE-") && e.CVE != nil {
		if ai, ok := e.CVE.Lookup(f.CVE); ok && len(ai.Aliases) > 0 {
			f.Aliases = ai.Aliases
			lookupID = ai.Aliases[0]
		}
	}

	var info struct {
		av, exploitation, automatable, impact, severity string
	}
	if e.CVE != nil && strings.HasPrefix(lookupID, "CVE-") {
		if ci, ok := e.CVE.Lookup(lookupID); ok && !ci.NotFound {
			info.av, info.exploitation, info.automatable, info.impact, info.severity =
				ci.AttackVector, ci.Exploitation, ci.Automatable, ci.TechnicalImpact, ci.BaseSeverity
		}
	}

	f.Severity = scoring.NormalizeSeverity(v.Severity)
	if f.Severity == "UNKNOWN" && cfg.Scoring.DeriveSeverityFromScore {
		switch {
		case f.HasScore:
			f.Severity = scoring.SeverityFromScore(f.Score)
		case info.severity != "":
			f.Severity = info.severity
		}
	}
	in.Severity = f.Severity

	if e.KEV != nil {
		if k, ok := e.KEV.Lookup(lookupID); ok {
			f.KEV, f.KEVRansomware, f.KEVDueDate = true, k.Ransomware, k.DueDate
		}
	}
	if e.EPSS != nil {
		if s, ok := e.EPSS.Lookup(lookupID); ok {
			f.EPSS, f.EPSSPercentile, f.HasEPSS = s.Score, s.Percentile, true
		}
	}
	switch {
	case f.KEV || info.exploitation == "active":
		f.Exploitation = "active"
	case info.exploitation == "poc":
		f.Exploitation = "poc"
	}
	f.AttackVector = info.av
	if f.AttackVector == "" {
		f.AttackVector = cfg.Scoring.UnknownAttackVector
	}
	if info.automatable != "" {
		f.Automatable = info.automatable
		in.Automatable = info.automatable
	}
	if info.impact != "" {
		in.TechnicalImpact = info.impact
	}
	in.KEV, in.KEVRansomware = f.KEV, f.KEVRansomware
	in.EPSS, in.EPSSPercentile, in.HasEPSS = f.EPSS, f.EPSSPercentile, f.HasEPSS
	in.Exploitation, in.AttackVector = f.Exploitation, f.AttackVector
	f.ExploitationData = "available"
	if !strings.HasPrefix(lookupID, "CVE-") {
		f.ExploitationData = "unavailable"
	}
	in.ExploitationData = f.ExploitationData

	res := scoring.Evaluate(&cfg.Scoring, in)
	f.Priority, f.Rule = res.Priority, res.Rule
	f.Reasons = res.Reasons
	f.Reasons = append(f.Reasons, scoring.Facts(in)...)
	if info.av == "" {
		f.Reasons = append(f.Reasons, "attack vector unknown, assumed "+f.AttackVector)
	}
	if lookupID != f.CVE {
		f.Reasons = append(f.Reasons, "enriched via alias "+lookupID+" (OSV)")
	} else if !strings.HasPrefix(f.CVE, "CVE-") {
		f.Reasons = append(f.Reasons, "no CVE alias known, no exploitation data")
	}

	if cfg.VEX.Enabled {
		target := vex.Target{
			Image: f.Image.Name(), Tag: f.Image.Tag, Digest: f.Image.Digest,
			Package: f.Package, PURL: f.PURL,
		}
		if d, ok := e.matchVEX(target, append([]string{f.CVE}, f.Aliases...)); ok {
			if d.Suppresses() {
				f.Suppressed = true
				f.SuppressedBy = fmt.Sprintf("VEX %s (%s) from %s", d.Status, d.Justification, d.Source)
			} else {
				f.Reasons = append(f.Reasons, fmt.Sprintf("VEX status %s from %s", d.Status, d.Source))
			}
		}
	}
	if !f.Suppressed {
		applyExceptions(cfg.Exceptions, f, now)
	}
	return f
}

// matchVEX matches the finding's ID and its aliases.
func (e *Engine) matchVEX(t vex.Target, ids []string) (vex.Decision, bool) {
	for _, id := range ids {
		t.Vulnerability = id
		if d, ok := e.vex.Match(t); ok {
			return d, true
		}
	}
	return vex.Decision{}, false
}

// feedsReady reports whether the enabled KEV and EPSS feeds have been loaded at least once.
func (e *Engine) feedsReady() bool {
	if e.KEV != nil && e.KEV.Status().LastSuccess.IsZero() {
		return false
	}
	return e.EPSS == nil || !e.EPSS.Status().LastSuccess.IsZero()
}

func applyExceptions(exceptions []config.Exception, f *Finding, now time.Time) {
	for i := range exceptions {
		ex := &exceptions[i]
		if !exceptionMatches(ex, f, now) {
			continue
		}
		switch ex.Action {
		case "suppress":
			f.Suppressed = true
			f.SuppressedBy = "exception: " + ex.Reason
		case "setPriority":
			f.Reasons = append(f.Reasons, fmt.Sprintf("exception: %s (%s → %s)", ex.Reason, f.Priority, ex.Priority))
			f.Priority, f.Rule = ex.Priority, "exception"
		}
		return
	}
}

func exceptionMatches(ex *config.Exception, f *Finding, now time.Time) bool {
	if !ex.Expiry().IsZero() && !now.Before(ex.Expiry()) {
		return false
	}
	eq := func(want, got string) bool { return want == "" || want == "*" || want == got }
	idMatches := strings.EqualFold(ex.CVE, f.CVE)
	for _, a := range f.Aliases {
		idMatches = idMatches || strings.EqualFold(ex.CVE, a)
	}
	if !idMatches || !eq(ex.Namespace, f.Namespace) || !eq(ex.WorkloadKind, f.WorkloadKind) ||
		!eq(ex.Workload, f.Workload) || !eq(ex.Container, f.Container) || !eq(ex.Package, f.Package) {
		return false
	}
	if ex.Image != "" {
		if prefix, ok := strings.CutSuffix(ex.Image, "*"); ok {
			return strings.HasPrefix(f.Image.Name(), prefix)
		}
		return ex.Image == f.Image.Name()
	}
	return true
}

var exposureRank = map[string]int{
	config.ExposureInternetObserved: 6, config.ExposureInternet: 5,
	config.ExposureNetworkObserved: 4, config.ExposureNetwork: 3,
	config.ExposureCluster: 2, config.ExposureIsolated: 1,
}

var egressRank = map[string]int{"observed": 3, "not-observed": 2, "unknown": 1}

// buildSnapshot deduplicates findings across reports of the same workload and aggregates per workload.
func buildSnapshot(results []*ReportResult) *Snapshot {
	snap := &Snapshot{}
	byID := map[string]*Finding{}
	workloads := map[string]*WorkloadSummary{}

	for _, r := range results {
		wkey := r.Workload.Namespace + "/" + r.Workload.Owner.Kind + "/" + r.Workload.Owner.Name
		ws := workloads[wkey]
		if ws == nil {
			ws = &WorkloadSummary{
				Namespace: r.Workload.Namespace, Kind: r.Workload.Owner.Kind, Name: r.Workload.Owner.Name,
				StaticExposure: r.Context.StaticExposure,
				Exposure:       r.Context.Exposure, EgressInternet: r.Context.EgressInternet,
				BlastRadius: r.Context.BlastRadius, Criticality: r.Context.Criticality,
				Counts: map[config.Priority]int{},
			}
			workloads[wkey] = ws
		}
		if exposureRank[r.Context.StaticExposure] > exposureRank[ws.StaticExposure] {
			ws.StaticExposure = r.Context.StaticExposure
		}
		if exposureRank[r.Context.Exposure] > exposureRank[ws.Exposure] {
			ws.Exposure = r.Context.Exposure
		}
		if egressRank[r.Context.EgressInternet] > egressRank[ws.EgressInternet] {
			ws.EgressInternet = r.Context.EgressInternet
		}
		if r.Context.BlastRadius == "high" {
			ws.BlastRadius = "high"
		}
		for _, f := range r.Findings {
			id := f.identity()
			if prev, ok := byID[id]; !ok || moreUrgent(f, prev) {
				byID[id] = f
			}
		}
	}

	for _, f := range byID {
		snap.Findings = append(snap.Findings, f)
		ws := workloads[f.Namespace+"/"+f.WorkloadKind+"/"+f.Workload]
		if f.Suppressed {
			ws.Suppressed++
		} else {
			ws.Counts[f.Priority]++
			if f.ExploitationData == "unavailable" {
				ws.NoExploitationData++
			}
		}
	}
	sort.Slice(snap.Findings, func(i, j int) bool { return lessFinding(snap.Findings[i], snap.Findings[j]) })

	for _, ws := range workloads {
		snap.Workloads = append(snap.Workloads, ws)
	}
	sort.Slice(snap.Workloads, func(i, j int) bool {
		a, b := snap.Workloads[i], snap.Workloads[j]
		return a.Namespace+"/"+a.Kind+"/"+a.Name < b.Namespace+"/"+b.Kind+"/"+b.Name
	})
	return snap
}

// moreUrgent prefers unsuppressed findings, then the more urgent priority.
func moreUrgent(a, b *Finding) bool {
	if a.Suppressed != b.Suppressed {
		return !a.Suppressed
	}
	return a.Priority.Rank() < b.Priority.Rank()
}

// lessFinding orders by suppression, priority, EPSS (desc) and identity.
func lessFinding(a, b *Finding) bool {
	if a.Suppressed != b.Suppressed {
		return !a.Suppressed
	}
	if a.Priority != b.Priority {
		return a.Priority.Rank() < b.Priority.Rank()
	}
	if a.EPSS != b.EPSS {
		return a.EPSS > b.EPSS
	}
	return a.identity() < b.identity()
}
