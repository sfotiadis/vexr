// Package metrics exports the evaluation snapshot and operational state as Prometheus metrics.
//
// The collector renders the current snapshot on every scrape, so resolved findings disappear
// immediately and no stale series are left behind.
package metrics

import (
	"slices"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/engine"
	"github.com/sfotiadis/vexr/internal/feeds"
)

const ns = "vexr"

var (
	identityLabels = []string{"namespace", "workload_kind", "workload", "container", "image", "image_tag", "cve", "package", "installed_version"}
	findingLabels  = append(slices.Clone(identityLabels), "priority", "fixed_version", "cve_severity", "kev", "exploitation", "attack_vector", "exposure", "title", "kind")
	workloadLabels = []string{"namespace", "workload_kind", "workload"}
)

// Sources are the components the collector reads from. Optional fields may be nil.
type Sources struct {
	Engine          *engine.Engine
	Config          *config.Holder
	Feeds           []feeds.Feed
	CVE             *feeds.CVEClient
	HubbleConnected func() bool
	// IsLeader reports whether this replica is the elected leader. Only the leader evaluates,
	// so other replicas export just vexr_leader to avoid false alerts.
	IsLeader func() bool
}

// Collector implements prometheus.Collector.
type Collector struct {
	src Sources

	finding, findingEPSS, findings, suppressed, workloadInfo *prometheus.Desc
	reports, lastEval, evalDuration, dropped                 *prometheus.Desc
	feedSuccess, feedEntries, feedErrors, feedUp             *prometheus.Desc
	cvePending, vexStatements, hubbleConnected, leader       *prometheus.Desc
	unscanned, unscannedTotal                                *prometheus.Desc
	noExploitationData                                       *prometheus.Desc
}

// NewCollector creates the collector.
func NewCollector(src Sources) *Collector {
	d := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(prometheus.BuildFQName(ns, "", name), help, labels, nil)
	}
	return &Collector{
		src: src,
		finding: d("finding", "A prioritized vulnerability finding (value is always 1). "+
			"Only priorities configured in metrics.findingPriorities are exported.", findingLabels...),
		findingEPSS:     d("finding_epss", "EPSS probability of an exported finding.", identityLabels...),
		findings:        d("findings", "Number of (unsuppressed) findings per workload and priority.", append(slices.Clone(workloadLabels), "priority")...),
		suppressed:      d("findings_suppressed", "Number of findings suppressed by VEX or exceptions per workload.", workloadLabels...),
		workloadInfo:    d("workload_info", "Evaluation context of a workload (value is always 1).", append(slices.Clone(workloadLabels), "exposure", "static_exposure", "egress_internet", "blast_radius", "criticality")...),
		reports:         d("reports", "Number of vulnerability reports by state.", "state"),
		lastEval:        d("last_evaluation_timestamp_seconds", "Time of the last evaluation."),
		evalDuration:    d("last_evaluation_duration_seconds", "Duration of the last evaluation."),
		dropped:         d("finding_series_dropped", "Findings not exported because metrics.maxFindingSeries was reached."),
		feedSuccess:     d("feed_last_success_timestamp_seconds", "Time of the last successful feed refresh.", "feed"),
		feedEntries:     d("feed_entries", "Number of entries of a feed.", "feed"),
		feedErrors:      d("feed_errors_total", "Number of failed feed refreshes.", "feed"),
		feedUp:          d("feed_up", "1 if the last feed refresh succeeded.", "feed"),
		cvePending:      d("cve_lookups_pending", "Number of queued CVE record lookups."),
		vexStatements:   d("vex_statements", "Number of loaded OpenVEX statements."),
		hubbleConnected: d("hubble_connected", "1 if the Hubble Relay flow stream is connected."),
		leader:          d("leader", "1 if this replica is the elected leader and exports evaluation results."),
		unscanned:       d("unscanned_containers", "Running containers of a workload without a VulnerabilityReport.", workloadLabels...),
		unscannedTotal:  d("unscanned_containers_total", "Running containers without a VulnerabilityReport in total."),
		noExploitationData: d("findings_without_exploitation_data", "Unsuppressed findings whose ID cannot be mapped to a CVE "+
			"(e.g. BDSA), so KEV, EPSS and CVE records cannot assess exploitation.", workloadLabels...),
	}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		c.finding, c.findingEPSS, c.findings, c.suppressed, c.workloadInfo,
		c.reports, c.lastEval, c.evalDuration, c.dropped,
		c.feedSuccess, c.feedEntries, c.feedErrors, c.feedUp,
		c.cvePending, c.vexStatements, c.hubbleConnected, c.leader,
		c.unscanned, c.unscannedTotal, c.noExploitationData,
	} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, lv ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, lv...)
	}
	if c.src.IsLeader != nil && !c.src.IsLeader() {
		gauge(c.leader, 0)
		return
	}
	gauge(c.leader, 1)
	cfg := c.src.Config.Get().Metrics
	snap := c.src.Engine.Snapshot()

	exported, dropped := 0, 0
	for _, f := range snap.Findings {
		if f.Suppressed || !slices.Contains(cfg.FindingPriorities, f.Priority) {
			continue
		}
		if cfg.MaxFindingSeries > 0 && exported >= cfg.MaxFindingSeries {
			dropped++
			continue
		}
		exported++
		id := []string{f.Namespace, f.WorkloadKind, f.Workload, f.Container, f.Image.Name(), f.Image.Tag, f.CVE, f.Package, f.InstalledVersion}
		title := ""
		if cfg.IncludeTitle {
			title = truncate(f.Title, cfg.TitleMaxLength)
		}
		kind := f.Kind
		if kind == "" {
			kind = config.KindVulnerability
		}
		gauge(c.finding, 1, append(slices.Clone(id),
			string(f.Priority), f.FixedVersion, f.Severity, boolStr(f.KEV), f.Exploitation, f.AttackVector, f.Exposure, title, kind)...)
		if f.HasEPSS {
			gauge(c.findingEPSS, f.EPSS, id...)
		}
	}
	gauge(c.dropped, float64(dropped))

	for _, w := range snap.Workloads {
		for _, p := range config.AllPriorities {
			gauge(c.findings, float64(w.Counts[p]), w.Namespace, w.Kind, w.Name, string(p))
		}
		gauge(c.suppressed, float64(w.Suppressed), w.Namespace, w.Kind, w.Name)
		gauge(c.noExploitationData, float64(w.NoExploitationData), w.Namespace, w.Kind, w.Name)
		gauge(c.workloadInfo, 1, w.Namespace, w.Kind, w.Name, w.Exposure, w.StaticExposure, w.EgressInternet, w.BlastRadius, w.Criticality)
	}

	perWorkload := map[[3]string]int{}
	for _, u := range snap.Unscanned {
		perWorkload[[3]string{u.Namespace, u.WorkloadKind, u.Workload}]++
	}
	for k, n := range perWorkload {
		gauge(c.unscanned, float64(n), k[0], k[1], k[2])
	}
	if !snap.EvaluatedAt.IsZero() {
		gauge(c.unscannedTotal, float64(len(snap.Unscanned)))
	}

	gauge(c.reports, float64(snap.Reports.Active), "active")
	gauge(c.reports, float64(snap.Reports.Stale), "stale")
	gauge(c.reports, float64(snap.Reports.Inactive), "inactive")
	gauge(c.reports, float64(snap.Reports.Errors), "error")
	if !snap.EvaluatedAt.IsZero() {
		gauge(c.lastEval, float64(snap.EvaluatedAt.Unix()))
		gauge(c.evalDuration, snap.Duration.Seconds())
	}

	statuses := make([]feeds.Status, 0, len(c.src.Feeds)+1)
	for _, f := range c.src.Feeds {
		statuses = append(statuses, f.Status())
	}
	if c.src.CVE != nil {
		statuses = append(statuses, c.src.CVE.Status())
		gauge(c.cvePending, float64(c.src.CVE.Pending()))
	}
	for _, s := range statuses {
		if !s.LastSuccess.IsZero() {
			gauge(c.feedSuccess, float64(s.LastSuccess.Unix()), s.Name)
		}
		gauge(c.feedEntries, float64(s.Entries), s.Name)
		ch <- prometheus.MustNewConstMetric(c.feedErrors, prometheus.CounterValue, float64(s.Errors), s.Name)
		up := 1.0
		if s.LastError != nil || s.LastSuccess.IsZero() {
			up = 0
		}
		gauge(c.feedUp, up, s.Name)
	}

	gauge(c.vexStatements, float64(c.src.Engine.VEXStatements()))
	if c.src.HubbleConnected != nil {
		gauge(c.hubbleConnected, boolFloat(c.src.HubbleConnected()))
	}
}

// BuildInfo returns the vexr_build_info metric.
func BuildInfo(version, commit string) prometheus.Collector {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace:   ns,
		Name:        "build_info",
		Help:        "Build information of vexr (value is always 1).",
		ConstLabels: prometheus.Labels{"version": version, "commit": commit},
	})
	g.Set(1)
	return g
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func truncate(s string, n int) string {
	r := []rune(s)
	if n <= 0 || len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
