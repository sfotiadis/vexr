package metrics

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/engine"
)

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 4); got != "abc…" {
		t.Errorf("truncate = %q", got)
	}
	if got := truncate("äö", 5); got != "äö" {
		t.Errorf("truncate = %q", got)
	}
}

func TestCollectorNonLeader(t *testing.T) {
	c := NewCollector(Sources{
		Engine:   engine.New(engine.Deps{Config: config.NewStaticHolder(config.Default())}),
		Config:   config.NewStaticHolder(config.Default()),
		IsLeader: func() bool { return false },
	})
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	expected := `
# HELP vexr_leader 1 if this replica is the elected leader and exports evaluation results.
# TYPE vexr_leader gauge
vexr_leader 0
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(expected)); err != nil {
		t.Error(err)
	}
}

func TestCollectorLeaderEmpty(t *testing.T) {
	c := NewCollector(Sources{
		Engine: engine.New(engine.Deps{Config: config.NewStaticHolder(config.Default())}),
		Config: config.NewStaticHolder(config.Default()),
	})
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	n, err := testutil.GatherAndCount(reg, "vexr_reports", "vexr_finding_series_dropped", "vexr_leader")
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 { // 4 report states + dropped + leader
		t.Errorf("series = %d, want 6", n)
	}
}

func TestCollectorFindings(t *testing.T) {
	cfg := config.Default()
	cfg.Metrics.MaxFindingSeries = 2
	eng := engine.New(engine.Deps{Config: config.NewStaticHolder(cfg)})
	mk := func(cve string, p config.Priority, suppressed bool) *engine.Finding {
		return &engine.Finding{
			Namespace: "shop", WorkloadKind: "Deployment", Workload: "web", Container: "nginx",
			Image: engine.Image{Registry: "ghcr.io", Repository: "acme/web", Tag: "1.0"},
			CVE:   cve, Package: "openssl", InstalledVersion: "3.0.0", Severity: "HIGH",
			Exploitation: "active", AttackVector: "network", Exposure: "internet",
			Priority: p, Suppressed: suppressed, EPSS: 0.5, HasEPSS: true, Title: "a title",
		}
	}
	eng.SetSnapshot(&engine.Snapshot{
		Findings: []*engine.Finding{
			mk("CVE-1", config.P1, false), mk("CVE-2", config.P2, false),
			mk("CVE-3", config.P2, false), mk("CVE-4", config.P3, false), mk("CVE-5", config.P1, true),
		},
		Workloads: []*engine.WorkloadSummary{{
			Namespace: "shop", Kind: "Deployment", Name: "web", Exposure: "internet",
			EgressInternet: "unknown", BlastRadius: "normal", Criticality: "normal",
			Counts: map[config.Priority]int{config.P1: 1, config.P2: 2, config.P3: 1}, Suppressed: 1,
		}},
	})
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewCollector(Sources{Engine: eng, Config: config.NewStaticHolder(cfg)}))

	if n, err := testutil.GatherAndCount(reg, "vexr_finding"); err != nil || n != 2 {
		t.Errorf("vexr_finding series = %d (%v), want 2 (capped)", n, err)
	}
	expected := `
# HELP vexr_finding_series_dropped Findings not exported because metrics.maxFindingSeries was reached.
# TYPE vexr_finding_series_dropped gauge
vexr_finding_series_dropped 1
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(expected), "vexr_finding_series_dropped"); err != nil {
		t.Error(err)
	}
	if n, _ := testutil.GatherAndCount(reg, "vexr_findings"); n != 4 {
		t.Errorf("vexr_findings series = %d, want 4 (one per priority)", n)
	}
}
