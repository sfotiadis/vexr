package scoring

import (
	"testing"

	"github.com/sfotiadis/vexr/internal/config"
)

func base() Input {
	return Input{
		Severity: "HIGH", Score: 7.5, HasScore: true,
		Exploitation: "none", Automatable: "unknown", TechnicalImpact: "unknown",
		AttackVector: "network", Exposure: config.ExposureCluster, EgressInternet: "unknown",
		BlastRadius: "normal", Criticality: "normal", ExploitationData: "available",
	}
}

func TestDefaultRules(t *testing.T) {
	cfg := config.Default().Scoring

	tests := []struct {
		name     string
		mutate   func(*Input)
		wantPrio config.Priority
		wantRule string
	}{
		{"kev internet network", func(i *Input) { i.Exploitation, i.KEV, i.Exposure = "active", true, "internet" }, config.P1, "kev-internet-remote"},
		{"kev observed network", func(i *Input) { i.Exploitation, i.Exposure = "active", "internet-observed" }, config.P1, "kev-internet-remote"},
		{"kev internet local", func(i *Input) { i.Exploitation, i.Exposure, i.AttackVector = "active", "internet", "local" }, config.P2, "kev-internet"},
		{"epss high internet", func(i *Input) { i.EPSS, i.HasEPSS, i.Exposure = 0.7, true, "internet" }, config.P1, "epss-likely-internet-remote"},
		{"epss high but cluster", func(i *Input) { i.EPSS, i.HasEPSS = 0.7, true }, config.P4, "default"},
		{"kev privileged isolated", func(i *Input) { i.Exploitation, i.Exposure, i.BlastRadius = "active", "isolated", "high" }, config.P2, "kev-high-blast-radius"},
		{"kev cluster", func(i *Input) { i.Exploitation = "active" }, config.P2, "kev-internal"},
		{"kev network", func(i *Input) { i.Exploitation, i.Exposure = "active", "network" }, config.P2, "kev-internal"},
		{"kev network observed local", func(i *Input) { i.Exploitation, i.Exposure, i.AttackVector = "active", "network-observed", "local" }, config.P2, "kev-internal"},
		{"epss high network", func(i *Input) { i.EPSS, i.HasEPSS, i.Exposure = 0.7, true, "network" }, config.P2, "epss-likely-network-remote"},
		{"epss high network local", func(i *Input) { i.EPSS, i.HasEPSS, i.Exposure, i.AttackVector = 0.7, true, "network", "local" }, config.P4, "default"},
		{"kev isolated", func(i *Input) { i.Exploitation, i.Exposure = "active", "isolated" }, config.P3, "kev-isolated"},
		{"poc internet critical", func(i *Input) { i.Exploitation, i.Exposure, i.Severity = "poc", "internet", "CRITICAL" }, config.P2, "poc-internet-severe"},
		{"poc internet local vector", func(i *Input) { i.Exploitation, i.Exposure, i.AttackVector = "poc", "internet", "local" }, config.P4, "default"},
		{"epss possible internet high", func(i *Input) { i.EPSS, i.HasEPSS, i.Exposure = 0.2, true, "internet" }, config.P2, "epss-possible-internet-severe"},
		{"critical internet no exploitation data", func(i *Input) { i.Severity, i.Exposure = "CRITICAL", "internet" }, config.P2, "critical-internet-remote"},
		{"critical internet local vector", func(i *Input) { i.Severity, i.Exposure, i.AttackVector = "CRITICAL", "internet", "local" }, config.P4, "default"},
		{"high internet no exploitation data", func(i *Input) { i.Exposure = "internet" }, config.P3, "high-internet-remote"},
		{"critical without exploitation data, network", func(i *Input) { i.Severity, i.Exposure, i.ExploitationData = "CRITICAL", "network", "unavailable" }, config.P2, "critical-no-exploitation-data"},
		{"critical without exploitation data, cluster", func(i *Input) { i.Severity, i.ExploitationData, i.FixAvailable = "CRITICAL", "unavailable", true }, config.P3, "severe-fixable"},
		{"high without exploitation data, network", func(i *Input) { i.Exposure, i.ExploitationData = "network", "unavailable" }, config.P4, "default"},
		{"high fixable", func(i *Input) { i.FixAvailable = true }, config.P3, "severe-fixable"},
		{"high no fix", func(i *Input) {}, config.P4, "default"},
		{"medium fixable", func(i *Input) { i.Severity, i.FixAvailable = "MEDIUM", true }, config.P4, "default"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := base()
			tt.mutate(&in)
			got := Evaluate(&cfg, in)
			if got.Priority != tt.wantPrio || got.Rule != tt.wantRule {
				t.Errorf("got %s/%s, want %s/%s", got.Priority, got.Rule, tt.wantPrio, tt.wantRule)
			}
			if len(got.Reasons) == 0 {
				t.Error("expected reasons")
			}
		})
	}
}

func TestCriticalityAdjust(t *testing.T) {
	cfg := config.Default().Scoring
	in := base()
	in.FixAvailable = true // P3

	in.Criticality = "high"
	if got := Evaluate(&cfg, in); got.Priority != config.P2 {
		t.Errorf("high criticality: got %s, want P2", got.Priority)
	}
	in.Criticality = "low"
	if got := Evaluate(&cfg, in); got.Priority != config.P4 {
		t.Errorf("low criticality: got %s, want P4", got.Priority)
	}
	// Clamped at P1.
	in = base()
	in.Exploitation, in.Exposure, in.Criticality = "active", "internet", "high"
	if got := Evaluate(&cfg, in); got.Priority != config.P1 {
		t.Errorf("clamp: got %s, want P1", got.Priority)
	}
}

func TestSeverityFromScore(t *testing.T) {
	for score, want := range map[float64]string{9.8: "CRITICAL", 7.8: "HIGH", 7: "HIGH", 5: "MEDIUM", 0.1: "LOW", 0: "UNKNOWN"} {
		if got := SeverityFromScore(score); got != want {
			t.Errorf("SeverityFromScore(%v) = %s, want %s", score, got, want)
		}
	}
}

// Rules without kind apply to vulnerabilities only, end-of-life rules only to end-of-life findings.
func TestKind(t *testing.T) {
	cfg := config.Default().Scoring

	eol := Input{Kind: config.KindEndOfLife, Severity: "UNKNOWN", Exploitation: "none", AttackVector: "unknown",
		Automatable: "unknown", TechnicalImpact: "unknown", Exposure: config.ExposureInternet,
		EgressInternet: "unknown", BlastRadius: "normal", Criticality: "normal"}
	if got := Evaluate(&cfg, eol); got.Priority != config.P2 || got.Rule != "end-of-life-internet" {
		t.Errorf("internet: got %s/%s", got.Priority, got.Rule)
	}
	eol.Exposure = config.ExposureCluster
	if got := Evaluate(&cfg, eol); got.Priority != config.P3 || got.Rule != "end-of-life" {
		t.Errorf("cluster: got %s/%s", got.Priority, got.Rule)
	}
	eol.Criticality = "high"
	if got := Evaluate(&cfg, eol); got.Priority != config.P2 {
		t.Errorf("criticality high: got %s", got.Priority)
	}

	// A catch-all rule without kind must not swallow end-of-life findings.
	cfg.Rules = append([]config.Rule{{Name: "everything", Priority: config.P1}}, cfg.Rules...)
	eol.Criticality = "normal"
	if got := Evaluate(&cfg, eol); got.Rule != "end-of-life" {
		t.Errorf("rule without kind matched end-of-life: %s", got.Rule)
	}
	if got := Evaluate(&cfg, base()); got.Rule != "everything" {
		t.Errorf("rule without kind must match vulnerabilities: %s", got.Rule)
	}
}
