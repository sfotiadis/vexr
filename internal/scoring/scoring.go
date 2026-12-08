// Package scoring maps enriched findings to priorities using the configured rule table.
package scoring

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sfotiadis/vexr/internal/config"
)

// Input contains all facts about a finding that rules can match on.
type Input struct {
	Kind            string // vulnerability (default when empty), end-of-life
	Severity        string // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
	Score           float64
	HasScore        bool
	EPSS            float64
	EPSSPercentile  float64
	HasEPSS         bool
	KEV             bool
	KEVRansomware   bool
	Exploitation    string // active, poc, none
	Automatable     string // yes, no, unknown
	TechnicalImpact string // total, partial, unknown
	// ExploitationData is "unavailable" if the ID cannot be mapped to a CVE, otherwise "available".
	ExploitationData string
	AttackVector     string // network, adjacent, local, physical, unknown
	Exposure         string // internet-observed, internet, cluster, isolated
	EgressInternet   string // observed, not-observed, unknown
	BlastRadius      string // high, normal
	Criticality      string
	FixAvailable     bool
}

// Result is the outcome of the evaluation.
type Result struct {
	Priority config.Priority
	// Rule is the name of the matching rule, or "default".
	Rule string
	// Reasons explain the decision in human-readable form.
	Reasons []string
}

// Evaluate returns the priority of a finding.
func Evaluate(cfg *config.ScoringConfig, in Input) Result {
	res := Result{Priority: cfg.DefaultPriority, Rule: "default"}
	for _, r := range cfg.Rules {
		if matches(r.When, in) {
			res.Priority, res.Rule = r.Priority, r.Name
			desc := r.Description
			if desc == "" {
				desc = r.Name
			}
			res.Reasons = append(res.Reasons, fmt.Sprintf("rule %s: %s", r.Name, desc))
			break
		}
	}
	if res.Rule == "default" {
		res.Reasons = append(res.Reasons, "no rule matched, default priority")
	}
	if delta := cfg.Criticality.Adjust[in.Criticality]; delta != 0 {
		before := res.Priority
		res.Priority = res.Priority.Shift(delta)
		if res.Priority != before {
			res.Reasons = append(res.Reasons, fmt.Sprintf("namespace criticality %s: %s → %s", in.Criticality, before, res.Priority))
		}
	}
	return res
}

func in(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }

func matches(m config.Match, f Input) bool {
	kind := f.Kind
	if kind == "" {
		kind = config.KindVulnerability
	}
	kinds := m.Kind
	if len(kinds) == 0 {
		kinds = []string{config.KindVulnerability}
	}
	switch {
	case !slices.Contains(kinds, kind),
		!in(m.Exploitation, f.Exploitation),
		!in(m.Exposure, f.Exposure),
		!in(m.Severity, f.Severity),
		!in(m.AttackVector, f.AttackVector),
		!in(m.BlastRadius, f.BlastRadius),
		!in(m.Criticality, f.Criticality),
		!in(m.EgressInternet, f.EgressInternet),
		!in(m.Automatable, f.Automatable),
		!in(m.TechnicalImpact, f.TechnicalImpact),
		!in(m.ExploitationData, f.ExploitationData),
		m.FixAvailable != nil && *m.FixAvailable != f.FixAvailable,
		m.KEV != nil && *m.KEV != f.KEV,
		m.KEVRansomware != nil && *m.KEVRansomware != f.KEVRansomware,
		m.MinEPSS != nil && (!f.HasEPSS || f.EPSS < *m.MinEPSS),
		m.MinEPSSPercentile != nil && (!f.HasEPSS || f.EPSSPercentile < *m.MinEPSSPercentile),
		m.MinScore != nil && (!f.HasScore || f.Score < *m.MinScore):
		return false
	}
	return true
}

// SeverityFromScore maps a CVSS base score to a qualitative severity.
func SeverityFromScore(score float64) string {
	switch {
	case score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	}
	return "UNKNOWN"
}

// NormalizeSeverity upper-cases a severity and maps unknown values to UNKNOWN.
func NormalizeSeverity(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	switch s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	}
	return "UNKNOWN"
}

// Facts renders the inputs as human-readable reasons.
func Facts(f Input) []string {
	out := []string{}
	switch f.Exploitation {
	case "active":
		src := "CISA SSVC"
		if f.KEV {
			src = "CISA KEV"
			if f.KEVRansomware {
				src += ", known ransomware use"
			}
		}
		out = append(out, "actively exploited ("+src+")")
	case "poc":
		out = append(out, "public proof of concept (CISA SSVC)")
	}
	if f.HasEPSS {
		out = append(out, fmt.Sprintf("EPSS %.3f (percentile %.0f)", f.EPSS, f.EPSSPercentile*100))
	}
	sev := "severity " + f.Severity
	if f.HasScore {
		sev += fmt.Sprintf(" (CVSS %.1f)", f.Score)
	}
	if f.ExploitationData == "unavailable" {
		out = append(out, "no exploitation data available (ID cannot be mapped to a CVE)")
	}
	out = append(out, sev, "attack vector "+f.AttackVector, "exposure "+f.Exposure)
	if f.BlastRadius == "high" {
		out = append(out, "high blast radius")
	}
	if f.EgressInternet == "observed" {
		out = append(out, "internet egress observed")
	}
	if f.FixAvailable {
		out = append(out, "fix available")
	} else {
		out = append(out, "no fix available")
	}
	return out
}
