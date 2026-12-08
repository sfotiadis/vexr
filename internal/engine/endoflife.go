package engine

import (
	"strings"
	"time"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/scoring"
	"github.com/sfotiadis/vexr/internal/workload"
)

// EndOfLifeID is the finding ID of an operating system release without security updates,
// e.g. EOSL-debian-11.7. It is stable, so that exceptions can refer to it.
func EndOfLifeID(family, release string) string {
	id := "EOSL-" + strings.ToLower(strings.TrimSpace(family))
	if release = strings.TrimSpace(release); release != "" {
		id += "-" + release
	}
	return id
}

// evaluateEndOfLife turns Trivy's eosl flag into a finding. An operating system past its end of
// service life gets no security updates, and scanners may no longer track new vulnerabilities
// for it, so a short list of CVE findings is no reassurance. The finding goes through the rule
// table (kind end-of-life), the namespace criticality and exceptions like any other; VEX does
// not apply, it makes statements about vulnerabilities.
func evaluateEndOfLife(cfg *config.Config, t *tracked, w *workload.Workload, wc *WorkloadContext, now time.Time) *Finding {
	osName := strings.TrimSpace(t.os.Family + " " + t.os.Name)
	f := &Finding{
		Namespace: w.Namespace, WorkloadKind: w.Owner.Kind, Workload: w.Owner.Name,
		Container: t.container, Image: t.image, Kind: config.KindEndOfLife,
		CVE: EndOfLifeID(t.os.Family, t.os.Name), Package: t.os.Family, InstalledVersion: t.os.Name,
		Title:    osName + " has reached its end of service life",
		Severity: "UNKNOWN", Exploitation: "none", AttackVector: "unknown", Automatable: "unknown",
		Exposure: wc.Exposure, EgressInternet: wc.EgressInternet, BlastRadius: wc.BlastRadius, Criticality: wc.Criticality,
	}
	res := scoring.Evaluate(&cfg.Scoring, scoring.Input{
		Kind: config.KindEndOfLife, Severity: f.Severity, Exploitation: f.Exploitation, AttackVector: f.AttackVector,
		Automatable: f.Automatable, TechnicalImpact: "unknown",
		Exposure: wc.Exposure, EgressInternet: wc.EgressInternet, BlastRadius: wc.BlastRadius, Criticality: wc.Criticality,
	})
	f.Priority, f.Rule = res.Priority, res.Rule
	f.Reasons = res.Reasons
	f.Reasons = append(f.Reasons,
		osName+" has reached its end of service life (Trivy): the distribution publishes no more security updates",
		"vulnerability findings of this image may be incomplete: new vulnerabilities may no longer be tracked for this release",
		"exposure "+wc.Exposure,
		"fix: rebuild on a supported release of the base image",
	)
	if wc.BlastRadius == "high" {
		f.Reasons = append(f.Reasons, "high blast radius")
	}
	applyExceptions(cfg.Exceptions, f, now)
	return f
}
