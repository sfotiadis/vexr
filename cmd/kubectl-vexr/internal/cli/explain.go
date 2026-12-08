package cli

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
)

// IsWorkloadRef reports whether an explain argument names a workload (kind/name)
// rather than a vulnerability ID.
func IsWorkloadRef(arg string) bool { return strings.Contains(arg, "/") }

// kindAliases maps the short names and plurals kubectl accepts to the owner kinds vexr writes.
var kindAliases = map[string]string{
	"deploy": "Deployment", "deployment": "Deployment", "deployments": "Deployment",
	"sts": "StatefulSet", "statefulset": "StatefulSet", "statefulsets": "StatefulSet",
	"ds": "DaemonSet", "daemonset": "DaemonSet", "daemonsets": "DaemonSet",
	"rs": "ReplicaSet", "replicaset": "ReplicaSet", "replicasets": "ReplicaSet",
	"cj": "CronJob", "cronjob": "CronJob", "cronjobs": "CronJob",
	"job": "Job", "jobs": "Job",
	"po": "Pod", "pod": "Pod", "pods": "Pod",
}

// ParseWorkloadRef splits kind/name and resolves kubectl short names (deploy, sts, ds, …).
// Unknown kinds are kept as given and matched case-insensitively.
func ParseWorkloadRef(arg string) (kind, name string, err error) {
	kind, name, ok := strings.Cut(arg, "/")
	if !ok || kind == "" || name == "" || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("invalid workload %q, expected <kind>/<name>, e.g. deploy/web", arg)
	}
	if k, ok := kindAliases[strings.ToLower(kind)]; ok {
		kind = k
	}
	return kind, name, nil
}

// matchesID reports whether a finding is the given vulnerability, by ID or CVE alias.
func matchesID(f *vexrv1alpha1.Finding, id string) bool {
	if strings.EqualFold(f.ID, id) {
		return true
	}
	for _, a := range f.Aliases {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}

// hit is a vulnerability in one container. f is the first matching finding; pkgs holds
// every package with the same priority, as one CVE often affects several packages of an
// image (curl and libcurl).
type hit struct {
	a    *vexrv1alpha1.VulnerabilityAssessment
	f    *vexrv1alpha1.Finding
	pkgs []*vexrv1alpha1.Finding
}

// ExplainOptions configures ExplainFinding and ExplainWorkload.
type ExplainOptions struct {
	// MinPriority is the least urgent priority shown (P1..P4); empty shows all findings.
	// kubectl-vexr defaults to P2.
	MinPriority string
	// Where says where the assessments were read, e.g. "in namespace shop", for the message
	// when the vulnerability is not found.
	Where string
}

// shows reports whether a finding of priority p is shown.
func (o ExplainOptions) shows(p string) bool {
	return o.MinPriority == "" || priorityRank(p) <= priorityRank(o.MinPriority)
}

// ExplainFinding prints why a vulnerability got its priority in every container it affects.
// It returns false if no assessment lists the vulnerability.
func ExplainFinding(w io.Writer, items []vexrv1alpha1.VulnerabilityAssessment, id string, o ExplainOptions, s Style) (bool, error) {
	var hits []*hit
	for i := range items {
		a := &items[i]
		byPrio := map[string]*hit{}
		for j := range a.Assessment.Findings {
			f := &a.Assessment.Findings[j]
			if !matchesID(f, id) {
				continue
			}
			key := fmt.Sprintf("%s|%t", f.Priority, f.Suppressed)
			if h, ok := byPrio[key]; ok {
				h.pkgs = append(h.pkgs, f)
				continue
			}
			h := &hit{a: a, f: f, pkgs: []*vexrv1alpha1.Finding{f}}
			byPrio[key] = h
			hits = append(hits, h)
		}
	}
	if len(hits) == 0 {
		where := ""
		if o.Where != "" {
			where = " " + o.Where
		}
		_, err := fmt.Fprintf(w, "%s is not listed in any of %d assessments%s.\n%s\n", id, len(items), where,
			s.Dim("Assessments only list the priorities in assessments.includePriorities (default P1-P3) "+
				"and at most assessments.maxFindings findings per container."))
		return false, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.f.Suppressed != b.f.Suppressed {
			return !a.f.Suppressed
		}
		if r1, r2 := priorityRank(a.f.Priority), priorityRank(b.f.Priority); r1 != r2 {
			return r1 < r2
		}
		if e1, e2 := exposureRank(a.a.Assessment.Context.Exposure), exposureRank(b.a.Assessment.Context.Exposure); e1 != e2 {
			return e1 < e2
		}
		if a.a.Namespace != b.a.Namespace {
			return a.a.Namespace < b.a.Namespace
		}
		if wa, wb := workloadName(a.a), workloadName(b.a); wa != wb {
			return wa < wb
		}
		return containerName(a.a) < containerName(b.a)
	})

	// Vulnerability facts are the same in every container; take them from the first hit.
	f := hits[0].f
	ew := &errWriter{w: w}
	title := s.Bold(f.ID)
	if len(f.Aliases) > 0 {
		title += s.Dim(" (" + strings.Join(f.Aliases, ", ") + ")")
	}
	if f.Title != "" {
		title += "  " + f.Title
	}
	ew.println(title)
	ew.println("  " + vulnFacts(f))

	shown := make([]*hit, 0, len(hits))
	for _, h := range hits {
		if o.shows(h.f.Priority) {
			shown = append(shown, h)
		}
	}
	heading := fmt.Sprintf("Affected containers (%d)", len(hits))
	if hidden := len(hits) - len(shown); hidden > 0 {
		heading = fmt.Sprintf("Affected containers (%d, %d below %s hidden)", len(hits), hidden, o.MinPriority)
	}
	ew.printf("\n%s\n", s.Bold(heading))
	if len(shown) == 0 {
		ew.println(s.Dim(fmt.Sprintf("\nNone at %s or more urgent; --min-priority all shows them.", o.MinPriority)))
	}

	for _, h := range shown {
		as := h.a.Assessment
		ew.println("")
		prio := s.Priority(h.f.Priority)
		if h.f.Suppressed {
			prio = s.Dim(h.f.Priority + " suppressed")
		}
		ew.printf("%s  %s/%s  %s\n", prio, h.a.Namespace, workloadName(h.a), s.Dim("container "+as.Container))
		if r := resourceName(h.a); r != "" {
			field(ew, "resource", r)
		}
		if h.f.Rule != "" {
			field(ew, "rule", h.f.Rule)
		}
		for i, p := range h.pkgs {
			pkg := p.Package + " " + p.InstalledVersion
			if p.FixedVersion != "" {
				pkg += " → " + p.FixedVersion
			} else {
				pkg += s.Dim(" (no fix)")
			}
			label := ""
			if i == 0 {
				label = "package"
			}
			field(ew, label, pkg)
		}
		field(ew, "image", imageName(as.Image))
		field(ew, "exposure", s.Exposure(orDash(as.Context.Exposure)))
		list(ew, s, as.Context.ExposureReasons)
		field(ew, "blast", orDash(as.Context.BlastRadius))
		list(ew, s, as.Context.BlastRadiusReasons)
		if h.f.SuppressedBy != "" {
			field(ew, "suppressed", h.f.SuppressedBy)
		}
		if len(h.f.Reasons) > 0 {
			field(ew, "reasons", s.Dim("·")+" "+h.f.Reasons[0])
			list(ew, s, h.f.Reasons[1:])
		}
	}
	return true, ew.err
}

// ExplainWorkload prints the context and findings of every container of a workload. The
// counts per priority are always complete; MinPriority only filters the table.
// It returns false if the workload has no assessment.
func ExplainWorkload(w io.Writer, items []vexrv1alpha1.VulnerabilityAssessment, kind, name string, o ExplainOptions, s Style) (bool, error) {
	var matched []*vexrv1alpha1.VulnerabilityAssessment
	for i := range items {
		a := &items[i]
		if strings.EqualFold(a.Assessment.Workload.Kind, kind) && a.Assessment.Workload.Name == name {
			matched = append(matched, a)
		}
	}
	if len(matched) == 0 {
		_, err := fmt.Fprintf(w, "No assessment for %s/%s. Is it running and scanned by the Trivy Operator?\n", kind, name)
		return false, err
	}
	sort.SliceStable(matched, func(i, j int) bool {
		if ri, rj := resourceName(matched[i]), resourceName(matched[j]); ri != rj {
			return ri < rj
		}
		return matched[i].Assessment.Container < matched[j].Assessment.Container
	})

	// Containers with nothing at MinPriority or more urgent are only named at the end.
	var shown []*vexrv1alpha1.VulnerabilityAssessment
	var hidden []string
	for _, a := range matched {
		if o.shows(a.Assessment.Summary.Highest) {
			shown = append(shown, a)
		} else {
			hidden = append(hidden, containerName(a)+" ("+a.Assessment.Summary.Highest+")")
		}
	}

	ew := &errWriter{w: w}
	if len(shown) == 0 {
		ew.printf("%s/%s: no container has findings at %s or more urgent.\n", matched[0].Namespace, workloadName(matched[0]), o.MinPriority)
	}
	for i, a := range shown {
		as := a.Assessment
		if i > 0 {
			ew.println("")
		}
		ew.printf("%s  %s/%s  %s\n", s.Priority(as.Summary.Highest), a.Namespace, workloadName(a),
			s.Dim("container "+as.Container))
		if r := resourceName(a); r != "" {
			field(ew, "resource", r)
		}
		field(ew, "image", imageName(as.Image))
		sm := as.Summary
		counts := fmt.Sprintf("P1 %d · P2 %d · P3 %d · P4 %d", sm.P1, sm.P2, sm.P3, sm.P4)
		if sm.Suppressed > 0 {
			counts += fmt.Sprintf(" · suppressed %d", sm.Suppressed)
		}
		if sm.WithoutExploitationData > 0 {
			counts += fmt.Sprintf(" · without exploitation data %d", sm.WithoutExploitationData)
		}
		field(ew, "findings", counts)
		field(ew, "exposure", s.Exposure(orDash(as.Context.Exposure)))
		list(ew, s, as.Context.ExposureReasons)
		field(ew, "egress", orDash(as.Context.EgressInternet))
		field(ew, "blast", orDash(as.Context.BlastRadius))
		list(ew, s, as.Context.BlastRadiusReasons)
		field(ew, "criticality", orDash(as.Context.Criticality))
		ew.println("")
		shown := make([]vexrv1alpha1.Finding, 0, len(as.Findings))
		for _, f := range as.Findings {
			if o.shows(f.Priority) {
				shown = append(shown, f)
			}
		}
		switch {
		case len(shown) > 0:
			findingTable(ew, shown, s)
		case len(as.Findings) > 0:
			ew.println(s.Dim(fmt.Sprintf("    no findings at %s or more urgent", o.MinPriority)))
		default:
			ew.println(s.Dim("    no findings listed"))
		}
		if hidden := len(as.Findings) - len(shown); hidden > 0 {
			ew.println(s.Dim(fmt.Sprintf("    %d findings below %s hidden (--min-priority all shows them)", hidden, o.MinPriority)))
		}

		listed := len(as.Findings)
		if all := sm.P1 + sm.P2 + sm.P3 + sm.P4 + sm.Suppressed; listed < all {
			ew.println(s.Dim(fmt.Sprintf("    %d of %d findings listed (assessments.includePriorities, assessments.maxFindings)",
				listed, all)))
		}
	}
	if len(hidden) > 0 {
		ew.println(s.Dim(fmt.Sprintf("\n%s below %s hidden (--min-priority all shows them):",
			plural(len(hidden), "container"), o.MinPriority)))
		for _, h := range hidden {
			ew.println(s.Dim("    " + h))
		}
	}
	if len(shown) > 0 {
		ew.println(s.Dim("\nWhy a finding has its priority: kubectl vexr explain <ID>"))
	}
	return true, ew.err
}

// findingGroup is one vulnerability in a container. Distributions split software into
// several packages (libc6, libc-bin, locales), which Trivy reports one by one; they share
// the vulnerability, its priority and usually the versions, so they are shown as one row.
type findingGroup struct {
	f    *vexrv1alpha1.Finding // the representative: the package with the shortest name
	more int                   // further packages
}

func groupFindings(findings []vexrv1alpha1.Finding) []findingGroup {
	var groups []findingGroup
	index := map[string]int{}
	for i := range findings {
		f := &findings[i]
		key := fmt.Sprintf("%s|%s|%t", f.ID, f.Priority, f.Suppressed)
		gi, ok := index[key]
		if !ok {
			index[key] = len(groups)
			groups = append(groups, findingGroup{f: f})
			continue
		}
		g := &groups[gi]
		g.more++
		if len(f.Package) < len(g.f.Package) || len(f.Package) == len(g.f.Package) && f.Package < g.f.Package {
			g.f = f
		}
	}
	return groups
}

func findingTable(ew *errWriter, findings []vexrv1alpha1.Finding, s Style) {
	tbl := [][]string{{"PRIO", "ID", "PACKAGE", "INSTALLED", "FIXED", "EPSS", "KEV", "RULE"}}
	for _, g := range groupFindings(findings) {
		f := g.f
		pkg := f.Package
		if g.more > 0 {
			pkg += s.Dim(fmt.Sprintf(" +%d", g.more))
		}
		prio := s.Priority(f.Priority)
		if f.Suppressed {
			prio = s.wrap(grey, f.Priority) + "*"
		}
		kev := ""
		if f.KEV {
			kev = "yes"
		}
		tbl = append(tbl, []string{prio, f.ID, pkg, f.InstalledVersion,
			orDash(f.FixedVersion), orDash(shortEPSS(f.EPSS)), orDash(kev), orDash(f.Rule)})
	}
	_ = table(ew, fieldIndent, tbl) // errWriter keeps the error
	for i := range findings {
		if findings[i].Suppressed {
			ew.println(s.Dim("    * suppressed (VEX or exception)"))
			break
		}
	}
	if len(tbl)-1 < len(findings) {
		ew.println(s.Dim("    +N: further packages with the same vulnerability; all of them: kubectl vexr explain <ID>"))
	}
}

// vulnFacts summarizes the container-independent facts of a vulnerability on one line.
func vulnFacts(f *vexrv1alpha1.Finding) string {
	parts := []string{"severity " + orDash(f.Severity)}
	if f.Score != "" {
		parts[0] += " (CVSS " + f.Score + ")"
	}
	if f.EPSS != "" {
		parts = append(parts, "EPSS "+shortEPSS(f.EPSS))
	}
	if f.KEV {
		kev := "CISA KEV"
		if f.KEVRansomware {
			kev += " (ransomware)"
		}
		parts = append(parts, kev)
	}
	switch f.Exploitation {
	case "active":
		parts = append(parts, "actively exploited")
	case "poc":
		parts = append(parts, "proof of concept")
	}
	if f.ExploitationData == "unavailable" {
		parts = append(parts, "no exploitation data")
	}
	parts = append(parts, "attack vector "+orDash(f.AttackVector))
	return strings.Join(parts, " · ")
}

// shortEPSS rounds the stored five decimals to three, as the reasons do.
func shortEPSS(e string) string {
	v, err := strconv.ParseFloat(e, 64)
	if err != nil {
		return e
	}
	return strconv.FormatFloat(v, 'f', 3, 64)
}

const fieldIndent = "    "

func field(ew *errWriter, name, value string) {
	ew.printf("%s%-12s%s\n", fieldIndent, name, value)
}

func list(ew *errWriter, s Style, items []string) {
	for _, it := range items {
		ew.printf("%s%-12s%s %s\n", fieldIndent, "", s.Dim("·"), it)
	}
}

// errWriter keeps the first write error, so that rendering code stays linear.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) { fmt.Fprintf(e, format, args...) }

func (e *errWriter) println(text string) { fmt.Fprintln(e, text) }
