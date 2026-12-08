package cli

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/vex"
)

// Pick is one vulnerability in one image of a workload: a line to choose from in
// "kubectl vexr suppress <kind>/<name>".
type Pick struct {
	ID       string
	Priority string // the most urgent priority of its findings
	KEV      bool
	// FixAvailable is set when any affected package has a fixed version.
	FixAvailable bool
	Packages     []string
	// Repository is registry/repository of the image, Images the builds running now
	// (several during a rolling update).
	Repository string
	Images     []vexrv1alpha1.Image
}

// WorkloadPicks lists the unsuppressed vulnerabilities of a workload, most urgent first.
// Findings that VEX does not cover (end-of-life) and suppressed ones are only counted.
func WorkloadPicks(items []vexrv1alpha1.VulnerabilityAssessment, kind, name string) (picks []Pick, suppressed, endOfLife int, found bool) {
	var matched []*vexrv1alpha1.VulnerabilityAssessment
	for i := range items {
		as := &items[i].Assessment
		if strings.EqualFold(as.Workload.Kind, kind) && as.Workload.Name == name {
			matched = append(matched, &items[i])
		}
	}
	picks, suppressed, endOfLife = picksOf(matched)
	return picks, suppressed, endOfLife, len(matched) > 0
}

// picksOf collects the unsuppressed vulnerabilities of the given assessments, one pick per
// image repository and ID.
func picksOf(matched []*vexrv1alpha1.VulnerabilityAssessment) (picks []Pick, suppressed, endOfLife int) {
	byKey := map[string]*Pick{}
	pkgs := map[string]map[string]bool{}
	for _, a := range matched {
		as := &a.Assessment
		repo := imageRepository(as.Image)
		for j := range as.Findings {
			f := &as.Findings[j]
			switch {
			case f.Kind == "end-of-life":
				endOfLife++
				continue
			case f.Suppressed:
				suppressed++
				continue
			}
			key := repo + "|" + strings.ToUpper(f.ID)
			p := byKey[key]
			if p == nil {
				p = &Pick{ID: strings.ToUpper(f.ID), Priority: f.Priority, Repository: repo}
				byKey[key], pkgs[key] = p, map[string]bool{}
			}
			if priorityRank(f.Priority) < priorityRank(p.Priority) {
				p.Priority = f.Priority
			}
			p.KEV = p.KEV || f.KEV
			p.FixAvailable = p.FixAvailable || f.FixedVersion != ""
			pkgs[key][f.Package] = true
			if !slices.Contains(p.Images, as.Image) {
				p.Images = append(p.Images, as.Image)
			}
		}
	}
	for key, p := range byKey {
		p.Packages = sortedKeys(pkgs[key])
		picks = append(picks, *p)
	}
	sort.Slice(picks, func(i, j int) bool {
		a, b := picks[i], picks[j]
		if ra, rb := priorityRank(a.Priority), priorityRank(b.Priority); ra != rb {
			return ra < rb
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Repository < b.Repository
	})
	return picks, suppressed, endOfLife
}

// FilterPicks keeps the picks at least as urgent as minPriority ("" keeps all) and counts the others.
func FilterPicks(picks []Pick, minPriority string) (shown []Pick, hidden int) {
	for _, p := range picks {
		if minPriority == "" || priorityRank(p.Priority) <= priorityRank(minPriority) {
			shown = append(shown, p)
		} else {
			hidden++
		}
	}
	return shown, hidden
}

// SuggestScope picks the narrowest sensible pin: with a fix available only the builds running
// now, so that the statement lapses with the update; otherwise the tag. Without a usable tag
// the statement can only cover every version, which the warning says.
func SuggestScope(p Pick) (pin, warning string) {
	digests, tags := true, true
	for _, img := range p.Images {
		digests = digests && img.Digest != ""
		tags = tags && img.Tag != "" && img.Tag != "latest"
	}
	switch {
	case p.FixAvailable && digests:
		return PinDigest, ""
	case tags:
		return PinTag, ""
	case digests:
		return PinDigest, "no fixed tag: the statement covers only the build running now"
	default:
		return PinNone, "no fixed tag or digest: the statement covers every version of the image"
	}
}

// ScopeLabel describes what a statement with this pin covers, e.g.
// "nginx-unprivileged, this build only (sha256:b5047b9b7684…)".
func ScopeLabel(p Pick, pin string) string {
	switch pin {
	case PinDigest:
		ds := make([]string, 0, len(p.Images))
		for _, img := range p.Images {
			ds = append(ds, shortDigest(img.Digest))
		}
		if len(ds) > 1 {
			return fmt.Sprintf("%s, the %d builds running now (%s)", p.Repository, len(ds), strings.Join(ds, ", "))
		}
		return fmt.Sprintf("%s, this build only (%s)", p.Repository, strings.Join(ds, ", "))
	case PinTag:
		tags := map[string]bool{}
		for _, img := range p.Images {
			tags[img.Tag] = true
		}
		return p.Repository + ":" + strings.Join(sortedKeys(tags), ", :")
	default:
		return p.Repository + ", every version"
	}
}

func shortDigest(d string) string {
	if i := strings.Index(d, ":"); i >= 0 && len(d) > i+13 {
		return d[:i+13] + "…"
	}
	return d
}

// PlanPick builds the statement for a pick: the vulnerability in the builds of this image that
// the workload runs, pinned as given.
func PlanPick(items []vexrv1alpha1.VulnerabilityAssessment, kind, name string, p Pick, o SuppressOptions) (SuppressPlan, error) {
	o.ID, o.WorkloadKind, o.WorkloadName = p.ID, kind, name
	cs, err := FindCandidates(items, o)
	if err != nil {
		return SuppressPlan{}, err
	}
	var mine []Candidate
	for _, c := range cs {
		if c.repository == p.Repository {
			mine = append(mine, c)
		}
	}
	if len(mine) == 0 {
		return SuppressPlan{}, errors.New("internal error: the image of the selected finding was not found again")
	}
	return PlanSuppress(mine, o)
}

// RunsIn lists the workloads (namespace/Kind/name) whose images a statement covers, in all
// given assessments: the statement applies to them too, whatever their configuration.
func RunsIn(items []vexrv1alpha1.VulnerabilityAssessment, st vex.Statement) []string {
	out := map[string]bool{}
	for i := range items {
		a := &items[i]
		img := a.Assessment.Image
		raw := img.Repository
		if img.Registry != "" {
			raw = img.Registry + "/" + raw
		}
		t := vex.Target{Image: raw, Tag: img.Tag, Digest: img.Digest}
		for _, pr := range st.Products {
			if vex.ProductMatches(pr.ID, t) {
				out[a.Namespace+"/"+a.Assessment.Workload.Kind+"/"+a.Assessment.Workload.Name] = true
				break
			}
		}
	}
	return sortedKeys(out)
}
