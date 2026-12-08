package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/vex"
)

// IsImageRef reports whether an argument names an image (ghcr.io/org/app:1.0, nginx:1.27,
// repo@sha256:…) rather than a workload (kind/name) or a vulnerability ID. An image on Docker
// Hub without a tag (org/app) looks like kind/name; it needs a tag or the registry
// (docker.io/org/app).
func IsImageRef(arg string) bool {
	if strings.HasPrefix(arg, "pkg:oci/") || strings.ContainsAny(arg, ":@") {
		return true
	}
	first, _, hasSlash := strings.Cut(arg, "/")
	return strings.Count(arg, "/") >= 2 || hasSlash && (strings.Contains(first, ".") || first == "localhost")
}

// imageTarget is the image of an assessment as the controller matches it.
func imageTarget(img vexrv1alpha1.Image) vex.Target {
	raw := img.Repository
	if img.Registry != "" {
		raw = img.Registry + "/" + raw
	}
	return vex.Target{Image: raw, Tag: img.Tag, Digest: img.Digest}
}

// runsImage reports whether an assessment's image matches ref (with or without tag, a
// shortened digest as explain shows it, or a pkg:oci URL).
func runsImage(a *vexrv1alpha1.VulnerabilityAssessment, ref string) bool {
	t := imageTarget(a.Assessment.Image)
	return vex.ProductMatches(expandDigest(strings.TrimSpace(ref), t.Digest), t)
}

func imageAssessments(items []vexrv1alpha1.VulnerabilityAssessment, ref string) []*vexrv1alpha1.VulnerabilityAssessment {
	var out []*vexrv1alpha1.VulnerabilityAssessment
	for i := range items {
		if runsImage(&items[i], ref) {
			out = append(out, &items[i])
		}
	}
	return out
}

// ImagePicks lists the unsuppressed vulnerabilities of an image in all given assessments, for
// suppress <image>.
func ImagePicks(items []vexrv1alpha1.VulnerabilityAssessment, ref string) (picks []Pick, suppressed, endOfLife int, found bool) {
	matched := imageAssessments(items, ref)
	picks, suppressed, endOfLife = picksOf(matched)
	return picks, suppressed, endOfLife, len(matched) > 0
}

// WithoutFixed leaves out the picks with a fixed version and counts them: an update or rebuild
// is the better answer for them.
func WithoutFixed(picks []Pick) (open []Pick, fixed int) {
	for _, p := range picks {
		if p.FixAvailable {
			fixed++
		} else {
			open = append(open, p)
		}
	}
	return open, fixed
}

// PlanImagePick builds the statement for a pick of suppress <image>: the vulnerability in the
// builds of the image that match ref, pinned as given.
func PlanImagePick(items []vexrv1alpha1.VulnerabilityAssessment, ref string, p Pick, o SuppressOptions) (SuppressPlan, error) {
	o.ID = p.ID
	cs, err := FindCandidates(items, o)
	if err != nil {
		return SuppressPlan{}, err
	}
	var mine []Candidate
	for _, c := range cs {
		if c.repository != p.Repository {
			continue
		}
		for _, t := range c.targets {
			if vex.ProductMatches(expandDigest(ref, t.Digest), t) {
				mine = append(mine, c)
				break
			}
		}
	}
	if len(mine) == 0 {
		return SuppressPlan{}, fmt.Errorf("internal error: %s was not found again in %s", p.ID, ref)
	}
	return PlanSuppress(mine, o)
}

// imageFinding is one vulnerability of an image: the package rows of the container where it is
// most urgent.
type imageFinding struct {
	id       string
	priority string
	fixed    bool
	rows     []vexrv1alpha1.Finding
}

// ExplainImage shows what is in an image: where it runs, which findings a newer or rebuilt image
// removes, and which have no fix yet. It returns false if no container runs the image.
func ExplainImage(w io.Writer, items []vexrv1alpha1.VulnerabilityAssessment, ref string, o ExplainOptions, s Style) (bool, error) {
	matched := imageAssessments(items, ref)
	ew := &errWriter{w: w}
	if len(matched) == 0 {
		where := ""
		if o.Where != "" {
			where = " " + o.Where
		}
		ew.printf("No container runs %s (%d assessments checked%s).\n", ref, len(items), where)
		ew.println(s.Dim("Image names as vexr knows them: kubectl vexr top -A --by-image"))
		return false, ew.err
	}

	// Where it runs.
	repo := imageRepository(matched[0].Assessment.Image)
	tags, digests := map[string]bool{}, map[string]bool{}
	type use struct {
		containers map[string]bool
		pods       int
	}
	uses := map[string]*use{}
	exposure, exposedIn := "", ""
	var eol []string
	byID := map[string]*imageFinding{}
	suppressed := map[string]bool{}
	for _, a := range matched {
		as := &a.Assessment
		if as.Image.Tag != "" {
			tags[as.Image.Tag] = true
		}
		if as.Image.Digest != "" {
			digests[shortDigest(as.Image.Digest)] = true
		}
		wl := a.Namespace + "/" + as.Workload.Kind + "/" + as.Workload.Name
		u := uses[wl]
		if u == nil {
			u = &use{containers: map[string]bool{}}
			uses[wl] = u
		}
		u.containers[as.Container] = true
		u.pods++
		if exposure == "" || exposureRank(as.Context.Exposure) < exposureRank(exposure) {
			exposure, exposedIn = as.Context.Exposure, wl
		}
		// The package rows per ID in this container.
		rows := map[string][]vexrv1alpha1.Finding{}
		for _, f := range as.Findings {
			switch {
			case f.Kind == "end-of-life":
				what := strings.TrimSpace(f.Package + " " + f.InstalledVersion)
				if !f.Suppressed && !contains(eol, what) {
					eol = append(eol, what)
				}
			case f.Suppressed:
				suppressed[f.ID] = true
			default:
				rows[f.ID] = append(rows[f.ID], f)
			}
		}
		for id, rs := range rows {
			fixed := false
			for _, r := range rs {
				fixed = fixed || r.FixedVersion != ""
			}
			cur := byID[id]
			if cur == nil || priorityRank(rs[0].Priority) < priorityRank(cur.priority) {
				byID[id] = &imageFinding{id: id, priority: rs[0].Priority, fixed: fixed || cur != nil && cur.fixed, rows: rs}
			} else {
				cur.fixed = cur.fixed || fixed
			}
		}
	}
	for id := range byID {
		delete(suppressed, id) // suppressed only in some containers: still open
	}

	title := repo
	if len(tags) > 0 {
		title += ":" + strings.Join(sortedKeys(tags), ", :")
	}
	ew.printf("%s\n", s.Bold(title))
	if len(digests) > 1 {
		field(ew, "builds", fmt.Sprintf("%d running (%s)", len(digests), strings.Join(sortedKeys(digests), ", ")))
	}
	wls := sortedKeys(uses)
	field(ew, "runs in", fmt.Sprintf("%s, %s", plural(len(wls), "workload"), plural(len(matched), "container")))
	const maxUses = 8
	for i, wl := range wls {
		if i == maxUses {
			ew.printf("%s%-12s%s\n", fieldIndent, "", s.Dim(fmt.Sprintf("… and %d more", len(wls)-maxUses)))
			break
		}
		u := uses[wl]
		detail := strings.Join(sortedKeys(u.containers), ", ")
		if u.pods > len(u.containers) {
			detail += fmt.Sprintf(", %d pods", u.pods/len(u.containers))
		}
		ew.printf("%s%-12s%s %s\n", fieldIndent, "", wl, s.Dim("("+detail+")"))
	}
	exp := s.Exposure(orDash(exposure))
	if len(wls) > 1 && exposure != "" {
		exp += s.Dim(" (" + exposedIn + ")")
	}
	field(ew, "exposure", exp)
	for _, t := range eol {
		ew.printf("%s%-12s%s\n", fieldIndent, "end of life", s.Priority("!")+" "+t+": no more security updates, rebuild on a supported base image")
	}

	// Split into fixed and not fixed, down to MinPriority.
	var fixed, open []*imageFinding
	hidden := 0
	for _, f := range byID {
		switch {
		case !o.shows(f.priority):
			hidden++
		case f.fixed:
			fixed = append(fixed, f)
		default:
			open = append(open, f)
		}
	}
	sortImageFindings(fixed)
	sortImageFindings(open)

	if len(fixed) > 0 {
		ew.printf("\n%s\n", s.Bold(fmt.Sprintf("Fixed version exists (%d)", len(fixed))))
		ew.println(s.Dim("    The distribution or project has fixed these packages; the image does not have the fix yet."))
		ew.println(s.Dim("    Use a newer image if it contains the fixes, or rebuild this one with the package updates."))
		ew.println(s.Dim("    Check a newer image before switching: trivy image " + repo + ":<newer tag>"))
		ew.println(s.Dim("    Waiting for upstream: bridge with a time-limited exception (setPriority, until), not VEX."))
		ew.println("")
		imageFindingTable(ew, fixed, s)
	}
	if len(open) > 0 {
		ew.printf("\n%s\n", s.Bold(fmt.Sprintf("No fix yet (%d)", len(open))))
		ew.println(s.Dim("    An update does not help. Check whether they apply to this image; if not:"))
		ew.println(s.Dim("    kubectl vexr suppress " + ref))
		ew.println("")
		imageFindingTable(ew, open, s)
	}
	if len(fixed)+len(open) == 0 {
		ew.printf("\nNo findings at %s or more urgent.\n", o.MinPriority)
	}

	var notes []string
	if hidden > 0 {
		notes = append(notes, fmt.Sprintf("%s below %s hidden (--min-priority all shows them)", plural(hidden, "finding"), o.MinPriority))
	}
	if len(suppressed) > 0 {
		notes = append(notes, plural(len(suppressed), "finding")+" suppressed (VEX or exception)")
	}
	if len(wls) > 1 {
		notes = append(notes, "priority: the most urgent of all containers; per container: kubectl vexr explain <ID>")
	}
	if len(notes) > 0 {
		ew.println("")
		for _, n := range notes {
			ew.println(s.Dim(n))
		}
	}
	return true, ew.err
}

func sortImageFindings(fs []*imageFinding) {
	sort.Slice(fs, func(i, j int) bool {
		if ri, rj := priorityRank(fs[i].priority), priorityRank(fs[j].priority); ri != rj {
			return ri < rj
		}
		return fs[i].id < fs[j].id
	})
}

func imageFindingTable(ew *errWriter, fs []*imageFinding, s Style) {
	tbl := [][]string{{"PRIO", "ID", "PACKAGE", "INSTALLED", "FIXED", "EPSS", "KEV"}}
	for _, f := range fs {
		g := groupFindings(f.rows)[0]
		pkg := g.f.Package
		if g.more > 0 {
			pkg += s.Dim(fmt.Sprintf(" +%d", g.more))
		}
		kev := ""
		if g.f.KEV {
			kev = "yes"
		}
		tbl = append(tbl, []string{s.Priority(f.priority), f.id, pkg, g.f.InstalledVersion,
			orDash(g.f.FixedVersion), orDash(shortEPSS(g.f.EPSS)), orDash(kev)})
	}
	_ = table(ew, fieldIndent, tbl)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
