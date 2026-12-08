package cli

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
)

// imageGroup is one image (repository and tag) with everything that runs it.
type imageGroup struct {
	image      string
	containers int
	workloads  map[string]bool
	namespaces map[string]bool
	exposure   string
	// findings maps an ID to its most urgent priority in any container, fixable to whether
	// any affected package has a fix.
	findings map[string]string
	fixable  map[string]bool
	highest  string
	counts   map[string]int
}

// TopByImage prints one row per image: the same image in many containers is usually one update
// or one VEX statement, so this view lists the actual work. A vulnerability counts once per
// image, with its most urgent priority in any of the containers.
func TopByImage(w io.Writer, items []vexrv1alpha1.VulnerabilityAssessment, o TopOptions, s Style) error {
	groups := map[string]*imageGroup{}
	for i := range items {
		a := &items[i]
		as := &a.Assessment
		img := imageRepository(as.Image)
		if as.Image.Tag != "" {
			img += ":" + as.Image.Tag
		}
		g := groups[img]
		if g == nil {
			g = &imageGroup{image: img, workloads: map[string]bool{}, namespaces: map[string]bool{},
				findings: map[string]string{}, fixable: map[string]bool{}}
			groups[img] = g
		}
		g.containers++
		g.workloads[a.Namespace+"/"+as.Workload.Kind+"/"+as.Workload.Name] = true
		g.namespaces[a.Namespace] = true
		if g.exposure == "" || exposureRank(as.Context.Exposure) < exposureRank(g.exposure) {
			g.exposure = as.Context.Exposure
		}
		for j := range as.Findings {
			f := &as.Findings[j]
			if f.Suppressed {
				continue
			}
			if p, ok := g.findings[f.ID]; !ok || priorityRank(f.Priority) < priorityRank(p) {
				g.findings[f.ID] = f.Priority
			}
			g.fixable[f.ID] = g.fixable[f.ID] || f.FixedVersion != ""
		}
	}

	minRank := priorityRank(o.MinPriority)
	var rows []*imageGroup
	var p1, p2, containers int
	for _, g := range groups {
		g.counts = map[string]int{}
		for _, p := range g.findings {
			g.counts[p]++
			if g.highest == "" || priorityRank(p) < priorityRank(g.highest) {
				g.highest = p
			}
		}
		if g.highest == "" || priorityRank(g.highest) > minRank {
			continue
		}
		rows = append(rows, g)
		p1 += g.counts["P1"]
		p2 += g.counts["P2"]
		containers += g.containers
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintf(w, "No images with findings at %s or more urgent (%d assessments checked).\n",
			o.MinPriority, len(items))
		return err
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if r1, r2 := priorityRank(a.highest), priorityRank(b.highest); r1 != r2 {
			return r1 < r2
		}
		if a.counts["P1"] != b.counts["P1"] {
			return a.counts["P1"] > b.counts["P1"]
		}
		if a.counts["P2"] != b.counts["P2"] {
			return a.counts["P2"] > b.counts["P2"]
		}
		if a.containers != b.containers {
			return a.containers > b.containers
		}
		return a.image < b.image
	})
	total := len(rows)
	if o.Limit > 0 && len(rows) > o.Limit {
		rows = rows[:o.Limit]
	}

	tbl := [][]string{{"IMAGE", "USED IN", "HIGHEST", "P1", "P2", "P3", "FIXED", "EXPOSURE", "TOP FINDINGS"}}
	for _, g := range rows {
		tbl = append(tbl, []string{
			g.image, usedIn(g), s.Priority(g.highest),
			strconv.Itoa(g.counts["P1"]), strconv.Itoa(g.counts["P2"]), strconv.Itoa(g.counts["P3"]),
			fixableShare(g, minRank), s.Exposure(orDash(g.exposure)), groupTopFindings(g, 2),
		})
	}
	if err := table(w, "", tbl); err != nil {
		return err
	}
	summary := fmt.Sprintf("\n%s in %s, %d P1 and %d P2 findings", plural(total, "image"), plural(containers, "container"), p1, p2)
	if len(rows) < total {
		summary += fmt.Sprintf(" (showing %d)", len(rows))
	}
	_, err := fmt.Fprintln(w, s.Dim(summary+". Each finding counts once per image. Details: kubectl vexr explain <CVE>"))
	return err
}

func usedIn(g *imageGroup) string {
	s := plural(len(g.workloads), "workload")
	if len(g.namespaces) > 1 {
		s += ", " + plural(len(g.namespaces), "namespace")
	}
	return s
}

// fixableShare says how many of the listed findings (down to the minimum priority) have a fixed
// version in the distribution or project, e.g. "12/14": what a newer image may remove, or a rebuild
// with the package updates.
func fixableShare(g *imageGroup, minRank int) string {
	n, fixed := 0, 0
	for id, p := range g.findings {
		if priorityRank(p) > minRank {
			continue
		}
		n++
		if g.fixable[id] {
			fixed++
		}
	}
	return fmt.Sprintf("%d/%d", fixed, n)
}

func groupTopFindings(g *imageGroup, n int) string {
	var ids []string
	for id, p := range g.findings {
		if p == g.highest {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > n {
		ids = append(ids[:n], "…")
	}
	return orDash(strings.Join(ids, ", "))
}
