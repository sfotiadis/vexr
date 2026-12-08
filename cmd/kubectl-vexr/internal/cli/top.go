package cli

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
)

// TopOptions configures Top.
type TopOptions struct {
	// MinPriority is the least urgent priority a workload must have to be listed (P1..P4).
	MinPriority string
	// ShowNamespace adds a NAMESPACE column (for --all-namespaces).
	ShowNamespace bool
	// Limit caps the number of rows; 0 means no limit.
	Limit int
}

// Top prints the containers that need attention, most urgent first.
func Top(w io.Writer, items []vexrv1alpha1.VulnerabilityAssessment, o TopOptions, s Style) error {
	minRank := priorityRank(o.MinPriority)
	rows := make([]*vexrv1alpha1.VulnerabilityAssessment, 0, len(items))
	var p1, p2 int
	for i := range items {
		a := &items[i]
		if priorityRank(a.Assessment.Summary.Highest) > minRank {
			continue
		}
		rows = append(rows, a)
		p1 += a.Assessment.Summary.P1
		p2 += a.Assessment.Summary.P2
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintf(w, "No workloads with findings at %s or more urgent (%d assessments checked).\n",
			o.MinPriority, len(items))
		return err
	}

	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i].Assessment, rows[j].Assessment
		if r1, r2 := priorityRank(a.Summary.Highest), priorityRank(b.Summary.Highest); r1 != r2 {
			return r1 < r2
		}
		if a.Summary.P1 != b.Summary.P1 {
			return a.Summary.P1 > b.Summary.P1
		}
		if a.Summary.P2 != b.Summary.P2 {
			return a.Summary.P2 > b.Summary.P2
		}
		if e1, e2 := exposureRank(a.Context.Exposure), exposureRank(b.Context.Exposure); e1 != e2 {
			return e1 < e2
		}
		if rows[i].Namespace != rows[j].Namespace {
			return rows[i].Namespace < rows[j].Namespace
		}
		if wi, wj := workloadName(rows[i]), workloadName(rows[j]); wi != wj {
			return wi < wj
		}
		return containerName(rows[i]) < containerName(rows[j])
	})

	// A workload with one assessment per pod (CloudNativePG, Strimzi, …) would show the same
	// workload and container several times; the resource tells the rows apart.
	seen := map[string]int{}
	key := func(a *vexrv1alpha1.VulnerabilityAssessment) string {
		return a.Namespace + "/" + workloadName(a) + "/" + a.Assessment.Container
	}
	for i := range items { // all, so that a pod is named even if its siblings are filtered out
		seen[key(&items[i])]++
	}

	total := len(rows)
	if o.Limit > 0 && len(rows) > o.Limit {
		rows = rows[:o.Limit]
	}

	header := []string{"WORKLOAD", "CONTAINER", "HIGHEST", "P1", "P2", "P3", "EXPOSURE", "BLAST", "TOP FINDINGS"}
	if o.ShowNamespace {
		header = append([]string{"NAMESPACE"}, header...)
	}
	tbl := [][]string{header}
	for _, a := range rows {
		as := a.Assessment
		container := as.Container
		if seen[key(a)] > 1 {
			container = containerName(a)
		}
		cols := []string{
			workloadName(a), container, s.Priority(as.Summary.Highest),
			strconv.Itoa(as.Summary.P1), strconv.Itoa(as.Summary.P2), strconv.Itoa(as.Summary.P3),
			s.Exposure(orDash(as.Context.Exposure)), orDash(as.Context.BlastRadius), topFindings(as, 2),
		}
		if o.ShowNamespace {
			cols = append([]string{a.Namespace}, cols...)
		}
		tbl = append(tbl, cols)
	}
	if err := table(w, "", tbl); err != nil {
		return err
	}

	summary := fmt.Sprintf("\n%s, %d P1 and %d P2 findings", plural(total, "container"), p1, p2)
	if len(rows) < total {
		summary += fmt.Sprintf(" (showing %d)", len(rows))
	}
	_, err := fmt.Fprintln(w, s.Dim(summary+". Details: kubectl vexr explain <CVE> or <kind>/<name>"))
	return err
}

// topFindings lists the first n unsuppressed findings with the highest priority.
func topFindings(a vexrv1alpha1.Assessment, n int) string {
	var ids []string
	seen := map[string]bool{}
	for _, f := range a.Findings {
		if f.Suppressed || f.Priority != a.Summary.Highest || seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		if len(ids) == n {
			ids = append(ids, "…")
			break
		}
		ids = append(ids, f.ID)
	}
	return orDash(strings.Join(ids, ", "))
}
