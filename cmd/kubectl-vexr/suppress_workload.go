package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/pflag"

	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/cli"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/vexdoc"
	"github.com/sfotiadis/vexr/internal/vex"
)

// The flags that make sense when suppress asks interactively; everything else is chosen in the dialog.
var workloadModeFlags = map[string]bool{
	"file": true, "author": true, "namespace": true, "context": true, "kubeconfig": true, "color": true,
	"min-priority": true,
}

// The justifications in the order they are offered: the most common first.
var justificationChoices = []string{
	"vulnerable_code_not_in_execute_path",
	"vulnerable_code_not_present",
	"vulnerable_code_cannot_be_controlled_by_adversary",
	"inline_mitigations_already_exist",
	"component_not_present",
}

type suppressEntry struct {
	pick     cli.Pick
	plan     cli.SuppressPlan
	scope    string
	warning  string
	runsIn   []string
	replaced bool
}

// runSuppressWorkload is "kubectl vexr suppress <kind>/<name>": choose findings of a workload,
// give a justification and an explanation for each, check the preview, write.
func runSuppressWorkload(fl *pflag.FlagSet, c commonFlags, file, author, minPriority, ref string, out io.Writer) error {
	var bad []string
	fl.Visit(func(f *pflag.Flag) {
		if !workloadModeFlags[f.Name] {
			bad = append(bad, "--"+f.Name)
		}
	})
	switch {
	case len(bad) > 0:
		return fmt.Errorf("%s: not used with <kind>/<name>, which asks for everything; "+
			"use kubectl vexr suppress <ID> to pass it as flags", strings.Join(bad, ", "))
	case minPriority != "" && !cli.ValidPriority(minPriority):
		return fmt.Errorf("invalid --min-priority %q, expected P1, P2, P3, P4 or all", minPriority)
	case !isTerminal(os.Stdin) || !isTerminal(os.Stderr):
		return errors.New("kubectl vexr suppress <kind>/<name> asks interactively and needs a terminal; " +
			"in scripts use kubectl vexr suppress <ID> --justification … --image …")
	}
	kind, name, err := cli.ParseWorkloadRef(ref)
	if err != nil {
		return err
	}
	existing, err := readExisting(file)
	if err != nil {
		return err
	}
	items, ns, err := list(c)
	if err != nil {
		return err
	}
	picks, suppressed, endOfLife, found := cli.WorkloadPicks(items, kind, name)
	if !found {
		fmt.Fprintf(os.Stderr, "No assessment for %s/%s in namespace %s.\n", kind, name, ns)
		return errNotFound
	}
	workload := ns + "/" + kind + "/" + name
	picks, hidden := cli.FilterPicks(picks, minPriority)
	skipped := skippedNote(suppressed, endOfLife, hidden, minPriority)
	if len(picks) == 0 {
		fmt.Fprintf(os.Stderr, "%s has no findings to suppress%s.\n", workload, skipped)
		return nil
	}

	p := newPrompter()
	fmt.Fprintf(p.out, "%s%s\n\n", workload, skipped)
	chosen, err := p.multiSelect("Select the findings that do not apply (space: select, a: all, enter: continue, q: cancel)", pickRows(picks))
	if err != nil {
		return err
	}
	if len(chosen) == 0 {
		fmt.Fprintln(p.out, "Nothing selected, nothing written.")
		return nil
	}

	now := time.Now().UTC().Truncate(time.Second)
	entries := make([]suppressEntry, 0, len(chosen))
	for _, i := range chosen {
		pick := picks[i]
		about := pick.ID + " · " + strings.Join(pick.Packages, ", ")
		fmt.Fprintf(p.out, "\n%s\n", about)
		j, err := p.choose("Why does it not apply?", justificationChoices)
		if err != nil {
			return err
		}
		impact, err := p.explanation(about + " in " + pick.Repository)
		if err != nil {
			return err
		}
		pin, warning := cli.SuggestScope(pick)
		plan, err := cli.PlanPick(items, kind, name, pick, cli.SuppressOptions{
			Status: vex.StatusNotAffected, Justification: justificationChoices[j], Impact: impact, Pin: pin, Now: now,
		})
		if err != nil {
			return err
		}
		entries = append(entries, suppressEntry{pick: pick, plan: plan, scope: cli.ScopeLabel(pick, pin), warning: warning})
	}

	// The statements apply to the image wherever it runs, so the preview looks at all namespaces.
	all := items
	allNote := ""
	ac := c
	ac.allNamespaces = true
	if a, _, err := list(ac); err == nil {
		all = a
	} else {
		allNote = fmt.Sprintf("only namespace %s checked, the others could not be read", ns)
	}
	fmt.Fprintln(p.out)
	for i := range entries {
		e := &entries[i]
		e.runsIn = cli.RunsIn(all, e.plan.Statement)
		fmt.Fprintf(p.out, "%s · %s\n", e.pick.ID, strings.Join(e.pick.Packages, ", "))
		fmt.Fprintf(p.out, "  applies to   %s\n", e.scope)
		for k, w := range e.runsIn {
			label := "              "
			if k == 0 {
				label = "  runs in     "
			}
			fmt.Fprintf(p.out, "%s %s\n", label, w)
		}
		if allNote != "" {
			fmt.Fprintf(p.out, "               (%s)\n", allNote)
		}
		if e.warning != "" {
			fmt.Fprintf(p.out, "  ! %s\n", e.warning)
		}
		fmt.Fprintln(p.out)
	}
	question := fmt.Sprintf("Write %s to %s?", plural(len(entries), "statement"), file)
	if file == "" {
		question = fmt.Sprintf("Print the document with %s?", plural(len(entries), "statement"))
	}
	ok, err := p.confirm(question)
	if err != nil {
		return err
	}
	if !ok {
		return errCanceled
	}

	if existing == nil && strings.TrimSpace(author) == "" {
		if author = gitUserName(); author == "" {
			if author, err = p.line("Author of the new document (e.g. \"Platform Team\"): "); err != nil {
				return err
			}
			if author == "" {
				return errors.New("a new OpenVEX document needs an author, nothing written")
			}
		}
	}
	doc := existing
	for i := range entries {
		st := entries[i].plan.Statement
		if doc == nil {
			doc, err = vexdoc.NewDocument("urn:uuid:"+uuid.NewString(), author, now, st)
		} else {
			doc, entries[i].replaced, err = vexdoc.AddStatement(doc, now, st)
		}
		if err != nil {
			return err
		}
	}
	for i := range entries {
		if err := entries[i].plan.Verify(doc); err != nil {
			return err
		}
	}

	if file == "" {
		_, err := out.Write(doc)
		return err
	}
	if err := writeVEXFile(file, doc); err != nil {
		return err
	}
	fmt.Fprintf(p.out, "Wrote %s to %s\n", plural(len(entries), "statement"), file)
	for _, e := range entries {
		line := fmt.Sprintf("  %s  %s  (%s)", e.pick.ID, e.plan.Statement.Status, strings.Join(e.pick.Packages, ", "))
		if e.replaced {
			line += "  replaced the previous statement"
		}
		fmt.Fprintln(p.out, line)
	}
	fmt.Fprintln(p.out, "Not active yet: commit and deploy the file (ConfigMap with label vexr.io/vex=true or vex.files).")
	return nil
}

// pickRows renders the picks as aligned rows; the image is named only when the workload has several.
func pickRows(picks []cli.Pick) []string {
	repos := map[string]bool{}
	idW, pkgW := 0, 0
	for _, p := range picks {
		repos[p.Repository] = true
		idW = max(idW, len(p.ID))
		pkgW = max(pkgW, len(strings.Join(p.Packages, ", ")))
	}
	rows := make([]string, len(picks))
	for i, p := range picks {
		fix := "no fix"
		if p.FixAvailable {
			fix = "fix available"
		}
		row := fmt.Sprintf("%-3s %-*s  %-*s  %s", p.Priority, idW, p.ID, pkgW, strings.Join(p.Packages, ", "), fix)
		if p.KEV {
			row += ", KEV"
		}
		if len(repos) > 1 {
			row += "  " + p.Repository
		}
		rows[i] = row
	}
	return rows
}

func skippedNote(suppressed, endOfLife, hidden int, minPriority string) string {
	var parts []string
	if hidden > 0 {
		parts = append(parts, fmt.Sprintf("%s below %s hidden, --min-priority all shows them", plural(hidden, "finding"), minPriority))
	}
	if suppressed > 0 {
		parts = append(parts, plural(suppressed, "finding")+" already suppressed")
	}
	if endOfLife > 0 {
		parts = append(parts, "end-of-life findings are handled with exceptions, not VEX")
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func gitUserName() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "git", "config", "user.name").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
