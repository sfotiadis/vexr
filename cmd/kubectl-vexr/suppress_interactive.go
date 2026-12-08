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
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/cli"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/vexdoc"
	"github.com/sfotiadis/vexr/internal/vex"
)

// The flags that make sense when suppress asks interactively; everything else is chosen in the dialog.
var workloadModeFlags = map[string]bool{
	"file": true, "author": true, "namespace": true, "context": true, "kubeconfig": true, "color": true,
	"min-priority": true,
}

// suppress <image> reads all namespaces; -n does not apply, the statement covers the image everywhere.
var imageModeFlags = map[string]bool{
	"file": true, "author": true, "context": true, "kubeconfig": true, "color": true,
	"min-priority": true, "include-fixed": true,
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

// dialog is what the interactive suppress works on: the findings to offer and how to turn a
// chosen one into a statement.
type dialog struct {
	title string // e.g. loki/Deployment/loki-gateway or an image
	note  string // what is not offered, e.g. "(3 findings already suppressed)"
	picks []cli.Pick
	plan  func(cli.Pick, cli.SuppressOptions) (cli.SuppressPlan, error)
	// all are the assessments the preview checks for other users of the image.
	all     []vexrv1alpha1.VulnerabilityAssessment
	allNote string
}

func checkInteractive(fl *pflag.FlagSet, allowed map[string]bool, form, minPriority string) error {
	var bad []string
	fl.Visit(func(f *pflag.Flag) {
		if !allowed[f.Name] {
			bad = append(bad, "--"+f.Name)
		}
	})
	switch {
	case len(bad) > 0:
		return fmt.Errorf("%s: not used with %s, which asks for everything; "+
			"use kubectl vexr suppress <ID> to pass it as flags", strings.Join(bad, ", "), form)
	case minPriority != "" && !cli.ValidPriority(minPriority):
		return fmt.Errorf("invalid --min-priority %q, expected P1, P2, P3, P4 or all", minPriority)
	case !isTerminal(os.Stdin) || !isTerminal(os.Stderr):
		return fmt.Errorf("kubectl vexr suppress %s asks interactively and needs a terminal; "+
			"in scripts use kubectl vexr suppress <ID> --justification … --image …", form)
	}
	return nil
}

// runSuppressWorkload is "kubectl vexr suppress <kind>/<name>": the findings of one workload.
func runSuppressWorkload(fl *pflag.FlagSet, c commonFlags, file, author, minPriority, ref string, out io.Writer) error {
	if err := checkInteractive(fl, workloadModeFlags, "<kind>/<name>", minPriority); err != nil {
		return err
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
	picks, hidden := cli.FilterPicks(picks, minPriority)
	d := dialog{
		title: ns + "/" + kind + "/" + name,
		note:  skippedNote(suppressed, endOfLife, hidden, 0, minPriority),
		picks: picks,
		plan: func(p cli.Pick, o cli.SuppressOptions) (cli.SuppressPlan, error) {
			return cli.PlanPick(items, kind, name, p, o)
		},
		all: items,
	}
	// The statements apply to the image wherever it runs, so the preview looks at all namespaces.
	ac := c
	ac.allNamespaces = true
	if a, _, err := list(ac); err == nil {
		d.all = a
	} else {
		d.allNote = fmt.Sprintf("only namespace %s checked, the others could not be read", ns)
	}
	return runDialog(d, file, author, existing, out)
}

// runSuppressImage is "kubectl vexr suppress <image>": the findings of one image, wherever it
// runs. By default only findings without a fixed version are offered.
func runSuppressImage(fl *pflag.FlagSet, c commonFlags, file, author, minPriority string, includeFixed bool, ref string, out io.Writer) error {
	if err := checkInteractive(fl, imageModeFlags, "<image>", minPriority); err != nil {
		return err
	}
	existing, err := readExisting(file)
	if err != nil {
		return err
	}
	items, allNote, err := listEverywhere(c)
	if err != nil {
		return err
	}
	picks, suppressed, endOfLife, found := cli.ImagePicks(items, ref)
	if !found {
		fmt.Fprintf(os.Stderr, "No container runs %s. Image names as vexr knows them: kubectl vexr top -A --by-image\n", ref)
		return errNotFound
	}
	picks, hidden := cli.FilterPicks(picks, minPriority)
	fixed := 0
	if !includeFixed {
		picks, fixed = cli.WithoutFixed(picks)
	}
	d := dialog{
		title: ref,
		note:  skippedNote(suppressed, endOfLife, hidden, fixed, minPriority),
		picks: picks,
		plan: func(p cli.Pick, o cli.SuppressOptions) (cli.SuppressPlan, error) {
			return cli.PlanImagePick(items, ref, p, o)
		},
		all:     items,
		allNote: allNote,
	}
	return runDialog(d, file, author, existing, out)
}

// listEverywhere reads all namespaces; without the permission for that, the current one, with a note.
func listEverywhere(c commonFlags) ([]vexrv1alpha1.VulnerabilityAssessment, string, error) {
	ac := c
	ac.allNamespaces = true
	items, _, err := list(ac)
	if err == nil {
		return items, "", nil
	}
	if !apierrors.IsForbidden(err) {
		return nil, "", err
	}
	items, ns, err := list(c)
	return items, fmt.Sprintf("only namespace %s checked, the others could not be read", ns), err
}

// runDialog asks which findings do not apply and why, shows what the statements cover, and writes.
func runDialog(d dialog, file, author string, existing []byte, out io.Writer) error {
	if len(d.picks) == 0 {
		fmt.Fprintf(os.Stderr, "%s: nothing to offer.%s\n", d.title, d.note)
		return nil
	}
	p := newPrompter()
	fmt.Fprintf(p.out, "%s%s\n\n", d.title, d.note)
	chosen, err := p.multiSelect("Select the findings that do not apply (space: select, a: all, enter: continue, q: cancel)", pickRows(d.picks))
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
		pick := d.picks[i]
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
		plan, err := d.plan(pick, cli.SuppressOptions{
			Status: vex.StatusNotAffected, Justification: justificationChoices[j], Impact: impact, Pin: pin, Now: now,
		})
		if err != nil {
			return err
		}
		entries = append(entries, suppressEntry{pick: pick, plan: plan, scope: cli.ScopeLabel(pick, pin), warning: warning})
	}

	fmt.Fprintln(p.out)
	for i := range entries {
		e := &entries[i]
		e.runsIn = cli.RunsIn(d.all, e.plan.Statement)
		fmt.Fprintf(p.out, "%s · %s\n", e.pick.ID, strings.Join(e.pick.Packages, ", "))
		fmt.Fprintf(p.out, "  applies to   %s\n", e.scope)
		for k, w := range e.runsIn {
			label := "              "
			if k == 0 {
				label = "  runs in     "
			}
			fmt.Fprintf(p.out, "%s %s\n", label, w)
		}
		if d.allNote != "" {
			fmt.Fprintf(p.out, "               (%s)\n", d.allNote)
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

// pickRows renders the picks as aligned rows: one package and "+N" for the others, the image
// (its last path segment) only when there are several.
func pickRows(picks []cli.Pick) []string {
	repos := map[string]bool{}
	pkgs := make([]string, len(picks))
	idW, pkgW := 0, 0
	for i, p := range picks {
		repos[p.Repository] = true
		pkgs[i] = shortPackages(p.Packages)
		idW = max(idW, len(p.ID))
		pkgW = max(pkgW, len(pkgs[i]))
	}
	rows := make([]string, len(picks))
	for i, p := range picks {
		fix := "no fix"
		if p.FixAvailable {
			fix = "fix exists"
		}
		if p.KEV {
			fix += ", KEV"
		}
		row := fmt.Sprintf("%-3s %-*s  %-*s  %-15s", p.Priority, idW, p.ID, pkgW, pkgs[i], fix)
		if len(repos) > 1 {
			row += "  " + p.Repository[strings.LastIndex(p.Repository, "/")+1:]
		}
		rows[i] = strings.TrimRight(row, " ")
	}
	return rows
}

// shortPackages names the shortest package and counts the others, e.g. "python3.9 +3".
func shortPackages(pkgs []string) string {
	if len(pkgs) == 0 {
		return "-"
	}
	first := pkgs[0]
	for _, p := range pkgs[1:] {
		if len(p) < len(first) {
			first = p
		}
	}
	if len(pkgs) > 1 {
		return fmt.Sprintf("%s +%d", first, len(pkgs)-1)
	}
	return first
}

// skippedNote lists what the dialog does not offer, one line each under the title.
func skippedNote(suppressed, endOfLife, hidden, fixed int, minPriority string) string {
	var lines []string
	if fixed > 0 {
		lines = append(lines, fmt.Sprintf("%s with a fixed version: update or rebuild instead (--include-fixed offers them)",
			plural(fixed, "finding")))
	}
	if hidden > 0 {
		lines = append(lines, fmt.Sprintf("%s below %s (--min-priority all offers them)", plural(hidden, "finding"), minPriority))
	}
	if suppressed > 0 {
		lines = append(lines, plural(suppressed, "finding")+" already suppressed")
	}
	if endOfLife > 0 {
		lines = append(lines, "end of life: handled with exceptions, not VEX")
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n  not offered: " + strings.Join(lines, "\n               ")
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
