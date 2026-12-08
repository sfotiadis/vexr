package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/cli"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/vexdoc"
	"github.com/sfotiadis/vexr/internal/vex"
)

const suppressUsage = `kubectl vexr suppress writes an OpenVEX statement for a vulnerability.

Usage:
  kubectl vexr suppress <ID> --justification <justification> [--impact TEXT] [-f FILE] [flags]

The plugin looks up the images that have the vulnerability in the assessments of the cluster
(-n / -A, optionally --workload). A vulnerability may be exploitable in one image and not in
another, so the images are chosen deliberately:
  - one image found: it is used
  - several images: --image selects some, --all-images takes all; in a terminal without
    either, the plugin lists them and asks
The statement applies to the chosen images everywhere, in all namespaces.

Without -f, the document is printed. With -f, it is written to the file; if the file
exists, the statement is added to it (a statement for the same ID and images is replaced).

Flags:
  -f, --file string            OpenVEX file to create or update
      --status string          not_affected, fixed, affected or under_investigation (default "not_affected")
      --justification string   for not_affected: component_not_present, vulnerable_code_not_present,
                               vulnerable_code_not_in_execute_path,
                               vulnerable_code_cannot_be_controlled_by_adversary,
                               inline_mitigations_already_exist
      --impact string          impact statement: why the vulnerability does not apply
      --author string          document author for a new file (default $VEXR_AUTHOR)
      --workload kind/name     only images of this workload, e.g. deploy/web
      --image strings          only these images (repeatable): registry/repo, registry/repo:tag,
                               registry/prefix/*, or a pkg:oci URL
      --all-images             all images that have the vulnerability
      --package strings        only these packages (repeatable)
      --any-package            match the vulnerability in any package of the images
      --pin string             none (every tag of the repository), tag or digest (default "none")
      --no-cluster             do not read the cluster; write the --image values as products,
                               for images that are not running here
  -n, --namespace, -A, --all-namespaces, --context, --kubeconfig   as for the other commands
`

func runSuppress(args []string, out io.Writer) error {
	var (
		c                    commonFlags
		o                    cli.SuppressOptions
		file                 string
		images               []string
		allImages, noCluster bool
	)
	author := os.Getenv("VEXR_AUTHOR")
	fl := newFlagSet("suppress")
	fl.Usage = func() { fmt.Fprint(os.Stderr, suppressUsage) }
	c.bind(fl)
	fl.StringVarP(&file, "file", "f", "", "OpenVEX file to create or update")
	fl.StringVar(&o.Status, "status", vex.StatusNotAffected, "OpenVEX status")
	fl.StringVar(&o.Justification, "justification", "", "OpenVEX justification")
	fl.StringVar(&o.Impact, "impact", "", "impact statement")
	fl.StringVar(&author, "author", author, "document author")
	workload := fl.String("workload", "", "only images of this workload (kind/name)")
	fl.StringSliceVar(&o.Packages, "package", nil, "only these packages")
	fl.BoolVar(&o.AnyPackage, "any-package", false, "any package of the images")
	fl.StringSliceVar(&images, "image", nil, "only these images")
	fl.BoolVar(&allImages, "all-images", false, "all images that have the vulnerability")
	fl.StringVar(&o.Pin, "pin", cli.PinNone, "none, tag or digest")
	fl.BoolVar(&noCluster, "no-cluster", false, "write the --image values without reading the cluster")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 1 {
		return errors.New("suppress takes exactly one argument: the vulnerability ID (see kubectl vexr suppress --help)")
	}
	o.ID = fl.Arg(0)
	o.Now = time.Now().UTC().Truncate(time.Second)
	if *workload != "" {
		kind, name, err := cli.ParseWorkloadRef(*workload)
		if err != nil {
			return err
		}
		o.WorkloadKind, o.WorkloadName = kind, name
		if c.allNamespaces {
			return errors.New("--workload works on one namespace, use -n instead of -A")
		}
	}
	switch {
	case allImages && len(images) > 0:
		return errors.New("--image and --all-images exclude each other")
	case noCluster && len(images) == 0:
		return errors.New("--no-cluster needs --image")
	case noCluster && (*workload != "" || allImages):
		return errors.New("--no-cluster does not read the cluster, so --workload and --all-images do not apply")
	}

	// Read the existing file first, so that a wrong path fails before the cluster is asked.
	var existing []byte
	if file != "" {
		data, err := os.ReadFile(file)
		switch {
		case err == nil && strings.TrimSpace(string(data)) != "":
			existing = data
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return err
		}
	}
	if existing == nil && strings.TrimSpace(author) == "" {
		return errors.New("a new OpenVEX document needs an author: set --author or VEXR_AUTHOR (e.g. \"Platform Team <platform@example.com>\")")
	}

	var plan cli.SuppressPlan
	if noCluster {
		p, err := cli.PlanSuppressImages(images, o)
		if err != nil {
			return err
		}
		plan = p
	} else {
		items, _, err := list(c)
		if err != nil {
			return err
		}
		cs, err := cli.FindCandidates(items, o)
		if err != nil {
			return err
		}
		if cs, err = chooseImages(cs, images, allImages); err != nil {
			return err
		}
		if plan, err = cli.PlanSuppress(cs, o); err != nil {
			return err
		}
	}

	var (
		doc      []byte
		replaced bool
		err      error
	)
	if existing != nil {
		doc, replaced, err = vexdoc.AddStatement(existing, o.Now, plan.Statement)
	} else {
		doc, err = vexdoc.NewDocument("urn:uuid:"+uuid.NewString(), author, o.Now, plan.Statement)
	}
	if err != nil {
		return err
	}
	if err := plan.Verify(doc); err != nil {
		return err
	}

	if file == "" {
		_, err := out.Write(doc)
		printSummary(plan, "", false)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		return err
	}
	// The file is meant to be committed to a repository, so it is world-readable.
	if err := os.WriteFile(file, doc, 0o644); err != nil { //nolint:gosec // see above
		return err
	}
	printSummary(plan, file, replaced)
	return nil
}

// chooseImages decides which images go into the statement. Taking all of them silently
// would claim "not affected" for images where the vulnerable code may well run.
func chooseImages(cs []cli.Candidate, images []string, all bool) ([]cli.Candidate, error) {
	switch {
	case len(images) > 0:
		return cli.FilterCandidates(cs, images)
	case all, len(cs) == 1:
		return cs, nil
	case isTerminal(os.Stdin) && isTerminal(os.Stderr):
		return promptImages(cs, os.Stdin, os.Stderr)
	default:
		return nil, fmt.Errorf("the vulnerability is in %d images; choose with --image or take all with --all-images:\n%s",
			len(cs), cli.ListCandidates(cs))
	}
}

func promptImages(cs []cli.Candidate, in io.Reader, out io.Writer) ([]cli.Candidate, error) {
	fmt.Fprintf(out, "The vulnerability is in %d images:\n%s", len(cs), cli.ListCandidates(cs))
	fmt.Fprint(out, "Which images should the statement cover? (e.g. 1,3 or 2-4 or all; empty to cancel): ")
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if strings.TrimSpace(answer) == "" {
		return nil, errors.New("canceled, nothing written")
	}
	return cli.SelectCandidates(cs, answer)
}

// printSummary tells on stderr what the statement covers, so that stdout stays valid JSON.
func printSummary(p cli.SuppressPlan, file string, replaced bool) {
	st := p.Statement
	verb := "Statement"
	if file != "" {
		verb = "Added statement to " + file
		if replaced {
			verb = "Replaced statement in " + file
		}
	}
	fmt.Fprintf(os.Stderr, "%s: %s %s for %d image(s)\n", verb, st.Vulnerability.Name, st.Status, len(st.Products))
	for _, pr := range st.Products {
		pkgs := make([]string, 0, len(pr.Subcomponents))
		for _, c := range pr.Subcomponents {
			pkgs = append(pkgs, c.ID)
		}
		line := "  " + pr.ID
		if len(pkgs) > 0 {
			line += "  (" + strings.Join(pkgs, ", ") + ")"
		}
		fmt.Fprintln(os.Stderr, line)
	}
	if len(p.Containers) > 0 {
		fmt.Fprintf(os.Stderr, "Running now in %d container(s):\n", len(p.Containers))
		for _, c := range p.Containers {
			fmt.Fprintln(os.Stderr, "  "+c)
		}
	}
	if file != "" {
		fmt.Fprintln(os.Stderr, "vexr applies it once the file is deployed (ConfigMap with label vexr.io/vex=true or vex.files).")
	}
}
