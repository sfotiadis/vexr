// Command kubectl-vexr is a kubectl plugin that shows the VulnerabilityAssessments written
// by vexr: which workloads need action (top) and why a finding has its priority (explain).
// It also writes OpenVEX statements for findings that do not apply (suppress).
//
// kubectl runs any executable named kubectl-<name> on the PATH as "kubectl <name>".
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/spf13/pflag"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/cli"
)

const usage = `kubectl vexr shows the prioritized vulnerability assessments written by vexr.

Usage:
  kubectl vexr top [-A | -n NAMESPACE] [--min-priority P2] [--limit N] [--by-image]
      Containers that need action, most urgent first. --by-image: one row per image,
      i.e. per update or VEX statement.

  kubectl vexr explain <ID> [-n NAMESPACE] [--min-priority P2]
      Why a vulnerability (CVE, GHSA, …) has its priority, per affected container.
      Searches all namespaces unless -n is given.

  kubectl vexr explain <image> [-n NAMESPACE] [--min-priority P2]
      What is in an image (e.g. ghcr.io/org/app:1.0): where it runs, which findings have a
      fixed version (update or rebuild) and which do not (check, then suppress).

  kubectl vexr explain <kind>/<name> [-n NAMESPACE] [--min-priority P2]
      Context and findings of a workload, e.g. deploy/web, sts/db, ds/agent.
      --min-priority (default P2) hides less urgent findings; "all" shows every finding.

  kubectl vexr suppress <ID> --justification <justification> [-f FILE]
      Write an OpenVEX statement for the images in the cluster that have the vulnerability.
      See kubectl vexr suppress --help.

  kubectl vexr version

Common flags:
  -n, --namespace string    namespace (default: from the kubeconfig context)
  -A, --all-namespaces      all namespaces
      --context string      kubeconfig context
      --kubeconfig string   path to the kubeconfig file
      --color string        auto, always or never (default "auto"; NO_COLOR is honored)
`

func main() {
	// controller-runtime warns with a stack trace when no logger is set 30 s after start,
	// which an interactive suppress easily exceeds. The plugin reports errors itself.
	ctrllog.SetLogger(logr.Discard())
	err := run(os.Args[1:], os.Stdout)
	switch {
	case err == nil, errors.Is(err, pflag.ErrHelp):
	case errors.Is(err, errNotFound):
		os.Exit(2) // the message has already been printed
	default:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type commonFlags struct {
	namespace     string
	allNamespaces bool
	context       string
	kubeconfig    string
	color         string
}

func (c *commonFlags) bind(fs *pflag.FlagSet) {
	fs.StringVarP(&c.namespace, "namespace", "n", "", "namespace")
	fs.BoolVarP(&c.allNamespaces, "all-namespaces", "A", false, "all namespaces")
	fs.StringVar(&c.context, "context", "", "kubeconfig context")
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "path to the kubeconfig file")
	fs.StringVar(&c.color, "color", "auto", "auto, always or never")
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return nil
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "top":
		return runTop(rest, out)
	case "explain":
		return runExplain(rest, out)
	case "suppress":
		return runSuppress(rest, out)
	case "version", "--version":
		fmt.Fprintf(out, "kubectl-vexr %s (%s)\n", version, commit)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	default:
		return fmt.Errorf("unknown command %q, see kubectl vexr help", cmd)
	}
}

func newFlagSet(name string) *pflag.FlagSet {
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	return fs
}

func runTop(args []string, out io.Writer) error {
	var c commonFlags
	opts := cli.TopOptions{}
	fs := newFlagSet("top")
	c.bind(fs)
	fs.StringVar(&opts.MinPriority, "min-priority", "P2", "least urgent priority to list (P1..P4)")
	fs.IntVar(&opts.Limit, "limit", 0, "maximum number of rows (0: all)")
	byImage := fs.Bool("by-image", false, "one row per image instead of per container")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("top takes no arguments, got %q", fs.Args())
	}
	opts.MinPriority = strings.ToUpper(opts.MinPriority)
	if !cli.ValidPriority(opts.MinPriority) {
		return fmt.Errorf("invalid --min-priority %q, expected P1, P2, P3 or P4", opts.MinPriority)
	}
	style, err := styleFor(c.color, out)
	if err != nil {
		return err
	}
	items, ns, err := list(c)
	if err != nil {
		return err
	}
	opts.ShowNamespace = ns == ""
	if *byImage {
		return cli.TopByImage(out, items, opts, style)
	}
	return cli.Top(out, items, opts, style)
}

func runExplain(args []string, out io.Writer) error {
	var (
		c    commonFlags
		opts cli.ExplainOptions
	)
	fs := newFlagSet("explain")
	c.bind(fs)
	fs.StringVar(&opts.MinPriority, "min-priority", "P2", "least urgent priority to show (P1..P4 or all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.EqualFold(opts.MinPriority, "all") {
		opts.MinPriority = ""
	} else {
		opts.MinPriority = strings.ToUpper(opts.MinPriority)
		if !cli.ValidPriority(opts.MinPriority) {
			return fmt.Errorf("invalid --min-priority %q, expected P1, P2, P3, P4 or all", opts.MinPriority)
		}
	}
	if fs.NArg() != 1 {
		return errors.New("explain takes exactly one argument: a vulnerability ID, <kind>/<name> or an image")
	}
	arg := fs.Arg(0)
	style, err := styleFor(c.color, out)
	if err != nil {
		return err
	}

	if !cli.IsImageRef(arg) && cli.IsWorkloadRef(arg) {
		kind, name, err := cli.ParseWorkloadRef(arg)
		if err != nil {
			return err
		}
		if c.allNamespaces {
			return errors.New("explain <kind>/<name> works on one namespace, use -n instead of -A")
		}
		items, _, err := list(c)
		if err != nil {
			return err
		}
		found, err := cli.ExplainWorkload(out, items, kind, name, opts, style)
		return notFound(found, err)
	}

	// A vulnerability is looked up cluster-wide unless -n names a namespace. Without the
	// permission for that, the current namespace is searched.
	search := c
	if !c.allNamespaces && c.namespace == "" {
		search.allNamespaces = true
	}
	items, ns, err := list(search)
	if err != nil && search.allNamespaces && !c.allNamespaces && apierrors.IsForbidden(err) {
		fmt.Fprintln(os.Stderr, "No permission to read all namespaces, searching the current namespace only.")
		items, ns, err = list(c)
	}
	if err != nil {
		return err
	}
	opts.Where = "in all namespaces"
	if ns != "" {
		opts.Where = "in namespace " + ns + " (-A searches all namespaces)"
	}
	if cli.IsImageRef(arg) {
		found, err := cli.ExplainImage(out, items, arg, opts, style)
		return notFound(found, err)
	}
	found, err := cli.ExplainFinding(out, items, strings.ToUpper(arg), opts, style)
	return notFound(found, err)
}

// errNotFound makes the exit code 2 without printing a second message.
var errNotFound = errors.New("not found")

func notFound(found bool, err error) error {
	if err != nil {
		return err
	}
	if !found {
		return errNotFound
	}
	return nil
}

// list reads the assessments of the selected namespace ("" for all namespaces) and returns
// that namespace.
func list(c commonFlags) ([]vexrv1alpha1.VulnerabilityAssessment, string, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = c.kubeconfig
	overrides := &clientcmd.ConfigOverrides{CurrentContext: c.context}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)

	restCfg, err := loader.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("loading kubeconfig: %w", err)
	}
	restCfg.UserAgent = "kubectl-vexr/" + version

	ns := ""
	if !c.allNamespaces {
		ns = c.namespace
		if ns == "" {
			if ns, _, err = loader.Namespace(); err != nil {
				return nil, "", fmt.Errorf("reading namespace from kubeconfig: %w", err)
			}
		}
	}

	scheme := runtime.NewScheme()
	if err := vexrv1alpha1.AddToScheme(scheme); err != nil {
		return nil, "", err
	}
	cl, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, "", fmt.Errorf("creating client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var l vexrv1alpha1.VulnerabilityAssessmentList
	if err := cl.List(ctx, &l, client.InNamespace(ns)); err != nil {
		if apimeta.IsNoMatchError(err) {
			return nil, "", errors.New("the VulnerabilityAssessment CRD (vexr.io/v1alpha1) is not installed in this cluster")
		}
		return nil, "", fmt.Errorf("listing VulnerabilityAssessments: %w", err)
	}
	return l.Items, ns, nil
}

func styleFor(mode string, out io.Writer) (cli.Style, error) {
	switch mode {
	case "always":
		return cli.Style{Color: true}, nil
	case "never":
		return cli.Style{}, nil
	case "auto":
		return cli.Style{Color: isTerminal(out) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"}, nil
	default:
		return cli.Style{}, fmt.Errorf("invalid --color %q, expected auto, always or never", mode)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
