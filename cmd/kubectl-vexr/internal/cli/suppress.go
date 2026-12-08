package cli

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/cmd/kubectl-vexr/internal/vexdoc"
	"github.com/sfotiadis/vexr/internal/vex"
)

// Image pinning of the products of a VEX statement.
const (
	PinNone   = "none"   // every tag and digest of the repository
	PinTag    = "tag"    // the tags running now
	PinDigest = "digest" // the exact images running now
)

// SuppressOptions describes the VEX statement to write.
type SuppressOptions struct {
	// ID is the vulnerability (CVE, GHSA, …).
	ID            string
	Status        string
	Justification string
	Impact        string
	// WorkloadKind and WorkloadName limit the search to one workload.
	WorkloadKind string
	WorkloadName string
	// Packages limits the statement to these packages.
	Packages []string
	// AnyPackage leaves out the packages, so that the statement covers the vulnerability in
	// any package of the images.
	AnyPackage bool
	// Pin is PinNone, PinTag or PinDigest.
	Pin string
	Now time.Time
}

func (o SuppressOptions) validate() (string, error) {
	id := strings.ToUpper(strings.TrimSpace(o.ID))
	if id == "" {
		return "", errors.New("no vulnerability ID")
	}
	switch o.Pin {
	case PinNone, PinTag, PinDigest:
	default:
		return "", fmt.Errorf("invalid pin %q, expected %s, %s or %s", o.Pin, PinNone, PinTag, PinDigest)
	}
	return id, nil
}

// Candidate is an image in the cluster that has the vulnerability: one product of a
// possible statement.
type Candidate struct {
	// Product is the product ID written to the statement.
	Product string
	// Image is the image for display (registry/repository, with tag or digest when pinned).
	Image      string
	Packages   []string
	Containers []string

	repository string
	aliases    []string
	targets    []vex.Target
}

// FindCandidates lists the images in the assessments that have the vulnerability, one per
// product ID. A vulnerability may be exploitable in one image and not in another, so the
// caller chooses which candidates go into the statement.
func FindCandidates(items []vexrv1alpha1.VulnerabilityAssessment, o SuppressOptions) ([]Candidate, error) {
	id, err := o.validate()
	if err != nil {
		return nil, err
	}
	type acc struct {
		image, repository             string
		packages, containers, aliases map[string]bool
		targets                       []vex.Target
	}
	byProduct := map[string]*acc{}
	for i := range items {
		a := &items[i]
		as := a.Assessment
		if o.WorkloadName != "" &&
			(!strings.EqualFold(as.Workload.Kind, o.WorkloadKind) || as.Workload.Name != o.WorkloadName) {
			continue
		}
		for j := range as.Findings {
			f := &as.Findings[j]
			if !matchesID(f, id) || len(o.Packages) > 0 && !slices.Contains(o.Packages, f.Package) {
				continue
			}
			if o.Pin == PinDigest && as.Image.Digest == "" {
				return nil, fmt.Errorf("--pin digest: the assessment %s/%s has no image digest", a.Namespace, a.Name)
			}
			pid := productID(as.Image, o.Pin)
			c := byProduct[pid]
			if c == nil {
				c = &acc{image: displayImage(as.Image, o.Pin), repository: imageRepository(as.Image),
					packages: map[string]bool{}, containers: map[string]bool{}, aliases: map[string]bool{}}
				byProduct[pid] = c
			}
			c.packages[f.Package] = true
			c.containers[fmt.Sprintf("%s/%s (%s)", a.Namespace, workloadName(a), containerName(a))] = true
			for _, alias := range append([]string{f.ID}, f.Aliases...) {
				c.aliases[strings.ToUpper(alias)] = true
			}
			// The image as the controller builds it (engine.Image.Name), not normalized, so
			// that Verify exercises the same matching.
			rawImage := as.Image.Repository
			if as.Image.Registry != "" {
				rawImage = as.Image.Registry + "/" + rawImage
			}
			c.targets = append(c.targets, vex.Target{
				Vulnerability: f.ID, Image: rawImage, Tag: as.Image.Tag,
				Digest: as.Image.Digest, Package: f.Package,
			})
		}
	}
	if len(byProduct) == 0 {
		return nil, fmt.Errorf("%s is not listed in any of %d assessments in scope; "+
			"use --no-cluster --image to write a statement for images that are not running here", id, len(items))
	}

	out := make([]Candidate, 0, len(byProduct))
	for _, pid := range sortedKeys(byProduct) {
		c := byProduct[pid]
		out = append(out, Candidate{
			Product: pid, Image: c.image, Packages: sortedKeys(c.packages),
			Containers: sortedKeys(c.containers), repository: c.repository, aliases: sortedKeys(c.aliases), targets: c.targets,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Image < out[j].Image })
	return out, nil
}

// FilterCandidates keeps the candidates whose image matches one of the patterns: an image
// reference (registry/repo, repo:tag, repo@digest), a prefix ending in * or a pkg:oci URL.
// A shortened digest, as explain shows it, matches the digests it is a prefix of.
// Every pattern must match at least one candidate, so that a typo is not silently ignored.
func FilterCandidates(cs []Candidate, patterns []string) ([]Candidate, error) {
	keep := make([]bool, len(cs))
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		hit := false
		for i, c := range cs {
			for _, t := range c.targets {
				if vex.ProductMatches(expandDigest(p, t.Digest), t) {
					keep[i], hit = true, true
					break
				}
			}
		}
		if !hit {
			return nil, fmt.Errorf("--image %s matches none of the images with the vulnerability:\n%s", p, ListCandidates(cs))
		}
	}
	var out []Candidate
	for i, c := range cs {
		if keep[i] {
			out = append(out, c)
		}
	}
	return out, nil
}

// expandDigest replaces a shortened digest in an image reference (repo@sha256:b5047b9b7684)
// by the full digest it is a prefix of, so that a value copied from explain works.
func expandDigest(ref, full string) string {
	if strings.HasPrefix(ref, "pkg:") {
		return ref
	}
	name, digest, ok := strings.Cut(ref, "@")
	algo, hex, _ := strings.Cut(digest, ":")
	if !ok || full == "" || len(hex) < 7 || len(digest) >= len(full) ||
		!strings.HasPrefix(strings.ToLower(full), strings.ToLower(algo+":"+hex)) {
		return ref
	}
	return name + "@" + full
}

// ListCandidates renders numbered candidates with their packages and containers.
func ListCandidates(cs []Candidate) string {
	var b strings.Builder
	for i, c := range cs {
		fmt.Fprintf(&b, "  [%d] %s  (%s)\n", i+1, c.Image, strings.Join(c.Packages, ", "))
		for _, ct := range c.Containers {
			fmt.Fprintf(&b, "        %s\n", ct)
		}
	}
	return b.String()
}

// SelectCandidates parses an answer like "1,3", "2-4" or "all" to the chosen candidates.
func SelectCandidates(cs []Candidate, answer string) ([]Candidate, error) {
	answer = strings.TrimSpace(strings.ToLower(answer))
	if answer == "all" || answer == "a" {
		return cs, nil
	}
	if answer == "" {
		return nil, errors.New("no image selected")
	}
	chosen := make([]bool, len(cs))
	for _, part := range strings.FieldsFunc(answer, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi, isRange := strings.Cut(part, "-")
		var from, to int
		if _, err := fmt.Sscan(lo, &from); err != nil {
			return nil, fmt.Errorf("invalid selection %q", part)
		}
		to = from
		if isRange {
			if _, err := fmt.Sscan(hi, &to); err != nil {
				return nil, fmt.Errorf("invalid selection %q", part)
			}
		}
		if from < 1 || to > len(cs) || from > to {
			return nil, fmt.Errorf("selection %q out of range 1-%d", part, len(cs))
		}
		for n := from; n <= to; n++ {
			chosen[n-1] = true
		}
	}
	var out []Candidate
	for i, c := range cs {
		if chosen[i] {
			out = append(out, c)
		}
	}
	return out, nil
}

// SuppressPlan is a VEX statement and the findings in the cluster it applies to.
type SuppressPlan struct {
	Statement vex.Statement
	// Containers lists the affected containers as namespace/Kind/name (container).
	Containers []string
	// targets are the findings found in the cluster, used to verify the statement.
	targets []vex.Target
}

// PlanSuppress builds a statement for the chosen candidates.
func PlanSuppress(cs []Candidate, o SuppressOptions) (SuppressPlan, error) {
	id, err := o.validate()
	if err != nil {
		return SuppressPlan{}, err
	}
	if len(cs) == 0 {
		return SuppressPlan{}, errors.New("no image selected")
	}
	plan := SuppressPlan{Statement: newStatement(id, o)}
	aliases, containers := map[string]bool{}, map[string]bool{}
	for _, c := range cs {
		p := vex.Product{ID: c.Product}
		if !o.AnyPackage {
			for _, pkg := range c.Packages {
				p.Subcomponents = append(p.Subcomponents, vex.Component{ID: pkg})
			}
		}
		plan.Statement.Products = append(plan.Statement.Products, p)
		plan.targets = append(plan.targets, c.targets...)
		for _, a := range c.aliases {
			aliases[a] = true
		}
		for _, ct := range c.Containers {
			containers[ct] = true
		}
	}
	delete(aliases, id)
	plan.Statement.Vulnerability.Aliases = sortedKeys(aliases)
	plan.Containers = sortedKeys(containers)
	return plan, vexdoc.ValidateStatement(plan.Statement)
}

// PlanSuppressImages builds a statement for images given by hand, without the cluster.
func PlanSuppressImages(images []string, o SuppressOptions) (SuppressPlan, error) {
	id, err := o.validate()
	if err != nil {
		return SuppressPlan{}, err
	}
	plan := SuppressPlan{Statement: newStatement(id, o)}
	for _, img := range images {
		p := vex.Product{ID: strings.TrimSpace(img)}
		if !o.AnyPackage {
			for _, pkg := range o.Packages {
				p.Subcomponents = append(p.Subcomponents, vex.Component{ID: pkg})
			}
		}
		plan.Statement.Products = append(plan.Statement.Products, p)
	}
	return plan, vexdoc.ValidateStatement(plan.Statement)
}

func newStatement(id string, o SuppressOptions) vex.Statement {
	now := o.Now.UTC().Truncate(time.Second)
	return vex.Statement{
		Vulnerability:   vex.Vulnerability{Name: id},
		Status:          o.Status,
		Justification:   o.Justification,
		ImpactStatement: o.Impact,
		Timestamp:       &now,
	}
}

// Verify checks with the controller's own matcher that the document covers every finding
// the plan was built from, so that a statement is never written that would not take effect.
func (p SuppressPlan) Verify(doc []byte) error {
	d, err := vex.Parse(doc)
	if err != nil {
		return err
	}
	store := vex.NewStore()
	store.Replace(map[string][]*vex.Document{"new": {d}})
	for _, t := range p.targets {
		dec, ok := store.Match(t)
		if !ok || dec.Status != p.Statement.Status {
			return fmt.Errorf("internal error: the statement does not match %s in %s:%s (package %s)",
				t.Vulnerability, t.Image, t.Tag, t.Package)
		}
	}
	return nil
}

// productID renders an image as an OCI package URL, the product form OpenVEX tools share.
func productID(img vexrv1alpha1.Image, pin string) string {
	repo := imageRepository(img)
	name := repo[strings.LastIndex(repo, "/")+1:]
	id := "pkg:oci/" + name
	if pin == PinDigest && img.Digest != "" {
		// The purl spec percent-encodes the colon of the digest (sha256%3A…).
		id += "@" + strings.ReplaceAll(url.PathEscape(img.Digest), ":", "%3A")
	}
	id += "?repository_url=" + repo
	if pin == PinTag && img.Tag != "" {
		id += "&tag=" + url.QueryEscape(img.Tag)
	}
	return id
}

func displayImage(img vexrv1alpha1.Image, pin string) string {
	s := imageRepository(img)
	switch {
	case pin == PinTag && img.Tag != "":
		s += ":" + img.Tag
	case pin == PinDigest && img.Digest != "":
		s += "@" + img.Digest
	}
	return s
}

// imageRepository is registry/repository, with Docker Hub written as docker.io.
func imageRepository(img vexrv1alpha1.Image) string {
	reg := img.Registry
	if reg == "index.docker.io" || reg == "registry-1.docker.io" {
		reg = "docker.io"
	}
	if reg == "" {
		return img.Repository
	}
	return reg + "/" + img.Repository
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
