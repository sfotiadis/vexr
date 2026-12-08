// Package vex parses OpenVEX documents and matches their statements against findings.
//
// Statements with status not_affected or fixed suppress matching findings. Products are
// matched against the scanned image, subcomponents against the vulnerable package.
package vex

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Statuses defined by OpenVEX.
const (
	StatusNotAffected        = "not_affected"
	StatusAffected           = "affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
)

// Document is an OpenVEX document (v0.0.1 and v0.2.0 are supported).
type Document struct {
	ID         string      `json:"@id"`
	Author     string      `json:"author"`
	Timestamp  time.Time   `json:"timestamp"`
	Statements []Statement `json:"statements"`
}

// Statement is an OpenVEX statement.
type Statement struct {
	Vulnerability   Vulnerability `json:"vulnerability"`
	Products        []Product     `json:"products"`
	Status          string        `json:"status"`
	Justification   string        `json:"justification,omitempty"`
	ImpactStatement string        `json:"impact_statement,omitempty"`
	Timestamp       *time.Time    `json:"timestamp,omitempty"`
}

// Vulnerability identifies the vulnerability of a statement.
type Vulnerability struct {
	Name    string   `json:"name"`
	Aliases []string `json:"aliases,omitempty"`
}

// UnmarshalJSON accepts the v0.0.1 string form and the v0.2.0 object form.
func (v *Vulnerability) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v.Name = s
		return nil
	}
	type plain Vulnerability
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if p.Name == "" {
		var withID struct {
			ID string `json:"@id"`
		}
		_ = json.Unmarshal(b, &withID)
		p.Name = withID.ID
	}
	*v = Vulnerability(p)
	return nil
}

// Product is a product (image) with optional subcomponents (packages).
type Product struct {
	ID            string      `json:"@id"`
	Subcomponents []Component `json:"subcomponents,omitempty"`
}

// UnmarshalJSON accepts the v0.0.1 string form and the v0.2.0 object form.
func (p *Product) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		p.ID = s
		return nil
	}
	type plain Product
	var pp plain
	if err := json.Unmarshal(b, &pp); err != nil {
		return err
	}
	*p = Product(pp)
	return nil
}

// Component is a subcomponent.
type Component struct {
	ID string `json:"@id"`
}

// UnmarshalJSON accepts string and object forms.
func (c *Component) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		c.ID = s
		return nil
	}
	var o struct {
		ID string `json:"@id"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	c.ID = o.ID
	return nil
}

// Parse parses an OpenVEX JSON document.
func Parse(data []byte) (*Document, error) {
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing OpenVEX document: %w", err)
	}
	if len(doc.Statements) == 0 {
		return nil, fmt.Errorf("OpenVEX document %q has no statements", doc.ID)
	}
	return &doc, nil
}

// Target describes a finding for matching.
type Target struct {
	Vulnerability string
	// Image is registry/repository, e.g. ghcr.io/cloudnative-pg/postgresql.
	Image  string
	Tag    string
	Digest string
	// Package is the package name and PURL of the vulnerable package.
	Package string
	PURL    string
}

// Decision is the result of a VEX match.
type Decision struct {
	Status        string
	Justification string
	Source        string
}

// Suppresses reports whether the decision suppresses the finding.
func (d Decision) Suppresses() bool {
	return d.Status == StatusNotAffected || d.Status == StatusFixed
}

type indexedStatement struct {
	Statement
	source string
	ts     time.Time
}

// Store holds the statements of all loaded documents, indexed by vulnerability.
type Store struct {
	mu      sync.RWMutex
	sources map[string][]*Document
	index   map[string][]indexedStatement
}

// NewStore creates an empty store.
func NewStore() *Store {
	return &Store{sources: map[string][]*Document{}, index: map[string][]indexedStatement{}}
}

// Replace sets all documents at once (source name → documents) and rebuilds the index.
func (s *Store) Replace(sources map[string][]*Document) {
	index := map[string][]indexedStatement{}
	for src, docs := range sources {
		for _, d := range docs {
			for _, st := range d.Statements {
				ts := d.Timestamp
				if st.Timestamp != nil {
					ts = *st.Timestamp
				}
				is := indexedStatement{Statement: st, source: src, ts: ts}
				for _, id := range append([]string{st.Vulnerability.Name}, st.Vulnerability.Aliases...) {
					if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
						index[id] = append(index[id], is)
					}
				}
			}
		}
	}
	for id := range index {
		sort.SliceStable(index[id], func(i, j int) bool { return index[id][i].ts.Before(index[id][j].ts) })
	}
	s.mu.Lock()
	s.sources, s.index = sources, index
	s.mu.Unlock()
}

// Statements returns the number of indexed statements.
func (s *Store) Statements() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, v := range s.index {
		n += len(v)
	}
	return n
}

// Match returns the decision of the latest matching statement.
func (s *Store) Match(t Target) (Decision, bool) {
	s.mu.RLock()
	stmts := s.index[strings.ToUpper(t.Vulnerability)]
	s.mu.RUnlock()
	var (
		dec   Decision
		found bool
	)
	for _, st := range stmts { // sorted by time; the latest match wins
		if statementMatches(st.Statement, t) {
			dec = Decision{Status: st.Status, Justification: st.Justification, Source: st.source}
			found = true
		}
	}
	return dec, found
}

func statementMatches(st Statement, t Target) bool {
	if len(st.Products) == 0 {
		return true
	}
	for _, p := range st.Products {
		if !productMatches(p.ID, t) {
			continue
		}
		if len(p.Subcomponents) == 0 {
			return true
		}
		for _, c := range p.Subcomponents {
			if componentMatches(c.ID, t) {
				return true
			}
		}
	}
	return false
}

// ProductMatches reports whether a product ID (image reference, prefix or pkg:oci URL)
// matches the image of a target, as for a statement.
func ProductMatches(id string, t Target) bool { return productMatches(id, t) }

// productMatches matches a product ID against the image. Supported forms:
//   - pkg:oci/<name>@<digest>?repository_url=<registry/repo>&tag=<tag>
//   - registry/repo, registry/repo:tag, registry/repo@sha256:…, registry/prefix/*
//   - * (all images)
func productMatches(id string, t Target) bool {
	id = strings.TrimSpace(id)
	switch {
	case id == "*":
		return true
	case strings.HasPrefix(id, "pkg:"):
		p, err := parsePURL(id)
		if err != nil || p.typ != "oci" {
			return false
		}
		if p.version != "" && !strings.EqualFold(p.version, t.Digest) {
			return false
		}
		if tag := p.qualifiers.Get("tag"); tag != "" && tag != t.Tag {
			return false
		}
		if repo := p.qualifiers.Get("repository_url"); repo != "" {
			return normalizeImage(repo) == normalizeImage(t.Image)
		}
		return p.name == lastSegment(t.Image)
	}

	ref, digest, _ := strings.Cut(id, "@")
	if digest != "" && !strings.EqualFold(digest, t.Digest) {
		return false
	}
	name, tag := ref, ""
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	if tag != "" && tag != t.Tag {
		return false
	}
	if prefix, ok := strings.CutSuffix(name, "*"); ok {
		return strings.HasPrefix(normalizeImage(t.Image), normalizeImage(prefix))
	}
	return normalizeImage(name) == normalizeImage(t.Image)
}

func componentMatches(id string, t Target) bool {
	id = strings.TrimSpace(id)
	if !strings.HasPrefix(id, "pkg:") {
		return id == t.Package
	}
	want, err := parsePURL(id)
	if err != nil {
		return false
	}
	if t.PURL == "" {
		return want.name == t.Package
	}
	got, err := parsePURL(t.PURL)
	if err != nil {
		return false
	}
	if want.typ != got.typ || want.name != got.name {
		return false
	}
	if want.namespace != "" && want.namespace != got.namespace {
		return false
	}
	return want.version == "" || want.version == got.version
}

// normalizeImage lower-cases and expands Docker Hub short names.
func normalizeImage(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/")
	if strings.HasPrefix(s, "index.docker.io/") {
		s = "docker.io/" + strings.TrimPrefix(s, "index.docker.io/")
	}
	first, _, hasSlash := strings.Cut(s, "/")
	if !hasSlash || (!strings.ContainsAny(first, ".:") && first != "localhost") {
		s = "docker.io/" + s
	}
	if parts := strings.Split(s, "/"); len(parts) == 2 && parts[0] == "docker.io" {
		s = "docker.io/library/" + parts[1]
	}
	return s
}

func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return strings.ToLower(s[i+1:])
	}
	return strings.ToLower(s)
}

type purl struct {
	typ, namespace, name, version string
	qualifiers                    url.Values
}

// parsePURL is a minimal package URL parser sufficient for matching.
func parsePURL(s string) (purl, error) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return purl{}, fmt.Errorf("not a purl: %s", s)
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, q, _ := strings.Cut(rest, "?")
	var p purl
	p.qualifiers, _ = url.ParseQuery(q)
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		p.version, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 {
		return purl{}, fmt.Errorf("invalid purl: %s", s)
	}
	p.typ = strings.ToLower(parts[0])
	p.name, _ = url.PathUnescape(parts[len(parts)-1])
	ns := slices.Clone(parts[1 : len(parts)-1])
	for i := range ns {
		ns[i], _ = url.PathUnescape(ns[i])
	}
	p.namespace = strings.Join(ns, "/")
	return p, nil
}
