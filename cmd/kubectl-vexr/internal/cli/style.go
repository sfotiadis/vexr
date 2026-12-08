// Package cli renders VulnerabilityAssessments for the kubectl-vexr plugin. It only reads
// the assessments written by the controller and holds no scoring logic of its own.
package cli

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
)

// Style controls terminal colors. The zero value prints plain text.
type Style struct {
	Color bool
}

const (
	red     = "\x1b[31m"
	yellow  = "\x1b[33m"
	cyan    = "\x1b[36m"
	plain   = "\x1b[39m"
	grey    = "\x1b[90m"
	reset   = "\x1b[0m"
	boldOn  = "\x1b[1m"
	boldOff = "\x1b[22m"
)

func (s Style) wrap(code, text string) string {
	if !s.Color {
		return text
	}
	return code + text + reset
}

// Priority colors a priority (P1..P4, none).
func (s Style) Priority(p string) string {
	switch p {
	case "P1":
		return s.wrap(red, p)
	case "P2":
		return s.wrap(yellow, p)
	case "P3":
		return s.wrap(cyan, p)
	default:
		return s.wrap(plain, p)
	}
}

// Exposure colors an exposure level.
func (s Style) Exposure(e string) string {
	switch e {
	case "internet-observed", "internet":
		return s.wrap(red, e)
	case "network-observed", "network":
		return s.wrap(yellow, e)
	default:
		return s.wrap(plain, e)
	}
}

// Dim prints secondary information.
func (s Style) Dim(text string) string { return s.wrap(grey, text) }

// Bold emphasizes a heading.
func (s Style) Bold(text string) string {
	if !s.Color {
		return text
	}
	return boldOn + text + boldOff
}

// priorityRank orders priorities: P1 first, "none" and unknown values last.
func priorityRank(p string) int {
	switch p {
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3":
		return 3
	case "P4":
		return 4
	default:
		return 5
	}
}

// exposureRank orders exposure levels from most to least exposed.
func exposureRank(e string) int {
	switch e {
	case "internet-observed":
		return 0
	case "internet":
		return 1
	case "network-observed":
		return 2
	case "network":
		return 3
	case "cluster":
		return 4
	case "isolated":
		return 5
	default:
		return 6
	}
}

// ValidPriority reports whether p is one of P1..P4.
func ValidPriority(p string) bool { return priorityRank(p) <= 4 }

func workloadName(a *vexrv1alpha1.VulnerabilityAssessment) string {
	name := a.Assessment.Workload.Kind + "/" + a.Assessment.Workload.Name
	if a.Assessment.Stale {
		name += " (stale)"
	}
	return name
}

// resourceName is the scanned resource (kind/name, e.g. Pod/db-1 or ReplicaSet/web-7d9f),
// or "" if it is the workload itself. Workloads like CloudNativePG clusters or Strimzi pod
// sets have one assessment per pod, which can differ (only the primary may be exposed).
func resourceName(a *vexrv1alpha1.VulnerabilityAssessment) string {
	r, w := a.Assessment.Resource, a.Assessment.Workload
	if r.Name == "" || r.Kind == w.Kind && r.Name == w.Name {
		return ""
	}
	return r.Kind + "/" + r.Name
}

// containerName is the container, with the resource when it is not the workload itself.
func containerName(a *vexrv1alpha1.VulnerabilityAssessment) string {
	if r := resourceName(a); r != "" {
		return a.Assessment.Container + " in " + r
	}
	return a.Assessment.Container
}

func imageName(img vexrv1alpha1.Image) string {
	var b strings.Builder
	if img.Registry != "" && img.Registry != "index.docker.io" {
		b.WriteString(img.Registry + "/")
	}
	b.WriteString(img.Repository)
	if img.Tag != "" {
		b.WriteString(":" + img.Tag)
	}
	if img.Digest != "" {
		d := img.Digest
		if i := strings.Index(d, ":"); i >= 0 && len(d) > i+13 {
			d = d[:i+13]
		}
		b.WriteString("@" + d)
	}
	return b.String()
}

// plural renders a count with a noun, e.g. "1 container", "2 containers".
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// visibleWidth is the number of characters a cell takes on screen, without color codes.
func visibleWidth(s string) int { return utf8.RuneCountInString(ansiRe.ReplaceAllString(s, "")) }

// table prints left-aligned columns separated by two spaces. Unlike text/tabwriter it
// measures cells without their color codes, so colored and plain cells line up.
func table(w io.Writer, indent string, rows [][]string) error {
	var widths []int
	for _, r := range rows {
		for i, c := range r {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], visibleWidth(c))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		b.WriteString(indent)
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-visibleWidth(c)+2))
			}
		}
		if _, err := fmt.Fprintln(w, b.String()); err != nil {
			return err
		}
	}
	return nil
}
