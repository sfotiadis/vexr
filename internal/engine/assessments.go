package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/config"
)

// LabelHighest holds the most urgent priority of an assessment (P1..P4 or none).
const LabelHighest = "vexr.io/highest"

// buildAssessment renders a report result. EvaluatedAt is left empty.
func buildAssessment(cfg *config.AssessmentsConfig, r *ReportResult) vexrv1alpha1.Assessment {
	a := vexrv1alpha1.Assessment{
		Stale:     r.Stale,
		Report:    r.Key.Name,
		Resource:  vexrv1alpha1.ObjectRef{Kind: r.Workload.Resource.Kind, Name: r.Workload.Resource.Name},
		Workload:  vexrv1alpha1.ObjectRef{Kind: r.Workload.Owner.Kind, Name: r.Workload.Owner.Name},
		Container: r.Container,
		Image: vexrv1alpha1.Image{
			Registry: r.Image.Registry, Repository: r.Image.Repository, Tag: r.Image.Tag, Digest: r.Image.Digest,
		},
		Context: vexrv1alpha1.Context{
			Exposure: r.Context.Exposure, StaticExposure: r.Context.StaticExposure,
			ExposureReasons: r.Context.ExposureReasons,
			EgressInternet:  r.Context.EgressInternet,
			BlastRadius:     r.Context.BlastRadius, BlastRadiusReasons: r.Context.BlastReasons,
			Criticality: r.Context.Criticality,
		},
	}

	findings := slices.Clone(r.Findings)
	sort.SliceStable(findings, func(i, j int) bool { return lessFinding(findings[i], findings[j]) })

	// Deduplicate within the report (Trivy may list a CVE once per target/path).
	seen := map[string]bool{}
	best := config.Priority("")
	for _, f := range findings {
		id := f.CVE + "|" + f.Package + "|" + f.InstalledVersion
		if seen[id] {
			continue
		}
		seen[id] = true
		if f.Suppressed {
			a.Summary.Suppressed++
		} else {
			if f.ExploitationData == "unavailable" {
				a.Summary.WithoutExploitationData++
			}
			switch f.Priority {
			case config.P1:
				a.Summary.P1++
			case config.P2:
				a.Summary.P2++
			case config.P3:
				a.Summary.P3++
			case config.P4:
				a.Summary.P4++
			}
			if best == "" || f.Priority.Rank() < best.Rank() {
				best = f.Priority
			}
		}
		include := slices.Contains(cfg.IncludePriorities, f.Priority) && !f.Suppressed ||
			f.Suppressed && cfg.IncludeSuppressed
		if !include {
			continue
		}
		if len(a.Findings) >= cfg.MaxFindings {
			a.FindingsTruncated = true
			continue
		}
		a.Findings = append(a.Findings, toAPIFinding(f))
	}
	a.Summary.Highest = "none"
	if best != "" {
		a.Summary.Highest = string(best)
	}
	return a
}

func toAPIFinding(f *Finding) vexrv1alpha1.Finding {
	out := vexrv1alpha1.Finding{
		ID: f.CVE, Aliases: f.Aliases, Priority: string(f.Priority), Rule: f.Rule,
		Package: f.Package, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion,
		Severity: f.Severity, KEV: f.KEV, KEVRansomware: f.KEVRansomware,
		Exploitation: f.Exploitation, ExploitationData: f.ExploitationData, AttackVector: f.AttackVector, Title: f.Title,
		Reasons: f.Reasons, Suppressed: f.Suppressed, SuppressedBy: f.SuppressedBy,
	}
	if f.Kind == config.KindEndOfLife {
		out.Kind = f.Kind // empty for vulnerabilities, so that existing assessments do not change
	}
	if f.HasScore {
		out.Score = strconv.FormatFloat(f.Score, 'f', 1, 64)
	}
	if f.HasEPSS {
		out.EPSS = strconv.FormatFloat(f.EPSS, 'f', 5, 64)
	}
	return out
}

func hashAssessment(a vexrv1alpha1.Assessment) string {
	a.EvaluatedAt = metav1.Time{}
	data, _ := json.Marshal(a)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:12])
}

// syncAssessments creates, updates and deletes VulnerabilityAssessments to match the results.
func (e *Engine) syncAssessments(ctx context.Context, cfg *config.Config, results []*ReportResult) error {
	var existing vexrv1alpha1.VulnerabilityAssessmentList
	if err := e.Client.List(ctx, &existing, client.MatchingLabels{vexrv1alpha1.LabelManaged: "true"}); err != nil {
		return fmt.Errorf("listing assessments: %w", err)
	}
	current := make(map[types.NamespacedName]*vexrv1alpha1.VulnerabilityAssessment, len(existing.Items))
	for i := range existing.Items {
		a := &existing.Items[i]
		current[types.NamespacedName{Namespace: a.Namespace, Name: a.Name}] = a
	}

	var errs []error
	now := metav1.Now()
	for _, r := range results {
		data := buildAssessment(&cfg.Assessments, r)
		hash := hashAssessment(data)
		data.EvaluatedAt = now
		lbls := map[string]string{vexrv1alpha1.LabelManaged: "true", LabelHighest: data.Summary.Highest}

		cur, ok := current[r.Key]
		delete(current, r.Key)
		if ok {
			if cur.Annotations[vexrv1alpha1.AnnotationHash] == hash {
				continue
			}
			upd := cur.DeepCopy()
			upd.Assessment = data
			upd.Labels = mergeMaps(upd.Labels, lbls)
			upd.Annotations = mergeMaps(upd.Annotations, map[string]string{vexrv1alpha1.AnnotationHash: hash})
			if err := e.Client.Update(ctx, upd); err != nil && !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("updating assessment %s: %w", r.Key, err))
			}
			continue
		}
		obj := &vexrv1alpha1.VulnerabilityAssessment{
			ObjectMeta: metav1.ObjectMeta{
				Name: r.Key.Name, Namespace: r.Key.Namespace, Labels: lbls,
				Annotations: map[string]string{vexrv1alpha1.AnnotationHash: hash},
			},
			Assessment: data,
		}
		if err := e.Client.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			errs = append(errs, fmt.Errorf("creating assessment %s: %w", r.Key, err))
		}
	}
	for key, a := range current {
		if err := e.Client.Delete(ctx, a); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("deleting assessment %s: %w", key, err))
		}
	}
	return errors.Join(errs...)
}

func mergeMaps(dst, src map[string]string) map[string]string {
	if dst == nil {
		dst = map[string]string{}
	}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
