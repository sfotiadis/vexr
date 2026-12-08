package engine

import (
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/sfotiadis/vexr/internal/config"
	trivyv1alpha1 "github.com/sfotiadis/vexr/internal/trivy/v1alpha1"
	"github.com/sfotiadis/vexr/internal/workload"
)

// Image identifies a scanned image.
type Image struct {
	Registry   string
	Repository string
	Tag        string
	Digest     string
}

// Name returns registry/repository.
func (i Image) Name() string {
	if i.Registry == "" {
		return i.Repository
	}
	return i.Registry + "/" + i.Repository
}

// tracked is a parsed report, kept after deletion during the grace period.
type tracked struct {
	key             types.NamespacedName
	resourceVersion string
	resourceKind    string
	resourceName    string
	resourceNS      string
	container       string
	image           Image
	os              trivyv1alpha1.OS
	vulns           []trivyv1alpha1.Vulnerability
	lastSeen        time.Time
	stale           bool
}

// WorkloadContext holds the facts about a workload that influence all of its findings.
type WorkloadContext struct {
	// StaticExposure is the exposure derived from the configuration and cluster objects only.
	StaticExposure string
	// Exposure is the effective exposure (static, raised by Hubble observations).
	Exposure        string
	ExposureReasons []string
	EgressInternet  string
	BlastRadius     string
	BlastReasons    []string
	Criticality     string
}

// Finding is an evaluated vulnerability of one container.
type Finding struct {
	Namespace    string
	WorkloadKind string
	Workload     string
	Container    string
	Image        Image

	// Kind is config.KindVulnerability or config.KindEndOfLife.
	Kind string
	// CVE is the vulnerability ID, or EOSL-<os>-<release> for an end-of-life finding.
	CVE string
	// Aliases are the CVE IDs of a non-CVE ID (GHSA, GO, …), resolved via OSV.
	Aliases          []string
	Package          string
	InstalledVersion string
	FixedVersion     string
	PURL             string
	Title            string

	Severity       string
	Score          float64
	HasScore       bool
	EPSS           float64
	EPSSPercentile float64
	HasEPSS        bool
	KEV            bool
	KEVRansomware  bool
	KEVDueDate     string
	Exploitation   string
	// ExploitationData is "unavailable" if the ID cannot be mapped to a CVE.
	ExploitationData string
	AttackVector     string
	Automatable      string

	Exposure       string
	EgressInternet string
	BlastRadius    string
	Criticality    string

	Priority     config.Priority
	Rule         string
	Reasons      []string
	Suppressed   bool
	SuppressedBy string
}

// identity returns the key used to deduplicate findings across pods/reports of one workload.
func (f *Finding) identity() string {
	return f.Namespace + "|" + f.WorkloadKind + "|" + f.Workload + "|" + f.Container + "|" +
		f.Image.Name() + "|" + f.Image.Tag + "|" + f.CVE + "|" + f.Package + "|" + f.InstalledVersion
}

// ReportResult is the evaluation of one report.
type ReportResult struct {
	Key       types.NamespacedName
	Stale     bool
	Workload  *workload.Workload
	Container string
	Image     Image
	Context   WorkloadContext
	Findings  []*Finding
}

// WorkloadSummary aggregates the findings of a workload.
type WorkloadSummary struct {
	Namespace      string
	Kind           string
	Name           string
	StaticExposure string
	Exposure       string
	EgressInternet string
	BlastRadius    string
	Criticality    string
	Counts         map[config.Priority]int
	Suppressed     int
	// NoExploitationData counts unsuppressed findings without exploitation data.
	NoExploitationData int
}

// ReportCounts counts reports by state.
type ReportCounts struct {
	Active   int
	Stale    int
	Inactive int
	Errors   int
}

// Snapshot is the complete result of one evaluation.
type Snapshot struct {
	EvaluatedAt time.Time
	Duration    time.Duration
	// Findings are deduplicated per workload/container and sorted by urgency.
	Findings  []*Finding
	Workloads []*WorkloadSummary
	Reports   ReportCounts
	// Unscanned lists running containers without a VulnerabilityReport.
	Unscanned []UnscannedContainer
}

// UnscannedContainer is a running container without a VulnerabilityReport.
type UnscannedContainer struct {
	Namespace    string
	WorkloadKind string
	Workload     string
	// Resource is the resource Trivy is expected to scan (e.g. ReplicaSet/web-7d9f).
	Resource  workload.Ref
	Container string
}
