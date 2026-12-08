// Package v1alpha1 contains a minimal, read-only subset of the Trivy Operator API
// (aquasecurity.github.io/v1alpha1). Only the fields vexr needs are modeled, so
// that vexr does not depend on the full trivy-operator module.
//
// +kubebuilder:object:generate=true
// +groupName=aquasecurity.github.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion of the Trivy Operator API.
	GroupVersion = schema.GroupVersion{Group: "aquasecurity.github.io", Version: "v1alpha1"}

	// SchemeBuilder registers the types with a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// Labels set by the Trivy Operator on its reports.
const (
	LabelResourceKind      = "trivy-operator.resource.kind"
	LabelResourceName      = "trivy-operator.resource.name"
	LabelResourceNamespace = "trivy-operator.resource.namespace"
	LabelContainerName     = "trivy-operator.container.name"
)

// +kubebuilder:object:root=true

// VulnerabilityReport is the vulnerability report of a single container image.
type VulnerabilityReport struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Report Report `json:"report"`
}

// +kubebuilder:object:root=true

// VulnerabilityReportList is a list of VulnerabilityReports.
type VulnerabilityReportList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	Items []VulnerabilityReport `json:"items"`
}

// Report is the payload of a VulnerabilityReport.
type Report struct {
	UpdateTimestamp metav1.Time     `json:"updateTimestamp"`
	Registry        Registry        `json:"registry"`
	Artifact        Artifact        `json:"artifact"`
	OS              OS              `json:"os,omitempty"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// OS is the operating system of the scanned image (empty for images without one, e.g.
// distroless static images).
type OS struct {
	// Family is the distribution, e.g. debian, alpine, ubuntu.
	Family string `json:"family,omitempty"`
	// Name is the release, e.g. 11.7.
	Name string `json:"name,omitempty"`
	// EOSL is true if the release has reached its end of service life: the distribution
	// publishes no more security updates for it.
	EOSL bool `json:"eosl,omitempty"`
}

// Registry is the registry an image was pulled from.
type Registry struct {
	Server string `json:"server"`
}

// Artifact identifies the scanned image.
type Artifact struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest,omitempty"`
	Tag        string `json:"tag,omitempty"`
}

// Vulnerability is a single finding in a report.
type Vulnerability struct {
	VulnerabilityID  string   `json:"vulnerabilityID"`
	Resource         string   `json:"resource"`
	InstalledVersion string   `json:"installedVersion"`
	FixedVersion     string   `json:"fixedVersion"`
	Severity         string   `json:"severity"`
	Score            *float64 `json:"score,omitempty"`
	Title            string   `json:"title,omitempty"`
	PrimaryLink      string   `json:"primaryLink,omitempty"`
	PackagePURL      string   `json:"packagePURL,omitempty"`
	Target           string   `json:"target,omitempty"`
	PublishedDate    string   `json:"publishedDate,omitempty"`
	LastModifiedDate string   `json:"lastModifiedDate,omitempty"`
}

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &VulnerabilityReport{}, &VulnerabilityReportList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
