// Package config contains the vexr configuration file model, its defaults and validation.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// Priority is one of P1 (most urgent) to P4.
type Priority string

// Priorities.
const (
	P1 Priority = "P1"
	P2 Priority = "P2"
	P3 Priority = "P3"
	P4 Priority = "P4"
)

// AllPriorities lists all priorities, most urgent first.
var AllPriorities = []Priority{P1, P2, P3, P4}

// Rank returns 1 for P1 … 4 for P4 and 0 for invalid priorities.
func (p Priority) Rank() int {
	switch p {
	case P1:
		return 1
	case P2:
		return 2
	case P3:
		return 3
	case P4:
		return 4
	}
	return 0
}

// Valid reports whether p is a known priority.
func (p Priority) Valid() bool { return p.Rank() > 0 }

// Shift moves the priority by delta steps (negative = more urgent), clamped to P1..P4.
func (p Priority) Shift(delta int) Priority {
	r := min(max(p.Rank()+delta, 1), 4)
	return AllPriorities[r-1]
}

// Exposure levels, from most to least exposed.
const (
	// ExposureInternetObserved: traffic from public IPs was observed by Hubble.
	ExposureInternetObserved = "internet-observed"
	// ExposureInternet: statically reachable from the internet.
	ExposureInternet = "internet"
	// ExposureNetworkObserved: traffic from outside the cluster (private IPs, e.g. LAN or VPN) was observed.
	ExposureNetworkObserved = "network-observed"
	// ExposureNetwork: reachable from the internal network outside the cluster (LAN, VPN, corporate network).
	ExposureNetwork = "network"
	// ExposureCluster: only reachable from within the cluster.
	ExposureCluster = "cluster"
	// ExposureIsolated: all ingress denied by policy.
	ExposureIsolated = "isolated"
)

// Kinds of findings.
const (
	// KindVulnerability is a vulnerability reported by Trivy.
	KindVulnerability = "vulnerability"
	// KindEndOfLife is an image whose operating system has reached its end of service life.
	KindEndOfLife = "end-of-life"
)

// Enumerations used by rules and the scorer.
var (
	KindValues           = []string{KindVulnerability, KindEndOfLife}
	ExposureValues       = []string{ExposureInternetObserved, ExposureInternet, ExposureNetworkObserved, ExposureNetwork, ExposureCluster, ExposureIsolated}
	ExploitationValues   = []string{"active", "poc", "none"}
	SeverityValues       = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
	AttackVectorValues   = []string{"network", "adjacent", "local", "physical", "unknown"}
	BlastRadiusValues    = []string{"high", "normal"}
	EgressValues         = []string{"observed", "not-observed", "unknown"}
	AutomatableValues    = []string{"yes", "no", "unknown"}
	TechnicalImpactValue = []string{"total", "partial", "unknown"}
	// ExploitationDataValues: "unavailable" means the ID cannot be mapped to a CVE (e.g. BDSA),
	// so KEV, EPSS and CVE records cannot say anything about exploitation.
	ExploitationDataValues = []string{"available", "unavailable"}
	ExposureSettingValue   = []string{ExposureInternet, ExposureNetwork, ExposureCluster}
	PublicnessModes        = []string{"auto", "public", "private"}
)

// Config is the vexr configuration file.
type Config struct {
	Engine      EngineConfig      `json:"engine"`
	Reports     ReportsConfig     `json:"reports"`
	Feeds       FeedsConfig       `json:"feeds"`
	Exposure    ExposureConfig    `json:"exposure"`
	Hubble      HubbleConfig      `json:"hubble"`
	Scoring     ScoringConfig     `json:"scoring"`
	Exceptions  []Exception       `json:"exceptions"`
	VEX         VEXConfig         `json:"vex"`
	Metrics     MetricsConfig     `json:"metrics"`
	Assessments AssessmentsConfig `json:"assessments"`
}

// EngineConfig controls when evaluations run.
type EngineConfig struct {
	// Debounce is the time to wait after a change before evaluating, to batch bursts of events.
	Debounce metav1.Duration `json:"debounce"`
	// MinInterval is the minimum time between two evaluations.
	MinInterval metav1.Duration `json:"minInterval"`
	// ResyncInterval forces a full evaluation periodically.
	ResyncInterval metav1.Duration `json:"resyncInterval"`
	// FeedWaitTimeout is how long the first evaluation waits for the enabled KEV and EPSS feeds
	// after startup. Evaluating without them would rate actively exploited vulnerabilities too low.
	FeedWaitTimeout metav1.Duration `json:"feedWaitTimeout"`
}

// ReportsConfig controls which reports are processed.
type ReportsConfig struct {
	// DeletionGracePeriod keeps findings of a deleted report (e.g. Trivy report TTL)
	// while the workload still exists, to avoid alerts resolving and re-firing.
	DeletionGracePeriod metav1.Duration `json:"deletionGracePeriod"`
	// SkipInactiveWorkloads ignores reports of workloads without running replicas
	// (e.g. old ReplicaSets after a rollout).
	SkipInactiveWorkloads bool `json:"skipInactiveWorkloads"`
	// Namespaces filters reports by namespace. Empty include means all namespaces.
	Namespaces NamespaceFilter `json:"namespaces"`
	// Coverage reports running containers without a VulnerabilityReport, so that "no findings"
	// cannot be mistaken for "not scanned".
	Coverage CoverageConfig `json:"coverage"`
}

// CoverageConfig configures the detection of unscanned containers.
type CoverageConfig struct {
	Enabled bool `json:"enabled"`
	// GracePeriod gives Trivy time to scan new pods before they count as unscanned.
	GracePeriod metav1.Duration `json:"gracePeriod"`
	// ExcludeNamespaces are not checked (e.g. namespaces excluded from Trivy scanning on purpose).
	ExcludeNamespaces []string `json:"excludeNamespaces"`
}

// NamespaceFilter selects namespaces.
type NamespaceFilter struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// Matches reports whether ns passes the filter.
func (f NamespaceFilter) Matches(ns string) bool {
	if slices.Contains(f.Exclude, ns) {
		return false
	}
	return len(f.Include) == 0 || slices.Contains(f.Include, ns)
}

// FeedsConfig configures external data sources.
type FeedsConfig struct {
	HTTPTimeout metav1.Duration `json:"httpTimeout"`
	UserAgent   string          `json:"userAgent"`
	KEV         FeedConfig      `json:"kev"`
	EPSS        FeedConfig      `json:"epss"`
	CVE         CVEFeedConfig   `json:"cve"`
}

// FeedConfig configures a bulk feed.
type FeedConfig struct {
	Enabled  bool            `json:"enabled"`
	URL      string          `json:"url"`
	Interval metav1.Duration `json:"interval"`
}

// CVEFeedConfig configures per-CVE lookups (attack vector, CISA SSVC data).
type CVEFeedConfig struct {
	Enabled bool `json:"enabled"`
	// BaseURL is the CVE record endpoint; the CVE ID is appended.
	BaseURL           string          `json:"baseURL"`
	RequestsPerSecond float64         `json:"requestsPerSecond"`
	Concurrency       int             `json:"concurrency"`
	CacheTTL          metav1.Duration `json:"cacheTTL"`
	NegativeCacheTTL  metav1.Duration `json:"negativeCacheTTL"`
	// CacheFile persists the lookup cache across restarts (optional, e.g. on an emptyDir or PVC).
	CacheFile string `json:"cacheFile"`
	// OSVBaseURL is used for non-CVE IDs (GHSA, GO, RUSTSEC, …) to find their CVE aliases, so that
	// KEV, EPSS and CVE records apply to them too. Empty disables alias lookups.
	OSVBaseURL string `json:"osvBaseURL"`
}

// ExposureConfig configures the static exposure analysis.
type ExposureConfig struct {
	Enabled bool `json:"enabled"`
	// Gateways decides which Gateway API Gateways are reachable from the internet. Gateways that are
	// not public are internal entry points: their backends are exposed to the network.
	Gateways Publicness `json:"gateways"`
	// Ingresses decides which Ingresses are reachable from the internet.
	Ingresses Publicness `json:"ingresses"`
	// LoadBalancers decides which Services of type LoadBalancer are reachable from the internet.
	LoadBalancers Publicness `json:"loadBalancers"`
	// IngressRoutes decides which Traefik IngressRoutes (HTTP, TCP, UDP) are reachable from the
	// internet. The class is the kubernetes.io/ingress.class annotation of the IngressRoute.
	IngressRoutes IngressRouteConfig `json:"ingressRoutes"`
	// NodePort is the exposure of NodePort services: internet, network or cluster.
	NodePort string `json:"nodePort"`
	// HostNetwork is the exposure of pods using hostNetwork or hostPort: internet, network or cluster.
	HostNetwork string `json:"hostNetwork"`
	// NetworkPolicies enables evaluating NetworkPolicies and Cilium policies.
	NetworkPolicies bool `json:"networkPolicies"`
	// PrivateCIDRs are additional non-internet address ranges (RFC1918, CGNAT, ULA etc. are built in).
	PrivateCIDRs []string `json:"privateCIDRs"`
}

// IngressRouteConfig decides whether Traefik IngressRoutes are public.
type IngressRouteConfig struct {
	Publicness `json:",inline"`
	// PrivateEntryPoints are Traefik entry points that are only reachable internally. A route whose
	// entry points are all private is internal (checked after the class lists, before mode).
	PrivateEntryPoints []string `json:"privateEntryPoints"`
}

// Publicness decides whether an entry point (Gateway, Ingress, LoadBalancer) is public.
// Evaluation order: private, public, privateClasses, publicClasses, mode.
type Publicness struct {
	// Mode is auto (decide by address), public or private.
	Mode string `json:"mode"`
	// Public lists objects as namespace/name that are always public.
	Public []string `json:"public"`
	// Private lists objects as namespace/name that are never public.
	Private []string `json:"private"`
	// PublicClasses lists (gateway/ingress/loadBalancer) class names that are public.
	PublicClasses []string `json:"publicClasses"`
	// PrivateClasses lists class names that are not public.
	PrivateClasses []string `json:"privateClasses"`
	// UnknownIsPublic is used in auto mode if no address is known yet.
	UnknownIsPublic bool `json:"unknownIsPublic"`
}

// HubbleConfig configures the Hubble Relay connection.
type HubbleConfig struct {
	Enabled bool      `json:"enabled"`
	Address string    `json:"address"`
	TLS     TLSConfig `json:"tls"`
	// ObservationWindow is how long an observed flow counts.
	ObservationWindow metav1.Duration `json:"observationWindow"`
	// InternetLabels identify the internet as source/destination of a flow.
	InternetLabels []string `json:"internetLabels"`
	// ProxyLabels identify an ingress proxy (e.g. Cilium's Gateway API/Ingress envoy).
	// Traffic from such a proxy to a workload that is already statically internet-exposed
	// via a route upgrades it to internet-observed.
	ProxyLabels      []string        `json:"proxyLabels"`
	ReconnectBackoff metav1.Duration `json:"reconnectBackoff"`
}

// TLSConfig configures TLS for gRPC.
type TLSConfig struct {
	Enabled            bool   `json:"enabled"`
	CAFile             string `json:"caFile"`
	CertFile           string `json:"certFile"`
	KeyFile            string `json:"keyFile"`
	ServerName         string `json:"serverName"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
}

// ScoringConfig configures the prioritization.
type ScoringConfig struct {
	// DeriveSeverityFromScore uses the CVSS score if Trivy reports severity UNKNOWN.
	DeriveSeverityFromScore bool `json:"deriveSeverityFromScore"`
	// UnknownAttackVector is assumed if no CVSS vector is known.
	UnknownAttackVector string            `json:"unknownAttackVector"`
	Criticality         CriticalityConfig `json:"criticality"`
	BlastRadius         BlastRadiusConfig `json:"blastRadius"`
	// Rules are evaluated in order; the first matching rule determines the priority.
	Rules []Rule `json:"rules"`
	// DefaultPriority applies if no rule matches.
	DefaultPriority Priority `json:"defaultPriority"`
	// EndOfLife reports every image whose operating system has reached its end of service
	// life (Trivy's eosl flag) as a finding of kind end-of-life.
	EndOfLife bool `json:"endOfLife"`
}

// CriticalityConfig reads a namespace label to adjust priorities.
type CriticalityConfig struct {
	// Label is the namespace label holding the criticality.
	Label string `json:"label"`
	// Default is used if the label is missing.
	Default string `json:"default"`
	// Adjust maps criticality values to priority shifts (-1 = one step more urgent).
	Adjust map[string]int `json:"adjust"`
}

// BlastRadiusConfig defines which pod settings count as a high blast radius.
type BlastRadiusConfig struct {
	DangerousCapabilities []string `json:"dangerousCapabilities"`
	HostPathIsHigh        bool     `json:"hostPathIsHigh"`
	RunAsRootIsHigh       bool     `json:"runAsRootIsHigh"`
}

// Rule maps a set of conditions to a priority.
type Rule struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Priority    Priority `json:"priority"`
	When        Match    `json:"when"`
}

// Match is a set of conditions. All set conditions must match (AND); list values match
// if the value is one of the list entries (OR).
type Match struct {
	// Kind is the kind of finding (vulnerability, end-of-life). A rule without kind applies
	// to vulnerabilities only, so that rules written for vulnerabilities never match an
	// end-of-life finding by accident.
	Kind              []string `json:"kind,omitempty"`
	Exploitation      []string `json:"exploitation,omitempty"`
	Exposure          []string `json:"exposure,omitempty"`
	Severity          []string `json:"severity,omitempty"`
	AttackVector      []string `json:"attackVector,omitempty"`
	BlastRadius       []string `json:"blastRadius,omitempty"`
	Criticality       []string `json:"criticality,omitempty"`
	EgressInternet    []string `json:"egressInternet,omitempty"`
	Automatable       []string `json:"automatable,omitempty"`
	TechnicalImpact   []string `json:"technicalImpact,omitempty"`
	ExploitationData  []string `json:"exploitationData,omitempty"`
	FixAvailable      *bool    `json:"fixAvailable,omitempty"`
	KEV               *bool    `json:"kev,omitempty"`
	KEVRansomware     *bool    `json:"kevRansomware,omitempty"`
	MinEPSS           *float64 `json:"minEPSS,omitempty"`
	MinEPSSPercentile *float64 `json:"minEPSSPercentile,omitempty"`
	MinScore          *float64 `json:"minScore,omitempty"`
}

// Exception changes the outcome for matching findings. Empty fields match everything.
type Exception struct {
	// CVE is the vulnerability ID (required).
	CVE          string `json:"cve"`
	Namespace    string `json:"namespace,omitempty"`
	WorkloadKind string `json:"workloadKind,omitempty"`
	Workload     string `json:"workload,omitempty"`
	Container    string `json:"container,omitempty"`
	// Image matches registry/repository; a trailing * matches as prefix.
	Image   string `json:"image,omitempty"`
	Package string `json:"package,omitempty"`
	// Action is suppress or setPriority.
	Action   string   `json:"action"`
	Priority Priority `json:"priority,omitempty"`
	// Until is an optional expiry date (YYYY-MM-DD or RFC3339). Expired exceptions are ignored.
	Until  string `json:"until,omitempty"`
	Reason string `json:"reason"`

	until time.Time
}

// Expiry returns the parsed Until value (zero if unset).
func (e *Exception) Expiry() time.Time { return e.until }

// VEXConfig configures OpenVEX documents.
type VEXConfig struct {
	Enabled bool `json:"enabled"`
	// ConfigMapSelector is a label selector for ConfigMaps containing OpenVEX JSON documents.
	ConfigMapSelector string `json:"configMapSelector"`
	// Files are additional OpenVEX documents read from disk.
	Files []string `json:"files"`
}

// MetricsConfig configures the Prometheus metrics.
type MetricsConfig struct {
	// FindingPriorities are exported as individual vexr_finding series. Others are only counted.
	FindingPriorities []Priority `json:"findingPriorities"`
	// MaxFindingSeries caps the number of vexr_finding series (most urgent first).
	MaxFindingSeries int  `json:"maxFindingSeries"`
	IncludeTitle     bool `json:"includeTitle"`
	TitleMaxLength   int  `json:"titleMaxLength"`
}

// AssessmentsConfig configures the VulnerabilityAssessment resources.
type AssessmentsConfig struct {
	Enabled bool `json:"enabled"`
	// IncludePriorities are listed as findings in the assessment (all are counted).
	IncludePriorities []Priority `json:"includePriorities"`
	IncludeSuppressed bool       `json:"includeSuppressed"`
	// MaxFindings caps the findings per assessment to stay well below the etcd object size limit.
	MaxFindings int `json:"maxFindings"`
}

// Load reads a configuration file. An empty path returns the defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, cfg.Validate()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	return Parse(data)
}

// Parse parses configuration YAML on top of the defaults. Maps are merged with the defaults;
// lists, including scoring.rules, replace them.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	// Decoding a list into an existing slice of structs merges each element with the default at
	// the same index. A rule list from the file must replace the default rules entirely.
	var raw struct {
		Scoring map[string]any `json:"scoring"`
	}
	if err := yaml.Unmarshal(data, &raw); err == nil {
		if _, ok := raw.Scoring["rules"]; ok {
			cfg.Scoring.Rules = nil
		}
	}
	if err := yaml.UnmarshalStrict(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// PrivatePrefixes returns the built-in and configured private address ranges.
func (c *ExposureConfig) PrivatePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(defaultPrivateCIDRs)+len(c.PrivateCIDRs))
	for _, s := range append(slices.Clone(defaultPrivateCIDRs), c.PrivateCIDRs...) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

var defaultPrivateCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
	"::1/128", "fc00::/7", "fe80::/10",
}

// Validate checks the configuration and prepares derived values.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	positive := map[string]metav1.Duration{
		"engine.minInterval":           c.Engine.MinInterval,
		"engine.resyncInterval":        c.Engine.ResyncInterval,
		"engine.feedWaitTimeout":       c.Engine.FeedWaitTimeout,
		"reports.coverage.gracePeriod": c.Reports.Coverage.GracePeriod,
		"feeds.httpTimeout":            c.Feeds.HTTPTimeout,
		"feeds.kev.interval":           c.Feeds.KEV.Interval,
		"feeds.epss.interval":          c.Feeds.EPSS.Interval,
		"feeds.cve.cacheTTL":           c.Feeds.CVE.CacheTTL,
		"feeds.cve.negativeCacheTTL":   c.Feeds.CVE.NegativeCacheTTL,
		"hubble.observationWindow":     c.Hubble.ObservationWindow,
		"hubble.reconnectBackoff":      c.Hubble.ReconnectBackoff,
	}
	for name, d := range positive {
		if d.Duration <= 0 {
			add("%s must be > 0", name)
		}
	}
	if c.Feeds.CVE.Enabled && (c.Feeds.CVE.RequestsPerSecond <= 0 || c.Feeds.CVE.Concurrency <= 0) {
		add("feeds.cve.requestsPerSecond and feeds.cve.concurrency must be > 0")
	}
	if c.Hubble.Enabled && c.Hubble.Address == "" {
		add("hubble.address is required when hubble is enabled")
	}

	if !slices.Contains(ExposureSettingValue, c.Exposure.NodePort) {
		add("exposure.nodePort must be one of %v", ExposureSettingValue)
	}
	if !slices.Contains(ExposureSettingValue, c.Exposure.HostNetwork) {
		add("exposure.hostNetwork must be one of %v", ExposureSettingValue)
	}
	for name, p := range map[string]Publicness{
		"gateways": c.Exposure.Gateways, "ingresses": c.Exposure.Ingresses,
		"loadBalancers": c.Exposure.LoadBalancers, "ingressRoutes": c.Exposure.IngressRoutes.Publicness,
	} {
		if !slices.Contains(PublicnessModes, p.Mode) {
			add("exposure.%s.mode must be one of %v", name, PublicnessModes)
		}
	}
	for _, s := range c.Exposure.PrivateCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			add("exposure.privateCIDRs: %v", err)
		}
	}

	if !slices.Contains(AttackVectorValues, c.Scoring.UnknownAttackVector) {
		add("scoring.unknownAttackVector must be one of %v", AttackVectorValues)
	}
	if !c.Scoring.DefaultPriority.Valid() {
		add("scoring.defaultPriority must be one of %v", AllPriorities)
	}
	seen := map[string]bool{}
	for i, r := range c.Scoring.Rules {
		if r.Name == "" {
			add("scoring.rules[%d]: name is required", i)
		}
		if seen[r.Name] {
			add("scoring.rules[%d]: duplicate name %q", i, r.Name)
		}
		seen[r.Name] = true
		if !r.Priority.Valid() {
			add("scoring.rules[%d] (%s): invalid priority %q", i, r.Name, r.Priority)
		}
		for field, vals := range map[string]struct {
			got     []string
			allowed []string
		}{
			"kind":             {r.When.Kind, KindValues},
			"exploitation":     {r.When.Exploitation, ExploitationValues},
			"exposure":         {r.When.Exposure, ExposureValues},
			"severity":         {r.When.Severity, SeverityValues},
			"attackVector":     {r.When.AttackVector, AttackVectorValues},
			"blastRadius":      {r.When.BlastRadius, BlastRadiusValues},
			"egressInternet":   {r.When.EgressInternet, EgressValues},
			"automatable":      {r.When.Automatable, AutomatableValues},
			"technicalImpact":  {r.When.TechnicalImpact, TechnicalImpactValue},
			"exploitationData": {r.When.ExploitationData, ExploitationDataValues},
		} {
			for _, v := range vals.got {
				if !slices.Contains(vals.allowed, v) {
					add("scoring.rules[%d] (%s): %s value %q must be one of %v", i, r.Name, field, v, vals.allowed)
				}
			}
		}
	}

	for i := range c.Exceptions {
		e := &c.Exceptions[i]
		if e.CVE == "" {
			add("exceptions[%d]: cve is required", i)
		}
		if e.Reason == "" {
			add("exceptions[%d]: reason is required", i)
		}
		switch e.Action {
		case "suppress":
		case "setPriority":
			if !e.Priority.Valid() {
				add("exceptions[%d]: setPriority needs a valid priority", i)
			}
		default:
			add("exceptions[%d]: action must be suppress or setPriority", i)
		}
		if e.Until != "" {
			t, err := parseDate(e.Until)
			if err != nil {
				add("exceptions[%d]: until: %v", i, err)
			}
			e.until = t
		}
	}

	for _, p := range c.Metrics.FindingPriorities {
		if !p.Valid() {
			add("metrics.findingPriorities: invalid priority %q", p)
		}
	}
	for _, p := range c.Assessments.IncludePriorities {
		if !p.Valid() {
			add("assessments.includePriorities: invalid priority %q", p)
		}
	}
	if c.Metrics.MaxFindingSeries < 0 || c.Assessments.MaxFindings < 0 {
		add("metrics.maxFindingSeries and assessments.maxFindings must be >= 0")
	}
	return errors.Join(errs...)
}

func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date %q (want YYYY-MM-DD or RFC3339)", s)
	}
	// A date-only expiry is valid until the end of that day (UTC).
	return t.Add(24 * time.Hour), nil
}
