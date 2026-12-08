package config

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func d(v time.Duration) metav1.Duration { return metav1.Duration{Duration: v} }
func ptr[T any](v T) *T                 { return &v }

// Fresh slices for every rule: rules must never share backing arrays, because parsing a
// configuration file decodes into them.
func internetExposure() []string { return []string{ExposureInternetObserved, ExposureInternet} }
func networkExposure() []string  { return []string{ExposureNetworkObserved, ExposureNetwork} }

// DefaultRules is the default decision table. The first matching rule wins.
func DefaultRules() []Rule {
	return []Rule{
		{
			Name:        "kev-internet-remote",
			Description: "Actively exploited (CISA KEV / SSVC), remotely exploitable and reachable from the internet",
			Priority:    P1,
			When:        Match{Exploitation: []string{"active"}, Exposure: internetExposure(), AttackVector: []string{"network"}},
		},
		{
			Name:        "epss-likely-internet-remote",
			Description: "Exploitation likely (EPSS >= 0.5), remotely exploitable and reachable from the internet",
			Priority:    P1,
			When:        Match{MinEPSS: ptr(0.5), Exposure: internetExposure(), AttackVector: []string{"network"}},
		},
		{
			Name:        "kev-internet",
			Description: "Actively exploited and the workload is reachable from the internet (local/adjacent attack vector)",
			Priority:    P2,
			When:        Match{Exploitation: []string{"active"}, Exposure: internetExposure()},
		},
		{
			Name:        "kev-high-blast-radius",
			Description: "Actively exploited in a workload with elevated privileges",
			Priority:    P2,
			When:        Match{Exploitation: []string{"active"}, BlastRadius: []string{"high"}},
		},
		{
			Name:        "kev-internal",
			Description: "Actively exploited, reachable from the internal network or from within the cluster",
			Priority:    P2,
			When:        Match{Exploitation: []string{"active"}, Exposure: append(networkExposure(), ExposureCluster)},
		},
		{
			Name:        "epss-likely-network-remote",
			Description: "Exploitation likely (EPSS >= 0.5), remotely exploitable and reachable from the internal network",
			Priority:    P2,
			When:        Match{MinEPSS: ptr(0.5), Exposure: networkExposure(), AttackVector: []string{"network"}},
		},
		{
			Name:        "poc-internet-severe",
			Description: "Public proof of concept, severe, remotely exploitable and reachable from the internet",
			Priority:    P2,
			When: Match{
				Exploitation: []string{"poc"}, Exposure: internetExposure(),
				Severity: []string{"CRITICAL", "HIGH"}, AttackVector: []string{"network"},
			},
		},
		{
			Name:        "epss-possible-internet-severe",
			Description: "Exploitation possible (EPSS >= 0.1), severe, remotely exploitable and reachable from the internet",
			Priority:    P2,
			When: Match{
				MinEPSS: ptr(0.1), Exposure: internetExposure(),
				Severity: []string{"CRITICAL", "HIGH"}, AttackVector: []string{"network"},
			},
		},
		{
			Name: "critical-internet-remote",
			Description: "Critical, remotely exploitable and reachable from the internet, even without known exploitation: " +
				"new vulnerabilities often have no KEV or EPSS data yet",
			Priority: P2,
			When:     Match{Severity: []string{"CRITICAL"}, Exposure: internetExposure(), AttackVector: []string{"network"}},
		},
		{
			Name: "critical-no-exploitation-data",
			Description: "Critical and reachable from outside the cluster, but the ID cannot be mapped to a CVE " +
				"(e.g. BDSA), so exploitation cannot be assessed",
			Priority: P2,
			When: Match{
				Severity: []string{"CRITICAL"}, ExploitationData: []string{"unavailable"},
				Exposure: append(internetExposure(), networkExposure()...),
			},
		},
		{
			Name:        "high-internet-remote",
			Description: "High severity, remotely exploitable and reachable from the internet, no known exploitation",
			Priority:    P3,
			When:        Match{Severity: []string{"HIGH"}, Exposure: internetExposure(), AttackVector: []string{"network"}},
		},
		{
			Name:        "severe-fixable",
			Description: "Severe and a fix is available: update in the next regular cycle",
			Priority:    P3,
			When:        Match{Severity: []string{"CRITICAL", "HIGH"}, FixAvailable: ptr(true)},
		},
		{
			Name:        "kev-isolated",
			Description: "Actively exploited but the workload is isolated",
			Priority:    P3,
			When:        Match{Exploitation: []string{"active"}},
		},
		{
			Name: "end-of-life-internet",
			Description: "Operating system without security updates, reachable from the internet: " +
				"new vulnerabilities stay unfixed and may not even be detected",
			Priority: P2,
			When:     Match{Kind: []string{KindEndOfLife}, Exposure: internetExposure()},
		},
		{
			Name:        "end-of-life",
			Description: "Operating system without security updates: move to a supported base image",
			Priority:    P3,
			When:        Match{Kind: []string{KindEndOfLife}},
		},
	}
}

// Default returns the default configuration.
func Default() *Config {
	return &Config{
		Engine: EngineConfig{
			Debounce:        d(2 * time.Second),
			MinInterval:     d(15 * time.Second),
			ResyncInterval:  d(10 * time.Minute),
			FeedWaitTimeout: d(10 * time.Minute),
		},
		Reports: ReportsConfig{
			DeletionGracePeriod:   d(2 * time.Hour),
			SkipInactiveWorkloads: true,
			Coverage: CoverageConfig{
				Enabled:     true,
				GracePeriod: d(time.Hour),
			},
		},
		Feeds: FeedsConfig{
			HTTPTimeout: d(2 * time.Minute),
			UserAgent:   "vexr (+https://github.com/sfotiadis/vexr)",
			KEV: FeedConfig{
				Enabled:  true,
				URL:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
				Interval: d(6 * time.Hour),
			},
			EPSS: FeedConfig{
				Enabled:  true,
				URL:      "https://epss.cyentia.com/epss_scores-current.csv.gz",
				Interval: d(12 * time.Hour),
			},
			CVE: CVEFeedConfig{
				Enabled:           true,
				BaseURL:           "https://cveawg.mitre.org/api/cve/",
				RequestsPerSecond: 5,
				Concurrency:       4,
				CacheTTL:          d(7 * 24 * time.Hour),
				NegativeCacheTTL:  d(24 * time.Hour),
				OSVBaseURL:        "https://api.osv.dev/v1/vulns/",
			},
		},
		Exposure: ExposureConfig{
			Enabled:         true,
			Gateways:        Publicness{Mode: "auto", UnknownIsPublic: true},
			Ingresses:       Publicness{Mode: "auto", UnknownIsPublic: true},
			LoadBalancers:   Publicness{Mode: "auto", UnknownIsPublic: true},
			IngressRoutes:   IngressRouteConfig{Publicness: Publicness{Mode: "public", UnknownIsPublic: true}},
			NodePort:        ExposureInternet,
			HostNetwork:     ExposureInternet,
			NetworkPolicies: true,
		},
		Hubble: HubbleConfig{
			Enabled:           false,
			Address:           "hubble-relay.kube-system.svc.cluster.local:80",
			ObservationWindow: d(24 * time.Hour),
			InternetLabels:    []string{"reserved:world", "reserved:world-ipv4", "reserved:world-ipv6"},
			ProxyLabels:       []string{"reserved:ingress"},
			ReconnectBackoff:  d(10 * time.Second),
		},
		Scoring: ScoringConfig{
			DeriveSeverityFromScore: true,
			UnknownAttackVector:     "network",
			Criticality: CriticalityConfig{
				Label:   "vexr.io/criticality",
				Default: "normal",
				Adjust:  map[string]int{"high": -1, "low": 1},
			},
			BlastRadius: BlastRadiusConfig{
				DangerousCapabilities: []string{"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "BPF", "PERFMON", "SYS_RAWIO"},
				HostPathIsHigh:        true,
				RunAsRootIsHigh:       false,
			},
			Rules:           DefaultRules(),
			DefaultPriority: P4,
			EndOfLife:       true,
		},
		VEX: VEXConfig{
			Enabled:           true,
			ConfigMapSelector: "vexr.io/vex=true",
		},
		Metrics: MetricsConfig{
			FindingPriorities: []Priority{P1, P2},
			MaxFindingSeries:  5000,
			IncludeTitle:      true,
			TitleMaxLength:    120,
		},
		Assessments: AssessmentsConfig{
			Enabled:           true,
			IncludePriorities: []Priority{P1, P2, P3},
			IncludeSuppressed: true,
			MaxFindings:       250,
		},
	}
}
