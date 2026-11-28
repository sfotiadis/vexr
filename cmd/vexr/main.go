// Command vexr prioritizes Trivy Operator vulnerability reports using CISA KEV, EPSS,
// CVE records, network exposure (Gateway API, Ingress, Services, Cilium) and Hubble flows,
// and exports the result as Prometheus metrics and VulnerabilityAssessment resources.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	vexrv1alpha1 "github.com/sfotiadis/vexr/api/v1alpha1"
	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/engine"
	"github.com/sfotiadis/vexr/internal/feeds"
	"github.com/sfotiadis/vexr/internal/hubble"
	"github.com/sfotiadis/vexr/internal/metrics"
	"github.com/sfotiadis/vexr/internal/netutil"
	trivyv1alpha1 "github.com/sfotiadis/vexr/internal/trivy/v1alpha1"
	"github.com/sfotiadis/vexr/internal/workload"
)

// Set at build time via -ldflags "-X main.version=… -X main.commit=…".
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	var (
		configPath    string
		metricsAddr   string
		probeAddr     string
		leaderElect   bool
		leaderElectNS string
		validateOnly  bool
	)
	flag.StringVar(&configPath, "config", "", "Path to the configuration file (YAML). Defaults are used if empty.")
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "Address of the Prometheus metrics endpoint.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Address of the health probe endpoint.")
	flag.BoolVar(&leaderElect, "leader-elect", false, "Enable leader election (required when running more than one replica).")
	flag.StringVar(&leaderElectNS, "leader-election-namespace", "", "Namespace of the leader election lease (defaults to the pod namespace).")
	flag.BoolVar(&validateOnly, "validate-config", false, "Validate the configuration file and exit.")
	showVersion := flag.Bool("version", false, "Print the version and exit.")
	zapOpts := zap.Options{}
	zapOpts.BindFlags(flag.CommandLine)
	flag.Parse()
	if *showVersion {
		fmt.Printf("vexr %s (%s)\n", version, commit)
		return
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOpts)))
	log := ctrl.Log.WithName("vexr")

	holder, err := config.NewHolder(configPath, log.WithName("config"))
	if err != nil {
		log.Error(err, "invalid configuration")
		os.Exit(1)
	}
	if validateOnly {
		log.Info("configuration is valid")
		return
	}
	cfg := holder.Get()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, trivyv1alpha1.AddToScheme, vexrv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			log.Error(err, "building scheme")
			os.Exit(1)
		}
	}

	cacheOpts := cache.Options{DefaultTransform: cache.TransformStripManagedFields()}
	if cfg.VEX.Enabled && cfg.VEX.ConfigMapSelector != "" {
		sel, err := labels.Parse(cfg.VEX.ConfigMapSelector)
		if err != nil {
			log.Error(err, "invalid vex.configMapSelector")
			os.Exit(1)
		}
		// Only cache the ConfigMaps holding VEX documents.
		cacheOpts.ByObject = map[client.Object]cache.ByObject{&corev1.ConfigMap{}: {Label: sel}}
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                  scheme,
		Metrics:                 metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress:  probeAddr,
		LeaderElection:          leaderElect,
		LeaderElectionID:        "vexr.vexr.io",
		LeaderElectionNamespace: leaderElectNS,
		Cache:                   cacheOpts,
		Client:                  client.Options{Cache: &client.CacheOptions{Unstructured: true}},
	})
	if err != nil {
		log.Error(err, "creating manager")
		os.Exit(1)
	}
	ctx := ctrl.SetupSignalHandler()
	if err := mgr.GetFieldIndexer().IndexField(ctx, &corev1.Pod{}, workload.PodOwnerIndex, workload.PodOwnerIndexFunc); err != nil {
		log.Error(err, "creating pod index")
		os.Exit(1)
	}

	httpClient := &http.Client{Timeout: cfg.Feeds.HTTPTimeout.Duration}
	deps := engine.Deps{
		Client: mgr.GetClient(), Cache: mgr.GetCache(), Mapper: mgr.GetRESTMapper(),
		Config: holder, Log: log.WithName("engine"),
	}
	runner := &feeds.Runner{Intervals: map[string]time.Duration{}, Log: log.WithName("feeds")}
	if c := cfg.Feeds.KEV; c.Enabled {
		deps.KEV = feeds.NewKEV(c.URL, httpClient, cfg.Feeds.UserAgent)
		runner.Feeds = append(runner.Feeds, deps.KEV)
		runner.Intervals[deps.KEV.Name()] = c.Interval.Duration
	}
	if c := cfg.Feeds.EPSS; c.Enabled {
		deps.EPSS = feeds.NewEPSS(c.URL, httpClient, cfg.Feeds.UserAgent)
		runner.Feeds = append(runner.Feeds, deps.EPSS)
		runner.Intervals[deps.EPSS.Name()] = c.Interval.Duration
	}
	if c := cfg.Feeds.CVE; c.Enabled {
		deps.CVE = feeds.NewCVEClient(feeds.CVEOptions{
			BaseURL: c.BaseURL, RequestsPerSecond: c.RequestsPerSecond, Concurrency: c.Concurrency,
			CacheTTL: c.CacheTTL.Duration, NegativeCacheTTL: c.NegativeCacheTTL.Duration,
			CacheFile: c.CacheFile, UserAgent: cfg.Feeds.UserAgent, OSVBaseURL: c.OSVBaseURL,
		}, httpClient, log.WithName("cve"))
	}
	var hubbleClient *hubble.Client
	if cfg.Hubble.Enabled {
		deps.Hubble = hubble.NewObservations(cfg.Hubble.ObservationWindow.Duration)
		hubbleClient = &hubble.Client{
			Config: cfg.Hubble, Observations: deps.Hubble, Log: log.WithName("hubble"),
			Classifier: netutil.NewClassifier(cfg.Exposure.PrivatePrefixes()),
		}
	}

	eng := engine.New(deps)
	holder.OnChange(eng.Trigger)
	runner.OnChange = eng.Trigger

	runnables := []manager.Runnable{holder, eng}
	if len(runner.Feeds) > 0 {
		runnables = append(runnables, runner)
	}
	if deps.CVE != nil {
		deps.CVE.OnChange = eng.Trigger
		runnables = append(runnables, deps.CVE)
	}
	if hubbleClient != nil {
		hubbleClient.OnChange = eng.Trigger
		runnables = append(runnables, hubbleClient)
	}
	for _, r := range runnables {
		if err := mgr.Add(r); err != nil {
			log.Error(err, "adding runnable")
			os.Exit(1)
		}
	}

	elected := mgr.Elected()
	src := metrics.Sources{
		Engine: eng, Config: holder, Feeds: runner.Feeds, CVE: deps.CVE,
		IsLeader: func() bool {
			select {
			case <-elected:
				return true
			default:
				return false
			}
		},
	}
	if hubbleClient != nil {
		src.HubbleConnected = hubbleClient.Connected
	}
	ctrlmetrics.Registry.MustRegister(metrics.NewCollector(src), metrics.BuildInfo(version, commit))

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		log.Error(err, "adding health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		log.Error(err, "adding ready check")
		os.Exit(1)
	}

	log.Info("starting vexr", "version", version, "commit", commit,
		"kev", cfg.Feeds.KEV.Enabled, "epss", cfg.Feeds.EPSS.Enabled, "cve", cfg.Feeds.CVE.Enabled,
		"exposure", cfg.Exposure.Enabled, "hubble", cfg.Hubble.Enabled, "vex", cfg.VEX.Enabled,
		"assessments", cfg.Assessments.Enabled)
	if err := mgr.Start(ctx); err != nil {
		log.Error(err, "manager stopped with error")
		os.Exit(1)
	}
}
