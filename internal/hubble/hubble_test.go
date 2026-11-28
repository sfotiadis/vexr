package hubble

import (
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/go-logr/logr"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/netutil"
)

func TestHandle(t *testing.T) {
	cfg := config.Default().Hubble
	obs := NewObservations(time.Hour)
	changes := 0
	c := &Client{Config: cfg, Observations: obs, OnChange: func() { changes++ }, Log: logr.Discard()}

	web := &flowpb.Endpoint{Namespace: "shop", PodName: "web-abc-1", Workloads: []*flowpb.Workload{{Kind: "Deployment", Name: "web"}}}
	world := &flowpb.Endpoint{Labels: []string{"reserved:world"}}
	proxy := &flowpb.Endpoint{Labels: []string{"reserved:ingress"}}

	c.handle(&flowpb.Flow{Source: world, Destination: web})
	c.handle(&flowpb.Flow{Source: world, Destination: web}) // duplicate: no change
	c.handle(&flowpb.Flow{Source: proxy, Destination: web})
	c.handle(&flowpb.Flow{Source: web, Destination: world})

	now := time.Now()
	dep := []Ref{{Namespace: "shop", Kind: "Deployment", Name: "web"}}
	for _, k := range []Kind{IngressInternet, IngressProxy, EgressInternet} {
		if !obs.Seen(k, dep, now) {
			t.Errorf("kind %d not seen", k)
		}
	}
	if changes != 3 {
		t.Errorf("changes = %d, want 3", changes)
	}
	if obs.Seen(IngressInternet, dep, now.Add(2*time.Hour)) {
		t.Error("observation should be outside the window")
	}
	if !obs.Expire(now.Add(2*time.Hour)) || obs.Count(IngressInternet) != 0 {
		t.Error("expire failed")
	}
}

// Cilium's world identity also covers the local network; only public IPs count as internet.
func TestHandleLocalNetworkIsNotInternet(t *testing.T) {
	cfg := config.Default()
	obs := NewObservations(time.Hour)
	c := &Client{
		Config: cfg.Hubble, Observations: obs, Log: logr.Discard(),
		Classifier: netutil.NewClassifier(cfg.Exposure.PrivatePrefixes()),
	}
	web := &flowpb.Endpoint{Namespace: "shop", PodName: "web-1"}
	world := &flowpb.Endpoint{Labels: []string{"reserved:world"}}
	ref := []Ref{{Namespace: "shop", Kind: "Pod", Name: "web-1"}}
	now := time.Now()

	c.handle(&flowpb.Flow{Source: world, Destination: web, IP: &flowpb.IP{Source: "192.168.1.20", Destination: "10.1.0.5"}})
	c.handle(&flowpb.Flow{Source: web, Destination: world, IP: &flowpb.IP{Source: "10.1.0.5", Destination: "10.0.0.1"}})
	if obs.Seen(IngressInternet, ref, now) || obs.Seen(EgressInternet, ref, now) {
		t.Fatal("local network traffic must not count as internet")
	}
	if !obs.Seen(IngressNetwork, ref, now) {
		t.Fatal("local network ingress must be recorded as network traffic")
	}

	c.handle(&flowpb.Flow{Source: world, Destination: web, IP: &flowpb.IP{Source: "203.0.113.9", Destination: "10.1.0.5"}})
	c.handle(&flowpb.Flow{Source: web, Destination: world, IP: &flowpb.IP{Source: "10.1.0.5", Destination: "198.51.100.1"}})
	if !obs.Seen(IngressInternet, ref, now) || !obs.Seen(EgressInternet, ref, now) {
		t.Fatal("public addresses must count as internet")
	}
}
