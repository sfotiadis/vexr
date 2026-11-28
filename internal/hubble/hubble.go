// Package hubble observes Cilium Hubble flows to detect workloads that actually receive
// traffic from the internet (or from an ingress proxy) and workloads that talk to the internet.
package hubble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/go-logr/logr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/netutil"
)

// Kind of observation.
type Kind int

// Observation kinds.
const (
	IngressInternet Kind = iota
	IngressProxy
	EgressInternet
	// IngressNetwork is traffic from outside the cluster with a private source IP (LAN, VPN).
	IngressNetwork
	numKinds
)

// Ref identifies an observed endpoint: a pod or a workload (Deployment, StatefulSet, …).
type Ref struct {
	Namespace string
	Kind      string // "Pod" or a workload kind
	Name      string
}

// Observations stores the last time each kind of flow was seen per endpoint.
type Observations struct {
	mu     sync.RWMutex
	seen   [numKinds]map[Ref]time.Time
	window time.Duration
}

// NewObservations creates an empty store.
func NewObservations(window time.Duration) *Observations {
	o := &Observations{window: window}
	for i := range o.seen {
		o.seen[i] = map[Ref]time.Time{}
	}
	return o
}

// Record stores an observation. It returns true if the endpoint was not (or no longer) known
// for this kind, i.e. the observation changes evaluation results.
func (o *Observations) Record(k Kind, refs []Ref, at time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	isNew := false
	for _, r := range refs {
		prev, ok := o.seen[k][r]
		if !ok || at.Sub(prev) > o.window {
			isNew = true
		}
		if at.After(prev) {
			o.seen[k][r] = at
		}
	}
	return isNew
}

// Seen reports whether any of refs had an observation of kind k within the window.
func (o *Observations) Seen(k Kind, refs []Ref, now time.Time) bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	for _, r := range refs {
		if t, ok := o.seen[k][r]; ok && now.Sub(t) <= o.window {
			return true
		}
	}
	return false
}

// Expire removes observations older than the window and reports whether any were removed.
func (o *Observations) Expire(now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	removed := false
	for k := range o.seen {
		for r, t := range o.seen[k] {
			if now.Sub(t) > o.window {
				delete(o.seen[k], r)
				removed = true
			}
		}
	}
	return removed
}

// Count returns the number of observed endpoints per kind.
func (o *Observations) Count(k Kind) int {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return len(o.seen[k])
}

// Client streams flows from Hubble Relay into Observations. It implements manager.Runnable.
type Client struct {
	Config       config.HubbleConfig
	Observations *Observations
	OnChange     func()
	Log          logr.Logger
	// Classifier decides whether an IP is on the internet. Cilium's "world" identity covers every
	// address outside the cluster, including the local network, so the IP must be checked too.
	// Nil treats every world address as internet.
	Classifier *netutil.Classifier

	mu        sync.RWMutex
	connected bool
}

// Connected reports whether the flow stream is currently established.
func (c *Client) Connected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected
}

func (c *Client) setConnected(v bool) {
	c.mu.Lock()
	c.connected = v
	c.mu.Unlock()
}

// Start connects to Hubble Relay and reconnects on errors until ctx is canceled.
func (c *Client) Start(ctx context.Context) error {
	creds, err := c.credentials()
	if err != nil {
		return err
	}
	go c.expireLoop(ctx)
	since := time.Now().Add(-c.Config.ObservationWindow.Duration)
	for {
		err := c.stream(ctx, creds, since)
		c.setConnected(false)
		select {
		case <-ctx.Done():
			return nil // shutting down; the stream error is expected
		default:
		}
		c.Log.Error(err, "hubble flow stream interrupted", "retryIn", c.Config.ReconnectBackoff.Duration)
		since = time.Now().Add(-c.Config.ReconnectBackoff.Duration - time.Minute)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(c.Config.ReconnectBackoff.Duration):
		}
	}
}

func (c *Client) expireLoop(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if c.Observations.Expire(now) && c.OnChange != nil {
				c.OnChange()
			}
		}
	}
}

func (c *Client) credentials() (credentials.TransportCredentials, error) {
	t := c.Config.TLS
	if !t.Enabled {
		return insecure.NewCredentials(), nil
	}
	tc := &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: t.InsecureSkipVerify, MinVersion: tls.VersionTLS12} //nolint:gosec // opt-in
	if t.CAFile != "" {
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading hubble CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", t.CAFile)
		}
		tc.RootCAs = pool
	}
	if t.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading hubble client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(tc), nil
}

func (c *Client) filters() []*flowpb.FlowFilter {
	fwd := []flowpb.Verdict{flowpb.Verdict_FORWARDED}
	noReply := []bool{false}
	out := []*flowpb.FlowFilter{
		{SourceLabel: c.Config.InternetLabels, Verdict: fwd, Reply: noReply},
		{DestinationLabel: c.Config.InternetLabels, Verdict: fwd, Reply: noReply},
	}
	if len(c.Config.ProxyLabels) > 0 {
		out = append(out, &flowpb.FlowFilter{SourceLabel: c.Config.ProxyLabels, Verdict: fwd, Reply: noReply})
	}
	return out
}

func (c *Client) stream(ctx context.Context, creds credentials.TransportCredentials, since time.Time) error {
	conn, err := grpc.NewClient(c.Config.Address, grpc.WithTransportCredentials(creds))
	if err != nil {
		return fmt.Errorf("creating hubble client: %w", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := observerpb.NewObserverClient(conn).GetFlows(ctx, &observerpb.GetFlowsRequest{
		Follow:    true,
		Since:     timestamppb.New(since),
		Whitelist: c.filters(),
	})
	if err != nil {
		return fmt.Errorf("requesting flows: %w", err)
	}
	c.Log.Info("connected to hubble relay", "address", c.Config.Address)
	c.setConnected(true)
	for {
		resp, err := stream.Recv()
		if err != nil {
			return err
		}
		if f := resp.GetFlow(); f != nil {
			c.handle(f)
		}
	}
}

func (c *Client) handle(f *flowpb.Flow) {
	if f.GetIsReply() != nil && f.GetIsReply().GetValue() {
		return
	}
	at := time.Now()
	if ts := f.GetTime(); ts != nil {
		at = ts.AsTime()
	}
	src, dst := f.GetSource(), f.GetDestination()
	changed := false
	switch {
	case hasAny(src.GetLabels(), c.Config.InternetLabels) && dst.GetPodName() != "":
		kind := IngressInternet
		if !c.isInternet(f.GetIP().GetSource()) {
			kind = IngressNetwork
		}
		changed = c.Observations.Record(kind, refs(dst), at)
	case hasAny(src.GetLabels(), c.Config.ProxyLabels) && dst.GetPodName() != "":
		changed = c.Observations.Record(IngressProxy, refs(dst), at)
	case hasAny(dst.GetLabels(), c.Config.InternetLabels) && src.GetPodName() != "":
		if c.isInternet(f.GetIP().GetDestination()) {
			changed = c.Observations.Record(EgressInternet, refs(src), at)
		}
	}
	if changed && c.OnChange != nil {
		c.OnChange()
	}
}

// isInternet reports whether ip is a public address. Unknown or unparsable IPs count as internet
// (conservative).
func (c *Client) isInternet(ip string) bool {
	if c.Classifier == nil || ip == "" {
		return true
	}
	public, valid := c.Classifier.IsPublicIP(ip)
	return public || !valid
}

func hasAny(labels, want []string) bool {
	for _, l := range labels {
		if slices.Contains(want, l) {
			return true
		}
	}
	return false
}

func refs(ep *flowpb.Endpoint) []Ref {
	ns := ep.GetNamespace()
	out := []Ref{{Namespace: ns, Kind: "Pod", Name: ep.GetPodName()}}
	for _, w := range ep.GetWorkloads() {
		out = append(out, Ref{Namespace: ns, Kind: w.GetKind(), Name: w.GetName()})
	}
	return out
}
