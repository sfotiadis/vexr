// Package exposure determines statically whether a workload is reachable from the internet.
//
// It follows the paths Gateway API route → Service → Pods, Ingress → Service → Pods,
// Service type LoadBalancer/NodePort and hostNetwork/hostPort, and evaluates Kubernetes
// NetworkPolicies and Cilium (Clusterwide)NetworkPolicies to detect isolation.
package exposure

import (
	"fmt"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/netutil"
)

const gatewayGroup = "gateway.networking.k8s.io"

// Snapshot holds the cluster objects relevant for exposure.
type Snapshot struct {
	Services       []corev1.Service
	Ingresses      []networkingv1.Ingress
	IngressClasses []networkingv1.IngressClass
	// IngressRoutes are Traefik IngressRoute, IngressRouteTCP and IngressRouteUDP objects.
	IngressRoutes []unstructured.Unstructured
	// TraefikServices are Traefik TraefikService objects (weighted/mirroring backends).
	TraefikServices []unstructured.Unstructured
	Gateways        []unstructured.Unstructured
	Routes          []unstructured.Unstructured // HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, UDPRoute
	NetworkPolicies []networkingv1.NetworkPolicy
	CiliumPolicies  []unstructured.Unstructured // CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy
	NamespaceLabels map[string]map[string]string
}

// Target is the pod (template) to evaluate.
type Target struct {
	Namespace string
	Labels    map[string]string
	PodSpec   *corev1.PodSpec
}

// Result is the static exposure of a target.
type Result struct {
	// Level is internet, network, cluster or isolated.
	Level   string
	Reasons []string
	// ViaProxy is true if the workload is reachable from the internet through a Gateway or Ingress.
	ViaProxy bool
	// Direct is true if the workload is directly reachable from the internet (LoadBalancer, NodePort, host network).
	Direct bool
	// NetworkViaProxy is true if the workload is reachable through an internal Gateway or Ingress.
	NetworkViaProxy bool
	// NetworkDirect is true if the workload is directly reachable from the internal network.
	NetworkDirect bool
}

func (r *Result) setLevel() {
	switch {
	case r.Direct || r.ViaProxy:
		r.Level = config.ExposureInternet
	case r.NetworkDirect || r.NetworkViaProxy:
		r.Level = config.ExposureNetwork
	default:
		r.Level = config.ExposureCluster
	}
}

type entry struct {
	public bool
	desc   string
}

// Index evaluates targets against a snapshot.
type Index struct {
	cfg        *config.ExposureConfig
	cls        *netutil.Classifier
	snap       *Snapshot
	services   map[string][]*corev1.Service // by namespace
	svcEntries map[string][]entry           // ns/service → entry points (routes, ingresses)
}

// NewIndex prepares a snapshot for evaluation.
func NewIndex(cfg *config.ExposureConfig, snap *Snapshot) *Index {
	ix := &Index{
		cfg:        cfg,
		cls:        netutil.NewClassifier(cfg.PrivatePrefixes()),
		snap:       snap,
		services:   map[string][]*corev1.Service{},
		svcEntries: map[string][]entry{},
	}
	for i := range snap.Services {
		s := &snap.Services[i]
		ix.services[s.Namespace] = append(ix.services[s.Namespace], s)
	}

	gateways := map[string]entry{}
	for i := range snap.Gateways {
		g := &snap.Gateways[i]
		key := g.GetNamespace() + "/" + g.GetName()
		class, _, _ := unstructured.NestedString(g.Object, "spec", "gatewayClassName")
		var ips, hosts []string
		addrs, _, _ := unstructured.NestedSlice(g.Object, "status", "addresses")
		for _, a := range addrs {
			m, _ := a.(map[string]any)
			v, _ := m["value"].(string)
			if t, _ := m["type"].(string); t == "Hostname" {
				hosts = append(hosts, v)
			} else if v != "" {
				ips = append(ips, v)
			}
		}
		public, why := decide(cfg.Gateways, ix.cls, key, class, ips, hosts)
		gateways[key] = entry{public: public, desc: fmt.Sprintf("Gateway %s (%s)", key, why)}
	}

	for i := range snap.Routes {
		r := &snap.Routes[i]
		ns := r.GetNamespace()
		var parents []entry
		refs, _, _ := unstructured.NestedSlice(r.Object, "spec", "parentRefs")
		for _, p := range refs {
			m, _ := p.(map[string]any)
			if g := str(m, "group", gatewayGroup); g != gatewayGroup || str(m, "kind", "Gateway") != "Gateway" {
				continue
			}
			key := str(m, "namespace", ns) + "/" + str(m, "name", "")
			gw, ok := gateways[key]
			if !ok {
				gw = entry{public: false, desc: fmt.Sprintf("Gateway %s (not found)", key)}
			}
			parents = append(parents, gw)
		}
		rules, _, _ := unstructured.NestedSlice(r.Object, "spec", "rules")
		for _, rule := range rules {
			rm, _ := rule.(map[string]any)
			backends, _ := rm["backendRefs"].([]any)
			for _, b := range backends {
				bm, _ := b.(map[string]any)
				if str(bm, "group", "") != "" || str(bm, "kind", "Service") != "Service" {
					continue
				}
				svc := str(bm, "namespace", ns) + "/" + str(bm, "name", "")
				for _, gw := range parents {
					ix.svcEntries[svc] = append(ix.svcEntries[svc], entry{
						public: gw.public,
						desc:   fmt.Sprintf("%s %s/%s via %s", r.GetKind(), ns, r.GetName(), gw.desc),
					})
				}
			}
		}
	}

	defaultClass := ""
	for _, c := range snap.IngressClasses {
		if c.Annotations["ingressclass.kubernetes.io/is-default-class"] == "true" {
			defaultClass = c.Name
		}
	}
	for i := range snap.Ingresses {
		ing := &snap.Ingresses[i]
		key := ing.Namespace + "/" + ing.Name
		class := ing.Annotations["kubernetes.io/ingress.class"]
		if ing.Spec.IngressClassName != nil {
			class = *ing.Spec.IngressClassName
		}
		if class == "" {
			class = defaultClass
		}
		ips, hosts := lbAddresses(ing.Status.LoadBalancer.Ingress)
		public, why := decide(cfg.Ingresses, ix.cls, key, class, ips, hosts)
		e := entry{public: public, desc: fmt.Sprintf("Ingress %s (%s)", key, why)}
		var backends []string
		if b := ing.Spec.DefaultBackend; b != nil && b.Service != nil {
			backends = append(backends, b.Service.Name)
		}
		for _, rule := range ing.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			for _, p := range rule.HTTP.Paths {
				if p.Backend.Service != nil {
					backends = append(backends, p.Backend.Service.Name)
				}
			}
		}
		slices.Sort(backends)
		for _, b := range slices.Compact(backends) {
			svc := ing.Namespace + "/" + b
			ix.svcEntries[svc] = append(ix.svcEntries[svc], e)
		}
	}
	ix.indexIngressRoutes(snap)
	return ix
}

func lbAddresses(in []networkingv1.IngressLoadBalancerIngress) (ips, hosts []string) {
	for _, a := range in {
		if a.IP != "" {
			ips = append(ips, a.IP)
		}
		if a.Hostname != "" {
			hosts = append(hosts, a.Hostname)
		}
	}
	return ips, hosts
}

func str(m map[string]any, key, def string) string {
	if v, ok := m[key].(string); ok && v != "" {
		return v
	}
	return def
}

// decide applies a Publicness policy to an entry point.
func decide(p config.Publicness, cls *netutil.Classifier, key, class string, ips, hosts []string) (bool, string) {
	switch {
	case slices.Contains(p.Private, key):
		return false, "configured private"
	case slices.Contains(p.Public, key):
		return true, "configured public"
	case class != "" && slices.Contains(p.PrivateClasses, class):
		return false, "class " + class + " configured private"
	case class != "" && slices.Contains(p.PublicClasses, class):
		return true, "class " + class + " configured public"
	case p.Mode == "public":
		return true, "default public"
	case p.Mode == "private":
		return false, "default private"
	}
	for _, ip := range ips {
		if public, valid := cls.IsPublicIP(ip); valid && public {
			return true, "public address " + ip
		}
	}
	if len(hosts) > 0 {
		return true, "hostname address " + hosts[0]
	}
	if len(ips) > 0 {
		return false, "private address " + ips[0]
	}
	if p.UnknownIsPublic {
		return true, "no address known, assumed public"
	}
	return false, "no address known, assumed private"
}

// Evaluate returns the static exposure of a target.
func (ix *Index) Evaluate(t Target) Result {
	var res Result
	podLabels := labels.Set(t.Labels)
	for _, svc := range ix.services[t.Namespace] {
		if len(svc.Spec.Selector) == 0 || !labels.SelectorFromSet(svc.Spec.Selector).Matches(podLabels) {
			continue
		}
		key := svc.Namespace + "/" + svc.Name
		switch svc.Spec.Type {
		case corev1.ServiceTypeLoadBalancer:
			class := ""
			if svc.Spec.LoadBalancerClass != nil {
				class = *svc.Spec.LoadBalancerClass
			}
			var ips, hosts []string
			for _, a := range svc.Status.LoadBalancer.Ingress {
				if a.IP != "" {
					ips = append(ips, a.IP)
				}
				if a.Hostname != "" {
					hosts = append(hosts, a.Hostname)
				}
			}
			ips = append(ips, svc.Spec.ExternalIPs...)
			if public, why := decide(ix.cfg.LoadBalancers, ix.cls, key, class, ips, hosts); public {
				res.Direct = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("Service %s type LoadBalancer (%s)", key, why))
			} else {
				res.NetworkDirect = true
				res.Reasons = append(res.Reasons, fmt.Sprintf("Service %s type LoadBalancer, internal (%s)", key, why))
			}
			if svc.Spec.AllocateLoadBalancerNodePorts == nil || *svc.Spec.AllocateLoadBalancerNodePorts {
				ix.nodePort(&res, key)
			}
		case corev1.ServiceTypeNodePort:
			ix.nodePort(&res, key)
		}
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			for _, ip := range svc.Spec.ExternalIPs {
				if public, _ := ix.cls.IsPublicIP(ip); public {
					res.Direct = true
					res.Reasons = append(res.Reasons, fmt.Sprintf("Service %s externalIP %s", key, ip))
				} else {
					res.NetworkDirect = true
					res.Reasons = append(res.Reasons, fmt.Sprintf("Service %s internal externalIP %s", key, ip))
				}
			}
		}
		for _, e := range ix.svcEntries[key] {
			if e.public {
				res.ViaProxy = true
			} else {
				res.NetworkViaProxy = true
			}
			res.Reasons = append(res.Reasons, fmt.Sprintf("Service %s ← %s", key, e.desc))
		}
	}

	if t.PodSpec != nil {
		reason := ""
		switch {
		case t.PodSpec.HostNetwork:
			reason = "pod uses hostNetwork"
		case hasHostPort(t.PodSpec):
			reason = "pod uses hostPort"
		}
		if reason != "" {
			ix.direct(&res, ix.cfg.HostNetwork, reason)
		}
	}
	res.setLevel()

	if ix.cfg.NetworkPolicies {
		v := ix.evaluatePolicies(t)
		switch {
		case v.restricted && !v.anyAllowed:
			res = Result{Level: config.ExposureIsolated, Reasons: append([]string{"ingress denied by policy " + v.names()}, res.Reasons...)}
		case v.restricted:
			if res.Direct && !v.worldAllowed() {
				res.Direct = false
				if v.externalAllowed() {
					res.NetworkDirect = true
					res.Reasons = append(res.Reasons, "direct ingress limited to private sources by policy "+v.names())
				} else {
					res.Reasons = append(res.Reasons, "direct ingress from outside the cluster blocked by policy "+v.names())
				}
			}
			if res.NetworkDirect && !v.externalAllowed() {
				res.NetworkDirect = false
				res.Reasons = append(res.Reasons, "direct ingress from outside the cluster blocked by policy "+v.names())
			}
			res.setLevel()
		}
	}
	if len(res.Reasons) == 0 {
		res.Reasons = []string{"no entry point from outside the cluster found"}
	}
	return res
}

func (ix *Index) nodePort(res *Result, key string) {
	ix.direct(res, ix.cfg.NodePort, fmt.Sprintf("Service %s exposes a NodePort", key))
}

// direct records direct exposure according to a setting (internet, network or cluster).
func (ix *Index) direct(res *Result, setting, reason string) {
	switch setting {
	case config.ExposureInternet:
		res.Direct = true
		res.Reasons = append(res.Reasons, reason)
	case config.ExposureNetwork:
		res.NetworkDirect = true
		res.Reasons = append(res.Reasons, reason+" (internal network)")
	}
}

func hasHostPort(spec *corev1.PodSpec) bool {
	for _, c := range spec.Containers {
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				return true
			}
		}
	}
	return false
}

type policyVerdict struct {
	restricted     bool
	anyAllowed     bool
	worldOK        bool // public addresses allowed
	externalOK     bool // any address outside the cluster allowed (incl. private ranges)
	externalDenied bool // all sources outside the cluster denied
	policies       []string
}

func (v policyVerdict) worldAllowed() bool    { return v.worldOK && !v.externalDenied }
func (v policyVerdict) externalAllowed() bool { return v.externalOK && !v.externalDenied }

func (v policyVerdict) names() string {
	sort.Strings(v.policies)
	return fmt.Sprint(slices.Compact(v.policies))
}
