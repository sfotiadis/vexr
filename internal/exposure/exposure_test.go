package exposure

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/sfotiadis/vexr/internal/config"
)

func obj(t *testing.T, y string) unstructured.Unstructured {
	t.Helper()
	var u unstructured.Unstructured
	if err := yaml.Unmarshal([]byte(y), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

func svc(ns, name string, typ corev1.ServiceType, sel map[string]string, lbIP string) corev1.Service {
	s := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.ServiceSpec{Type: typ, Selector: sel},
	}
	if lbIP != "" {
		s.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: lbIP}}
	}
	return s
}

const gatewayPublic = `
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec: {gatewayClassName: cilium}
status:
  addresses: [{type: IPAddress, value: 203.0.113.10}]
`

const gatewayInternal = `
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: internal, namespace: infra}
spec: {gatewayClassName: cilium}
status:
  addresses: [{type: IPAddress, value: 10.0.0.50}]
`

const routeShop = `
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: shop, namespace: shop}
spec:
  parentRefs: [{name: public, namespace: infra}]
  rules:
  - backendRefs: [{name: web, port: 80}]
`

const routeAdmin = `
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: admin, namespace: shop}
spec:
  parentRefs: [{name: internal, namespace: infra}]
  rules:
  - backendRefs: [{name: admin, port: 80}]
`

func snapshot(t *testing.T) *Snapshot {
	className := "nginx-internal"
	return &Snapshot{
		Services: []corev1.Service{
			svc("shop", "web", corev1.ServiceTypeClusterIP, map[string]string{"app": "web"}, ""),
			svc("shop", "admin", corev1.ServiceTypeClusterIP, map[string]string{"app": "admin"}, ""),
			svc("shop", "legacy", corev1.ServiceTypeClusterIP, map[string]string{"app": "legacy"}, ""),
			svc("shop", "mqtt", corev1.ServiceTypeLoadBalancer, map[string]string{"app": "mqtt"}, "198.51.100.7"),
			svc("shop", "db-lb", corev1.ServiceTypeLoadBalancer, map[string]string{"app": "db"}, "10.1.2.3"),
			svc("shop", "debug", corev1.ServiceTypeNodePort, map[string]string{"app": "debug"}, ""),
		},
		Ingresses: []networkingv1.Ingress{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "legacy"},
			Spec: networkingv1.IngressSpec{
				IngressClassName: &className,
				DefaultBackend:   &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "legacy"}},
			},
		}},
		Gateways:        []unstructured.Unstructured{obj(t, gatewayPublic), obj(t, gatewayInternal)},
		Routes:          []unstructured.Unstructured{obj(t, routeShop), obj(t, routeAdmin)},
		NamespaceLabels: map[string]map[string]string{"shop": {"team": "a"}},
	}
}

func TestStaticExposure(t *testing.T) {
	cfg := config.Default().Exposure
	cfg.Ingresses.PrivateClasses = []string{"nginx-internal"}
	cfg.LoadBalancers.Private = nil

	tests := []struct {
		app        string
		cfgMut     func(*config.ExposureConfig)
		want       string
		wantReason string
	}{
		{"web", nil, config.ExposureInternet, "HTTPRoute shop/shop via Gateway infra/public (public address 203.0.113.10)"},
		{"admin", nil, config.ExposureNetwork, "via Gateway infra/internal (private address 10.0.0.50)"},
		{"legacy", nil, config.ExposureNetwork, "class nginx-internal configured private"},
		{"mqtt", func(c *config.ExposureConfig) { c.NodePort = config.ExposureCluster }, config.ExposureInternet, "type LoadBalancer (public address 198.51.100.7)"},
		{"db", func(c *config.ExposureConfig) { c.NodePort = config.ExposureCluster }, config.ExposureNetwork, "type LoadBalancer, internal (private address 10.1.2.3)"},
		{"debug", func(c *config.ExposureConfig) { c.NodePort = config.ExposureNetwork }, config.ExposureNetwork, "NodePort (internal network)"},
		{"debug", nil, config.ExposureInternet, "exposes a NodePort"},
		{"debug", func(c *config.ExposureConfig) { c.NodePort = config.ExposureCluster }, config.ExposureCluster, ""},
		{"admin", func(c *config.ExposureConfig) { c.Gateways.Public = []string{"infra/internal"} }, config.ExposureInternet, "configured public"},
		{"unknown", nil, config.ExposureCluster, "no entry point from outside the cluster"},
	}
	for _, tt := range tests {
		t.Run(tt.app, func(t *testing.T) {
			c := cfg
			if tt.cfgMut != nil {
				tt.cfgMut(&c)
			}
			res := NewIndex(&c, snapshot(t)).Evaluate(Target{Namespace: "shop", Labels: map[string]string{"app": tt.app}, PodSpec: &corev1.PodSpec{}})
			if res.Level != tt.want {
				t.Errorf("level = %s, want %s (%v)", res.Level, tt.want, res.Reasons)
			}
			if tt.wantReason != "" && !strings.Contains(strings.Join(res.Reasons, ";"), tt.wantReason) {
				t.Errorf("reasons %v do not contain %q", res.Reasons, tt.wantReason)
			}
		})
	}
}

func TestPolicies(t *testing.T) {
	cfg := config.Default().Exposure

	denyAll := `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: deny-all, namespace: shop}
spec:
  endpointSelector: {matchLabels: {"k8s:app": web}}
  ingress: [{}]
`
	clusterOnly := `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: cluster-only, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: mqtt}}
  ingress:
  - fromEntities: [cluster]
`
	worldOK := `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: world}
specs:
- endpointSelector:
    matchLabels: {"k8s:io.kubernetes.pod.namespace": shop, app: mqtt}
  ingress:
  - fromCIDRSet: [{cidr: 0.0.0.0/0}]
`
	vpnOnly := `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: vpn-only, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: mqtt}}
  ingress:
  - fromCIDR: [10.8.0.0/16]
`
	worldDeny := `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: deny-world}
spec:
  endpointSelector: {}
  ingressDeny:
  - fromEntities: [world]
`

	target := func(app string) Target {
		return Target{Namespace: "shop", Labels: map[string]string{"app": app}, PodSpec: &corev1.PodSpec{}}
	}

	t.Run("cilium deny all isolates", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, denyAll)}
		if res := NewIndex(&cfg, s).Evaluate(target("web")); res.Level != config.ExposureIsolated {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("cluster-only policy downgrades direct exposure", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, clusterOnly)}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureCluster {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("world allowed by clusterwide policy", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, clusterOnly), obj(t, worldOK)}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureInternet {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("VPN-only policy downgrades direct exposure to network", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, vpnOnly)}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureNetwork {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("k8s ipBlock with private CIDR downgrades to network", func(t *testing.T) {
		s := snapshot(t)
		s.NetworkPolicies = []networkingv1.NetworkPolicy{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "office"},
			Spec: networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "192.168.0.0/16"}}},
			}}},
		}}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureNetwork {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("world deny wins", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, clusterOnly), obj(t, worldOK), obj(t, worldDeny)}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureCluster {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("route exposure survives world deny", func(t *testing.T) {
		s := snapshot(t)
		s.CiliumPolicies = []unstructured.Unstructured{obj(t, worldDeny)}
		if res := NewIndex(&cfg, s).Evaluate(target("web")); res.Level != config.ExposureInternet {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("k8s networkpolicy deny all", func(t *testing.T) {
		s := snapshot(t)
		s.NetworkPolicies = []networkingv1.NetworkPolicy{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "default-deny"},
			Spec:       networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
		}}
		if res := NewIndex(&cfg, s).Evaluate(target("web")); res.Level != config.ExposureIsolated {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
	t.Run("k8s networkpolicy allow all", func(t *testing.T) {
		s := snapshot(t)
		s.NetworkPolicies = []networkingv1.NetworkPolicy{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "allow"},
			Spec:       networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{}}},
		}}
		if res := NewIndex(&cfg, s).Evaluate(target("mqtt")); res.Level != config.ExposureInternet {
			t.Errorf("got %s %v", res.Level, res.Reasons)
		}
	})
}

func TestTraefikIngressRoutes(t *testing.T) {
	cfg := config.Default().Exposure
	cfg.IngressRoutes.PrivateEntryPoints = []string{"internal"}
	cfg.IngressRoutes.PrivateClasses = []string{"traefik-private"}

	public := `
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata: {name: web, namespace: shop}
spec:
  entryPoints: [websecure]
  routes:
  - match: Host("shop.example.com")
    services:
    - {name: web, port: 80}
    - {name: canary, kind: TraefikService}
    - {name: api@internal, kind: TraefikService}
`
	weighted := `
apiVersion: traefik.io/v1alpha1
kind: TraefikService
metadata: {name: canary, namespace: shop}
spec:
  weighted:
    services:
    - {name: legacy, port: 80, weight: 1}
    - {name: nested, kind: TraefikService}
`
	nested := `
apiVersion: traefik.io/v1alpha1
kind: TraefikService
metadata: {name: nested, namespace: shop}
spec:
  mirroring:
    name: admin
    mirrors:
    - {name: mqtt, percent: 10}
`
	internalEP := `
apiVersion: traefik.io/v1alpha1
kind: IngressRouteTCP
metadata: {name: db, namespace: shop}
spec:
  entryPoints: [internal]
  routes:
  - match: HostSNI("*")
    services: [{name: db-lb, port: 5432}]
`
	privateClass := `
apiVersion: traefik.containo.us/v1alpha1
kind: IngressRoute
metadata:
  name: debug
  namespace: shop
  annotations: {kubernetes.io/ingress.class: traefik-private}
spec:
  entryPoints: [websecure]
  routes:
  - services: [{name: debug}]
`
	s := snapshot(t)
	s.Ingresses = nil // the legacy Ingress is tested elsewhere
	s.Services = append(s.Services, svc("shop", "db-lb2", corev1.ServiceTypeClusterIP, map[string]string{"app": "db"}, ""))
	s.IngressRoutes = []unstructured.Unstructured{obj(t, public), obj(t, internalEP), obj(t, privateClass)}
	s.TraefikServices = []unstructured.Unstructured{obj(t, weighted), obj(t, nested)}
	cfg.NodePort, cfg.LoadBalancers.Mode = config.ExposureCluster, "private"
	ix := NewIndex(&cfg, s)

	for app, want := range map[string]string{
		"web":    config.ExposureInternet, // direct service
		"legacy": config.ExposureInternet, // via weighted TraefikService
		"admin":  config.ExposureInternet, // via nested mirroring TraefikService (also an internal route)
		"mqtt":   config.ExposureInternet, // mirror target
		"debug":  config.ExposureNetwork,  // private class
	} {
		if res := ix.Evaluate(Target{Namespace: "shop", Labels: map[string]string{"app": app}, PodSpec: &corev1.PodSpec{}}); res.Level != want {
			t.Errorf("%s: got %s, want %s (%v)", app, res.Level, want, res.Reasons)
		}
	}
	res := ix.Evaluate(Target{Namespace: "shop", Labels: map[string]string{"app": "db"}, PodSpec: &corev1.PodSpec{}})
	if res.Level != config.ExposureNetwork || !strings.Contains(strings.Join(res.Reasons, ";"), "entry points internal configured private") {
		t.Errorf("db: got %s %v", res.Level, res.Reasons)
	}
}

func TestDefaultIngressClass(t *testing.T) {
	cfg := config.Default().Exposure
	cfg.Ingresses.PrivateClasses = []string{"internal"}
	s := snapshot(t)
	s.Ingresses[0].Spec.IngressClassName = nil // legacy Ingress without class → default class
	s.IngressClasses = []networkingv1.IngressClass{{ObjectMeta: metav1.ObjectMeta{
		Name: "internal", Annotations: map[string]string{"ingressclass.kubernetes.io/is-default-class": "true"},
	}}}
	res := NewIndex(&cfg, s).Evaluate(Target{Namespace: "shop", Labels: map[string]string{"app": "legacy"}, PodSpec: &corev1.PodSpec{}})
	if res.Level != config.ExposureNetwork || !strings.Contains(strings.Join(res.Reasons, ";"), "class internal configured private") {
		t.Errorf("got %s %v", res.Level, res.Reasons)
	}
}
