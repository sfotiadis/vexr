package exposure

import (
	"slices"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

// evaluatePolicies is a deliberately simplified, conservative evaluation: it answers
// "is ingress restricted at all", "is anything allowed", "are sources outside the cluster
// allowed" and "is the internet (public addresses) allowed".
// Peer selectors other than world/all/CIDRs are not resolved.
func (ix *Index) evaluatePolicies(t Target) policyVerdict {
	var v policyVerdict
	podLabels := labels.Set(t.Labels)

	for i := range ix.snap.NetworkPolicies {
		np := &ix.snap.NetworkPolicies[i]
		if np.Namespace != t.Namespace || !hasIngressType(np) {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if err != nil || !sel.Matches(podLabels) {
			continue
		}
		v.restricted = true
		v.policies = append(v.policies, "NetworkPolicy "+np.Namespace+"/"+np.Name)
		for _, rule := range np.Spec.Ingress {
			v.anyAllowed = true
			if len(rule.From) == 0 {
				v.worldOK, v.externalOK = true, true
			}
			for _, peer := range rule.From {
				if peer.IPBlock == nil {
					continue
				}
				v.externalOK = true
				if ix.cls.CIDRIncludesPublic(peer.IPBlock.CIDR) {
					v.worldOK = true
				}
			}
		}
	}

	ciliumLabels := ix.ciliumLabels(t)
	for i := range ix.snap.CiliumPolicies {
		p := &ix.snap.CiliumPolicies[i]
		if p.GetNamespace() != "" && p.GetNamespace() != t.Namespace {
			continue
		}
		for _, rule := range ciliumRules(p) {
			if !ciliumSelects(rule, ciliumLabels) {
				continue
			}
			name := p.GetKind() + " " + strings.TrimPrefix(p.GetNamespace()+"/"+p.GetName(), "/")
			ingress, _ := rule["ingress"].([]any)
			deny, _ := rule["ingressDeny"].([]any)
			if len(ingress) > 0 && defaultDenyIngress(rule) {
				v.restricted = true
				v.policies = append(v.policies, name)
			}
			for _, r := range ingress {
				ix.ciliumAllow(&v, r)
			}
			for _, r := range deny {
				if ix.ciliumDeniesExternal(r) {
					v.externalDenied = true
					v.policies = append(v.policies, name)
				}
			}
		}
	}
	return v
}

func hasIngressType(np *networkingv1.NetworkPolicy) bool {
	if len(np.Spec.PolicyTypes) == 0 {
		return true // Ingress is always implied if policyTypes is unset
	}
	return slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
}

func (ix *Index) ciliumLabels(t Target) labels.Set {
	out := labels.Set{}
	for k, v := range t.Labels {
		out[k] = v
	}
	out["io.kubernetes.pod.namespace"] = t.Namespace
	for k, v := range ix.snap.NamespaceLabels[t.Namespace] {
		out["io.cilium.k8s.namespace.labels."+k] = v
	}
	sa := "default"
	if t.PodSpec != nil && t.PodSpec.ServiceAccountName != "" {
		sa = t.PodSpec.ServiceAccountName
	}
	out["io.cilium.k8s.policy.serviceaccount"] = sa
	return out
}

func ciliumRules(p *unstructured.Unstructured) []map[string]any {
	var out []map[string]any
	if spec, ok := p.Object["spec"].(map[string]any); ok {
		out = append(out, spec)
	}
	if specs, ok := p.Object["specs"].([]any); ok {
		for _, s := range specs {
			if m, ok := s.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// ciliumSelects matches a rule's endpointSelector. Rules with nodeSelector (host policies) are skipped.
func ciliumSelects(rule map[string]any, podLabels labels.Set) bool {
	raw, ok := rule["endpointSelector"].(map[string]any)
	if !ok {
		return false
	}
	var ls metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &ls); err != nil {
		return false
	}
	norm := metav1.LabelSelector{MatchLabels: map[string]string{}}
	for k, v := range ls.MatchLabels {
		norm.MatchLabels[ciliumKey(k)] = v
	}
	for _, e := range ls.MatchExpressions {
		e.Key = ciliumKey(e.Key)
		norm.MatchExpressions = append(norm.MatchExpressions, e)
	}
	sel, err := metav1.LabelSelectorAsSelector(&norm)
	return err == nil && sel.Matches(podLabels)
}

// ciliumKey strips the "k8s:"/"any:" label source prefix.
func ciliumKey(k string) string {
	for _, p := range []string{"k8s:", "any:"} {
		if s, ok := strings.CutPrefix(k, p); ok {
			return s
		}
	}
	return k
}

func defaultDenyIngress(rule map[string]any) bool {
	dd, ok := rule["enableDefaultDeny"].(map[string]any)
	if !ok {
		return true
	}
	if v, ok := dd["ingress"].(bool); ok {
		return v
	}
	return true
}

var worldEntities = []string{"world", "world-ipv4", "world-ipv6", "all"}

func (ix *Index) ciliumAllow(v *policyVerdict, raw any) {
	r, _ := raw.(map[string]any)
	hasFrom := false
	for _, k := range []string{"fromEndpoints", "fromEntities", "fromCIDR", "fromCIDRSet", "fromGroups", "fromNodes"} {
		if l, _ := r[k].([]any); len(l) > 0 {
			hasFrom = true
		}
	}
	if !hasFrom {
		// An empty rule allows nothing; an L4-only rule (toPorts/icmps) allows all sources.
		if l, _ := r["toPorts"].([]any); len(l) > 0 {
			v.anyAllowed, v.worldOK, v.externalOK = true, true, true
		}
		if l, _ := r["icmps"].([]any); len(l) > 0 {
			v.anyAllowed, v.worldOK, v.externalOK = true, true, true
		}
		return
	}
	v.anyAllowed = true
	world, external := ix.ciliumMatchesOutside(r)
	v.worldOK = v.worldOK || world
	v.externalOK = v.externalOK || external
}

// ciliumDeniesExternal reports whether a deny rule blocks all sources outside the cluster.
func (ix *Index) ciliumDeniesExternal(raw any) bool {
	r, _ := raw.(map[string]any)
	if l, _ := r["toPorts"].([]any); len(l) > 0 {
		return false // port-specific deny does not block the internet entirely
	}
	for _, e := range stringList(r["fromEntities"]) {
		if slices.Contains(worldEntities, e) {
			return true
		}
	}
	for _, c := range ciliumCIDRs(r) {
		if c == "0.0.0.0/0" || c == "::/0" {
			return true
		}
	}
	return false
}

// ciliumMatchesOutside reports whether an allow rule admits public addresses (world) and
// addresses outside the cluster in general (external, e.g. private LAN/VPN ranges).
func (ix *Index) ciliumMatchesOutside(r map[string]any) (world, external bool) {
	for _, e := range stringList(r["fromEntities"]) {
		if slices.Contains(worldEntities, e) {
			return true, true
		}
	}
	for _, c := range ciliumCIDRs(r) {
		external = true
		if ix.cls.CIDRIncludesPublic(c) {
			world = true
		}
	}
	if l, _ := r["fromGroups"].([]any); len(l) > 0 {
		return true, true // external groups (e.g. AWS security groups) can be public
	}
	for _, s := range sliceOfMaps(r["fromCIDRSet"]) {
		if _, ok := s["cidrGroupRef"]; ok {
			return true, true // unresolved CiliumCIDRGroup
		}
	}
	return world, external
}

func ciliumCIDRs(r map[string]any) []string {
	out := stringList(r["fromCIDR"])
	for _, s := range sliceOfMaps(r["fromCIDRSet"]) {
		if c, ok := s["cidr"].(string); ok {
			out = append(out, c)
		}
	}
	return out
}

func stringList(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sliceOfMaps(v any) []map[string]any {
	l, _ := v.([]any)
	out := make([]map[string]any, 0, len(l))
	for _, x := range l {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
