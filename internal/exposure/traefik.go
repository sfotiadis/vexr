package exposure

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/sfotiadis/vexr/internal/config"
)

// indexIngressRoutes adds the backends of Traefik IngressRoutes (HTTP, TCP, UDP) as entry points.
func (ix *Index) indexIngressRoutes(snap *Snapshot) {
	if len(snap.IngressRoutes) == 0 {
		return
	}
	traefikServices := map[string]*unstructured.Unstructured{}
	for i := range snap.TraefikServices {
		ts := &snap.TraefikServices[i]
		traefikServices[ts.GetNamespace()+"/"+ts.GetName()] = ts
	}

	for i := range snap.IngressRoutes {
		r := &snap.IngressRoutes[i]
		ns := r.GetNamespace()
		key := ns + "/" + r.GetName()
		class := r.GetAnnotations()["kubernetes.io/ingress.class"]
		entryPoints, _, _ := unstructured.NestedStringSlice(r.Object, "spec", "entryPoints")
		public, why := decideIngressRoute(ix.cfg.IngressRoutes, ix, key, class, entryPoints)
		e := entry{public: public, desc: fmt.Sprintf("%s %s (%s)", r.GetKind(), key, why)}

		var services []string
		routes, _, _ := unstructured.NestedSlice(r.Object, "spec", "routes")
		for _, route := range routes {
			rm, _ := route.(map[string]any)
			for _, s := range sliceOfMaps(rm["services"]) {
				services = append(services, resolveTraefikBackend(s, ns, traefikServices, 0)...)
			}
		}
		slices.Sort(services)
		for _, svc := range slices.Compact(services) {
			ix.svcEntries[svc] = append(ix.svcEntries[svc], e)
		}
	}
}

// resolveTraefikBackend returns the Services (namespace/name) behind an IngressRoute service
// reference, following TraefikService weighted and mirroring definitions.
func resolveTraefikBackend(ref map[string]any, ns string, traefikServices map[string]*unstructured.Unstructured, depth int) []string {
	name := str(ref, "name", "")
	if name == "" || strings.Contains(name, "@") || depth > 5 {
		return nil // services of other providers (e.g. api@internal) have no pods
	}
	refNS := str(ref, "namespace", ns)
	if str(ref, "kind", "Service") != "TraefikService" {
		return []string{refNS + "/" + name}
	}
	ts, ok := traefikServices[refNS+"/"+name]
	if !ok {
		return nil
	}
	var out []string
	children := sliceOfMaps(nestedValue(ts.Object, "spec", "weighted", "services"))
	if m, ok := nestedValue(ts.Object, "spec", "mirroring").(map[string]any); ok {
		children = append(children, m)
		children = append(children, sliceOfMaps(m["mirrors"])...)
	}
	for _, c := range children {
		out = append(out, resolveTraefikBackend(c, refNS, traefikServices, depth+1)...)
	}
	return out
}

func nestedValue(obj map[string]any, fields ...string) any {
	v, _, _ := unstructured.NestedFieldNoCopy(obj, fields...)
	return v
}

// decideIngressRoute decides whether an IngressRoute is public. IngressRoutes have no status
// addresses, so auto mode falls back to unknownIsPublic.
func decideIngressRoute(c config.IngressRouteConfig, ix *Index, key, class string, entryPoints []string) (bool, string) {
	p := c.Publicness
	switch {
	case slices.Contains(p.Private, key):
		return false, "configured private"
	case slices.Contains(p.Public, key):
		return true, "configured public"
	case class != "" && slices.Contains(p.PrivateClasses, class):
		return false, "class " + class + " configured private"
	case class != "" && slices.Contains(p.PublicClasses, class):
		return true, "class " + class + " configured public"
	case len(entryPoints) > 0 && allIn(entryPoints, c.PrivateEntryPoints):
		return false, "entry points " + strings.Join(entryPoints, ",") + " configured private"
	}
	return decide(config.Publicness{Mode: p.Mode, UnknownIsPublic: p.UnknownIsPublic}, ix.cls, key, "", nil, nil)
}

func allIn(values, set []string) bool {
	for _, v := range values {
		if !slices.Contains(set, v) {
			return false
		}
	}
	return true
}
