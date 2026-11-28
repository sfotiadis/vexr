package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sfotiadis/vexr/internal/config"
	"github.com/sfotiadis/vexr/internal/vex"
)

type vexCacheEntry struct {
	version string
	docs    []*vex.Document
}

// refreshVEX loads OpenVEX documents from labeled ConfigMaps and files. Parsed documents are
// cached by resourceVersion / modification time; parse errors are logged once per version.
func (e *Engine) refreshVEX(ctx context.Context, cfg *config.Config) {
	sources := map[string][]*vex.Document{}
	used := map[string]bool{}

	if cfg.VEX.ConfigMapSelector != "" {
		sel, err := labels.Parse(cfg.VEX.ConfigMapSelector)
		if err != nil {
			e.Log.Error(err, "invalid vex.configMapSelector")
		} else {
			var cms corev1.ConfigMapList
			if err := e.Client.List(ctx, &cms, client.MatchingLabelsSelector{Selector: sel}, client.UnsafeDisableDeepCopy); err != nil {
				e.Log.Error(err, "listing VEX ConfigMaps")
			}
			for i := range cms.Items {
				cm := &cms.Items[i]
				key := "configmap:" + cm.Namespace + "/" + cm.Name
				used[key] = true
				sources[key] = e.cachedVEX(key, cm.ResourceVersion, func() map[string][]byte {
					out := map[string][]byte{}
					for k, v := range cm.Data {
						out[k] = []byte(v)
					}
					for k, v := range cm.BinaryData {
						out[k] = v
					}
					return out
				})
			}
		}
	}

	for _, path := range cfg.VEX.Files {
		files := []string{path}
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			files, _ = filepath.Glob(filepath.Join(path, "*.json"))
		}
		for _, f := range files {
			st, err := os.Stat(f)
			if err != nil {
				e.Log.Error(err, "reading VEX file")
				continue
			}
			key := "file:" + f
			used[key] = true
			sources[key] = e.cachedVEX(key, fmt.Sprintf("%d-%d", st.ModTime().UnixNano(), st.Size()), func() map[string][]byte {
				data, err := os.ReadFile(f)
				if err != nil {
					e.Log.Error(err, "reading VEX file", "file", f)
					return nil
				}
				return map[string][]byte{filepath.Base(f): data}
			})
		}
	}

	for k := range e.vexCache {
		if !used[k] {
			delete(e.vexCache, k)
		}
	}
	e.vex.Replace(sources)
}

func (e *Engine) cachedVEX(key, version string, load func() map[string][]byte) []*vex.Document {
	if c, ok := e.vexCache[key]; ok && c.version == version {
		return c.docs
	}
	var docs []*vex.Document
	for name, data := range load() {
		if strings.TrimSpace(string(data)) == "" {
			continue
		}
		doc, err := vex.Parse(data)
		if err != nil {
			e.Log.Error(err, "invalid OpenVEX document", "source", key, "key", name)
			continue
		}
		docs = append(docs, doc)
	}
	e.vexCache[key] = vexCacheEntry{version: version, docs: docs}
	e.Log.Info("loaded VEX documents", "source", key, "documents", len(docs))
	return docs
}
