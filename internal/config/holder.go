package config

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

// Holder holds the current configuration and reloads it when the file changes.
//
// Hot-reloadable: engine, reports, exposure, scoring, exceptions, vex, metrics, assessments.
// Changes to feeds and hubble require a restart.
type Holder struct {
	path     string
	current  atomic.Pointer[Config]
	hash     [32]byte
	onChange func()
	log      logr.Logger
	interval time.Duration
}

// NewHolder loads the configuration from path (empty = defaults).
func NewHolder(path string, log logr.Logger) (*Holder, error) {
	h := &Holder{path: path, log: log, interval: 15 * time.Second}
	cfg, err := Load(path)
	if err != nil {
		return nil, err
	}
	h.current.Store(cfg)
	if path != "" {
		data, _ := os.ReadFile(path)
		h.hash = sha256.Sum256(data)
	}
	return h, nil
}

// NewStaticHolder returns a holder for a fixed configuration (tests).
func NewStaticHolder(cfg *Config) *Holder {
	h := &Holder{}
	h.current.Store(cfg)
	return h
}

// Get returns the current configuration. Callers must not modify it.
func (h *Holder) Get() *Config { return h.current.Load() }

// OnChange registers a callback invoked after a successful reload.
func (h *Holder) OnChange(f func()) { h.onChange = f }

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (h *Holder) NeedLeaderElection() bool { return false }

// Start polls the file for changes. Polling (rather than inotify) works reliably
// with the symlink swapping used for mounted ConfigMaps.
func (h *Holder) Start(ctx context.Context) error {
	if h.path == "" {
		<-ctx.Done()
		return nil
	}
	t := time.NewTicker(h.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			h.reload()
		}
	}
}

func (h *Holder) reload() {
	data, err := os.ReadFile(h.path)
	if err != nil {
		h.log.Error(err, "reading config file")
		return
	}
	sum := sha256.Sum256(data)
	if bytes.Equal(sum[:], h.hash[:]) {
		return
	}
	cfg, err := Parse(data)
	if err != nil {
		h.log.Error(err, "invalid config file, keeping previous configuration")
		h.hash = sum // don't log the same error every interval
		return
	}
	old := h.Get()
	// Feeds and Hubble connections are set up at start; keep their settings.
	cfg.Feeds, cfg.Hubble = old.Feeds, old.Hubble
	h.current.Store(cfg)
	h.hash = sum
	h.log.Info("configuration reloaded")
	if h.onChange != nil {
		h.onChange()
	}
}
