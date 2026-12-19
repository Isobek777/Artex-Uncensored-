// Package plugin provides capability-based plugin discovery and registration.
package plugin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Capability is a plugin capability.
type Capability string

const (
	Recon       Capability = "recon"
	Exploit     Capability = "exploit"
	PostExploit Capability = "post-exploit"
	Reporting   Capability = "reporting"
)

// Manifest describes a plugin.
type Manifest struct {
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	Description  string       `json:"description"`
	Capabilities []Capability `json:"capabilities"`
	Entry        string       `json:"entry"`
	Permissions  []string     `json:"permissions,omitempty"`
}

// Plugin is a discovered plugin manifest.
type Plugin struct {
	Manifest Manifest
	Path     string
}

// Registry stores plugins and indexes them by capability.
type Registry struct {
	mu      sync.RWMutex
	plugins map[string]Plugin
	byCap   map[Capability][]string
}

// New creates an empty registry.
func New() *Registry {
	return &Registry{plugins: make(map[string]Plugin), byCap: make(map[Capability][]string)}
}

// Validate checks that a manifest can be registered.
func Validate(m Manifest) error {
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("plugin: name is required")
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("plugin: version is required for %s", m.Name)
	}
	if len(m.Capabilities) == 0 {
		return fmt.Errorf("plugin: %s declares no capabilities", m.Name)
	}
	return nil
}

// Register adds a plugin.
func (r *Registry) Register(p Plugin) error {
	if err := Validate(p.Manifest); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.plugins[p.Manifest.Name] = p
	r.reindexLocked()
	return nil
}

func (r *Registry) reindexLocked() {
	r.byCap = make(map[Capability][]string)
	for name, p := range r.plugins {
		for _, c := range p.Manifest.Capabilities {
			r.byCap[c] = append(r.byCap[c], name)
		}
	}
	for c := range r.byCap {
		sort.Strings(r.byCap[c])
	}
}

// Discover scans root for plugin directories containing manifest.json.
func (r *Registry) Discover(root string) ([]Plugin, error) {
	var found []Plugin
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if strings.HasPrefix(info.Name(), ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Name() != "manifest.json" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var m Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("plugin: decode %s: %w", path, err)
		}
		p := Plugin{Manifest: m, Path: filepath.Dir(path)}
		if err := Validate(m); err != nil {
			return fmt.Errorf("plugin: %s: %w", path, err)
		}
		found = append(found, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range found {
		if err := r.Register(p); err != nil {
			return nil, err
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Manifest.Name < found[j].Manifest.Name })
	return found, nil
}

// Get returns a plugin by name.
func (r *Registry) Get(name string) (Plugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.plugins[name]
	return p, ok
}

// ByCapability returns plugin names that provide a capability.
func (r *Registry) ByCapability(c Capability) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.byCap[c]...)
}

// Capabilities returns all known capabilities with at least one plugin.
func (r *Registry) Capabilities() []Capability {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Capability, 0, len(r.byCap))
	for c := range r.byCap {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// List returns all plugins, sorted by name.
func (r *Registry) List() []Plugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Plugin, 0, len(r.plugins))
	for _, p := range r.plugins {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manifest.Name < out[j].Manifest.Name })
	return out
}
