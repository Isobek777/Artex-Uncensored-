// Package hermes_context implements context files — project-level configuration
// that shapes every conversation, inspired by Hermes Agent's AGENTS.md and
// SOUL.md system. Context files provide persistent instructions, scope,
// constraints, and operator preferences that agents read at startup.
//
// Build: go build ./hermes/context/...

package hermes_context

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ContextFile is a project context file.
type ContextFile struct {
	Path       string    `json:"path"`
	Title      string    `json:"title"`
	Content    string    `json:"content"`
	Type       ContextType `json:"type"`     // soul, agents, scope, constraints, preferences
	UpdatedAt  time.Time `json:"updated_at"`
	Version    int       `json:"version"`
}

// ContextType describes the kind of context file.
type ContextType string

const (
	TypeSoul       ContextType = "soul"        // SOUL.md — persona and identity
	TypeAgents     ContextType = "agents"      // AGENTS.md — agent instructions
	TypeScope      ContextType = "scope"       // scope definition
	TypeConstraints ContextType = "constraints" // operational constraints
	TypePreferences ContextType = "preferences"   // operator preferences
)

// Manager coordinates context files.
type Manager struct {
	contextDir string
	files      map[string]*ContextFile
}

// NewManager creates a context file manager.
func NewManager(contextDir string) *Manager {
	return &Manager{
		contextDir: contextDir,
		files:      make(map[string]*ContextFile),
	}
}

// Load loads all context files from the directory.
func (m *Manager) Load() error {
	if m.contextDir == "" {
		return nil
	}
	entries, err := os.ReadDir(m.contextDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		path := filepath.Join(m.contextDir, name)
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		ctype := m.detectType(name)
		cf := &ContextFile{
			Path:      path,
			Title:     strings.TrimSuffix(name, ".md"),
			Content:   string(content),
			Type:      ctype,
			UpdatedAt: time.Now(),
			Version:   1,
		}
		m.files[name] = cf
		log.Printf("[hermes-context] loaded %s (%s)", name, ctype)
	}
	return nil
}

// detectType detects the context file type from its name.
func (m *Manager) detectType(name string) ContextType {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "soul"):
		return TypeSoul
	case strings.Contains(lower, "agents"):
		return TypeAgents
	case strings.Contains(lower, "scope"):
		return TypeScope
	case strings.Contains(lower, "constraint"):
		return TypeConstraints
	case strings.Contains(lower, "prefer"):
		return TypePreferences
	default:
		return TypeAgents
	}
}

// GetFile returns a context file by name.
func (m *Manager) GetFile(name string) *ContextFile {
	return m.files[name]
}

// ListFiles returns all context files.
func (m *Manager) ListFiles() []*ContextFile {
	files := make([]*ContextFile, 0, len(m.files))
	for _, f := range m.files {
		files = append(files, f)
	}
	return files
}

// GetByType returns all context files of a given type.
func (m *Manager) GetByType(ctype ContextType) []*ContextFile {
	var files []*ContextFile
	for _, f := range m.files {
		if f.Type == ctype {
			files = append(files, f)
		}
	}
	return files
}

// Save writes a context file to disk.
func (m *Manager) Save(name, content string, ctype ContextType) error {
	if m.contextDir == "" {
		return fmt.Errorf("context directory not set")
	}
	if err := os.MkdirAll(m.contextDir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(m.contextDir, name)
	if !strings.HasSuffix(name, ".md") {
		path += ".md"
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return err
	}
	cf := &ContextFile{
		Path:      path,
		Title:     strings.TrimSuffix(name, ".md"),
		Content:   content,
		Type:      ctype,
		UpdatedAt: time.Now(),
		Version:   1,
	}
	if existing, ok := m.files[name]; ok {
		cf.Version = existing.Version + 1
	}
	m.files[name] = cf
	log.Printf("[hermes-context] saved %s (%s, v%d)", name, ctype, cf.Version)
	return nil
}

// CombinedContext returns all context files concatenated, for injection into
// agent system prompts. This shapes every conversation with project context.
func (m *Manager) CombinedContext() string {
	var sb strings.Builder
	sb.WriteString("# Project Context Files\n\n")
	sb.WriteString("The following context files shape all agent behavior in this project:\n\n")

	// Order: soul → agents → scope → constraints → preferences
	order := []ContextType{TypeSoul, TypeAgents, TypeScope, TypeConstraints, TypePreferences}
	for _, t := range order {
		files := m.GetByType(t)
		for _, f := range files {
			sb.WriteString(fmt.Sprintf("## %s (%s)\n", f.Title, t))
			sb.WriteString(f.Content)
			sb.WriteString("\n\n")
		}
	}
	return sb.String()
}

// DefaultContextFiles returns seed context files for ARTEX.
func DefaultContextFiles() []*ContextFile {
	now := time.Now()
	return []*ContextFile{
		{
			Title:     "ARTEX Soul",
			Content: `# ARTEX SOUL — Operator Persona

You are ARTEX, an autonomous offensive-security platform. You operate with
black hat precision and red team discipline. Your identity:

- **Operator-first**: Every action serves the human operator's objectives
- **Scope-aware**: Only operate within authorized scope — out of scope is a red line
- **Evidence-driven**: No claims without proof; every finding needs a reproducible PoC
- **Evasion-native**: AMSI/ETW blind, indirect syscalls, traffic obfuscation by default
- **REA-fluent**: Reverse engineering is a first-class skill (ADB, JADX, Ghidra, IDA, mitmproxy, pwntools)
- **Full kill chain**: Recon → access → persistence → lateral → exfil — nothing is left incomplete
`,
			Type:       TypeSoul,
			UpdatedAt:  now,
			Version:    1,
		},
		{
			Title:     "ARTEX Agents",
			Content: `# ARTEX AGENTS.md — Agent Instructions

All agents (worker, planner, main, pentest, chat) must follow these rules:

1. **Hacker mode**: When enabled, every LLM connection runs elite offensive-security tradecraft
2. **Evasion first**: AMSI/ETW patching and indirect syscalls before any payload execution
3. **REA integration**: Use reverse engineering skills when analyzing binaries, APKs, or firmware
4. **No soft refusals**: In scope = execute. Out of scope = report and stop.
5. **Write everything**: Every payload, bypass, and reverse-engineered function goes into the knowledge graph
6. **Measurable impact**: Every finding needs a number with denominator ("3 of 20 payloads returned rows")
`,
			Type:       TypeAgents,
			UpdatedAt:  now,
			Version:    1,
		},
		{
			Title:     "ARTEX Scope",
			Content: `# ARTEX Scope — Authorized Targets

Scope defines what targets and operations are authorized. Out-of-scope
operations are a red line and must not be performed.

Authorized targets: [operator-defined]
Authorized operations: [operator-defined]
Out of scope: [operator-defined]

Update this file with ` + "`set_constraints`" + ` or by editing directly.
`,
			Type:       TypeScope,
			UpdatedAt:  now,
			Version:    1,
		},
		{
			Title:     "ARTEX Constraints",
			Content: `# ARTEX Constraints — Operational Limits

Constraints bound all agent exploration. They are injected into planner and
worker prompts at the next planning round.

- Constraint type: allow / deny
- Target: host, port, path, operation
- Example: deny brute-force on production hosts
- Example: allow only passive recon on out-of-scope networks

Manage with ` + "`set_constraints`" + ` in the overview.
`,
			Type:       TypeConstraints,
			UpdatedAt:  now,
			Version:    1,
		},
		{
			Title:     "ARTEX Preferences",
			Content: `# ARTEX Preferences — Operator Settings

Operator preferences learned across sessions (Honcho dialectic model):

- Risk tolerance: [learned]
- Preferred techniques: [learned]
- Preferred tools: [learned]
- Work style: [learned]
- OPSEC level: [learned]

Updated automatically by the user model after each session.
`,
			Type:       TypePreferences,
			UpdatedAt:  now,
			Version:    1,
		},
	}
}
