// Package thinking captures think-out-loud operator reasoning.
package thinking

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind classifies a thought.
type Kind string

const (
	Observe     Kind = "observe"
	Hypothesize Kind = "hypothesize"
	Evidence    Kind = "evidence"
	Uncertainty Kind = "uncertainty"
	Decision    Kind = "decision"
)

// Thought is a single entry in a reasoning trace.
type Thought struct {
	Step          int       `json:"step"`
	Kind          Kind      `json:"kind"`
	Content       string    `json:"content"`
	Confidence    float64   `json:"confidence"`
	Uncertainties []string  `json:"uncertainties,omitempty"`
	Alternatives  []string  `json:"alternatives,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Reasoning is a complete think-out-loud trace.
type Reasoning struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id,omitempty"`
	SessionID string    `json:"session_id,omitempty"`
	Thoughts  []Thought `json:"thoughts"`
	Summary   string    `json:"summary,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type store struct {
	Reasonings map[string]*Reasoning `json:"reasonings"`
}

// Capture persists reasoning traces.
type Capture struct {
	mu    sync.RWMutex
	path  string
	data  store
	seq   uint64
	seqMu sync.Mutex
}

// Options configures a Capture.
type Options struct {
	Path string // JSON persistence path; empty means in-memory only.
}

// New opens or creates a capture.
func New(opts Options) (*Capture, error) {
	c := &Capture{path: opts.Path, data: store{Reasonings: make(map[string]*Reasoning)}}
	if opts.Path != "" {
		if err := c.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return c, nil
}

func (c *Capture) newID() string {
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	c.seq++
	return fmt.Sprintf("reason-%d-%d", time.Now().UnixNano(), c.seq)
}

func (c *Capture) load() error {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	var s store
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("thinking: decode %s: %w", c.path, err)
	}
	if s.Reasonings == nil {
		s.Reasonings = make(map[string]*Reasoning)
	}
	c.data = s
	return nil
}

func (c *Capture) save() error {
	if c.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(c.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Start begins a reasoning trace.
func (c *Capture) Start(taskID, sessionID string) (*Reasoning, error) {
	now := time.Now().UTC()
	r := &Reasoning{ID: c.newID(), TaskID: taskID, SessionID: sessionID, CreatedAt: now, UpdatedAt: now}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data.Reasonings[r.ID] = r
	if err := c.save(); err != nil {
		delete(c.data.Reasonings, r.ID)
		return nil, err
	}
	return r, nil
}

// Think appends a thought and returns it.
func (c *Capture) Think(r *Reasoning, kind Kind, content string, confidence float64, uncertainties, alternatives []string) (Thought, error) {
	if r == nil {
		return Thought{}, errors.New("thinking: nil reasoning")
	}
	if strings.TrimSpace(content) == "" {
		return Thought{}, errors.New("thinking: thought content is required")
	}
	if confidence < 0 || confidence > 1 {
		return Thought{}, errors.New("thinking: confidence must be between 0 and 1")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, ok := c.data.Reasonings[r.ID]
	if !ok {
		return Thought{}, fmt.Errorf("thinking: reasoning %q not found", r.ID)
	}
	step := len(stored.Thoughts) + 1
	t := Thought{
		Step:          step,
		Kind:          kind,
		Content:       strings.TrimSpace(content),
		Confidence:    confidence,
		Uncertainties: append([]string(nil), uncertainties...),
		Alternatives:  append([]string(nil), alternatives...),
		CreatedAt:     time.Now().UTC(),
	}
	stored.Thoughts = append(stored.Thoughts, t)
	stored.UpdatedAt = t.CreatedAt
	if err := c.save(); err != nil {
		stored.Thoughts = stored.Thoughts[:len(stored.Thoughts)-1]
		return Thought{}, err
	}
	return t, nil
}

// Finish marks the trace complete and stores a short summary.
func (c *Capture) Finish(r *Reasoning, summary string) error {
	if r == nil {
		return errors.New("thinking: nil reasoning")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, ok := c.data.Reasonings[r.ID]
	if !ok {
		return fmt.Errorf("thinking: reasoning %q not found", r.ID)
	}
	stored.Summary = strings.TrimSpace(summary)
	stored.UpdatedAt = time.Now().UTC()
	return c.save()
}

// Get returns a copy of a trace by ID.
func (c *Capture) Get(id string) (*Reasoning, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, ok := c.data.Reasonings[id]
	if !ok {
		return nil, false
	}
	cp := *r
	cp.Thoughts = append([]Thought(nil), r.Thoughts...)
	return &cp, true
}

// List returns traces for a task, newest first. An empty taskID returns all.
func (c *Capture) List(taskID string) []*Reasoning {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*Reasoning, 0, len(c.data.Reasonings))
	for _, r := range c.data.Reasonings {
		if taskID == "" || r.TaskID == taskID {
			cp := *r
			cp.Thoughts = append([]Thought(nil), r.Thoughts...)
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out
}

// Export writes all traces as JSON.
func (c *Capture) Export(w io.Writer) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return json.NewEncoder(w).Encode(c.data)
}

// Save persists the capture.
func (c *Capture) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.save()
}

// Close is a no-op retained for lifecycle symmetry.
func (c *Capture) Close() error { return nil }
