// Package graph implements a persistent knowledge graph of propositions,
// premises, reasoning chains, and relationships for offensive-security knowledge.
package graph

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

// Kind is the relationship type between two propositions.
type Kind string

const (
	Supports    Kind = "supports"
	Contradicts Kind = "contradicts"
	Implies     Kind = "implies"
	Derives     Kind = "derives"
	Source      Kind = "source"
)

// Proposition is a claim recorded in the graph.
type Proposition struct {
	ID         string    `json:"id"`
	Statement  string    `json:"statement"`
	Confidence float64   `json:"confidence"`
	Source     string    `json:"source,omitempty"`
	TaskID     string    `json:"task_id,omitempty"`
	SessionID  string    `json:"session_id,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// PropositionInput is the input for AddProposition.
type PropositionInput struct {
	Statement  string
	Confidence float64
	Source     string
	TaskID     string
	SessionID  string
	Tags       []string
}

// Premise is a supporting fact behind a proposition.
type Premise struct {
	ID            string    `json:"id"`
	PropositionID string    `json:"proposition_id"`
	Statement     string    `json:"statement"`
	Confidence    float64   `json:"confidence"`
	Source        string    `json:"source,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Edge links two propositions.
type Edge struct {
	ID        string    `json:"id"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Kind      Kind      `json:"kind"`
	Weight    float64   `json:"weight"`
	Rationale string    `json:"rationale,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Chain is an ordered sequence of proposition IDs.
type Chain struct {
	ID           string    `json:"id"`
	Propositions []string  `json:"propositions"`
	Note         string    `json:"note,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type store struct {
	Propositions map[string]Proposition `json:"propositions"`
	Premises     map[string]Premise     `json:"premises"`
	Edges        map[string]Edge        `json:"edges"`
	Chains       map[string]Chain       `json:"chains"`
}

// Stats summarizes the graph.
type Stats struct {
	Propositions int
	Premises     int
	Edges        int
	Chains       int
}

// Graph is a thread-safe persistent knowledge graph.
type Graph struct {
	mu    sync.RWMutex
	path  string
	data  store
	seq   uint64
	seqMu sync.Mutex
}

// Options configures a Graph.
type Options struct {
	Path string // JSON persistence path; empty means in-memory only.
}

// New opens or creates the graph at opts.Path.
func New(opts Options) (*Graph, error) {
	g := &Graph{
		path: opts.Path,
		data: store{
			Propositions: make(map[string]Proposition),
			Premises:     make(map[string]Premise),
			Edges:        make(map[string]Edge),
			Chains:       make(map[string]Chain),
		},
	}
	if opts.Path != "" {
		if err := g.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return g, nil
}

func (g *Graph) newID(prefix string) string {
	g.seqMu.Lock()
	defer g.seqMu.Unlock()
	g.seq++
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), g.seq)
}

func (g *Graph) load() error {
	b, err := os.ReadFile(g.path)
	if err != nil {
		return err
	}
	var s store
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("graph: decode %s: %w", g.path, err)
	}
	if s.Propositions == nil {
		s.Propositions = make(map[string]Proposition)
	}
	if s.Premises == nil {
		s.Premises = make(map[string]Premise)
	}
	if s.Edges == nil {
		s.Edges = make(map[string]Edge)
	}
	if s.Chains == nil {
		s.Chains = make(map[string]Chain)
	}
	g.data = s
	return nil
}

func (g *Graph) save() error {
	if g.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(g.data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(g.path), 0o755); err != nil {
		return err
	}
	tmp := g.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, g.path)
}

// AddProposition records a proposition.
func (g *Graph) AddProposition(in PropositionInput) (Proposition, error) {
	if strings.TrimSpace(in.Statement) == "" {
		return Proposition{}, errors.New("graph: proposition statement is required")
	}
	if in.Confidence < 0 || in.Confidence > 1 {
		return Proposition{}, errors.New("graph: confidence must be between 0 and 1")
	}
	now := time.Now().UTC()
	p := Proposition{
		ID:         g.newID("prop"),
		Statement:  strings.TrimSpace(in.Statement),
		Confidence: in.Confidence,
		Source:     in.Source,
		TaskID:     in.TaskID,
		SessionID:  in.SessionID,
		Tags:       append([]string(nil), in.Tags...),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.data.Propositions[p.ID] = p
	if err := g.save(); err != nil {
		delete(g.data.Propositions, p.ID)
		return Proposition{}, err
	}
	return p, nil
}

// AddPremise records a supporting fact for an existing proposition.
func (g *Graph) AddPremise(propositionID, statement string, confidence float64, source string) (Premise, error) {
	if strings.TrimSpace(statement) == "" {
		return Premise{}, errors.New("graph: premise statement is required")
	}
	if confidence < 0 || confidence > 1 {
		return Premise{}, errors.New("graph: confidence must be between 0 and 1")
	}
	now := time.Now().UTC()
	p := Premise{
		ID:            g.newID("prem"),
		PropositionID: propositionID,
		Statement:     strings.TrimSpace(statement),
		Confidence:    confidence,
		Source:        source,
		CreatedAt:     now,
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.data.Propositions[propositionID]; !ok {
		return Premise{}, fmt.Errorf("graph: proposition %q not found", propositionID)
	}
	g.data.Premises[p.ID] = p
	if err := g.save(); err != nil {
		delete(g.data.Premises, p.ID)
		return Premise{}, err
	}
	return p, nil
}

// AddEdge links two existing propositions.
func (g *Graph) AddEdge(from, to string, kind Kind, weight float64, rationale string) (Edge, error) {
	if weight < 0 || weight > 1 {
		return Edge{}, errors.New("graph: edge weight must be between 0 and 1")
	}
	if kind == "" {
		kind = Supports
	}
	now := time.Now().UTC()
	e := Edge{
		ID:        g.newID("edge"),
		From:      from,
		To:        to,
		Kind:      kind,
		Weight:    weight,
		Rationale: rationale,
		CreatedAt: now,
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.data.Propositions[from]; !ok {
		return Edge{}, fmt.Errorf("graph: proposition %q not found", from)
	}
	if _, ok := g.data.Propositions[to]; !ok {
		return Edge{}, fmt.Errorf("graph: proposition %q not found", to)
	}
	g.data.Edges[e.ID] = e
	if err := g.save(); err != nil {
		delete(g.data.Edges, e.ID)
		return Edge{}, err
	}
	return e, nil
}

// AddChain records an ordered reasoning chain.
func (g *Graph) AddChain(propositionIDs []string, note string) (Chain, error) {
	if len(propositionIDs) == 0 {
		return Chain{}, errors.New("graph: chain requires at least one proposition")
	}
	now := time.Now().UTC()
	c := Chain{
		ID:           g.newID("chain"),
		Propositions: append([]string(nil), propositionIDs...),
		Note:         note,
		CreatedAt:    now,
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, id := range c.Propositions {
		if _, ok := g.data.Propositions[id]; !ok {
			return Chain{}, fmt.Errorf("graph: proposition %q not found", id)
		}
	}
	g.data.Chains[c.ID] = c
	if err := g.save(); err != nil {
		delete(g.data.Chains, c.ID)
		return Chain{}, err
	}
	return c, nil
}

// GetProposition returns a proposition by ID.
func (g *Graph) GetProposition(id string) (Proposition, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p, ok := g.data.Propositions[id]
	return p, ok
}

// Premises returns all premises supporting a proposition.
func (g *Graph) Premises(propositionID string) []Premise {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Premise, 0, len(g.data.Premises))
	for _, p := range g.data.Premises {
		if p.PropositionID == propositionID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// EdgesFor returns edges touching a proposition.
func (g *Graph) EdgesFor(id string) []Edge {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Edge, 0, len(g.data.Edges))
	for _, e := range g.data.Edges {
		if e.From == id || e.To == id {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Chains returns all reasoning chains.
func (g *Graph) Chains() []Chain {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Chain, 0, len(g.data.Chains))
	for _, c := range g.data.Chains {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Query returns propositions matching a case-insensitive substring of their
// statement, tags, source, task, or session.
func (g *Graph) Query(query string, limit int) []Proposition {
	if strings.TrimSpace(query) == "" {
		return nil
	}
	q := strings.ToLower(query)
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]Proposition, 0, len(g.data.Propositions))
	for _, p := range g.data.Propositions {
		hay := strings.ToLower(p.Statement + " " + p.Source + " " + p.TaskID + " " + p.SessionID + " " + strings.Join(p.Tags, " "))
		if strings.Contains(hay, q) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Path returns a shortest path of proposition IDs from to to, or nil if none.
func (g *Graph) Path(from, to string, maxHops int) ([]string, bool) {
	if maxHops <= 0 {
		maxHops = 6
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if _, ok := g.data.Propositions[from]; !ok {
		return nil, false
	}
	if _, ok := g.data.Propositions[to]; !ok {
		return nil, false
	}
	if from == to {
		return []string{from}, true
	}
	type item struct {
		id   string
		path []string
	}
	queue := []item{{id: from, path: []string{from}}}
	visited := map[string]bool{from: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if len(cur.path) > maxHops {
			continue
		}
		for _, e := range g.data.Edges {
			next := ""
			if e.From == cur.id {
				next = e.To
			} else if e.To == cur.id {
				next = e.From
			}
			if next == "" || visited[next] {
				continue
			}
			np := append(append([]string(nil), cur.path...), next)
			if next == to {
				return np, true
			}
			visited[next] = true
			queue = append(queue, item{id: next, path: np})
		}
	}
	return nil, false
}

// Stats returns graph counts.
func (g *Graph) Stats() Stats {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return Stats{
		Propositions: len(g.data.Propositions),
		Premises:     len(g.data.Premises),
		Edges:        len(g.data.Edges),
		Chains:       len(g.data.Chains),
	}
}

// Export writes the graph as JSON to w.
func (g *Graph) Export(w io.Writer) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return json.NewEncoder(w).Encode(g.data)
}

// Save persists the graph to its configured path.
func (g *Graph) Save() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.save()
}

// Close is a no-op retained for lifecycle symmetry.
func (g *Graph) Close() error { return nil }
