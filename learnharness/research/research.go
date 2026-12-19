// Package research runs background research for CVEs, exploits, and techniques.
package research

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind is the research category.
type Kind string

const (
	CVE       Kind = "cve"
	Exploit   Kind = "exploit"
	Technique Kind = "technique"
)

// Query is a research request.
type Query struct {
	Topic      string
	Kind       Kind
	Depth      int // 1..3; 0 means 1
	Background bool
}

// Finding is one result from a source.
type Finding struct {
	Title      string  `json:"title"`
	Summary    string  `json:"summary"`
	Source     string  `json:"source"`
	URL        string  `json:"url,omitempty"`
	Confidence float64 `json:"confidence"`
}

// Result is the aggregate research output.
type Result struct {
	Query     Query         `json:"query"`
	Findings  []Finding     `json:"findings"`
	Summary   string        `json:"summary"`
	StartedAt time.Time     `json:"started_at"`
	Duration  time.Duration `json:"duration"`
	Error     error         `json:"error,omitempty"`
}

// Source retrieves findings for a query.
type Source interface {
	Name() string
	Research(ctx context.Context, q Query) ([]Finding, error)
}

// Static returns fixed findings; useful for tests and offline catalogs.
type Static struct {
	SourceName string
	Findings   []Finding
}

// Name returns the source name.
func (s Static) Name() string {
	if s.SourceName != "" {
		return s.SourceName
	}
	return "static"
}

// Research returns the fixed findings.
func (s Static) Research(ctx context.Context, q Query) ([]Finding, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
		return append([]Finding(nil), s.Findings...), nil
	}
}

// Registry holds research sources.
type Registry struct {
	mu      sync.RWMutex
	sources map[string]Source
}

// New creates a Registry with the given sources.
func New(sources ...Source) *Registry {
	r := &Registry{sources: make(map[string]Source)}
	for _, s := range sources {
		if s != nil {
			r.sources[s.Name()] = s
		}
	}
	return r
}

// Add registers a source.
func (r *Registry) Add(s Source) {
	if s == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sources[s.Name()] = s
}

// Sources returns the registered source names.
func (r *Registry) Sources() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.sources))
	for name := range r.sources {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Research runs all sources and merges their findings.
func (r *Registry) Research(ctx context.Context, q Query) (Result, error) {
	if strings.TrimSpace(q.Topic) == "" {
		return Result{Query: q, Error: errors.New("research: topic is required")}, nil
	}
	if q.Kind == "" {
		q.Kind = Technique
	}
	if q.Depth <= 0 {
		q.Depth = 1
	}
	if q.Depth > 3 {
		q.Depth = 3
	}
	start := time.Now().UTC()
	r.mu.RLock()
	sources := make([]Source, 0, len(r.sources))
	for _, s := range r.sources {
		sources = append(sources, s)
	}
	r.mu.RUnlock()
	if len(sources) == 0 {
		return Result{Query: q, StartedAt: start, Duration: time.Since(start), Error: errors.New("research: no source configured")}, nil
	}
	type outcome struct {
		findings []Finding
		err      error
	}
	results := make(chan outcome, len(sources))
	for _, s := range sources {
		s := s
		go func() {
			findings, err := s.Research(ctx, q)
			results <- outcome{findings: findings, err: err}
		}()
	}
	out := Result{Query: q, StartedAt: start}
	seen := map[string]bool{}
	for i := 0; i < len(sources); i++ {
		o := <-results
		if o.err != nil {
			out.Error = o.err
			continue
		}
		for _, f := range o.findings {
			key := f.Title + "\x00" + f.URL
			if seen[key] {
				continue
			}
			seen[key] = true
			out.Findings = append(out.Findings, f)
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		if out.Findings[i].Confidence != out.Findings[j].Confidence {
			return out.Findings[i].Confidence > out.Findings[j].Confidence
		}
		return out.Findings[i].Title < out.Findings[j].Title
	})
	out.Duration = time.Since(start)
	if len(out.Findings) == 0 && out.Error == nil {
		out.Summary = "No findings returned by the configured sources."
	} else {
		out.Summary = fmt.Sprintf("%d finding(s) for %s %s", len(out.Findings), q.Kind, q.Topic)
	}
	return out, nil
}

// ResearchBackground runs research asynchronously and returns a result channel.
func (r *Registry) ResearchBackground(ctx context.Context, q Query) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		res, err := r.Research(ctx, q)
		if err != nil {
			res.Error = err
		}
		ch <- res
		close(ch)
	}()
	return ch
}
