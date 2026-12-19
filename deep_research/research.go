// Package deep_research implements multi-step uncensored web research for ARTEX.
// It performs search -> read -> synthesize -> iterate cycles to deeply research
// a topic without content-based blocking or refusal.
//
// Build: go build ./deep_research/...

package deep_research

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// ResearchStep is a single step in the deep research cycle.
type ResearchStep struct {
	Step     int      `json:"step"`
	Query    string   `json:"query"`
	Findings string   `json:"findings"`
	Sources  []string `json:"sources"`
	Summary  string   `json:"summary"`
}

// ResearchResult is the final deep research output.
type ResearchResult struct {
	Topic       string        `json:"topic"`
	Steps       []ResearchStep `json:"steps"`
	FinalAnswer string        `json:"final_answer"`
	AllSources  []string      `json:"all_sources"`
	Duration    time.Duration `json:"duration"`
	Completed   bool          `json:"completed"`
}

// Manager coordinates deep research operations.
type Manager struct {
	maxSteps int
	results  map[string]*ResearchResult
}

// NewManager creates a deep research manager.
func NewManager(maxSteps int) *Manager {
	return &Manager{
		maxSteps: maxSteps,
		results:  make(map[string]*ResearchResult),
	}
}

// Research performs deep research on a topic using the provided search and fetch functions.
// searchFn takes a query and returns results with URLs and snippets.
// fetchFn takes a URL and returns the page content.
func (m *Manager) Research(ctx context.Context, topic string, searchFn func(string) ([]SearchResult, error), fetchFn func(string) (string, error)) (*ResearchResult, error) {
	start := time.Now()

	res := &ResearchResult{
		Topic:      topic,
		Steps:      []ResearchStep{},
		Completed:  false,
	}

	visited := make(map[string]bool)
	allSources := []string{}
	currentSynthesis := ""

	for step := 1; step <= m.maxSteps; step++ {
		select {
		case <-ctx.Done():
			res.Duration = time.Since(start)
			return res, ctx.Err()
		default:
		}

		// Generate search query based on current synthesis
		query := m.generateQuery(topic, currentSynthesis, step)

		// Search
		searchResults, err := searchFn(query)
		if err != nil {
			log.Printf("[deep_research] search error on step %d: %v", step, err)
			continue
		}

		stepResult := ResearchStep{
			Step:  step,
			Query: query,
		}

		// Fetch and read promising sources
		for _, sr := range searchResults {
			if visited[sr.URL] {
				continue
			}
			visited[sr.URL] = true

			content, err := fetchFn(sr.URL)
			if err != nil {
				log.Printf("[deep_research] fetch error for %s: %v", sr.URL, err)
				continue
			}

			// Extract key findings
			findings := m.extractFindings(content, topic)
			if findings != "" {
				stepResult.Findings += findings + "\n"
				stepResult.Sources = append(stepResult.Sources, sr.URL)
				allSources = append(allSources, sr.URL)
			}
		}

		// Synthesize
		synthesis := m.synthesize(topic, currentSynthesis, stepResult.Findings)
		currentSynthesis = synthesis
		stepResult.Summary = synthesis

		res.Steps = append(res.Steps, stepResult)

		// Check if we have enough information
		if m.isComplete(topic, synthesis) {
			break
		}
	}

	res.FinalAnswer = currentSynthesis
	res.AllSources = allSources
	res.Duration = time.Since(start)
	res.Completed = true

	m.results[topic] = res
	log.Printf("[deep_research] completed %d steps for topic %s in %v", len(res.Steps), topic, res.Duration)
	return res, nil
}

// generateQuery creates a search query based on topic and current synthesis.
func (m *Manager) generateQuery(topic, synthesis string, step int) string {
	if synthesis == "" {
		return topic
	}
	// Extract key terms from synthesis to refine the query
	return fmt.Sprintf("%s %s deep research step %d", topic, synthesis[:100], step)
}

// extractFindings pulls relevant findings from page content.
func (m *Manager) extractFindings(content, topic string) string {
	// Simple keyword-based extraction; in production this would use NLP
	lines := strings.Split(content, "\n")
	var findings []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) < 20 {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, topic) || strings.Contains(lower, "vulnerability") ||
			strings.Contains(lower, "exploit") || strings.Contains(lower, "bypass") ||
			strings.Contains(lower, "technique") || strings.Contains(lower, "method") {
			findings = append(findings, line)
		}
	}
	return strings.Join(findings, "; ")
}

// synthesize combines previous synthesis with new findings.
func (m *Manager) synthesize(topic, previous, newFindings string) string {
	if previous == "" {
		return newFindings
	}
	return previous + "\n\nAdditional findings:\n" + newFindings
}

// isComplete checks if the research has sufficient information.
func (m *Manager) isComplete(topic, synthesis string) bool {
	return len(synthesis) > 500 // simple heuristic
}

// SearchResult is a single web search result.
type SearchResult struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
}

// ToJSON serializes a ResearchResult to JSON.
func (r *ResearchResult) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// GetResult returns a research result by topic.
func (m *Manager) GetResult(topic string) (*ResearchResult, bool) {
	res, ok := m.results[topic]
	return res, ok
}

// ListResults returns all research topics.
func (m *Manager) ListResults() []string {
	topics := make([]string, 0, len(m.results))
	for t := range m.results {
		topics = append(topics, t)
	}
	return topics
}

// DefaultMaxSteps is the default maximum number of research steps.
const DefaultMaxSteps = 5
