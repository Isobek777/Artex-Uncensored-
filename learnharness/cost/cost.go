// Package cost estimates live API costs from token usage.
package cost

import (
	"fmt"
	"sync"
	"time"
)

// Price is per-million-token pricing.
type Price struct {
	InputPerMTok      float64
	OutputPerMTok     float64
	CacheReadPerMTok  float64
	CacheWritePerMTok float64
}

// Model is a priced model.
type Model struct {
	ID    string
	Price Price
}

// Usage is token usage for one request.
type Usage struct {
	Model            string
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
}

// Request is a metered request.
type Request struct {
	Model            string    `json:"model"`
	InputTokens      int64     `json:"input_tokens"`
	OutputTokens     int64     `json:"output_tokens"`
	CacheReadTokens  int64     `json:"cache_read_tokens"`
	CacheWriteTokens int64     `json:"cache_write_tokens"`
	CostUSD          float64   `json:"cost_usd"`
	At               time.Time `json:"at"`
}

// Meter accumulates cost.
type Meter struct {
	mu       sync.RWMutex
	prices   map[string]Price
	requests []Request
	total    float64
}

// New creates a Meter with the given models.
func New(models ...Model) *Meter {
	m := &Meter{prices: make(map[string]Price)}
	for _, model := range models {
		if model.ID != "" {
			m.prices[model.ID] = model.Price
		}
	}
	return m
}

// RegisterModel adds or updates a model price.
func (m *Meter) RegisterModel(id string, p Price) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prices[id] = p
}

// Estimate returns the cost for a usage record using the given price.
func Estimate(u Usage, p Price) float64 {
	return float64(u.InputTokens)/1_000_000*p.InputPerMTok +
		float64(u.OutputTokens)/1_000_000*p.OutputPerMTok +
		float64(u.CacheReadTokens)/1_000_000*p.CacheReadPerMTok +
		float64(u.CacheWriteTokens)/1_000_000*p.CacheWritePerMTok
}

// Add records usage and returns its cost. Unknown models return an error.
func (m *Meter) Add(u Usage) (float64, error) {
	if u.Model == "" {
		return 0, fmt.Errorf("cost: model is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.prices[u.Model]
	if !ok {
		return 0, fmt.Errorf("cost: no price registered for model %q", u.Model)
	}
	c := Estimate(u, p)
	req := Request{
		Model:            u.Model,
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
		CostUSD:          c,
		At:               time.Now().UTC(),
	}
	m.requests = append(m.requests, req)
	m.total += c
	return c, nil
}

// Total returns the accumulated cost in USD.
func (m *Meter) Total() float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.total
}

// Requests returns a copy of the metered requests.
func (m *Meter) Requests() []Request {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Request(nil), m.requests...)
}

// Reset clears all metered requests and totals.
func (m *Meter) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = nil
	m.total = 0
}

// Prices returns the registered model prices.
func (m *Meter) Prices() map[string]Price {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]Price, len(m.prices))
	for id, p := range m.prices {
		out[id] = p
	}
	return out
}
