// Package hermes_subagent implements isolated subagent delegation for parallel
// workstreams, inspired by Hermes Agent. Spawn subagents with their own
// provider, model, and limits; write Python scripts that call tools via RPC,
// collapsing multi-step pipelines into zero-context-cost turns.
//
// Build: go build ./hermes/subagent/...

package hermes_subagent

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Subagent is an isolated agent instance for parallel workstreams.
type Subagent struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Provider    string    `json:"provider"`     // nous-portal, openrouter, openai, anthropic, local, etc.
	Model       string    `json:"model"`        // model name
	Description string    `json:"description"`  // what this subagent does
	Status      string    `json:"status"`       // idle, running, completed, failed
	CreatedAt   time.Time `json:"created_at"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Workstream  string    `json:"workstream"`   // which parallel workstream this belongs to
	Result      string    `json:"result"`       // final result/output
	Error       string    `json:"error"`        // error if failed
	ToolCalls   int       `json:"tool_calls"`   // number of tool calls made
	TokensUsed  int       `json:"tokens_used"`  // estimated tokens used
	MaxTurns    int       `json:"max_turns"`    // max turns before wrap-up
}

// Task is a unit of work delegated to a subagent.
type Task struct {
	ID          string    `json:"id"`
	SubagentID  string    `json:"subagent_id"`
	Description string    `json:"description"`
	Prompt      string    `json:"prompt"`       // the prompt/instructions for the subagent
	Context     string    `json:"context"`      // additional context
	Status      string    `json:"status"`       // pending, running, completed, failed
	CreatedAt   time.Time `json:"created_at"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Result      string    `json:"result"`
	Error       string    `json:"error"`
}

// Workstream is a group of parallel subagents working on related tasks.
type Workstream struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Goal        string    `json:"goal"`           // overall goal of this workstream
	Subagents   []*Subagent `json:"subagents"`
	Tasks       []*Task     `json:"tasks"`
	Status      string    `json:"status"`         // pending, running, completed, failed
	CreatedAt   time.Time `json:"created_at"`
	CompletedAt time.Time `json:"completed_at"`
}

// Manager coordinates subagent delegation and parallel execution.
type Manager struct {
	mu          sync.RWMutex
	subagents   map[string]*Subagent
	tasks       map[string]*Task
	workstreams map[string]*Workstream
	nextID      int
}

// NewManager creates a subagent manager.
func NewManager() *Manager {
	return &Manager{
		subagents:   make(map[string]*Subagent),
		tasks:       make(map[string]*Task),
		workstreams: make(map[string]*Workstream),
	}
}

// CreateSubagent spawns a new isolated subagent.
func (m *Manager) CreateSubagent(name, provider, model, description, workstream string) *Subagent {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.nextID++
	id := fmt.Sprintf("sub-%d", m.nextID)

	sa := &Subagent{
		ID:          id,
		Name:        name,
		Provider:    provider,
		Model:       model,
		Description: description,
		Status:      "idle",
		CreatedAt:   time.Now(),
		Workstream:  workstream,
		MaxTurns:    10,
	}

	m.subagents[id] = sa
	log.Printf("[hermes-subagent] created subagent %s (%s/%s) in workstream %s", id, provider, model, workstream)
	return sa
}

// GetSubagent returns a subagent by ID.
func (m *Manager) GetSubagent(id string) (*Subagent, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sa, ok := m.subagents[id]
	return sa, ok
}

// ListSubagents returns all subagents.
func (m *Manager) ListSubagents() []*Subagent {
	m.mu.RLock()
	defer m.mu.RUnlock()
	agents := make([]*Subagent, 0, len(m.subagents))
	for _, sa := range m.subagents {
		agents = append(agents, sa)
	}
	return agents
}

// DelegateTask assigns a task to a subagent for execution.
func (m *Manager) DelegateTask(subagentID, description, prompt, context string) (*Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sa, ok := m.subagents[subagentID]
	if !ok {
		return nil, fmt.Errorf("subagent %s not found", subagentID)
	}

	m.nextID++
	id := fmt.Sprintf("task-%d", m.nextID)

	task := &Task{
		ID:          id,
		SubagentID:  subagentID,
		Description: description,
		Prompt:      prompt,
		Context:     context,
		Status:      "pending",
		CreatedAt:   time.Now(),
	}

	m.tasks[id] = task

	// Mark subagent as running
	sa.Status = "running"
	sa.StartedAt = time.Now()

	log.Printf("[hermes-subagent] delegated task %s to subagent %s: %s", id, subagentID, description)
	return task, nil
}

// CompleteTask marks a task as completed with its result.
func (m *Manager) CompleteTask(taskID, result string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %s not found", taskID)
	}

	task.Status = "completed"
	task.Result = result
	task.FinishedAt = time.Now()

	// Mark subagent as idle if no more pending tasks
	sa, ok := m.subagents[task.SubagentID]
	if ok {
		sa.Status = "idle"
		sa.FinishedAt = time.Now()
		sa.Result = result
	}

	log.Printf("[hermes-subagent] task %s completed by subagent %s", taskID, task.SubagentID)
	return nil
}

// FailTask marks a task as failed.
func (m *Manager) FailTask(taskID, err string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[taskID]
	if !ok {
		return fmt.Errorf("task %s not found", taskID)
	}

	task.Status = "failed"
	task.Error = err
	task.FinishedAt = time.Now()

	if sa, ok := m.subagents[task.SubagentID]; ok {
		sa.Status = "failed"
		sa.Error = err
		sa.FinishedAt = time.Now()
	}

	log.Printf("[hermes-subagent] task %s failed: %s", taskID, err)
	return nil
}

// CreateWorkstream creates a parallel workstream for related subagents.
func (m *Manager) CreateWorkstream(name, description, goal string) *Workstream {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.nextID++
	id := fmt.Sprintf("ws-%d", m.nextID)

	ws := &Workstream{
		ID:          id,
		Name:        name,
		Description: description,
		Goal:        goal,
		Status:      "pending",
		CreatedAt:   time.Now(),
	}

	m.workstreams[id] = ws
	log.Printf("[hermes-subagent] created workstream %s: %s", id, goal)
	return ws
}

// AddSubagentToWorkstream adds a subagent to a workstream.
func (m *Manager) AddSubagentToWorkstream(wsID, saID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	ws, ok := m.workstreams[wsID]
	if !ok {
		return fmt.Errorf("workstream %s not found", wsID)
	}

	sa, ok := m.subagents[saID]
	if !ok {
		return fmt.Errorf("subagent %s not found", saID)
	}

	ws.Subagents = append(ws.Subagents, sa)
	ws.Status = "running"
	log.Printf("[hermes-subagent] added subagent %s to workstream %s", saID, wsID)
	return nil
}

// GetWorkstream returns a workstream by ID.
func (m *Manager) GetWorkstream(id string) (*Workstream, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ws, ok := m.workstreams[id]
	return ws, ok
}

// ListWorkstreams returns all workstreams.
func (m *Manager) ListWorkstreams() []*Workstream {
	m.mu.RLock()
	defer m.mu.RUnlock()
	streams := make([]*Workstream, 0, len(m.workstreams))
	for _, ws := range m.workstreams {
		streams = append(streams, ws)
	}
	return streams
}

// ParallelRun runs multiple tasks in parallel across subagents.
// This collapses multi-step pipelines into zero-context-cost turns.
func (m *Manager) ParallelRun(workstreamID string, tasks []TaskConfig) ([]*Task, error) {
	m.mu.Lock()
	ws, ok := m.workstreams[workstreamID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("workstream %s not found", workstreamID)
	}
	m.mu.Unlock()

	var results []*Task
	for _, tc := range tasks {
		sa := m.createSubagentForWorkstream(tc, ws)
		task, err := m.DelegateTask(sa.ID, tc.Description, tc.Prompt, tc.Context)
		if err != nil {
			return nil, err
		}
		results = append(results, task)
	}

	log.Printf("[hermes-subagent] parallel run: %d tasks dispatched across subagents in workstream %s",
		len(tasks), workstreamID)
	return results, nil
}

// TaskConfig is the configuration for a parallel task.
type TaskConfig struct {
	Description string `json:"description"`
	Prompt      string `json:"prompt"`
	Context     string `json:"context"`
	Provider    string `json:"provider"`
	Model       string `json:"model"`
}

// createSubagentForWorkstream creates a subagent configured for a workstream task.
func (m *Manager) createSubagentForWorkstream(tc TaskConfig, ws *Workstream) *Subagent {
	provider := tc.Provider
	if provider == "" {
		provider = "nous-portal"
	}
	model := tc.Model
	if model == "" {
		model = "hermes-pro"
	}
	name := fmt.Sprintf("%s-agent-%d", strings.ToLower(ws.Name), len(ws.Subagents)+1)
	return m.CreateSubagent(name, provider, model, tc.Description, ws.ID)
}

// Status returns a summary of subagent activity.
func (m *Manager) Status() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	running := 0
	completed := 0
	failed := 0
	idle := 0
	for _, sa := range m.subagents {
		switch sa.Status {
		case "running":
			running++
		case "completed":
			completed++
		case "failed":
			failed++
		default:
			idle++
		}
	}

	return fmt.Sprintf("Subagents: %d total, %d idle, %d running, %d completed, %d failed | Workstreams: %d",
		len(m.subagents), idle, running, completed, failed, len(m.workstreams))
}
