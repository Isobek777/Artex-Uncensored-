// Package hermes_scheduler implements a built-in cron scheduler for scheduled
// automations with delivery to any platform, inspired by Hermes Agent.
// Daily reports, nightly backups, weekly audits — all in natural language,
// running unattended.
//
// Build: go build ./hermes/scheduler/...

package hermes_scheduler

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// Job is a scheduled automation job.
type Job struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CronExpr    string    `json:"cron_expr"`   // standard cron expression
	Command     string    `json:"command"`     // command to run
	Args        []string  `json:"args"`        // command arguments
	Platform    string    `json:"platform"`    // delivery platform: telegram, discord, slack, email, cli
	Destination string    `json:"destination"` // where to deliver results (chat ID, channel, email)
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	LastRun     time.Time `json:"last_run"`
	NextRun     time.Time `json:"next_run"`
	RunCount    int       `json:"run_count"`
	SuccessCount int     `json:"success_count"`
	LastOutput  string    `json:"last_output"`
}

// ScheduleResult is the result of running a scheduled job.
type ScheduleResult struct {
	JobID     string    `json:"job_id"`
	JobName   string    `json:"job_name"`
	StartedAt time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Success   bool      `json:"success"`
	Output    string    `json:"output"`
	Error     string    `json:"error,omitempty"`
}

// Manager coordinates scheduled cron jobs.
type Manager struct {
	cron   *cron.Cron
	jobs   map[string]*Job
	entries map[string]cron.EntryID
	jobDir string
	runner JobRunner
}

// JobRunner executes a job's command and returns output.
type JobRunner func(name string, args []string) (string, error)

// NewManager creates a cron scheduler manager.
func NewManager(jobDir string, runner JobRunner) *Manager {
	return &Manager{
		cron:    cron.New(),
		jobs:    make(map[string]*Job),
		entries: make(map[string]cron.EntryID),
		jobDir:  jobDir,
		runner:  runner,
	}
}

// Start starts the cron scheduler.
func (m *Manager) Start() {
	m.cron.Start()
	log.Printf("[hermes-scheduler] cron scheduler started")
}

// Stop stops the cron scheduler.
func (m *Manager) Stop() {
	m.cron.Stop()
	log.Printf("[hermes-scheduler] cron scheduler stopped")
}

// AddJob registers a new scheduled job.
func (m *Manager) AddJob(j *Job) error {
	if _, err := cron.ParseStandard(j.CronExpr); err != nil {
		return fmt.Errorf("invalid cron expression %s: %w", j.CronExpr, err)
	}

	j.CreatedAt = time.Now()
	j.Enabled = true

	entryID, err := m.cron.AddFunc(j.CronExpr, func() {
		m.runJob(j)
	})
	if err != nil {
		return err
	}

	m.jobs[j.ID] = j
	m.entries[j.ID] = entryID

	if err := m.saveJob(j); err != nil {
		return err
	}

	log.Printf("[hermes-scheduler] added job %s (%s) cron=%s", j.ID, j.Name, j.CronExpr)
	return nil
}

// runJob executes a scheduled job.
func (m *Manager) runJob(j *Job) {
	j.LastRun = time.Now()
	j.RunCount++

	output, err := m.runner(j.Command, j.Args)
	if err != nil {
		j.LastOutput = fmt.Sprintf("ERROR: %v", err)
		log.Printf("[hermes-scheduler] job %s failed: %v", j.ID, err)
	} else {
		j.LastOutput = output
		j.SuccessCount++
		log.Printf("[hermes-scheduler] job %s completed: %s", j.ID, output)
	}

	j.NextRun = m.cron.Entry(m.entries[j.ID]).Next
	m.saveJob(j)
}

// EnableJob enables a job.
func (m *Manager) EnableJob(id string) error {
	j, ok := m.jobs[id]
	if !ok {
		return fmt.Errorf("job %s not found", id)
	}
	j.Enabled = true
	m.cron.Entry(m.entries[id]).Schedule = mustParseCron(j.CronExpr)
	m.cron.Entry(m.entries[id]).Next = m.cron.Entry(m.entries[id]).Schedule.Next(time.Now())
	m.saveJob(j)
	log.Printf("[hermes-scheduler] job %s enabled", id)
	return nil
}

// DisableJob disables a job.
func (m *Manager) DisableJob(id string) error {
	j, ok := m.jobs[id]
	if !ok {
		return fmt.Errorf("job %s not found", id)
	}
	j.Enabled = false
	m.cron.Remove(m.entries[id])
	m.saveJob(j)
	log.Printf("[hermes-scheduler] job %s disabled", id)
	return nil
}

// RemoveJob removes a scheduled job.
func (m *Manager) RemoveJob(id string) error {
	j, ok := m.jobs[id]
	if !ok {
		return fmt.Errorf("job %s not found", id)
	}
	m.cron.Remove(m.entries[id])
	delete(m.jobs, id)
	delete(m.entries, id)
	if m.jobDir != "" {
		os.Remove(filepath.Join(m.jobDir, id+".json"))
	}
	log.Printf("[hermes-scheduler] job %s removed", id)
	return nil
}

// ListJobs returns all registered jobs.
func (m *Manager) ListJobs() []*Job {
	jobs := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		jobs = append(jobs, j)
	}
	return jobs
}

// GetJob returns a job by ID.
func (m *Manager) GetJob(id string) (*Job, bool) {
	j, ok := m.jobs[id]
	return j, ok
}

// RunJobNow runs a job immediately (outside its cron schedule).
func (m *Manager) RunJobNow(id string) (*ScheduleResult, error) {
	j, ok := m.jobs[id]
	if !ok {
		return nil, fmt.Errorf("job %s not found", id)
	}

	started := time.Now()
	output, err := m.runner(j.Command, j.Args)
	finished := time.Now()

	result := &ScheduleResult{
		JobID:       j.ID,
		JobName:     j.Name,
		StartedAt:   started,
		FinishedAt:  finished,
		Success:     err == nil,
		Output:      output,
	}
	if err != nil {
		result.Error = err.Error()
	}

	j.LastRun = started
	j.LastOutput = output
	j.RunCount++
	if err == nil {
		j.SuccessCount++
	}
	m.saveJob(j)

	return result, nil
}

// DefaultJobs returns seed scheduled jobs for common red team automation.
func DefaultJobs() []*Job {
	now := time.Now()
	return []*Job{
		{
			ID:          "job-daily-recon",
			Name:        "Daily Reconnaissance Report",
			Description: "Run daily recon sweep against declared scope and deliver summary",
			CronExpr:    "0 9 * * *", // daily at 09:00
			Command:     "hermes-recon",
			Args:        []string{"--daily", "--report"},
			Platform:    "telegram",
			Destination: "@redteam_ops",
			Enabled:     true,
			CreatedAt:   now,
			NextRun:     now.Add(24 * time.Hour),
		},
		{
			ID:          "job-nightly-backup",
			Name:        "Nightly Knowledge Graph Backup",
			Description: "Backup the exploration graph and findings to secure storage",
			CronExpr:    "0 2 * * *", // daily at 02:00
			Command:     "hermes-backup",
			Args:        []string{"--graph", "--encrypt"},
			Platform:    "email",
			Destination: "ops@team.example.com",
			Enabled:     true,
			CreatedAt:   now,
			NextRun:     now.Add(24 * time.Hour),
		},
		{
			ID:          "job-weekly-audit",
			Name:        "Weekly OpSec Audit",
			Description: "Audit C2 infrastructure for detection indicators and burn compromised assets",
			CronExpr:    "0 3 * * 0", // weekly Sunday at 03:00
			Command:     "hermes-opsec",
			Args:        []string{"--audit", "--burn-check"},
			Platform:    "cli",
			Destination: "",
			Enabled:     true,
			CreatedAt:   now,
			NextRun:     now.Add(7 * 24 * time.Hour),
		},
		{
			ID:          "job-hourly-beacon",
			Name:        "Hourly C2 Beacon Check",
			Description: "Check all active C2 beacons for new tasks and deliver results",
			CronExpr:    "0 * * * *", // hourly
			Command:     "hermes-c2",
			Args:        []string{"--check", "--sync"},
			Platform:    "discord",
			Destination: "#c2-alerts",
			Enabled:     false, // off by default, operator enables when C2 active
			CreatedAt:   now,
			NextRun:     now.Add(time.Hour),
		},
	}
}

// mustParseCron parses a cron expression, panicking on error (used internally).
func mustParseCron(expr string) cron.Schedule {
	s, err := cron.ParseStandard(expr)
	if err != nil {
		panic(fmt.Sprintf("invalid cron expression: %s", err))
	}
	return s
}

// saveJob persists a job to disk.
func (m *Manager) saveJob(j *Job) error {
	if m.jobDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.jobDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.jobDir, j.ID+".json"), data, 0o644)
}

// loadJobs loads all jobs from disk.
func (m *Manager) loadJobs() {
	if m.jobDir == "" {
		return
	}
	entries, err := os.ReadDir(m.jobDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.jobDir, e.Name()))
		if err != nil {
			continue
		}
		var j Job
		if err := json.Unmarshal(data, &j); err != nil {
			continue
		}
		if j.Enabled {
			entryID, err := m.cron.AddFunc(j.CronExpr, func() {
				m.runJob(&j)
			})
			if err != nil {
				log.Printf("[hermes-scheduler] failed to restore job %s: %v", j.ID, err)
				continue
			}
			m.entries[j.ID] = entryID
		}
		m.jobs[j.ID] = &j
	}
	log.Printf("[hermes-scheduler] loaded %d jobs", len(m.jobs))
}

// LoadJobs loads jobs from disk (public wrapper).
func (m *Manager) LoadJobs() {
	m.loadJobs()
}

// Status returns scheduler status summary.
func (m *Manager) Status() string {
	running := m.cron != nil && len(m.entries) > 0
	return fmt.Sprintf("Scheduler: %s, Jobs: %d, Active entries: %d",
		boolStr(running), len(m.jobs), len(m.entries))
}

func boolStr(b bool) string {
	if b {
		return "running"
	}
	return "stopped"
}
