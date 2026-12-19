// Package hermes_memory implements FTS5 session search with LLM summarization
// for cross-session recall, inspired by Hermes Agent's closed learning loop.
// Sessions are stored in SQLite with full-text search, and LLM-generated
// summaries allow the agent to recall relevant context from past conversations.
//
// Build: go build ./hermes/memory/...

package hermes_memory

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Session represents a stored conversation session.
type Session struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`     // LLM-generated summary of the session
	Content   string    `json:"content"`     // raw session content
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Tags      []string  `json:"tags"`
	Findings  []string  `json:"findings"`    // key findings from this session
}

// SearchResult is a session search result with relevance score.
type SearchResult struct {
	Session   *Session `json:"session"`
	Score     float64  `json:"score"`       // FTS5 relevance score
	Matched   string   `json:"matched"`     // matched terms
}

// Manager coordinates session memory with FTS5 search.
type Manager struct {
	db *sql.DB
}

// NewManager creates a session memory manager backed by SQLite FTS5.
func NewManager(dbPath string) (*Manager, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_foreign_keys=on")
	if err != nil {
		return nil, err
	}
	m := &Manager{db: db}
	if err := m.initSchema(); err != nil {
		return nil, err
	}
	log.Printf("[hermes-memory] initialized FTS5 session memory at %s", dbPath)
	return m, nil
}

// initSchema creates the sessions table and FTS5 virtual table.
func (m *Manager) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		task_id TEXT,
		title TEXT,
		summary TEXT,
		content TEXT,
		created_at TEXT,
		updated_at TEXT,
		tags TEXT,
		findings TEXT
	);

	CREATE VIRTUAL TABLE IF NOT EXISTS sessions_fts USING fts5(
		title,
		summary,
		content,
		tags,
		content=sessions,
		content_rowid=rowid
	);

	CREATE INDEX IF NOT EXISTS idx_sessions_task_id ON sessions(task_id);
	CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at);
	`
	_, err := m.db.Exec(schema)
	return err
}

// Close closes the database connection.
func (m *Manager) Close() error {
	return m.db.Close()
}

// StoreSession saves a session with its LLM-generated summary.
func (m *Manager) StoreSession(s *Session) error {
	tagsJSON, _ := json.Marshal(s.Tags)
	findingsJSON, _ := json.Marshal(s.Findings)

	_, err := m.db.Exec(`
		INSERT OR REPLACE INTO sessions (id, task_id, title, summary, content, created_at, updated_at, tags, findings)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, s.ID, s.TaskID, s.Title, s.Summary, s.Content, s.CreatedAt.Format(time.RFC3339),
		s.UpdatedAt.Format(time.RFC3339), string(tagsJSON), string(findingsJSON))
	if err != nil {
		return err
	}

	// Rebuild FTS index
	_, err = m.db.Exec(`INSERT INTO sessions_fts(sessions_fts) VALUES('rebuild')`)
	return err
}

// SearchSessions searches sessions using FTS5 full-text search.
func (m *Manager) SearchSessions(query string, limit int) ([]*SearchResult, error) {
	rows, err := m.db.Query(`
		SELECT s.id, s.task_id, s.title, s.summary, s.content, s.created_at, s.updated_at, s.tags, s.findings,
		       bm25(sessions_fts) as score
		FROM sessions_fts
		JOIN sessions s ON s.id = sessions_fts.id
		WHERE sessions_fts MATCH ?
		ORDER BY score
		LIMIT ?
	`, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*SearchResult
	for rows.Next() {
		var s Session
		var tagsJSON, findingsJSON string
		var score float64
		var createdAt, updatedAt string

		err := rows.Scan(&s.ID, &s.TaskID, &s.Title, &s.Summary, &s.Content, &createdAt, &updatedAt,
			&tagsJSON, &findingsJSON, &score)
		if err != nil {
			continue
		}

		s.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		s.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
		json.Unmarshal([]byte(tagsJSON), &s.Tags)
		json.Unmarshal([]byte(findingsJSON), &s.Findings)

		results = append(results, &SearchResult{
			Session: &s,
			Score:   score,
			Matched: query,
		})
	}
	return results, nil
}

// GetSession returns a session by ID.
func (m *Manager) GetSession(id string) (*Session, error) {
	var s Session
	var tagsJSON, findingsJSON string
	var createdAt, updatedAt string

	err := m.db.QueryRow(`
		SELECT id, task_id, title, summary, content, created_at, updated_at, tags, findings
		FROM sessions WHERE id = ?
	`, id).Scan(&s.ID, &s.TaskID, &s.Title, &s.Summary, &s.Content, &createdAt, &updatedAt, &tagsJSON, &findingsJSON)
	if err != nil {
		return nil, err
	}

	s.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
	s.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
	json.Unmarshal([]byte(tagsJSON), &s.Tags)
	json.Unmarshal([]byte(findingsJSON), &s.Findings)

	return &s, nil
}

// ListSessions returns recent sessions, optionally filtered by task ID.
func (m *Manager) ListSessions(taskID string, limit int) ([]*Session, error) {
	var rows *sql.Rows
	var err error

	if taskID != "" {
		rows, err = m.db.Query(`
			SELECT id, task_id, title, summary, content, created_at, updated_at, tags, findings
			FROM sessions WHERE task_id = ?
			ORDER BY created_at DESC LIMIT ?
		`, taskID, limit)
	} else {
		rows, err = m.db.Query(`
			SELECT id, task_id, title, summary, content, created_at, updated_at, tags, findings
			FROM sessions
			ORDER BY created_at DESC LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []*Session
	for rows.Next() {
		var s Session
		var tagsJSON, findingsJSON string
		var createdAt, updatedAt string

		err := rows.Scan(&s.ID, &s.TaskID, &s.Title, &s.Summary, &s.Content, &createdAt, &updatedAt, &tagsJSON, &findingsJSON)
		if err != nil {
			continue
		}

		s.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		s.UpdatedAt, _ = time.Parse(time.RFC3339, updatedAt)
		json.Unmarshal([]byte(tagsJSON), &s.Tags)
		json.Unmarshal([]byte(findingsJSON), &s.Findings)

		sessions = append(sessions, &s)
	}
	return sessions, nil
}

// SummarizeSession generates an LLM summary for a session and stores it.
// The summary captures key findings, techniques used, and lessons learned
// for cross-session recall.
func (m *Manager) SummarizeSession(sessionID, summary string) error {
	_, err := m.db.Exec(`UPDATE sessions SET summary = ?, updated_at = ? WHERE id = ?`,
		summary, time.Now().Format(time.RFC3339), sessionID)
	return err
}

// RelevantContext returns LLM-summarized context from past sessions
// relevant to the current task. This is the "cross-session recall" feature.
func (m *Manager) RelevantContext(taskDescription string, limit int) (string, error) {
	// Extract key terms from task description for search
	terms := extractTerms(taskDescription)
	query := strings.Join(terms, " ")

	results, err := m.SearchSessions(query, limit)
	if err != nil {
		return "", err
	}

	if len(results) == 0 {
		return "No relevant past sessions found.", nil
	}

	var context string
	context = "## Relevant Past Sessions (cross-session recall)\n\n"
	for i, r := range results {
		s := r.Session
		context += fmt.Sprintf("### %d. %s\n", i+1, s.Title)
		context += fmt.Sprintf("Task: %s\n", s.TaskID)
		if s.Summary != "" {
			context += fmt.Sprintf("Summary: %s\n", s.Summary)
		}
		if len(s.Findings) > 0 {
			context += fmt.Sprintf("Findings: %s\n", strings.Join(s.Findings, ", "))
		}
		context += fmt.Sprintf("Relevance: %.2f\n\n", r.Score)
	}
	return context, nil
}

// extractTerms pulls significant keywords from a task description.
func extractTerms(desc string) []string {
	// Simple keyword extraction — in production this would use NLP
	common := map[string]bool{
		"the": true, "and": true, "or": true, "to": true, "a": true, "an": true,
		"in": true, "for": true, "of": true, "with": true, "on": true, "at": true,
		"by": true, "from": true, "as": true, "is": true, "be": true, "are": true,
	}
	var terms []string
	for _, word := range splitWords(desc) {
		w := strings.ToLower(word)
		if len(w) > 3 && !common[w] {
			terms = append(terms, w)
		}
	}
	if len(terms) == 0 {
		terms = append(terms, desc)
	}
	return terms
}

func splitWords(s string) []string {
	var words []string
	var current string
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			current += string(c)
		} else {
			if current != "" {
				words = append(words, current)
				current = ""
			}
		}
	}
	if current != "" {
		words = append(words, current)
	}
	return words
}

// DefaultSessions returns seed sessions demonstrating the memory system.
func DefaultSessions() []*Session {
	return []*Session{
		{
			ID:      "sess-001",
			TaskID:  "task-web-recon",
			Title:   "Web application reconnaissance on target-corp.com",
			Summary: "Performed full recon: subfinder found 47 subdomains, nmap revealed ports 80/443/8080/8443, whatweb identified Apache 2.4.41 and PHP 7.4. Found exposed /admin panel with default credentials admin/admin. SQL injection on login parameter confirmed.",
			Content: "Full reconnaissance against target-corp.com. Subdomain enumeration via subfinder identified 47 subdomains including dev.target-corp.com and admin.target-corp.com. Nmap scan showed ports 80, 443, 8080, 8443 open. WhatWeb fingerprinting revealed Apache 2.4.41, PHP 7.4.3, and jQuery 3.5.1. The /admin panel on admin.target-corp.com was accessible with default credentials (admin/admin). SQL injection on the login form's 'username' parameter was confirmed via error-based injection (single quote caused SQL syntax error).",
			CreatedAt: time.Now().Add(-72 * time.Hour),
			UpdatedAt: time.Now().Add(-72 * time.Hour),
			Tags:     []string{"recon", "web", "subdomain", "sqli", "default-creds"},
			Findings: []string{"47 subdomains discovered", "Default admin creds: admin/admin", "SQL injection on login parameter", "Apache 2.4.41 / PHP 7.4"},
		},
		{
			ID:      "sess-002",
			TaskID:  "task-ad-lateral",
			Title:   "Active Directory lateral movement via BloodHound",
			Summary: "SharpHound ingested AD data into Neo4j. Found attack path: compromised user → GenericAll on target group → Domain Admin via AddMember. Used WMI to execute payload on DC01. Dumped NTDS.dit via vssown.",
			Content: "Ingested SharpHound JSON into BloodHound/Neo4j. Query revealed shortest path from compromised user jsmith to Domain Admin: jsmith has GenericAll over 'HelpDesk' group, HelpDesk group contains Domain Admin svc_admin. Used wmic /node:DC01 process call create to execute payload on domain controller. Dumped NTDS.dit using vssown + ntdsutil. Obtained krbtgt hash for golden ticket forging.",
			CreatedAt: time.Now().Add(-48 * time.Hour),
			UpdatedAt: time.Now().Add(-48 * time.Hour),
			Tags:     []string{"lateral", "AD", "BloodHound", "WMI", "NTDS", "golden-ticket"},
			Findings: []string{"Attack path: jsmith → HelpDesk → Domain Admin", "WMI execution on DC01", "NTDS.dit dumped", "krbtgt hash obtained"},
		},
		{
			ID:      "sess-003",
			TaskID:  "task-evasion-test",
			Title:   "AMSI/ETW bypass validation against Windows Defender",
			Summary: "Tested evasion_core.cpp against Windows Defender. AmsiScanBuffer patch blocked script scanning. EtwEventWrite patch prevented telemetry. Indirect syscalls bypassed user-mode hooks. Payload executed undetected.",
			Content: "Compiled evasion_core.cpp with MSVC. Ran against Windows Defender real-time protection. Step 1: LoadLibrary amsi.dll + patch AmsiScanBuffer with 48 31 C0 C3 — script scanning disabled. Step 2: Patch EtwEventWrite in ntdll.dll — ETW telemetry suppressed. Step 3: Indirect syscall via shellcode stub for NtAllocateVirtualMemory — bypassed user-mode EDR hooks. Calculator shellcode executed without Defender alert.",
			CreatedAt: time.Now().Add(-24 * time.Hour),
			UpdatedAt: time.Now().Add(-24 * time.Hour),
			Tags:     []string{"evasion", "AMSI", "ETW", "Windows-Defender", "syscall"},
			Findings: []string{"AMSI bypass successful", "ETW telemetry suppressed", "Indirect syscalls bypass EDR hooks", "Payload undetected by Defender"},
		},
	}
}
