// Package hermes_model implements Honcho dialectic user modeling — building a
// deepening model of the operator across sessions: preferences, risk tolerance,
// preferred techniques, tool choices, and working patterns.
//
// Build: go build ./hermes/model/...

package hermes_model

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// UserModel is the dialectic model of the operator, updated each session.
type UserModel struct {
	UserID          string            `json:"user_id"`
	Version         int               `json:"version"`
	UpdatedAt       time.Time         `json:"updated_at"`
	RiskTolerance   RiskLevel         `json:"risk_tolerance"`   // low, medium, high, aggressive
	PreferredTech   []string          `json:"preferred_tech"`   // e.g. ["web-recon", "AD-lateral", "evasion", "exfil"]
	PreferredTools  []string          `json:"preferred_tools"`  // e.g. ["nmap", "bloodhound", "mimikatz", "sliver"]
	WorkStyle       WorkStyle         `json:"work_style"`       // methodical, aggressive, stealth, rapid
	OpSecLevel      OpSecLevel        `json:"op_sec_level"`     // minimal, standard, paranoid
	TimePreferences TimePreferences   `json:"time_preferences"` // active hours, session length
	Communication   CommunicationStyle `json:"communication"`   // concise, detailed, technical, plain-language
	LearnedFacts    []LearnedFact     `json:"learned_facts"`    // facts learned about the operator
	DialecticHistory []DialecticEntry `json:"dialectic_history"` // thesis/antithesis/synthesis exchanges
}

// RiskLevel describes the operator's risk appetite.
type RiskLevel string

const (
	RiskLow        RiskLevel = "low"        // conservative, avoid detection
	RiskMedium     RiskLevel = "medium"     // balanced
	RiskHigh       RiskLevel = "high"       // accept some noise for speed
	RiskAggressive RiskLevel = "aggressive" // maximum speed, minimum stealth
)

// WorkStyle describes how the operator works.
type WorkStyle string

const (
	WorkMethodical WorkStyle = "methodical" // step-by-step, thorough documentation
	WorkAggressive WorkStyle = "aggressive" // fast, parallel routes
	WorkStealth    WorkStyle = "stealth"    // minimum noise, maximum OPSEC
	WorkRapid      WorkStyle = "rapid"      // quick hits, iterate fast
)

// OpSecLevel describes operational security posture.
type OpSecLevel string

const (
	OpSecMinimal  OpSecLevel = "minimal"  // basic precautions
	OpSecStandard OpSecLevel = "standard" // typical red team OPSEC
	OpSecParanoid OpSecLevel = "paranoid" // maximum OPSEC, burn-on-compromise
)

// TimePreferences captures when the operator prefers to work.
type TimePreferences struct {
	ActiveHours   []int  `json:"active_hours"`   // hours of day (0-23) when active
	SessionLength int    `json:"session_length"` // average session length in minutes
	Timezone      string `json:"timezone"`
}

// CommunicationStyle describes how the operator likes to communicate.
type CommunicationStyle string

const (
	CommConcise     CommunicationStyle = "concise"      // short, direct answers
	CommDetailed    CommunicationStyle = "detailed"     // thorough explanations
	CommTechnical   CommunicationStyle = "technical"    // deep technical detail
	CommPlain       CommunicationStyle = "plain-language" // non-technical summaries
)

// LearnedFact is a fact learned about the operator.
type LearnedFact struct {
	Fact      string    `json:"fact"`
	Source    string    `json:"source"`    // session ID where learned
	Confidence float64   `json:"confidence"` // 0-1 confidence in this fact
	LearnedAt time.Time `json:"learned_at"`
}

// DialecticEntry is a thesis/antithesis/synthesis exchange.
type DialecticEntry struct {
	Thesis       string    `json:"thesis"`        // operator's initial position
	Antithesis   string    `json:"antithesis"`    // counter-position or challenge
	Synthesis    string    `json:"synthesis"`     // resolved position
	ResolvedAt   time.Time `json:"resolved_at"`
	Topic        string    `json:"topic"`         // what was discussed
}

// Manager coordinates the user model.
type Manager struct {
	modelDir string
	model    *UserModel
}

// NewManager loads or creates a user model.
func NewManager(modelDir, userID string) *Manager {
	m := &Manager{
		modelDir: modelDir,
		model: &UserModel{
			UserID:          userID,
			Version:         1,
			RiskTolerance:   RiskMedium,
			WorkStyle:       WorkMethodical,
			OpSecLevel:      OpSecStandard,
			Communication:   CommTechnical,
			PreferredTech:   []string{},
			PreferredTools:  []string{},
			LearnedFacts:    []LearnedFact{},
			DialecticHistory: []DialecticEntry{},
		},
	}
	m.loadModel()
	return m
}

// loadModel loads the user model from disk.
func (m *Manager) loadModel() {
	if m.modelDir == "" {
		return
	}
	path := filepath.Join(m.modelDir, "user_model_"+m.model.UserID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("[hermes-model] no existing model for user %s, creating new", m.model.UserID)
		return
	}
	if err := json.Unmarshal(data, m.model); err != nil {
		log.Printf("[hermes-model] failed to parse model: %v", err)
		return
	}
	log.Printf("[hermes-model] loaded model v%d for user %s", m.model.Version, m.model.UserID)
}

// GetModel returns the current user model.
func (m *Manager) GetModel() *UserModel {
	return m.model
}

// UpdateFromSession updates the model based on a completed session.
// This is the dialectic process: each session refines the model.
func (m *Manager) UpdateFromSession(sessionTech []string, sessionTools []string,
	riskObserved RiskLevel, opSecObserved OpSecLevel, workStyleObserved WorkStyle,
	commObserved CommunicationStyle, facts []LearnedFact) {

	// Update preferences based on observed behavior
	m.updatePreferences(m.model.PreferredTech, sessionTech)
	m.updatePreferences(m.model.PreferredTools, sessionTools)

	// Update risk tolerance (moving average toward observed)
	m.model.RiskTolerance = blendRisk(m.model.RiskTolerance, riskObserved)
	m.model.OpSecLevel = blendOpSec(m.model.OpSecLevel, opSecObserved)
	m.model.WorkStyle = workStyleObserved
	m.model.Communication = commObserved

	// Add learned facts
	m.model.LearnedFacts = append(m.model.LearnedFacts, facts...)

	// Increment version
	m.model.Version++
	m.model.UpdatedAt = time.Now()

	// Persist
	m.saveModel()

	log.Printf("[hermes-model] updated model v%d for user %s (tech=%d tools=%d facts=%d)",
		m.model.Version, m.model.UserID, len(m.model.PreferredTech), len(m.model.PreferredTools), len(m.model.LearnedFacts))
}

// updatePreferences merges new items into a preference list, keeping order.
func (m *Manager) updatePreferences(existing, new []string) {
	for _, item := range new {
		found := false
		for _, e := range existing {
			if e == item {
				found = true
				break
			}
		}
		if !found {
			existing = append(existing, item)
		}
	}
}

// blendRisk moves the risk tolerance toward the observed level.
func blendRisk(current, observed RiskLevel) RiskLevel {
	order := []RiskLevel{RiskLow, RiskMedium, RiskHigh, RiskAggressive}
	ci := -1
	oi := -1
	for i, r := range order {
		if r == current { ci = i }
		if r == observed { oi = i }
	}
	if ci == -1 || oi == -1 {
		return current
	}
	// Move one step toward observed
	if oi > ci {
		return order[ci+1]
	}
	if oi < ci {
		return order[ci-1]
	}
	return current
}

// blendOpSec moves the OPSEC level toward the observed level.
func blendOpSec(current, observed OpSecLevel) OpSecLevel {
	order := []OpSecLevel{OpSecParanoid, OpSecStandard, OpSecMinimal}
	ci := -1
	oi := -1
	for i, o := range order {
		if o == current { ci = i }
		if o == observed { oi = i }
	}
	if ci == -1 || oi == -1 {
		return current
	}
	if oi > ci {
		return order[ci+1]
	}
	if oi < ci {
		return order[ci-1]
	}
	return current
}

// AddDialectic records a thesis/antithesis/synthesis exchange.
func (m *Manager) AddDialectic(topic, thesis, antithesis, synthesis string) {
	entry := DialecticEntry{
		Topic:      topic,
		Thesis:     thesis,
		Antithesis: antithesis,
		Synthesis:  synthesis,
		ResolvedAt: time.Now(),
	}
	m.model.DialecticHistory = append(m.model.DialecticHistory, entry)
	m.model.Version++
	m.saveModel()

	log.Printf("[hermes-model] dialectic resolved: %s (thesis→antithesis→synthesis)", topic)
}

// RecommendTech recommends techniques based on the user model.
func (m *Manager) RecommendTech() []string {
	return m.model.PreferredTech
}

// RecommendTools recommends tools based on the user model.
func (m *Manager) RecommendTools() []string {
	return m.model.PreferredTools
}

// saveModel persists the user model to disk.
func (m *Manager) saveModel() {
	if m.modelDir == "" {
		return
	}
	if err := os.MkdirAll(m.modelDir, 0o755); err != nil {
		log.Printf("[hermes-model] could not create model dir: %v", err)
		return
	}
	data, err := json.MarshalIndent(m.model, "", "  ")
	if err != nil {
		log.Printf("[hermes-model] could not marshal model: %v", err)
		return
	}
	path := filepath.Join(m.modelDir, "user_model_"+m.model.UserID+".json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Printf("[hermes-model] could not write model: %v", err)
	}
}

// DefaultUserModel returns a starting user model for a new operator.
func DefaultUserModel(userID string) *UserModel {
	return &UserModel{
		UserID:          userID,
		Version:         1,
		RiskTolerance:   RiskMedium,
		WorkStyle:       WorkMethodical,
		OpSecLevel:      OpSecStandard,
		Communication:   CommTechnical,
		PreferredTech:   []string{},
		PreferredTools:  []string{},
		LearnedFacts:    []LearnedFact{},
		DialecticHistory: []DialecticEntry{},
		UpdatedAt:       time.Now(),
	}
}

// String returns a human-readable summary of the user model.
func (m *UserModel) String() string {
	return fmt.Sprintf("UserModel[v%d] risk=%s style=%s opsec=%s tech=%v tools=%v",
		m.Version, m.RiskTolerance, m.WorkStyle, m.OpSecLevel,
		m.PreferredTech, m.PreferredTools)
}
