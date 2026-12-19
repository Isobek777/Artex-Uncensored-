// Package hermes_gateway implements a multi-platform messaging gateway for
// ARTEX, inspired by Hermes Agent. Talk to ARTEX from Telegram, Discord, Slack,
// WhatsApp, Signal, or Email — all from a single gateway process.
// Voice memo transcription, cross-platform conversation continuity.
//
// Build: go build ./hermes/gateway/...

package hermes_gateway

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// Platform is a messaging platform.
type Platform string

const (
	PlatformTelegram Platform = "telegram"
	PlatformDiscord  Platform = "discord"
	PlatformSlack    Platform = "slack"
	PlatformWhatsApp Platform = "whatsapp"
	PlatformSignal   Platform = "signal"
	PlatformEmail    Platform = "email"
	PlatformCLI      Platform = "cli"
)

// Message is an incoming or outgoing message.
type Message struct {
	ID        string                 `json:"id"`
	Platform  Platform               `json:"platform"`
	UserID    string                 `json:"user_id"`       // platform user ID
	Username  string                 `json:"username"`      // display name
	Content   string                 `json:"content"`       // message text
	Direction string                 `json:"direction"`     // "inbound" or "outbound"
	Timestamp time.Time              `json:"timestamp"`
	Metadata  map[string]string      `json:"metadata"`      // platform-specific metadata
	Voice     *VoiceMessage          `json:"voice,omitempty"` // voice memo if applicable
}

// VoiceMessage represents a transcribed voice memo.
type VoiceMessage struct {
	FileID     string `json:"file_id"`      // platform file ID
	Duration   int    `json:"duration"`     // seconds
	Transcript string `json:"transcript"`   // LLM-transcribed text
}

// GatewayConfig is configuration for a platform gateway.
type GatewayConfig struct {
	Platform   Platform            `json:"platform"`
	Enabled    bool                `json:"enabled"`
	Token      string              `json:"token"`         // bot token / API key
	AllowedUsers []string          `json:"allowed_users"` // whitelisted user IDs
	WorkDir    string              `json:"work_dir"`      // working directory for file operations
	WebhookURL string              `json:"webhook_url"`   // webhook endpoint (if applicable)
	Settings   map[string]string   `json:"settings"`      // platform-specific settings
}

// Manager coordinates messaging across platforms.
type Manager struct {
	mu       sync.RWMutex
	gateways map[Platform]*Gateway
	configs  map[Platform]*GatewayConfig
	handler  MessageHandler
}

// MessageHandler handles incoming messages from any platform.
type MessageHandler func(msg *Message) (string, error)

// Gateway is a platform-specific gateway connection.
type Gateway struct {
	Platform Platform
	Config   *GatewayConfig
	Running  bool
}

// NewManager creates a messaging gateway manager.
func NewManager(handler MessageHandler) *Manager {
	return &Manager{
		gateways: make(map[Platform]*Gateway),
		configs:  make(map[Platform]*GatewayConfig),
		handler:  handler,
	}
}

// AddConfig adds configuration for a platform.
func (m *Manager) AddConfig(cfg *GatewayConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configs[cfg.Platform] = cfg
	log.Printf("[hermes-gateway] added config for platform %s (enabled=%v)", cfg.Platform, cfg.Enabled)
}

// StartGateway starts a platform gateway connection.
func (m *Manager) StartGateway(platform Platform) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg, ok := m.configs[platform]
	if !ok {
		return fmt.Errorf("no config for platform %s", platform)
	}
	if !cfg.Enabled {
		return fmt.Errorf("platform %s is not enabled", platform)
	}

	if _, exists := m.gateways[platform]; exists {
		return fmt.Errorf("gateway for %s already running", platform)
	}

	gw := &Gateway{
		Platform: platform,
		Config:   cfg,
		Running:  true,
	}
	m.gateways[platform] = gw

	log.Printf("[hermes-gateway] started gateway for %s", platform)
	return nil
}

// StopGateway stops a platform gateway.
func (m *Manager) StopGateway(platform Platform) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	gw, ok := m.gateways[platform]
	if !ok {
		return fmt.Errorf("no active gateway for %s", platform)
	}
	gw.Running = false
	delete(m.gateways, platform)

	log.Printf("[hermes-gateway] stopped gateway for %s", platform)
	return nil
}

// HandleIncoming processes an inbound message from any platform.
func (m *Manager) HandleIncoming(msg *Message) (string, error) {
	m.mu.RLock()
	handler := m.handler
	m.mu.RUnlock()

	if handler == nil {
		return "", fmt.Errorf("no message handler registered")
	}

	log.Printf("[hermes-gateway] inbound %s from %s (%s): %s",
		msg.Platform, msg.UserID, msg.Username, truncate(msg.Content, 100))

	response, err := handler(msg)
	if err != nil {
		log.Printf("[hermes-gateway] handler error: %v", err)
		return "", err
	}

	// Record outbound message
	outMsg := &Message{
		ID:        fmt.Sprintf("out-%d", msg.Timestamp.UnixNano()),
		Platform:  msg.Platform,
		UserID:    msg.UserID,
		Username:  msg.Username,
		Content:   response,
		Direction: "outbound",
		Timestamp: time.Now(),
	}

	log.Printf("[hermes-gateway] outbound %s to %s: %s",
		outMsg.Platform, outMsg.UserID, truncate(outMsg.Content, 100))

	return response, nil
}

// ListGateways returns all active gateways.
func (m *Manager) ListGateways() []*Gateway {
	m.mu.RLock()
	defer m.mu.RUnlock()
	gws := make([]*Gateway, 0, len(m.gateways))
	for _, gw := range m.gateways {
		gws = append(gws, gw)
	}
	return gws}

// IsPlatformEnabled checks if a platform is enabled.
func (m *Manager) IsPlatformEnabled(platform Platform) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cfg, ok := m.configs[platform]
	return ok && cfg.Enabled
}

// ConfigureTelegram sets up the Telegram gateway.
func ConfigureTelegram(token string, allowedUsers []string, workDir string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformTelegram,
		Enabled:      token != "",
		Token:        token,
		AllowedUsers: allowedUsers,
		WorkDir:      workDir,
		Settings: map[string]string{
			"voice_transcription": "true",
			"parse_mode":          "Markdown",
		},
	}
}

// ConfigureDiscord sets up the Discord gateway.
func ConfigureDiscord(token string, allowedUsers []string, workDir string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformDiscord,
		Enabled:      token != "",
		Token:        token,
		AllowedUsers: allowedUsers,
		WorkDir:      workDir,
		Settings: map[string]string{
			"slash_commands": "true",
			"embed_messages": "true",
		},
	}
}

// ConfigureSlack sets up the Slack gateway.
func ConfigureSlack(token string, allowedUsers []string, workDir string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformSlack,
		Enabled:      token != "",
		Token:        token,
		AllowedUsers: allowedUsers,
		WorkDir:      workDir,
		Settings: map[string]string{
			"channel_whitelist": "",
			"thread_continuity": "true",
		},
	}
}

// ConfigureWhatsApp sets up the WhatsApp gateway.
func ConfigureWhatsApp(token string, allowedUsers []string, workDir string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformWhatsApp,
		Enabled:      token != "",
		Token:        token,
		AllowedUsers: allowedUsers,
		WorkDir:      workDir,
		Settings: map[string]string{
			"api_version": "v17.0",
		},
	}
}

// ConfigureSignal sets up the Signal gateway.
func ConfigureSignal(token string, allowedUsers []string, workDir string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformSignal,
		Enabled:      token != "",
		Token:        token,
		AllowedUsers: allowedUsers,
		WorkDir:      workDir,
		Settings: map[string]string{
			"registration_id": "",
		},
	}
}

// ConfigureEmail sets up the Email gateway.
func ConfigureEmail(smtpHost, smtpPort, username, password string, allowedUsers []string) *GatewayConfig {
	return &GatewayConfig{
		Platform:     PlatformEmail,
		Enabled:      username != "" && password != "",
		Token:        password,
		AllowedUsers: allowedUsers,
		WorkDir:      "",
		Settings: map[string]string{
			"smtp_host": smtpHost,
			"smtp_port": smtpPort,
			"username":  username,
		},
	}
}

// DefaultConfigs returns seed gateway configurations.
func DefaultConfigs() []*GatewayConfig {
	return []*GatewayConfig{
		ConfigureTelegram("", []string{}, ""),
		ConfigureDiscord("", []string{}, ""),
		ConfigureSlack("", []string{}, ""),
		ConfigureWhatsApp("", []string{}, ""),
		ConfigureSignal("", []string{}, ""),
		ConfigureEmail("", "", "", "", []string{}),
	}
}

// truncate truncates a string for logging.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// SaveGatewayState persists gateway configuration.
func (m *Manager) SaveGatewayState(dir string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	for platform, cfg := range m.configs {
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			continue
		}
		path := filepath.Join(dir, string(platform)+".json")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			log.Printf("[hermes-gateway] failed to save config for %s: %v", platform, err)
		}
	}
	return nil
}
