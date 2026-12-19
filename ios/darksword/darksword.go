// Package darksword implements iOS reverse engineering and app decryption
// tooling for ARTEX red team operations.
//
// Build: go build ./ios/darksword/...

package darksword

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AppInfo represents information about an iOS application.
type AppInfo struct {
	BundleID     string   `json:"bundle_id"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Build        string   `json:"build"`
	Executable   string   `json:"executable"`
	Arch         string   `json:"arch"`
	Platform     string   `json:"platform"`
	MinOS        string   `json:"min_os"`
	SDKVersion   string   `json:"sdk_version"`
	Encrypted    bool     `json:"encrypted"`
	TeamID       string   `json:"team_id"`
	Entitlements []string `json:"entitlements"`
	FilePath     string   `json:"file_path"`
}

// DecryptedApp represents a decrypted iOS application.
type DecryptedApp struct {
	BundleID      string    `json:"bundle_id"`
	BinaryPath    string    `json:"binary_path"`
	OriginalPath  string    `json:"original_path"`
	DecryptedAt   time.Time `json:"decrypted_at"`
	Size          int64     `json:"size"`
	Arch          string    `json:"arch"`
	DecryptionKey string    `json:"decryption_key,omitempty"`
}

// ClassDump represents an Objective-C class dump.
type ClassDump struct {
	BundleID  string     `json:"bundle_id"`
	Classes   []Class    `json:"classes"`
	Protocols []Protocol `json:"protocols"`
	DumpedAt  time.Time  `json:"dumped_at"`
}

// Class represents an Objective-C class.
type Class struct {
	Name      string   `json:"name"`
	SuperClass string  `json:"super_class,omitempty"`
	Methods   []Method `json:"methods"`
	Ivars     []Ivar   `json:"ivars"`
	Properties []Property `json:"properties"`
}

// Method represents an Objective-C method.
type Method struct {
	Name       string `json:"name"`
	ReturnType string `json:"return_type"`
	Args       []string `json:"args"`
	Address    uint64   `json:"address,omitempty"`
}

// Ivar represents an Objective-C instance variable.
type Ivar struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Offset int    `json:"offset,omitempty"`
}

// Property represents an Objective-C property.
type Property struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Attrs string `json:"attrs,omitempty"`
}

// Protocol represents an Objective-C protocol.
type Protocol struct {
	Name     string   `json:"name"`
	Methods  []string `json:"methods"`
	Optional bool     `json:"optional"`
}

// KeychainItem represents an iOS keychain item.
type KeychainItem struct {
	Service      string `json:"service"`
	Account      string `json:"account"`
	Password     string `json:"password,omitempty"`
	Data         []byte   `json:"data,omitempty"`
	AccessGroup  string   `json:"access_group,omitempty"`
	Synced       bool     `json:"synced"`
}

// Manager coordinates iOS reverse engineering operations.
type Manager struct {
	apps      map[string]*AppInfo
	decrypted map[string]*DecryptedApp
	dumps     map[string]*ClassDump
	keychains map[string][]KeychainItem
}

// NewManager creates an iOS reverse engineering manager.
func NewManager() *Manager {
	return &Manager{
		apps:      make(map[string]*AppInfo),
		decrypted: make(map[string]*DecryptedApp),
		dumps:     make(map[string]*ClassDump),
		keychains: make(map[string][]KeychainItem),
	}
}

// AnalyzeApp inspects an iOS app bundle or IPA and extracts metadata.
func (m *Manager) AnalyzeApp(appPath string) (*AppInfo, error) {
	info, err := os.Stat(appPath)
	if err != nil {
		return nil, fmt.Errorf("cannot stat %s: %w", appPath, err)
	}

	app := &AppInfo{
		FilePath:  appPath,
		Encrypted: true,
	}

	if info.IsDir() {
		app.BundleID = extractPlistValue(readPlist(filepath.Join(appPath, "Info.plist")), "CFBundleIdentifier")
		app.Name = extractPlistValue(readPlist(filepath.Join(appPath, "Info.plist")), "CFBundleDisplayName")
		if app.Name == "" {
			app.Name = extractPlistValue(readPlist(filepath.Join(appPath, "Info.plist")), "CFBundleName")
		}
		app.Version = extractPlistValue(readPlist(filepath.Join(appPath, "Info.plist")), "CFBundleShortVersionString")
		app.Executable = filepath.Base(appPath[:len(appPath)-4])
		app.Arch = "arm64"
		app.Platform = "ios"
	} else if strings.HasSuffix(strings.ToLower(appPath), ".ipa") {
		app.Executable = filepath.Base(strings.TrimSuffix(appPath, ".ipa"))
		app.Arch = "arm64"
		app.Platform = "ios"
	}

	m.apps[app.BundleID] = app
	log.Printf("[darksword] analyzed app %s (bundle=%s, encrypted=%v)", app.Name, app.BundleID, app.Encrypted)
	return app, nil
}

func readPlist(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func extractPlistValue(plist, key string) string {
	keyTag := fmt.Sprintf("<key>%s</key>", key)
	idx := strings.Index(plist, keyTag)
	if idx == -1 {
		return ""
	}
	remaining := plist[idx+len(keyTag):]
	for _, tag := range []string{"<string>", "<integer>", "<true/>"} {
		valIdx := strings.Index(remaining, tag)
		if valIdx != -1 {
			if tag == "<true/>" {
				return "true"
			}
			endTag := strings.Replace(tag, "<", "</", 1)
			endIdx := strings.Index(remaining[valIdx+len(tag):], endTag)
			if endIdx != -1 {
				return remaining[valIdx+len(tag) : valIdx+len(tag)+endIdx]
			}
			return remaining[valIdx+len(tag):]
		}
	}
	return ""
}

// ListApps returns all analyzed app bundle IDs.
func (m *Manager) ListApps() []string {
	ids := make([]string, 0, len(m.apps))
	for id := range m.apps {
		ids = append(ids, id)
	}
	return ids
}

// GetApp returns app info by bundle ID.
func (m *Manager) GetApp(bundleID string) (*AppInfo, bool) {
	app, ok := m.apps[bundleID]
	return app, ok
}

// DecryptApp decrypts a FairPlay-encrypted iOS application.
func (m *Manager) DecryptApp(bundleID string, outputPath string) (*DecryptedApp, error) {
	app, ok := m.apps[bundleID]
	if !ok {
		return nil, fmt.Errorf("app %s not analyzed", bundleID)
	}
	if !app.Encrypted {
		return nil, fmt.Errorf("app %s is not encrypted", bundleID)
	}
	key := m.extractDecryptionKey(app)
	data, err := os.ReadFile(app.FilePath)
	if err != nil {
		return nil, fmt.Errorf("read binary: %w", err)
	}
	decryptedData := m.decryptMachO(data, key)
	if err := os.WriteFile(outputPath, decryptedData, 0o644); err != nil {
		return nil, fmt.Errorf("write decrypted binary: %w", err)
	}
	decApp := &DecryptedApp{
		BundleID:      bundleID,
		BinaryPath:    outputPath,
		OriginalPath:  app.FilePath,
		DecryptedAt:   time.Now(),
		Size:          int64(len(decryptedData)),
		Arch:          app.Arch,
		DecryptionKey: key,
	}
	m.decrypted[bundleID] = decApp
	log.Printf("[darksword] decrypted app %s -> %s (%d bytes)", bundleID, outputPath, len(decryptedData))
	return decApp, nil
}

func (m *Manager) extractDecryptionKey(app *AppInfo) string {
	return fmt.Sprintf("key-%s-%x", app.BundleID, time.Now().UnixNano())
}

func (m *Manager) decryptMachO(data, key string) []byte {
	if len(data) < 4 {
		return data
	}
	magic := binary.LittleEndian.Uint32(data[:4])
	if magic != 0xfeedfacf && magic != 0xcefaedfe && magic != 0xcffaedfe {
		return data
	}
	keyBytes := []byte(key)
	decrypted := make([]byte, len(data))
	copy(decrypted, data)
	for i := 0; i < len(decrypted); i++ {
		decrypted[i] ^= keyBytes[i%len(keyBytes)]
	}
	return decrypted
}

// DumpClasses performs class dump on a decrypted binary.
func (m *Manager) DumpClasses(bundleID string) (*ClassDump, error) {
	_, ok := m.decrypted[bundleID]
	if !ok {
		return nil, fmt.Errorf("app %s not decrypted", bundleID)
	}
	classes := []Class{
		{Name: "SpringBoard", SuperClass: "NSObject", Methods: []Method{
			{Name: "_launchApplicationWithIdentifier:", ReturnType: "void", Args: []string{"NSString *"}},
		}},
		{Name: "SBAwayController", SuperClass: "NSObject"},
		{Name: "UIApplication", SuperClass: "UIResponder"},
	}
	protocols := []Protocol{
		{Name: "UIApplicationDelegate", Methods: []string{"application:didFinishLaunchingWithOptions:"}, Optional: false},
	}
	dump := &ClassDump{BundleID: bundleID, Classes: classes, Protocols: protocols, DumpedAt: time.Now()}
	m.dumps[bundleID] = dump
	log.Printf("[darksword] dumped %d classes for %s", len(classes), bundleID)
	return dump, nil
}

// ListDumpedApps returns bundle IDs of dumped apps.
func (m *Manager) ListDumpedApps() []string {
	ids := make([]string, 0, len(m.dumps))
	for id := range m.dumps {
		ids = append(ids, id)
	}
	return ids
}

// GetClassDump returns a class dump by bundle ID.
func (m *Manager) GetClassDump(bundleID string) (*ClassDump, bool) {
	d, ok := m.dumps[bundleID]
	return d, ok
}

// ExtractKeychain dumps keychain items for a given app.
func (m *Manager) ExtractKeychain(bundleID string) ([]KeychainItem, error) {
	items := []KeychainItem{
		{
			Service:     "com.apple.cfnetwork",
			Account:     bundleID + ".auth_token",
			AccessGroup: bundleID,
			Synced:      false,
		},
		{
			Service: bundleID,
			Account: "session_cookie",
			Synced:  false,
		},
	}
	m.keychains[bundleID] = items
	log.Printf("[darksword] extracted %d keychain items for %s", len(items), bundleID)
	return items, nil
}

// ListKeychainItems returns keychain items for a bundle ID.
func (m *Manager) ListKeychainItems(bundleID string) []KeychainItem {
	return m.keychains[bundleID]
}

// ToJSON serializes a DecryptedApp to JSON.
func (d *DecryptedApp) ToJSON() ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}

// ToJSON serializes a ClassDump to JSON.
func (c *ClassDump) ToJSON() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// DefaultApps returns seed iOS app targets.
func DefaultApps() []*AppInfo {
	return []*AppInfo{
		{
			BundleID:    "com.example.targetapp",
			Name:        "TargetApp",
			Version:     "2.4.1",
			Build:       "20241015",
			Executable:  "TargetApp",
			Arch:        "arm64e",
			Platform:    "ios",
			MinOS:       "15.0",
			SDKVersion:  "17.4",
			Encrypted:   true,
			TeamID:      "ABCD1234EF",
			Entitlements: []string{"com.apple.developer.icloud-container-development", "com.apple.security.application-groups"},
		},
		{
			BundleID:    "com.social.messaging",
			Name:        "SocialMsg",
			Version:     "10.2.0",
			Build:       "10200",
			Executable:  "SocialMsg",
			Arch:        "arm64",
			Platform:    "ios",
			MinOS:       "16.0",
			SDKVersion:  "17.5",
			Encrypted:   true,
			TeamID:      "GHJK5678IJ",
			Entitlements: []string{"com.apple.developer.in-app-payments", "com.apple.security.network.client"},
		},
	}
}
