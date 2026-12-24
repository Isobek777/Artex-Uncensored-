package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// subfinderAdapter wraps subfinder (projectdiscovery/subfinder) for passive
// subdomain enumeration. Output is JSON (-json). Each result is one subdomain
// with optional IP. Parsed into subdomain assets + facts.
type subfinderAdapter struct{}

func (a *subfinderAdapter) Name() string { return "subfinder_scan" }
func (a *subfinderAdapter) Description() string {
	return "Passive subdomain enumeration via subfinder (projectdiscovery). Queries public sources (no direct target contact in passive mode). Returns subdomains with IPs. Pass target domain as `domain`. Use -recursive for deeper enumeration. All results are written to the asset graph as subdomain/ip assets and anchored to the current intent."
}
func (a *subfinderAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"domain":       str("Target root domain to enumerate (required)"),
		"recursive":    map[string]any{"type": "boolean", "description": "Enable recursive subdomain enumeration (default false)"},
		"silent":       map[string]any{"type": "boolean", "description": "Suppress non-essential output (default true)"},
		"timeout":      intp("Seconds to wait before timeout (default 30)"),
		"rate_limit":   intp("Maximum requests per second (default 50)"),
		"max_enumeration": intp("Max number of subdomains to enumerate (default 1000)"),
	}, "domain")
}
func (a *subfinderAdapter) Binary() string { return "subfinder" }
func (a *subfinderAdapter) Command(params map[string]any) (string, error) {
	domain, _ := params["domain"].(string)
	if strings.TrimSpace(domain) == "" {
		return "", fmt.Errorf("domain is required")
	}
	recursive := false
	if v, ok := params["recursive"].(bool); ok {
		recursive = v
	}
	timeout := 30
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	rateLimit := 50
	if v, ok := params["rate_limit"].(float64); ok {
		rateLimit = int(v)
	}
	maxEnum := 1000
	if v, ok := params["max_enumeration"].(float64); ok {
		maxEnum = int(v)
	}

	cmd := "subfinder -d " + shellQuote(domain) + " -json -silent -timeout " + itoa(timeout) + " -rl " + itoa(rateLimit) + "-max-enumeration " + itoa(maxEnum)
	if recursive {
		cmd += " -recursive"
	}
	return cmd, nil
}

func (a *subfinderAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
	cmd, err := a.Command(params)
	if err != nil {
		return nil, err
	}
	raw, err := runCommand(cmd)
	if err != nil {
		// subfinder returns non-zero when no results; still parse what we have.
		_ = err
	}
	return a.Parse(raw)
}

func (a *subfinderAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			Host string `json:"host"`
			IP   string `json:"ip"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.Host == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "subfinder discovered subdomain: " + entry.Host,
			Detail:  "IP: " + entry.IP,
			Source:  "subfinder",
		})
		asset := Asset{Type: "subdomain", Domain: entry.Host}
		if entry.IP != "" {
			asset.Type = "ip"
			asset.IP = entry.IP
		}
		res.Assets = append(res.Assets, asset)
	}
	return res, nil
}

// itoa is a small helper to avoid importing strconv just for this.
func itoa(i int) string { return fmt.Sprintf("%d", i) }

func init() { Register(&subfinderAdapter{}) }

// Compile-time check that subfinderAdapter implements ToolAdapter.
var _ ToolAdapter = (*subfinderAdapter)(nil)
var _ = actool.Build // keep import
