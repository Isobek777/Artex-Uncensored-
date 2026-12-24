package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// katanaAdapter wraps katana (projectdiscovery/katana) for web crawling and
// endpoint discovery. Output is JSON (-json). Each result is a crawled URL
// with method, status code, and body. Parsed into endpoint assets + facts.
type katanaAdapter struct{}

func (a *katanaAdapter) Name() string { return "katana_crawl" }
func (a *katanaAdapter) Description() string {
	return "Crawl a target for endpoints via katana (projectdiscovery). Pass a single URL or domain as `target`. Discovers endpoints, parameters, and JS files. Results written as endpoint/assets and facts."
}
func (a *katanaAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":  str("Single URL or domain to crawl (required)"),
		"depth":   intp("Crawl depth (default 2)"),
		"rate":    intp("Requests per second (default 50)"),
		"js":      map[string]any{"type": "boolean", "description": "Also crawl JavaScript files (default true)"},
		"forms":   map[string]any{"type": "boolean", "description": "Extract forms (default true)"},
	}, "target")
}
func (a *katanaAdapter) Binary() string { return "katana" }
func (a *katanaAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	depth := 2
	if v, ok := params["depth"].(float64); ok {
		depth = int(v)
	}
	rate := 50
	if v, ok := params["rate"].(float64); ok {
		rate = int(v)
	}
	cmd := "katana -u " + shellQuote(target) + " -json -silent -depth " + itoa(depth) + "-rate-limit " + itoa(rate)
	if b, _ := params["js"].(bool); b {
		cmd += " -jc"
	}
	if b, _ := params["forms"].(bool); b {
		cmd += " -ef forms"
	}
	return cmd, nil
}

func (a *katanaAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
	cmd, err := a.Command(params)
	if err != nil {
		return nil, err
	}
	raw, err := runCommand(cmd)
	if err != nil {
		_ = err
	}
	return a.Parse(raw)
}

func (a *katanaAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			URL    string `json:"url"`
			Method string `json:"method"`
			Status int    `json:"status_code"`
			Body   string `json:"body"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.URL == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "katana discovered endpoint: " + entry.Method + " " + entry.URL,
			Detail:  "status=" + itoa(entry.Status),
			Source:  "katana",
		})
		m := entry.Method
		if m == "" {
			m = "GET"
		}
		res.Assets = append(res.Assets, Asset{
			Type:   "endpoint",
			URL:    entry.URL,
			Method: m,
			Extra:  map[string]any{"status_code": entry.Status},
		})
	}
	return res, nil
}

func init() { Register(&katanaAdapter{}) }

var _ ToolAdapter = (*katanaAdapter)(nil)
var _ = actool.Build
