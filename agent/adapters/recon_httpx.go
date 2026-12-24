package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// httpxAdapter wraps httpx (projectdiscovery/httpx) for HTTP probing,
// fingerprinting, and live-host detection. Output is JSON (-json). Each result
// is a live URL with status code, title, tech, content-length. Parsed into
// service/endpoint assets + facts.
type httpxAdapter struct{}

func (a *httpxAdapter) Name() string { return "httpx_probe" }
func (a *httpxAdapter) Description() string {
	return "Probe hosts for live HTTP(S) services via httpx (projectdiscovery). Takes a list of domains/URLs, checks which are alive, returns status code, title, technologies, content-length, and final URL. Pass targets as newline-separated `targets`. Results written as service/endpoint assets and facts."
}
func (a *httpxAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"targets":   str("Newline-separated list of domains/URLs to probe (required)"),
		"timeout":   intp("Seconds to wait before timeout (default 10)"),
		"threads":   intp("Number of concurrent threads (default 50)"),
		"status":    map[string]any{"type": "boolean", "description": "Display status code (default true)"},
		"title":     map[string]any{"type": "boolean", "description": "Extract page title (default true)"},
		"tech":      map[string]any{"type": "boolean", "description": "Detect technologies (default true)"},
		"content_length": map[string]any{"type": "boolean", "description": "Display content-length (default true)"},
	}, "targets")
}
func (a *httpxAdapter) Binary() string { return "httpx" }
func (a *httpxAdapter) Command(params map[string]any) (string, error) {
	targets, _ := params["targets"].(string)
	if strings.TrimSpace(targets) == "" {
		return "", fmt.Errorf("targets is required")
	}
	// Note: in the worker sandbox, /tmp may not be writable. The adapter
	// returns the command; the worker's Bash runs it. We use a here-string
	// to avoid file writes.
	timeout := 10
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	threads := 50
	if v, ok := params["threads"].(float64); ok {
		threads = int(v)
	}

	cmd := "printf '%s' " + shellQuote(targets) + " | httpx -json -silent -timeout " + itoa(timeout) + " -threads " + itoa(threads)
	if b, _ := params["status"].(bool); b {
		cmd += " -status-code"
	}
	if b, _ := params["title"].(bool); b {
		cmd += " -title"
	}
	if b, _ := params["tech"].(bool); b {
		cmd += " -td" // technology detection
	}
	if b, _ := params["content_length"].(bool); b {
		cmd += " -content-length"
	}
	return cmd, nil
}

func (a *httpxAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *httpxAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			URL         string   `json:"url"`
			Host        string   `json:"host"`
			Port        int      `json:"port"`
			StatusCode  int      `json:"status_code"`
			Title       string   `json:"title"`
			ContentLen  int      `json:"content_length"`
			Technologies []string `json:"technologies"`
			Scheme      string   `json:"scheme"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.URL == "" {
			continue
		}
		summary := "httpx live host: " + entry.URL
		if entry.StatusCode > 0 {
			summary += " (" + itoa(entry.StatusCode) + ")"
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "title=" + entry.Title + " tech=" + strings.Join(entry.Technologies, ","),
			Source:  "httpx",
		})
		asset := Asset{
			Type:           "service",
			URL:            entry.URL,
			Port:           entry.Port,
			ServiceName:    entry.Scheme,
			Technologies:   entry.Technologies,
			Title:          entry.Title,
			StatusCode:     entry.StatusCode,
		}
		if entry.Host != "" {
			asset.Domain = entry.Host
		}
		res.Assets = append(res.Assets, asset)

		// Also register an endpoint asset for the URL path.
		res.Assets = append(res.Assets, Asset{
			Type:  "endpoint",
			URL:   entry.URL,
			Method: "GET",
			Extra: map[string]any{"host": entry.Host, "status_code": entry.StatusCode},
		})
	}
	return res, nil
}

func init() { Register(&httpxAdapter{}) }

var _ ToolAdapter = (*httpxAdapter)(nil)
var _ = actool.Build
