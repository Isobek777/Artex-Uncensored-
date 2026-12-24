package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// dalfoxAdapter wraps dalfox for XSS scanning. Output is JSON. Each result is
// a confirmed XSS vulnerability with payload, type, and evidence. Parsed into
// findings + facts.
type dalfoxAdapter struct{}

func (a *dalfoxAdapter) Name() string { return "dalfox_xss" }
func (a *dalfoxAdapter) Description() string {
	return "XSS scanning via dalfox. Pass a target URL as `url`. Tests reflected/stored/DOM XSS with custom payloads. Returns confirmed vulnerabilities with PoC payloads. Results written as findings (vulnclass=xss) and facts."
}
func (a *dalfoxAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"url":      str("Target URL to scan for XSS (required)"),
		"method":   str("HTTP method: GET|POST (default GET)"),
		"data":     str("POST body data (optional)"),
		"cookie":   str("Cookie header value (optional)"),
		"timeout":  intp("Seconds to wait before timeout (default 10)"),
	}, "url")
}
func (a *dalfoxAdapter) Binary() string { return "dalfox" }
func (a *dalfoxAdapter) Command(params map[string]any) (string, error) {
	url, _ := params["url"].(string)
	if strings.TrimSpace(url) == "" {
		return "", fmt.Errorf("url is required")
	}
	method := "GET"
	if v, ok := params["method"].(string); ok && v != "" {
		method = v
	}
	timeout := 10
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	extra := ""
	if d, ok := params["data"].(string); ok && strings.TrimSpace(d) != "" {
		extra += " -b " + shellQuote(d)
	}
	if c, ok := params["cookie"].(string); ok && strings.TrimSpace(c) != "" {
		extra += " -cookie " + shellQuote(c)
	}
	cmd := "dalfox url " + shellQuote(url) + " --method " + method + " --timeout " + itoa(timeout) + " --silence --format json" + extra
	return cmd, nil
}

func (a *dalfoxAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *dalfoxAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// dalfox outputs JSON array or JSONL. Try both.
	var results []struct {
		Type     string `json:"type"`     // e.g. "Reflected XSS"
		Payload  string `json:"payload"`
		Evidence string `json:"evidence"`
		URL      string `json:"url"`
		Parameter string `json:"parameter"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		// Try JSONL per-line
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var e struct {
				Type     string `json:"type"`
				Payload  string `json:"payload"`
				Evidence string `json:"evidence"`
				URL      string `json:"url"`
				Parameter string `json:"parameter"`
				Severity string `json:"severity"`
			}
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				continue
			}
			results = append(results, e)
		}
	}
	for _, r := range results {
		if r.URL == "" && r.Type == "" {
			continue
		}
		summary := "dalfox XSS: " + r.Type
		if r.Parameter != "" {
			summary += " on " + r.Parameter
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "payload=" + r.Payload + " evidence=" + r.Evidence + " url=" + r.URL,
			Source:  "dalfox",
		})
		sev := "medium"
		if r.Severity != "" {
			sev = r.Severity
		}
		res.Findings = append(res.Findings, Finding{
			VulnClass: "xss",
			Name:        r.Type + " XSS",
			Severity:    sev,
			Summary:     summary,
			Evidence:    r.Payload + " :: " + r.Evidence + " :: " + r.URL,
		})
	}
	return res, nil
}

func init() { Register(&dalfoxAdapter{}) }

var _ ToolAdapter = (*dalfoxAdapter)(nil)
var _ = actool.Build
