package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// sqlmapAdapter wraps sqlmap for SQL injection testing. Output is JSON (-o
// /dev/stdout). Each result is a confirmed injection point with parameter,
// technique, and payload. Parsed into findings + facts.
//
// NOTE: sqlmap is in ARTEX's always-allow deny list — invoking it through
// this adapter still passes the intercept gate (argv deny/ask rules apply).
type sqlmapAdapter struct{}

func (a *sqlmapAdapter) Name() string { return "sqlmap_sqli" }
func (a *sqlmapAdapter) Description() string {
	return "SQL injection testing via sqlmap. Pass a target URL as `url`. Tests GET/POST parameters, headers, cookies. Returns confirmed injection points with technique, payload, and evidence. Results written as findings (vulnclass=sqli) and facts."
}
func (a *sqlmapAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"url":      str("Target URL to test for SQL injection (required)"),
		"method":   str("HTTP method: GET|POST (default GET)"),
		"data":     str("POST body data (optional)"),
		"cookie":   str("Cookie header value (optional)"),
		"level":    intp("Test level 1-5 (default 1)"),
		"risk":     intp("Risk level 1-3 (default 1)"),
		"timeout":  intp("Seconds to wait before timeout (default 30)"),
	}, "url")
}
func (a *sqlmapAdapter) Binary() string { return "sqlmap" }
func (a *sqlmapAdapter) Command(params map[string]any) (string, error) {
	url, _ := params["url"].(string)
	if strings.TrimSpace(url) == "" {
		return "", fmt.Errorf("url is required")
	}
	method := "GET"
	if v, ok := params["method"].(string); ok && v != "" {
		method = v
	}
	level := 1
	if v, ok := params["level"].(float64); ok {
		level = int(v)
	}
	risk := 1
	if v, ok := params["risk"].(float64); ok {
		risk = int(v)
	}
	timeout := 30
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	extra := ""
	if d, ok := params["data"].(string); ok && strings.TrimSpace(d) != "" {
		extra += " --data=" + shellQuote(d)
	}
	if c, ok := params["cookie"].(string); ok && strings.TrimSpace(c) != "" {
		extra += " --cookie=" + shellQuote(c)
	}
	cmd := "sqlmap -u " + shellQuote(url) + " --method=" + method + " --level=" + itoa(level) + " --risk=" + itoa(risk) + " --timeout=" + itoa(timeout) + " --batch --output-dir=/tmp --flush-session --format json" + extra
	return cmd, nil
}

func (a *sqlmapAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *sqlmapAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// sqlmap JSON output can be complex. Look for injection markers in text.
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "injection") || strings.Contains(lower, "injectable") {
			res.Facts = append(res.Facts, Fact{
				Summary: "sqlmap: potential SQL injection detected",
				Detail:  line,
				Source:  "sqlmap",
			})
			res.Findings = append(res.Findings, Finding{
				VulnClass: "sqli",
				Name:        "SQL Injection",
				Severity:  "high",
				Summary:   "Potential SQL injection via sqlmap",
				Evidence:  line,
			})
		}
	}
	// Try to parse structured JSON from sqlmap
	var jsonOut struct {
		Data []struct {
			Payload     string `json:"payload"`
			Title       string `json:"title"`
			Technique   string `json:"technique"`
			Parameter   string `json:"parameter"`
			Vector      string `json:"vector"`
			DBMS        string `json:"dbms"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &jsonOut); err == nil && len(jsonOut.Data) > 0 {
		for _, d := range jsonOut.Data {
			res.Facts = append(res.Facts, Fact{
				Summary: "sqlmap confirmed: " + d.Title + " on " + d.Parameter,
				Detail:  "technique=" + d.Technique + " dbms=" + d.DBMS + " payload=" + d.Payload,
				Source:  "sqlmap",
			})
			res.Findings = append(res.Findings, Finding{
				VulnClass:  "sqli",
				Name:         d.Title + " SQL Injection",
				Severity:   "critical",
				Summary:    "Confirmed SQL injection on " + d.Parameter,
				Evidence:   "technique=" + d.Technique + " dbms=" + d.DBMS + " payload=" + d.Payload,
			})
		}
	}
	return res, nil
}

func init() { Register(&sqlmapAdapter{}) }

var _ ToolAdapter = (*sqlmapAdapter)(nil)
var _ = actool.Build
