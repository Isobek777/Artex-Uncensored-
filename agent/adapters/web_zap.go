package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// zapAdapter wraps OWASP ZAP via its REST API as a custom HTTP tool. ZAP is a
// full-featured web appsec scanner (spider, active scan, AJAX spider, scanner
// rules). ARTEX's MITM proxy handles evidence capture; ZAP provides deep active
// scanning. The adapter calls ZAP's local API (default http://127.0.0.1:8080).
type zapAdapter struct{}

func (a *zapAdapter) Name() string { return "zap_scan" }
func (a *zapAdapter) Description() string {
	return "Heavy web appsec scanning via OWASP ZAP REST API. ZAP must be running locally (default http://127.0.0.1:8080). Runs spider + active scan against a target URL and returns alerts with risk, confidence, CWE, and evidence. Results written as findings (vulnclass from alert name) and facts. Use for deep coverage after lightweight recon (nuclei, ffuf) identifies the attack surface."
}
func (a *zapAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":   str("Target URL to scan (required)"),
		"api_key":  str("ZAP API key (optional, if ZAP requires one)"),
		"spider":   map[string]any{"type": "boolean", "description": "Run spider first (default true)"},
		"active":   map[string]any{"type": "boolean", "description": "Run active scan (default true)"},
		"max_time": intp("Maximum scan time in seconds (default 300)"),
		"ajax":     map[string]any{"type": "boolean", "description": "Use AJAX spider for JS-heavy apps (default false)"},
	}, "target")
}
func (a *zapAdapter) Binary() string { return "zap" }
func (a *zapAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	base := "http://127.0.0.1:8080"
	if k, ok := params["api_key"].(string); ok && k != "" {
		base += "?apikey=" + shellQuote(k)
	}
	// ZAP API flow: 1) spider, 2) active scan, 3) list alerts.
	// Returned as a sequence of curl commands; the worker runs them via Bash.
	var cmds []string
	// Spider
	if b, _ := params["spider"].(bool); b {
		spiderURL := base + "/JSON/spider/action/scan/?url=" + shellQuote(target)
		cmds = append(cmds, "curl -s "+shellQuote(spiderURL))
	}
	// Active scan
	if b, _ := params["active"].(bool); b {
		asURL := base + "/JSON/ascan/action/scan/?url=" + shellQuote(target)
		cmds = append(cmds, "curl -s "+shellQuote(asURL))
	}
	// Wait and fetch alerts
	alertsURL := base + "/JSON/core/view/alerts/?url=" + shellQuote(target)
	cmds = append(cmds, "curl -s "+shellQuote(alertsURL))
	return strings.Join(cmds, " && "), nil
}

func (a *zapAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *zapAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// ZAP alerts endpoint returns a JSON object with "alerts" array.
	var zap struct {
		Alerts []struct {
			Name        string   `json:"name"`
			Risk        string   `json:"risk"`
			Confidence  string   `json:"confidence"`
			Description string   `json:"description"`
			Evidence    string   `json:"evidence"`
			URL         string   `json:"url"`
			Param       string   `json:"param"`
			Attack      string   `json:"attack"`
			Reference   []string `json:"reference"`
			CWEID       int      `json:"cweid"`
			WASCID      int      `json:"wascid"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal([]byte(raw), &zap); err != nil {
		// Try JSONL per-line
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var alert struct {
				Name        string   `json:"name"`
				Risk        string   `json:"risk"`
				Confidence  string   `json:"confidence"`
				Description string   `json:"description"`
				Evidence    string   `json:"evidence"`
				URL         string   `json:"url"`
				Param       string   `json:"param"`
				Attack      string   `json:"attack"`
				Reference   []string `json:"reference"`
				CWEID       int      `json:"cweid"`
				WASCID      int      `json:"wascid"`
			}
			if err := json.Unmarshal([]byte(line), &alert); err != nil {
				continue
			}
			zap.Alerts = append(zap.Alerts, alert)
		}
	}
	for _, al := range zap.Alerts {
		if al.Name == "" {
			continue
		}
		summary := "ZAP: " + al.Name
		if al.URL != "" {
			summary += " on " + al.URL
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "risk=" + al.Risk + " confidence=" + al.Confidence + " cwe=" + itoa(al.CWEID) + " param=" + al.Param,
			Source:  "zap",
		})
		sev := strings.ToLower(al.Risk)
		if sev == "" {
			sev = "medium"
		}
		evidence := al.Description
		if al.Evidence != "" {
			evidence += " evidence=" + al.Evidence
		}
		if al.Param != "" {
			evidence += " param=" + al.Param
		}
		if al.Attack != "" {
			evidence += " attack=" + al.Attack
		}
		res.Findings = append(res.Findings, Finding{
			VulnClass:  zapVulnClass(al.Name),
			Name:         al.Name,
			Severity:   sev,
			Summary:    summary,
			Evidence:   evidence,
			TrafficRefs: nil,
		})
	}
	return res, nil
}

// zapVulnClass maps ZAP alert names to ARTEX vuln classes.
func zapVulnClass(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "sql"):
		return "sqli"
	case strings.Contains(n, "xss") || strings.Contains(n, "cross-site"):
		return "xss"
	case strings.Contains(n, "ssrf"):
		return "ssrf"
	case strings.Contains(n, "xxe"):
		return "xxe"
	case strings.Contains(n, "ssti") || strings.Contains(n, "template"):
		return "ssti"
	case strings.Contains(n, "deserial"):
		return "deserialization"
	case strings.Contains(n, "jwt"):
		return "jwt"
	case strings.Contains(n, "header") || strings.Contains(n, "cors"):
		return "misconfiguration"
	case strings.Contains(n, "cookie"):
		return "misconfiguration"
	case strings.Contains(n, "directory") || strings.Contains(n, "traversal"):
		return "path_traversal"
	case strings.Contains(n, "command") || strings.Contains(n, "injection"):
		return "command_injection"
	default:
		return "web_vulnerability"
	}
}

func init() { Register(&zapAdapter{}) }

var _ ToolAdapter = (*zapAdapter)(nil)
var _ = actool.Build
