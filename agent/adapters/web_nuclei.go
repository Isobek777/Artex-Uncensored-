package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// nucleiAdapter wraps nuclei (projectdiscovery/nuclei) for vulnerability
// scanning with community templates. Output is JSON (-json). Each result is a
// matched template with severity, matcher, and extracted results. Parsed into
// findings + facts.
//
// ARTEX already has a nuclei-scan skill; this adapter makes nuclei a
// discoverable tool in the planner/worker catalog so it can be invoked
// programmatically during recon phases.
type nucleiAdapter struct{}

func (a *nucleiAdapter) Name() string { return "nuclei_scan" }
func (a *nucleiAdapter) Description() string {
	return "Vulnerability scanning via nuclei (projectdiscovery) with community templates. Pass a target URL as `target` and optional template tags (e.g. cve, exposure, misconfig, sqli, xss). Returns matched templates with severity, evidence, and extracted results. Results written as findings (vulnclass from template info) and facts."
}
func (a *nucleiAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":  str("Target URL or host to scan (required)"),
		"tags":    str("Comma-separated template tags, e.g. 'cve,exposure,misconfig' (optional)"),
		"severity": str("Minimum severity: critical|high|medium|low|info (default info)"),
		"rate":     intp("Requests per second (default 50)"),
		"timeout":  intp("Seconds to wait before timeout (default 10)"),
	}, "target")
}
func (a *nucleiAdapter) Binary() string { return "nuclei" }
func (a *nucleiAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	severity := "info"
	if v, ok := params["severity"].(string); ok && v != "" {
		severity = v
	}
	rate := 50
	if v, ok := params["rate"].(float64); ok {
		rate = int(v)
	}
	timeout := 10
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	extra := "-silent"
	if t, ok := params["tags"].(string); ok && strings.TrimSpace(t) != "" {
		extra += " -t " + shellQuote(t) // tags can be template paths
	}
	cmd := "nuclei -u " + shellQuote(target) + " -json -silent -severity " + severity + " -rl " + itoa(rate) + " -timeout " + itoa(timeout) + " " + extra
	return cmd, nil
}

func (a *nucleiAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *nucleiAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			TemplateID string `json:"template-id"`
			Template   string `json:"template"`
			Info       struct {
				Name        string   `json:"name"`
				Severity    string   `json:"severity"`
				Description string   `json:"description"`
				Reference   []string `json:"reference"`
				Tags        []string `json:"tags"`
				Classification struct {
					CveID []string `json:"cve-id"`
				} `json:"classification"`
			} `json:"info"`
			MatcherStatus   bool   `json:"matcher-status"`
			Type            string `json:"type"`
			Host            string `json:"host"`
			Path            string `json:"path"`
			Request         string `json:"request"`
			Response        string `json:"response"`
			ExtractedResults []string `json:"extracted-results"`
			CurledTarget    string `json:"curled-target"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if !entry.MatcherStatus {
			continue
		}
		summary := "nuclei: " + entry.Info.Name
		if entry.Host != "" {
			summary += " on " + entry.Host
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "type=" + entry.Type + " path=" + entry.Path + " tags=" + strings.Join(entry.Info.Tags, ","),
			Source:  "nuclei",
		})
		sev := entry.Info.Severity
		if sev == "" {
			sev = "medium"
		}
		cve := strings.Join(entry.Info.Classification.CveID, ",")
		evidence := entry.Info.Description
		if cve != "" {
			evidence += " (CVE: " + cve + ")"
		}
		if len(entry.ExtractedResults) > 0 {
			evidence += " extracted: " + strings.Join(entry.ExtractedResults, ", ")
		}
		res.Findings = append(res.Findings, Finding{
			VulnClass:  entry.Type,
			Name:         entry.Info.Name,
			Severity:   sev,
			Summary:    summary,
			Evidence:   evidence,
			TrafficRefs: nil, // bound later via bind_finding_traffic
		})
	}
	return res, nil
}

func init() { Register(&nucleiAdapter{}) }

var _ ToolAdapter = (*nucleiAdapter)(nil)
var _ = actool.Build
