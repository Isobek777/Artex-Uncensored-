package adapters

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// prowlerAdapter wraps Prowler for cloud security auditing (AWS/GCP/Azure/K8s).
// Prowler runs checks against cloud accounts and returns findings with severity,
// compliance mappings (PCI DSS, SOC 2, ISO 27001, HIPAA, etc.), and remediation
// guidance. Output is JSON (--output-format json). Written as findings + facts.
type prowlerAdapter struct{}

func (a *prowlerAdapter) Name() string { return "prowler_cloud" }
func (a *prowlerAdapter) Description() string {
	return "Cloud security auditing via Prowler (AWS/GCP/Azure/K8s). Runs hundreds of checks: IAM misconfigurations, exposed buckets, public resources, missing encryption, excessive privileges, and more. Returns findings with severity, compliance mapping (PCI DSS, SOC 2, ISO 27001, HIPAA, CIS, AWS Foundations), and remediation guidance. Results written as findings (vulnclass from check ID) and facts. Requires cloud credentials configured in the task vault."
}
func (a *prowlerAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"provider":  str("Cloud provider: aws|gcp|azure|kubernetes|all (default aws)"),
		"region":    str("Cloud region (optional)"),
		"checks":    str("Comma-separated check IDs to run (optional; all if omitted)"),
		"severity":  str("Minimum severity: critical|high|medium|low|informational (default informational)"),
		"output_dir": str("Output directory for Prowler reports (optional)"),
	}, "provider")
}
func (a *prowlerAdapter) Binary() string { return "prowler" }
func (a *prowlerAdapter) Command(params map[string]any) (string, error) {
	provider, _ := params["provider"].(string)
	if strings.TrimSpace(provider) == "" {
		provider = "aws"
	}
	cmd := "prowler " + provider + " --output-format json"
	if region, ok := params["region"].(string); ok && region != "" {
		cmd += " --region " + shellQuote(region)
	}
	if checks, ok := params["checks"].(string); ok && checks != "" {
		cmd += " --checks " + shellQuote(checks)
	}
	if sev, ok := params["severity"].(string); ok && sev != "" {
		cmd += " --severity " + shellQuote(sev)
	}
	if outDir, ok := params["output_dir"].(string); ok && outDir != "" {
		cmd += " --output-directory " + shellQuote(outDir)
	}
	return cmd, nil
}

func (a *prowlerAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *prowlerAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// Prowler JSON output is a JSON array of findings.
	var findings []struct {
		CheckID       string `json:"check_id"`
		CheckTitle    string `json:"check_title"`
		Status        string `json:"status"`
		Severity      string `json:"severity"`
		ResourceID    string `json:"resource_id"`
		ResourceName  string `json:"resource_name"`
		ResourceARN   string `json:"resource_arn"`
		Region        string `json:"region"`
		AccountID     string `json:"account_id"`
		Description   string `json:"description"`
		Remediation   string `json:"remediation"`
		Compliance    map[string][]string `json:"compliance"`
		Service       string `json:"service"`
	}
	if err := json.Unmarshal([]byte(raw), &findings); err != nil {
		// Try JSONL per-line
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var f struct {
				CheckID       string `json:"check_id"`
				CheckTitle    string `json:"check_title"`
				Status        string `json:"status"`
				Severity      string `json:"severity"`
				ResourceID    string `json:"resource_id"`
				ResourceName  string `json:"resource_name"`
				ResourceARN   string `json:"resource_arn"`
				Region        string `json:"region"`
				AccountID     string `json:"account_id"`
				Description   string `json:"description"`
				Remediation   string `json:"remediation"`
				Compliance    map[string][]string `json:"compliance"`
				Service       string `json:"service"`
			}
			if err := json.Unmarshal([]byte(line), &f); err != nil {
				continue
			}
			findings = append(findings, f)
		}
	}
	for _, f := range findings {
		if f.CheckID == "" || f.Status != "FAIL" {
			continue
		}
		summary := "Prowler: " + f.CheckID + " — " + f.CheckTitle
		if f.ResourceID != "" {
			summary += " (" + f.ResourceID + ")"
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "service=" + f.Service + " region=" + f.Region + " account=" + f.AccountID + " remediation=" + f.Remediation,
			Source:  "prowler",
		})
		evidence := f.Description
		if f.Remediation != "" {
			evidence += " remediation=" + f.Remediation
		}
		if len(f.Compliance) > 0 {
			evidence += " compliance=" + complianceToString(f.Compliance)
		}
		res.Findings = append(res.Findings, Finding{
			VulnClass:  "cloud_" + f.CheckID,
			Name:         f.CheckTitle,
			Severity:   strings.ToLower(f.Severity),
			Summary:    summary,
			Evidence:   evidence,
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func complianceToString(c map[string][]string) string {
	var parts []string
	for k, v := range c {
		parts = append(parts, k+":"+strings.Join(v, ","))
	}
	return strings.Join(parts, "; ")
}

func init() { Register(&prowlerAdapter{}) }

var _ ToolAdapter = (*prowlerAdapter)(nil)
var _ = actool.Build
