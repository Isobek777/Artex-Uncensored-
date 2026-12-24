package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// pacuAdapter wraps Pacu, the AWS exploitation framework. Pacu runs modules
// against AWS accounts: enumeration, privilege escalation, backdoor creation,
// data exfiltration. Output is JSON (--json). Results written as findings
// (vulnclass from module) and facts. Requires AWS credentials in the task vault
// and operator approval for active exploitation (gate rules apply).
type pacuAdapter struct{}

func (a *pacuAdapter) Name() string { return "pacu_cloud" }
func (a *pacuAdapter) Description() string {
	return "AWS exploitation via Pacu. Runs Pacu modules (enum_iam, enum_ec2, backdoor_iam_keys, escalate_iam, etc.) against AWS accounts. Returns findings (vulnclass from module name) and facts. Requires AWS credentials configured in the task vault. Active exploitation requires operator approval (gate rules apply). Pacu must be installed and on PATH."
}
func (a *pacuAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"module": str("Pacu module to run: enum_iam|enum_ec2|enum_s3|backdoor_iam_keys|escalate_iam|exfil_s3 (required)"),
		"region": str("AWS region (optional; default from credentials)"),
		"json":   map[string]any{"type": "boolean", "description": "JSON output (default true)"},
	}, "module")
}
func (a *pacuAdapter) Binary() string { return "pacu" }

func (a *pacuAdapter) Command(params map[string]any) (string, error) {
	module, _ := params["module"].(string)
	if strings.TrimSpace(module) == "" {
		return "", fmt.Errorf("module is required")
	}
	cmd := "pacu -m " + shellQuote(module) + " --json"
	if region, ok := params["region"].(string); ok && region != "" {
		cmd += " -r " + shellQuote(region)
	}
	return cmd, nil
}

func (a *pacuAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *pacuAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// Pacu JSON output is a JSON object with module results.
	var result struct {
		Module    string `json:"module"`
		Findings  []struct {
			Title   string `json:"title"`
			Desc    string `json:"desc"`
			Severity string `json:"severity"`
			Resource string `json:"resource"`
		} `json:"findings"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		// Fall back to per-line JSON or raw text.
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			res.Facts = append(res.Facts, Fact{
				Summary: "Pacu: " + truncate(line, 120),
				Detail:  "module=" + paramsModule(raw),
				Source:  "pacu",
			})
		}
		return res, nil
	}
	for _, f := range result.Findings {
		if f.Title == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "Pacu: " + f.Title,
			Detail:  f.Desc,
			Source:  "pacu",
		})
		res.Findings = append(res.Findings, Finding{
			VulnClass:  "cloud_" + strings.ToLower(result.Module),
			Name:         f.Title,
			Severity:   strings.ToLower(f.Severity),
			Summary:    "Pacu: " + f.Title,
			Evidence:   f.Desc + " resource=" + f.Resource,
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func paramsModule(raw string) string {
	var m struct {
		Module string `json:"module"`
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "unknown"
	}
	return m.Module
}

func init() { Register(&pacuAdapter{}) }

var _ ToolAdapter = (*pacuAdapter)(nil)
var _ = actool.Build
