package adapters

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// cloudfoxAdapter wraps CloudFox for AWS infrastructure enumeration. CloudFox
// enumerates AWS accounts, regions, services, and resources to build an
// attack surface map. Output is JSON (--output-format json). Written as
// ip/service/app assets and facts. Read-only enumeration; no exploitation.
type cloudfoxAdapter struct{}

func (a *cloudfoxAdapter) Name() string { return "cloudfox_cloud" }
func (a *cloudfoxAdapter) Description() string {
	return "AWS infrastructure enumeration via CloudFox. Enumerates accounts, regions, services, IAM roles, EC2 instances, S3 buckets, and other resources to build an attack surface map. Returns assets (ip/service/app) and facts. Read-only: no exploitation. Requires AWS credentials configured in the task vault."
}
func (a *cloudfoxAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"service": str("AWS service to enumerate: all|iam|ec2|s3|lambda|sns|sqs (default all)"),
		"region":  str("AWS region (optional; all regions if omitted)"),
		"output":  str("Output format: json|text (default json)"),
	}, "service")
}
func (a *cloudfoxAdapter) Binary() string { return "cloudfox" }

func (a *cloudfoxAdapter) Command(params map[string]any) (string, error) {
	service, _ := params["service"].(string)
	if strings.TrimSpace(service) == "" {
		service = "all"
	}
	cmd := "cloudfox " + shellQuote(service) + " --output-format json"
	if region, ok := params["region"].(string); ok && region != "" {
		cmd += " --region " + shellQuote(region)
	}
	return cmd, nil
}

func (a *cloudfoxAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *cloudfoxAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// CloudFox JSON output is a JSON array of resource objects.
	var resources []struct {
		Service  string `json:"service"`
		Region   string `json:"region"`
		ID       string `json:"id"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		ARN      string `json:"arn"`
		Public   bool   `json:"public"`
		Details  string `json:"details"`
	}
	if err := json.Unmarshal([]byte(raw), &resources); err != nil {
		// Try JSONL per-line.
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			res.Facts = append(res.Facts, Fact{
				Summary: "CloudFox: " + truncate(line, 120),
				Source:  "cloudfox",
			})
		}
		return res, nil
	}
	for _, r := range resources {
		if r.ID == "" && r.Name == "" {
			continue
		}
		name := r.Name
		if name == "" {
			name = r.ID
		}
		summary := "CloudFox: " + r.Service + "/" + r.Type + " " + name
		if r.Region != "" {
			summary += " (@" + r.Region + ")"
		}
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "arn=" + r.ARN + " public=" + boolToStr(r.Public) + " details=" + r.Details,
			Source:  "cloudfox",
		})
		res.Assets = append(res.Assets, Asset{
			Type:  "service",
			IP:    r.Region,
			ServiceName: r.Service + "/" + r.Type,
			Extra: map[string]any{
				"resource_id":  r.ID,
				"resource_name": r.Name,
				"arn":          r.ARN,
				"public":       r.Public,
				"details":      r.Details,
			},
		})
	}
	return res, nil
}

func boolToStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func init() { Register(&cloudfoxAdapter{}) }

var _ ToolAdapter = (*cloudfoxAdapter)(nil)
var _ = actool.Build
