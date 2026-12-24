package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// JiraClient creates issues in Jira for confirmed findings.
type JiraClient struct {
	BaseURL   string // e.g. https://company.atlassian.net
	Email     string
	APIToken  string
	ProjectID string // Jira project key or ID
	IssueType string // e.g. "Bug" or "Security"
}

// CreateIssue creates a Jira issue for a finding and returns the issue key.
func (c *JiraClient) CreateIssue(ctx context.Context, finding FindingSummary) (string, error) {
	if c.BaseURL == "" || c.Email == "" || c.APIToken == "" || c.ProjectID == "" {
		return "", fmt.Errorf("jira client not fully configured (need BaseURL, Email, APIToken, ProjectID)")
	}

	issueType := c.IssueType
	if issueType == "" {
		issueType = "Bug"
	}

	payload := map[string]any{
		"fields": map[string]any{
			"project":   map[string]any{"key": c.ProjectID},
			"summary":   "SEC: " + finding.Name + " — " + finding.Summary,
			"description": c.renderDescription(finding),
			"issuetype": map[string]any{"name": issueType},
			"labels":    []string{"security", "artex", "vulnclass:" + finding.VulnClass, "severity:" + finding.Severity},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/rest/api/2/issue", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.Email, c.APIToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("jira API returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result struct {
		Key string `json:"key"`
		ID  string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", err
	}
	return result.Key, nil
}

// renderDescription builds a Jira-friendly description from a finding.
func (c *JiraClient) renderDescription(f FindingSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "h2. ARTEX Finding\n\n")
	fmt.Fprintf(&b, "*Vulnerability class:* %s\n", f.VulnClass)
	fmt.Fprintf(&b, "*Severity:* %s\n", f.Severity)
	fmt.Fprintf(&b, "*Summary:* %s\n", f.Summary)
	fmt.Fprintf(&b, "*Evidence:* %s\n", f.Evidence)
	if f.CVSS4Score > 0 {
		fmt.Fprintf(&b, "*CVSS 4.0 score:* %.1f (%s)\n", f.CVSS4Score, SeverityFromCVSS(f.CVSS4Score))
	}
	if len(f.TrafficRefs) > 0 {
		fmt.Fprintf(&b, "*Traffic refs:* %s\n", strings.Join(f.TrafficRefs, ", "))
	}
	fmt.Fprintf(&b, "\n{code}%s{code}", f.RawEvidence)
	return b.String()
}

// SlackClient posts findings to a Slack channel via webhook.
type SlackClient struct {
	WebhookURL string // Slack incoming webhook URL
	Channel    string // optional override channel
}

// PostFinding posts a finding summary to Slack.
func (c *SlackClient) PostFinding(ctx context.Context, f FindingSummary) error {
	if c.WebhookURL == "" {
		return fmt.Errorf("slack webhook URL not configured")
	}

	color := slackColor(f.Severity, f.CVSS4Score)
	fields := []map[string]any{
		{"title": "Vuln class", "value": f.VulnClass, "short": true},
		{"title": "Severity", "value": f.Severity, "short": true},
	}
	if f.CVSS4Score > 0 {
		fields = append(fields, map[string]any{"title": "CVSS 4.0", "value": fmt.Sprintf("%.1f", f.CVSS4Score), "short": true})
	}

	payload := map[string]any{
		"channel": c.Channel,
		"username": "ARTEX",
		"icon_emoji": ":lock:",
		"attachments": []map[string]any{
			{
				"color":      color,
				"title":      "SEC: " + f.Name,
				"title_link": "",
				"text":       f.Summary,
				"fields":     fields,
				"footer":     "ARTEX • " + f.VulnClass,
				"ts":         0, // Slack fills current time
			},
		},
	}
	if f.Evidence != "" {
		payload["attachments"].([]map[string]any)[0]["text"] = f.Summary + "\n*Evidence:* " + truncate(f.Evidence, 300)
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned %d", resp.StatusCode)
	}
	return nil
}

func slackColor(severity string, cvss float64) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "#B20000"
	case "high":
		return "#FF6600"
	case "medium":
		return "#FFCC00"
	case "low":
		return "#009900"
	default:
		if cvss >= 9.0 {
			return "#B20000"
		}
		if cvss >= 7.0 {
			return "#FF6600"
		}
		if cvss >= 4.0 {
			return "#FFCC00"
		}
		return "#009900"
	}
}

// SplunkHECClient sends findings to Splunk HTTP Event Collector.
type SplunkHECClient struct {
	Endpoint string // e.g. https://splunk.company.com:8088/services/collector
	Token    string // Splunk HEC token
	Index    string // optional target index
	Source   string // optional source name
}

// SendFinding sends a finding as a Splunk event via HEC.
func (c *SplunkHECClient) SendFinding(ctx context.Context, f FindingSummary) error {
	if c.Endpoint == "" || c.Token == "" {
		return fmt.Errorf("splunk HEC endpoint and token are required")
	}

	event := map[string]any{
		"sourcetype": "artex:finding",
		"source":     c.Source,
		"index":      c.Index,
		"event": map[string]any{
			"tool":        "artex",
			"vulnclass":   f.VulnClass,
			"severity":    f.Severity,
			"name":        f.Name,
			"summary":     f.Summary,
			"evidence":    f.Evidence,
			"cvss4_score": f.CVSS4Score,
			"traffic_refs": f.TrafficRefs,
		},
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Splunk "+c.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("splunk HEC returned %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// FindingSummary is a minimal finding representation for reporting integrations.
type FindingSummary struct {
	FindingID   int64    `json:"finding_id"`
	NodeID      int64    `json:"node_id"`
	VulnClass   string   `json:"vuln_class"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Summary     string   `json:"summary"`
	Evidence    string   `json:"evidence"`
	CVSS4Score  float64  `json:"cvss4_score"`
	TrafficRefs []string `json:"traffic_refs,omitempty"`
	RawEvidence string   `json:"raw_evidence,omitempty"`
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
