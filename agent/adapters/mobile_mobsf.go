package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// mobsfAdapter wraps MobSF (Mobile Security Framework) for static and dynamic
// analysis of Android APKs and iOS IPAs. MobSF must be running locally
// (default http://127.0.0.1:8000). It uploads the app, runs static analysis,
// and returns findings (hardcoded secrets, insecure config, exported
// components, etc.).
type mobsfAdapter struct{}

func (a *mobsfAdapter) Name() string { return "mobsf_mobile" }
func (a *mobsfAdapter) Description() string {
	return "Mobile app security analysis via MobSF (Mobile Security Framework). Uploads an APK or IPA, runs static analysis (hardcoded secrets, insecure storage, exported components, weak crypto, webview issues), and returns findings. MobSF must be running locally (default http://127.0.0.1:8000). Written as findings and facts."
}
func (a *mobsfAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"file":   str("Path to the APK or IPA file to analyze (required)"),
		"api_key": str("MobSF API key (optional, if MobSF requires one)"),
		"scan_type": str("Scan type: apk|ipa|xapk|aab (default apk)"),
	}, "file")
}
func (a *mobsfAdapter) Binary() string { return "curl" }

func (a *mobsfAdapter) Command(params map[string]any) (string, error) {
	file, _ := params["file"].(string)
	if strings.TrimSpace(file) == "" {
		return "", fmt.Errorf("file is required")
	}
	base := "http://127.0.0.1:8000"
	apiKey := ""
	if k, ok := params["api_key"].(string); ok && k != "" {
		apiKey = k
	}
	scanType, _ := params["scan_type"].(string)
	if scanType == "" {
		scanType = "apk"
	}
	// MobSF API: upload file, then scan, then get report.
	var cmds []string
	auth := ""
	if apiKey != "" {
		auth = " -H \"Authorization: " + shellQuote(apiKey) + "\""
	}
	uploadURL := base + "/api/v1/upload"
	cmds = append(cmds, "curl -s -X POST "+auth+" -F \"file=@"+shellQuote(file)+"\" "+shellQuote(uploadURL))
	scanURL := base + "/api/v1/scan"
	cmds = append(cmds, "curl -s -X POST "+auth+" -F \"file_name="+shellQuote(file)+"\" -F \"scan_type="+shellQuote(scanType)+"\" "+shellQuote(scanURL))
	return strings.Join(cmds, " && "), nil
}

func (a *mobsfAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *mobsfAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// MobSF returns JSON. Try to parse the scan result.
	var result struct {
		Hash     string `json:"hash"`
		ScanID   string `json:"scan_id"`
		FileName string `json:"file_name"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		res.Facts = append(res.Facts, Fact{
			Summary: "MobSF: non-JSON output",
			Detail:  truncate(raw, 500),
			Source:  "mobsf",
		})
		return res, nil
	}
	if result.Hash != "" {
		res.Facts = append(res.Facts, Fact{
			Summary: "MobSF: app uploaded and scanned",
			Detail:  "hash=" + result.Hash + " scan_id=" + result.ScanID + " status=" + result.Status,
			Source:  "mobsf",
		})
	}
	// Look for security findings in the raw output.
	if strings.Contains(raw, "hardcoded") || strings.Contains(lower(raw), "secret") ||
		strings.Contains(lower(raw), "exported") || strings.Contains(lower(raw), "insecure") {
		res.Findings = append(res.Findings, Finding{
			VulnClass:   "mobile_insecure_config",
			Name:        "MobSF: potential mobile security issue",
			Severity:    "medium",
			Summary:     "MobSF detected potential mobile security issue in app",
			Evidence:    truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func lower(s string) string { return strings.ToLower(s) }

func init() { Register(&mobsfAdapter{}) }

var _ ToolAdapter = (*mobsfAdapter)(nil)
var _ = actool.Build
