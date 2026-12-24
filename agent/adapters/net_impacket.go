package adapters

import (
	"context"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// impacketAdapter wraps Impacket for Active Directory / internal network
// attacks: SMB exec, WMI exec, secrets dump, Kerberoasting, etc. Each Impacket
// script is invoked directly with its own flags. Output is parsed per-script.
// Written as ip/service assets and facts; credentials are operator-provided
// (gate rules apply for credential use).
type impacketAdapter struct{}

func (a *impacketAdapter) Name() string { return "impacket_ad" }
func (a *impacketAdapter) Description() string {
	return "Internal network / AD attacks via Impacket scripts (smbexec, wmiexec, secretsdump, kerberoast, etc.). Each script targets a specific AD service with operator-supplied credentials. Returns hosts, services, dumped credentials, or AD objects as ip/service assets and facts. Requires operator approval for credential use and active attacks (gate rules apply). Scripts must be installed and on PATH (e.g. smbexec.py, wmiexec.py, secretsdump.py)."
}
func (a *impacketAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"script":  str("Impacket script to run: smbexec|wmiexec|secretsdump|kerberoast|mssqlclient|smbclient (required)"),
		"target":  str("Target host/CIDR (required)"),
		"user":    str("Username (optional; null session if omitted)"),
		"pass":    str("Password or hash (optional)"),
		"domain":  str("AD domain (optional)"),
		"hashes":  str("LM:NTLM hashes (optional, alternative to password)"),
		"no_pass": map[string]any{"type": "boolean", "description": "No password (null session, default false)"},
	}, "script", "target")
}
func (a *impacketAdapter) Binary() string { return "python3" }

func (a *impacketAdapter) Command(params map[string]any) (string, error) {
	script, _ := params["script"].(string)
	target, _ := params["target"].(string)
	if strings.TrimSpace(script) == "" {
		return "", fmt.Errorf("script is required")
	}
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}

	bin := script + ".py"
	cmd := bin + " "

	if u, ok := params["user"].(string); ok && u != "" {
		cmd += "-u " + shellQuote(u) + " "
	}
	if p, ok := params["pass"].(string); ok && p != "" {
		cmd += "-p " + shellQuote(p) + " "
	}
	if d, ok := params["domain"].(string); ok && d != "" {
		cmd += "-d " + shellQuote(d) + " "
	}
	if h, ok := params["hashes"].(string); ok && h != "" {
		cmd += "-hashes " + shellQuote(h) + " "
	}
	if b, _ := params["no_pass"].(bool); b {
		cmd += "-no-pass "
	}
	cmd += shellQuote(target)
	return cmd, nil
}

func (a *impacketAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *impacketAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// Impacket output is typically human-readable text (command shells,
	// dumped secrets, Kerberos tickets). We record each non-empty line as a
	// fact and tag it with the script. Parsing is best-effort; the operator
	// reviews raw output for credentials and AD objects.
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "Impacket: " + truncate(line, 120),
			Detail:  "raw: " + line,
			Source:  "impacket",
		})
	}
	// If output looks like a shell prompt or credential dump, mark as a finding.
	if strings.Contains(raw, "NTLM") || strings.Contains(raw, "C:\\") || strings.Contains(raw, "$") {
		res.Findings = append(res.Findings, Finding{
			VulnClass:  "ad_credential_exposure",
			Name:         "Impacket: possible credential or shell output",
			Severity:   "high",
			Summary:    "Impacket output may contain credentials or shell access",
			Evidence:   truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func init() { Register(&impacketAdapter{}) }

var _ ToolAdapter = (*impacketAdapter)(nil)
var _ = actool.Build

// truncate cuts s to at most n runes, appending "…" if cut.
func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}
