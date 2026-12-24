package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// netexecAdapter wraps NetExec (nxc, formerly CrackMapExec) for internal
// network / Active Directory testing: SMB, WinRM, LDAP, MSSQL, SSH. Output is
// JSON (--json). Each result is a host:service with credentials, shares, or
// AD info. Written as ip/service assets and facts.
type netexecAdapter struct{}

func (a *netexecAdapter) Name() string { return "netexec_ad" }
func (a *netexecAdapter) Description() string {
	return "Internal network / AD enumeration via NetExec (nxc). Tests SMB, WinRM, LDAP, MSSQL, SSH against targets. Supports credentialed and null-session enumeration. Returns hosts, services, shares, users, groups, domain info. Results written as ip/service assets and facts. Requires operator approval for credential use and active attacks (gate rules apply)."
}
func (a *netexecAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":  str("Target host/CIDR or range (required)"),
		"proto":   str("Protocol: smb|winrm|ldap|mssql|ssh (default smb)"),
		"user":    str("Username (optional; null session if omitted)"),
		"pass":    str("Password or hash (optional)"),
		"domain":  str("AD domain (optional)"),
		"shares":  map[string]any{"type": "boolean", "description": "List SMB shares (default true)"},
		"users":   map[string]any{"type": "boolean", "description": "Enumerate domain users (default true)"},
		"policy":  map[string]any{"type": "boolean", "description": "Dump domain password policy (default true)"},
	}, "target", "proto")
}
func (a *netexecAdapter) Binary() string { return "nxc" }
func (a *netexecAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	proto, _ := params["proto"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	if strings.TrimSpace(proto) == "" {
		proto = "smb"
	}
	cmd := "nxc " + proto + " " + shellQuote(target) + " --json"
	if u, ok := params["user"].(string); ok && u != "" {
		cmd += " -u " + shellQuote(u)
	}
	if p, ok := params["pass"].(string); ok && p != "" {
		cmd += " -p " + shellQuote(p)
	}
	if d, ok := params["domain"].(string); ok && d != "" {
		cmd += " -d " + shellQuote(d)
	}
	if b, _ := params["shares"].(bool); b {
		cmd += " --shares"
	}
	if b, _ := params["users"].(bool); b {
		cmd += " --users"
	}
	if b, _ := params["policy"].(bool); b {
		cmd += " --pass-pol"
	}
	return cmd, nil
}

func (a *netexecAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *netexecAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Service  string `json:"service"`
			Protocol string `json:"protocol"`
			Username string `json:"username"`
			Domain   string `json:"domain"`
			Shares   []string `json:"shares"`
			Users    []string `json:"users"`
			Info     string `json:"info"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			// NetExec may output text, not JSON. Try to extract host:port pairs.
			continue
		}
		if entry.Host == "" {
			continue
		}
		summary := "NetExec: " + entry.Host + ":" + itoa(entry.Port) + " (" + entry.Service + ")"
		res.Facts = append(res.Facts, Fact{
			Summary: summary,
			Detail:  "proto=" + entry.Protocol + " domain=" + entry.Domain + " info=" + entry.Info,
			Source:  "netexec",
		})
		res.Assets = append(res.Assets, Asset{
			Type:         "service",
			IP:           entry.Host,
			Port:         entry.Port,
			ServiceName:  entry.Service,
			Extra: map[string]any{
				"domain":  entry.Domain,
				"shares":  entry.Shares,
				"users":   entry.Users,
				"info":    entry.Info,
			},
		})
		for _, s := range entry.Shares {
			res.Facts = append(res.Facts, Fact{
				Summary: "NetExec share: " + entry.Host + "\\" + s,
				Detail:  "accessible via " + entry.Service,
				Source:  "netexec",
			})
		}
		for _, u := range entry.Users {
			res.Facts = append(res.Facts, Fact{
				Summary: "NetExec user: " + u + " @" + entry.Domain,
				Detail:  "discovered via " + entry.Service + " on " + entry.Host,
				Source:  "netexec",
			})
		}
	}
	return res, nil
}

func init() { Register(&netexecAdapter{}) }

var _ ToolAdapter = (*netexecAdapter)(nil)
var _ = actool.Build
