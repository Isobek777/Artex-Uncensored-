package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// naabuAdapter wraps naabu (projectdiscovery/naabu) for port scanning. Output
// is JSON (-json). Each result is a host:port with service. Parsed into
// ip/service assets + facts.
type naabuAdapter struct{}

func (a *naabuAdapter) Name() string { return "naabu_ports" }
func (a *naabuAdapter) Description() string {
	return "Port scan a target via naabu (projectdiscovery). Pass a single host/CIDR as `target`. Returns open ports with service banners. Results written as ip/service assets and facts."
}
func (a *naabuAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":   str("Single host or CIDR to scan (required)"),
		"ports":    str("Ports to scan, e.g. '1-1000' or '80,443,8080' (default top 1000)"),
		"rate":     intp("Packets per second (default 1000)"),
		"timeout":  intp("Seconds to wait before timeout (default 10)"),
	}, "target")
}
func (a *naabuAdapter) Binary() string { return "naabu" }
func (a *naabuAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	rate := 1000
	if v, ok := params["rate"].(float64); ok {
		rate = int(v)
	}
	timeout := 10
	if v, ok := params["timeout"].(float64); ok {
		timeout = int(v)
	}
	cmd := "naabu -host " + shellQuote(target) + " -json -silent -rate " + itoa(rate) + " -timeout " + itoa(timeout)
	if p, ok := params["ports"].(string); ok && strings.TrimSpace(p) != "" {
		cmd += " -p " + shellQuote(p)
	}
	return cmd, nil
}

func (a *naabuAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *naabuAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry struct {
			Host   string `json:"host"`
			Port   int    `json:"port"`
			Proto  string `json:"protocol"`
			Banner string `json:"banner"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.Host == "" || entry.Port == 0 {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "naabu open port: " + entry.Host + ":" + itoa(entry.Port),
			Detail:  "proto=" + entry.Proto + " banner=" + entry.Banner,
			Source:  "naabu",
		})
		res.Assets = append(res.Assets, Asset{
			Type:          "service",
			IP:            entry.Host,
			Port:          entry.Port,
			ServiceName:   entry.Proto,
			Title:         entry.Banner,
		})
	}
	return res, nil
}

func init() { Register(&naabuAdapter{}) }

var _ ToolAdapter = (*naabuAdapter)(nil)
var _ = actool.Build
