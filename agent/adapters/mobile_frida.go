package adapters

import (
	"context"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// fridaAdapter wraps Frida for dynamic instrumentation of mobile and desktop
// apps. It runs a Frida script against a target process (spawned or attached)
// and returns runtime observations: API calls, argument values, return values,
// and bypasses of anti-tamper checks.
type fridaAdapter struct{}

func (a *fridaAdapter) Name() string { return "frida_mobile" }
func (a *fridaAdapter) Description() string {
	return "Dynamic instrumentation via Frida. Runs a Frida JavaScript script against a target process (mobile app or desktop binary) to trace API calls, inspect arguments/return values, and bypass anti-tamper or root detection. Written as facts and findings. Requires frida-tools installed and on PATH, and frida-server running on the target device."
}
func (a *fridaAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":  str("Target: package name (mobile) or PID/process name (desktop) (required)"),
		"script":  str("Path to Frida JavaScript instrumentation script (required)"),
		"device":  str("Device ID (optional, for remote devices/emulators)"),
		"spawn":   map[string]any{"type": "boolean", "description": "Spawn the target instead of attaching (default false)"},
	}, "target", "script")
}
func (a *fridaAdapter) Binary() string { return "frida" }

func (a *fridaAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	script, _ := params["script"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	if strings.TrimSpace(script) == "" {
		return "", fmt.Errorf("script is required")
	}
	cmd := "frida -l " + shellQuote(script)
	if device, ok := params["device"].(string); ok && device != "" {
		cmd += " -D " + shellQuote(device)
	}
	if _, ok := params["spawn"].(bool); ok {
		cmd += " -f " + shellQuote(target)
	} else {
		cmd += " " + shellQuote(target)
	}
	return cmd, nil
}

func (a *fridaAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *fridaAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "frida: " + truncate(line, 120),
			Detail:  line,
			Source:  "frida",
		})
	}
	l := strings.ToLower(raw)
	if strings.Contains(l, "bypass") || strings.Contains(l, "hook") ||
		strings.Contains(l, "api call") || strings.Contains(l, "root") ||
		strings.Contains(l, "jailbreak") {
		res.Findings = append(res.Findings, Finding{
			VulnClass:   "mobile_runtime_manipulation",
			Name:        "frida: runtime instrumentation findings",
			Severity:    "medium",
			Summary:     "Frida instrumentation detected runtime manipulation or bypass",
			Evidence:    truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func init() { Register(&fridaAdapter{}) }

var _ ToolAdapter = (*fridaAdapter)(nil)
var _ = actool.Build
