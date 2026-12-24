package adapters

import (
	"context"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// angrAdapter wraps angr for binary analysis: symbolic execution, control-flow
// graph recovery, and vulnerability detection in binaries. Output is parsed
// into facts and findings. angr must be installed (angr-management or the
// angr Python package) with its CLI available.
type angrAdapter struct{}

func (a *angrAdapter) Name() string { return "angr_binary" }
func (a *angrAdapter) Description() string {
	return "Binary analysis via angr (symbolic execution, CFG recovery, vulnerability detection). Loads a binary, performs symbolic exploration, and reports reachable states, constraints, and potential vulnerabilities (buffer overflows, format strings, use-after-free patterns). Written as facts and findings. Requires angr installed and on PATH. Binary path must point to a file in scope."
}
func (a *angrAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"binary": str("Path to the binary to analyze (required)"),
		"entry":  str("Entry point address for symbolic execution (optional, auto-detected if omitted)"),
		"find":   str("Address to find (goal state, optional)"),
		"avoid":  str("Comma-separated addresses to avoid (optional)"),
		"depth":  str("Symbolic exploration depth limit, default 10000"),
	}, "binary")
}
func (a *angrAdapter) Binary() string { return "angr" }

func (a *angrAdapter) Command(params map[string]any) (string, error) {
	binary, _ := params["binary"].(string)
	if strings.TrimSpace(binary) == "" {
		return "", fmt.Errorf("binary is required")
	}
	cmd := "angr " + shellQuote(binary)
	if entry, ok := params["entry"].(string); ok && entry != "" {
		cmd += " --entry " + shellQuote(entry)
	}
	if f, ok := params["find"].(string); ok && f != "" {
		cmd += " --find " + shellQuote(f)
	}
	if av, ok := params["avoid"].(string); ok && av != "" {
		cmd += " --avoid " + shellQuote(av)
	}
	if d, ok := params["depth"].(string); ok && d == "" {
		cmd += " --depth 10000"
	} else if d, ok := params["depth"].(string); ok && d != "" {
		cmd += " --depth " + shellQuote(d)
	}
	return cmd, nil
}

func (a *angrAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *angrAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// angr output is text: CFG nodes, symbolic states, constraints, findings.
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "angr: " + truncate(line, 120),
			Detail:  line,
			Source:  "angr",
		})
	}
	// If angr reports a crash or exploitable state, create a finding.
	l := strings.ToLower(raw)
	if strings.Contains(l, "crash") || strings.Contains(l, "exploitable") ||
		strings.Contains(l, "buffer overflow") || strings.Contains(l, "use-after-free") {
		res.Findings = append(res.Findings, Finding{
			VulnClass:   "binary_memory_corruption",
			Name:        "angr: potential memory corruption",
			Severity:    "high",
			Summary:     "angr detected potential memory corruption in binary",
			Evidence:    truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func init() { Register(&angrAdapter{}) }

var _ ToolAdapter = (*angrAdapter)(nil)
var _ = actool.Build
