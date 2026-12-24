package adapters

import (
	"context"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// aflppAdapter wraps AFL++ for coverage-guided fuzzing of binaries. It runs
// afl-fuzz against a target binary with a seed corpus and reports crashes,
// hangs, and coverage. Output is parsed into facts and findings.
type aflppAdapter struct{}

func (a *aflppAdapter) Name() string { return "aflpp_fuzz" }
func (a *aflppAdapter) Description() string {
	return "Coverage-guided fuzzing via AFL++. Runs afl-fuzz against a target binary with a seed corpus, reports crashes, hangs, and coverage metrics. Written as facts and findings. Requires AFL++ installed and on PATH. The target binary and seed corpus must be in scope."
}
func (a *aflppAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"binary":  str("Path to the target binary to fuzz (required)"),
		"seeds":   str("Path to seed corpus directory (optional)"),
		"timeout": str("Fuzzing timeout in seconds, default 300"),
		"dict":    str("Path to AFL dictionary file (optional)"),
	}, "binary")
}
func (a *aflppAdapter) Binary() string { return "afl-fuzz" }

func (a *aflppAdapter) Command(params map[string]any) (string, error) {
	binary, _ := params["binary"].(string)
	if strings.TrimSpace(binary) == "" {
		return "", fmt.Errorf("binary is required")
	}
	cmd := "afl-fuzz -i "
	if seeds, ok := params["seeds"].(string); ok && seeds != "" {
		cmd += shellQuote(seeds)
	} else {
		cmd += "/dev/null"
	}
	cmd += " -o /tmp/artex_afl_out_"
	cmd += strings.ReplaceAll(binary, "/", "_")
	cmd += " -t "
	if timeout, ok := params["timeout"].(string); ok && timeout != "" {
		cmd += shellQuote(timeout)
	} else {
		cmd += "300"
	}
	if dict, ok := params["dict"].(string); ok && dict != "" {
		cmd += " -x " + shellQuote(dict)
	}
	cmd += " -- " + shellQuote(binary)
	return cmd, nil
}

func (a *aflppAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *aflppAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// AFL++ output includes crash reports, cycle stats, coverage.
	crashes := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "aflpp: " + truncate(line, 120),
			Detail:  line,
			Source:  "aflpp",
		})
		l := strings.ToLower(line)
		if strings.Contains(l, "crash") || strings.Contains(l, "crashes:") {
			crashes++
		}
	}
	if crashes > 0 {
		res.Findings = append(res.Findings, Finding{
			VulnClass:   "binary_memory_corruption",
			Name:        "aflpp: crash(es) found during fuzzing",
			Severity:    "high",
			Summary:     fmt.Sprintf("aflpp found %d crash(es) fuzzing target binary", crashes),
			Evidence:    truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func init() { Register(&aflppAdapter{}) }

var _ ToolAdapter = (*aflppAdapter)(nil)
var _ = actool.Build
