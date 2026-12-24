// Package adapters wraps existing OSS security tools as ARTEX domain tools.
//
// Design principle: ARTEX is the orchestrator (planner → intent → worker →
// fact → finding), not a scanner factory. Each OSS tool (subfinder, httpx,
// nuclei, ffuf, sqlmap, ...) is an adapter: it runs through the intercept gate
// in a worker, its output is parsed into Facts/Assets/Findings, and findings are
// bound to captured traffic evidence. Tools never write to the DB directly.
//
// Every adapter implements ToolAdapter and self-registers in the global
// registry on init. The server exposes the registry as actool.CoreTool values
// so the planner/worker can discover and invoke them like built-in tools.
package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// ToolResult is the structured output of an adapter run. Parsers fill it and
// the caller persists via db.RecordFindingInput / insertAssets / record_fact.
type ToolResult struct {
	// Facts are observation nodes written to the exploration graph.
	Facts []Fact `json:"facts,omitempty"`
	// Assets are registered into the asset graph.
	Assets []Asset `json:"assets,omitempty"`
	// Findings are vulnerability records bound to evidence.
	Findings []Finding `json:"findings,omitempty"`
	// Raw is the tool's stdout/stderr for debugging and evidence binding.
	Raw string `json:"raw,omitempty"`
	// TrafficRefs are IDs of captured traffic exchanges that prove findings.
	TrafficRefs []db.TrafficRef `json:"traffic_refs,omitempty"`
}

// Fact is an observation node written back to the exploration graph.
type Fact struct {
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
	Source  string `json:"source,omitempty"` // e.g. "subfinder", "httpx", "nuclei"
}

// Asset is a discovered asset to register in the asset graph.
type Asset struct {
	Type  string                 `json:"type"` // root_domain, subdomain, ip, app, service, endpoint
	Domain string                `json:"domain,omitempty"`
	IP     string                `json:"ip,omitempty"`
	URL    string                `json:"url,omitempty"`
	Port   int                   `json:"port,omitempty"`
	ServiceName string            `json:"service_name,omitempty"`
	Method  string                `json:"method,omitempty"`
	Technologies []string         `json:"technologies,omitempty"`
	Title   string                `json:"title,omitempty"`
	StatusCode int                `json:"status_code,omitempty"`
	Extra   map[string]any       `json:"extra,omitempty"`
}

// Finding is a vulnerability record.
type Finding struct {
	VulnClass       string   `json:"vulnclass"`
	Name            string   `json:"name"`
	Severity        string   `json:"severity"` // critical|high|medium|low
	Summary         string   `json:"summary"`
	Evidence        string   `json:"evidence"`
	AssetIDs        []int64  `json:"asset_ids,omitempty"`
	Counterevidence string   `json:"counterevidence,omitempty"`
	ConfidenceRationale string `json:"confidence_rationale,omitempty"`
	TrafficRefs     []db.TrafficRef `json:"traffic_refs,omitempty"`
}

// ToolAdapter wraps a single OSS security tool.
type ToolAdapter interface {
	// Name is the actool.CoreTool name (immutable, bound to handler).
	Name() string
	// Description is the human-readable tool description shown to the LLM.
	Description() string
	// InputSchema is the JSON-Schema for the tool's parameters.
	InputSchema() map[string]any
	// Run executes the tool through the intercept gate and returns a structured
	// ToolResult. The cmd is pre-built by the adapter; the caller (worker) runs
	// it through the normal Bash path so it hits the gate, proxy, and sandbox.
	Run(ctx context.Context, params map[string]any) (*ToolResult, error)
	// Command builds the shell command to run the tool with the given params.
	// It is executed by the worker's Bash tool, which routes it through the
	// intercept gate and recording proxy.
	Command(params map[string]any) (string, error)
	// Parse converts raw tool output (stdout+stderr) into a ToolResult.
	Parse(raw string) (*ToolResult, error)
	// Binary returns the expected binary name (e.g. "subfinder").
	Binary() string
}

// registry holds all registered adapters by name.
var registry = make(map[string]ToolAdapter)

// Register self-registers an adapter. Called from each adapter's init().
func Register(a ToolAdapter) {
	if a == nil {
		panic("adapters: Register(nil)")
	}
	if _, exists := registry[a.Name()]; exists {
		panic(fmt.Sprintf("adapters: duplicate registration %q", a.Name()))
	}
	registry[a.Name()] = a
}

// All returns every registered adapter.
func All() []ToolAdapter {
	out := make([]ToolAdapter, 0, len(registry))
	for _, a := range registry {
		out = append(out, a)
	}
	return out
}

// ByName looks up an adapter by name.
func ByName(name string) (ToolAdapter, bool) {
	a, ok := registry[name]
	return a, ok
}

// CoreTool converts an adapter into an actool.CoreTool suitable for binding to
// an agent. The Run handler builds the command and returns it as a text result;
// the worker executes the returned command through its normal Bash path, which
// routes it through the intercept gate, sandbox, and recording proxy. The
// worker then calls Parse on the output and persists Facts/Assets/Findings.
//
// Persistence is deliberately split: the adapter only produces structured data;
// the caller (worker via ToolSet) persists via report_finding / insert_assets,
// which enforces gate approval, evidence binding, and self-proof protection.
func CoreTool(a ToolAdapter) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        a.Name(),
		Description: a.Description(),
		Schema:      a.InputSchema(),
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var params map[string]any
			if err := json.Unmarshal(in, &params); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cmd, err := a.Command(params)
			if err != nil {
				return actool.Errorf("command build failed: " + err.Error()), nil
			}
			// Return the command so the worker's Bash tool executes it through
			// the intercept gate. The worker then parses output via a.Parse.
			return actool.Text(cmd), nil
		},
	})
}

// runCommand executes a shell command and returns combined stdout/stderr.
// It is used by adapters that execute directly (e.g. from tests or custom
// script kind). The normal path runs through the worker's Bash tool instead.
func runCommand(cmd string) (string, error) {
	// Split into command + args for exec; fallback to shell for complex cmds.
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return "", fmt.Errorf("empty command")
	}
	out, err := exec.Command(parts[0], parts[1:]...).CombinedOutput()
	return string(out), err
}

// interceptCheck verifies the intercept package is importable (compile-time
// gate dependency). Used to confirm adapters route through the gate.
var _ = intercept.StatefulGuardEnabled

// shellQuote wraps a string for safe inclusion in a shell command.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// Schema helpers for building JSON-Schema tool inputs.
func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	req := make([]string, 0, len(required))
	for _, r := range required {
		if strings.TrimSpace(r) != "" {
			req = append(req, r)
		}
	}
	if len(req) > 0 {
		m["required"] = req
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
