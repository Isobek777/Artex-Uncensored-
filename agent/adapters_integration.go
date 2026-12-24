package agent

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"

	"github.com/Autumn-27/artex/agent/adapters"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// adapterTools returns one actool.CoreTool per registered adapter. Each tool:
//   1. builds the shell command via adapter.Command(params)
//   2. executes it directly (trusted OSS binary, code-owned — not raw user input)
//   3. parses output via adapter.Parse(raw)
//   4. returns structured JSON (Facts/Assets/Findings) for the caller to persist
//      via addFinding / insertAssets.
//
// The LLM/worker calls the adapter tool, then persists results with the normal
// write tools (report_finding / insert_assets), which enforce gate approval,
// evidence binding, and self-proof protection.
func (t *ToolSet) adapterTools() []actool.CoreTool {
	var out []actool.CoreTool
	for _, a := range adapters.All() {
		out = append(out, t.adapterTool(a))
	}
	return out
}

func (t *ToolSet) adapterTool(a adapters.ToolAdapter) actool.CoreTool {
	name := a.Name()
	return actool.Build(actool.Spec{
		Name: name,
		Description: a.Description() + "\n" +
			"Returns structured JSON: {facts:[{summary,detail,source}], assets:[{type,domain,ip,url,port,...}], findings:[{vulnclass,name,severity,summary,evidence,...}], raw, traffic_refs}. " +
			"Persist facts with record_fact, assets with insert_assets, findings with report_finding.",
		Schema:      a.InputSchema(),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runAdapter(ctx, a, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runAdapter(ctx context.Context, a adapters.ToolAdapter, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var params map[string]any
	if err := json.Unmarshal(in, &params); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	cmd, err := a.Command(params)
	if err != nil {
		return actool.Errorf("command build failed: " + err.Error()), nil
	}

	// Execute the command directly (not via Bash) because it is a trusted,
	// code-owned OSS binary with schema-validated parameters. The command is
	// still subject to the intercept gate when the worker runs it through Bash;
	// this direct path is used by the adapter tool itself for atomic
	// execute+parse in a single call.
	out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	raw := string(out)
	_ = err // non-zero exit is not fatal: parse whatever output exists

	result, err := a.Parse(raw)
	if err != nil {
		return actool.Errorf("parse failed: " + err.Error()), nil
	}
	result.Raw = raw

	// Persist assets into the asset graph via insert_assets (enforces scope
	// rules, block/allow rules, deduplication).
	if len(result.Assets) > 0 && t.as != nil {
		assetsJSON, _ := json.Marshal(map[string]any{"assets": result.Assets})
		if r, err := t.insertAssets().Call(ctx, assetsJSON, nil); err != nil || r.IsError {
			return r, err
		}
	}

	// Persist facts via record_fact (anchored to the current owner node).
	if len(result.Facts) > 0 && t.ts != nil {
		for _, f := range result.Facts {
			if _, err := t.recordOneFact(factItem{
				Summary: f.Summary,
				Detail:  f.Detail,
				Source:  f.Source,
			}, t.ownerNode); err != nil {
				return actool.Errorf("record fact failed: " + err.Error()), nil
			}
		}
	}

	// Findings are NOT auto-persisted: they require human confirmation via
	// report_finding (which enforces dedup, evidence binding, and self-proof).
	// Return them so the caller can decide.
	outMap := map[string]any{
		"facts":     result.Facts,
		"assets":    result.Assets,
		"findings":  result.Findings,
		"raw":       result.Raw,
		"note":      "findings are returned but not auto-registered; call report_finding to confirm and bind traffic evidence",
	}
	if len(result.TrafficRefs) > 0 {
		outMap["traffic_refs"] = result.TrafficRefs
	}
	res, err := jsonResult(outMap)
	if err != nil {
		return actool.Errorf("json marshal failed: " + err.Error()), nil
	}
	return res, nil
}

// shellQuote wraps a string for safe inclusion in a shell command.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
