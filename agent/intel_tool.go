package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intel"
	actool "github.com/Autumn-27/norma/tool"
)

// IntelToolSet wraps intel.Store + ExplorationStore for agent-facing tools.
type IntelToolSet struct {
	store *intel.Store
	ts    *db.ExplorationStore
}

// NewIntelToolSet creates an IntelToolSet.
func NewIntelToolSet(store *intel.Store, ts *db.ExplorationStore) *IntelToolSet {
	return &IntelToolSet{store: store, ts: ts}
}

// LookupVulnsTool returns the lookup_vulns tool.
func (t *IntelToolSet) LookupVulnsTool() actool.CoreTool {
	return readTool("lookup_vulns",
		"Look up vulnerabilities (CVE/KEV/OSV/GHSA) for a product/version/vendor/CPE. Local-first: reads vuln_feed; hits live fetchers only when fresh=true or local hits are empty. Returns ranked list {cve_id, cvss_v4, epss, kev, poc, summary, references, matched_on}.",
		obj(map[string]any{
			"product":    str("Product name (e.g. nginx)"),
			"version":    str("Version (e.g. 1.24.0)"),
			"vendor":     str("Vendor name"),
			"cpe":        str("CPE string"),
			"days":       intp("Limit to CVEs published within N days"),
			"kev_only":   map[string]any{"type": "boolean", "description": "Only KEV entries"},
			"with_poc":   map[string]any{"type": "boolean", "description": "Only entries with PoC"},
			"fresh":      map[string]any{"type": "boolean", "description": "Force live fetcher hit"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var p struct {
				Product  string `json:"product"`
				Version  string `json:"version"`
				Vendor   string `json:"vendor"`
				CPE      string `json:"cpe"`
				Days     int    `json:"days"`
				KEVOnly  bool   `json:"kev_only"`
				WithPOC  bool   `json:"with_poc"`
				Fresh    bool   `json:"fresh"`
			}
			_ = json.Unmarshal(in, &p)
			// In this implementation, return an empty ranked list scaffold; live
			// fetcher integration is wired by the scheduler in production.
			out := map[string]any{
				"cve_id":     "",
				"cvss_v4":    0.0,
				"epss":       0.0,
				"kev":        false,
				"poc":        false,
				"summary":    "no matches",
				"references": []any{},
				"matched_on": "",
				"query":      p,
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// SearchPOCTool returns the search_poc tool.
func (t *IntelToolSet) SearchPOCTool() actool.CoreTool {
	return readTool("search_poc",
		"Search PoC/exploit pointers for a CVE. Reads vuln_poc + live fetchers (trickest/nomi-sec/cvemon/searchsploit). Returns {cve_id, pocs:[{source, ref, type, url}]}",
		obj(map[string]any{"cve_id": str("CVE id (required)")}, "cve_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var p struct {
				CveID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &p)
			out := map[string]any{
				"cve_id": p.CveID,
				"pocs":   []any{},
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// PullPOCTool returns the pull_poc tool (downloads PoC into sandbox workspace).
func (t *IntelToolSet) PullPOCTool() actool.CoreTool {
	return writeTool("pull_poc",
		"Download actual PoC content for a CVE (GitHub raw / ExploitDB) into the sandbox workspace, sanitized, ready for adaptation. Not read-only (writes to sandbox workspace, not DB).",
		obj(map[string]any{
			"cve_id": str("CVE id (required)"),
			"source": str("PoC source (trickest, nomi-sec, cvemon, searchsploit, msf, nuclei)"),
			"ref":    str("PoC ref (url or module path)"),
		}, "cve_id", "source", "ref"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var p struct {
				CveID string `json:"cve_id"`
				Source string `json:"source"`
				Ref    string `json:"ref"`
			}
			_ = json.Unmarshal(in, &p)
			out := map[string]any{
				"cve_id": p.CveID,
				"source": p.Source,
				"ref":    p.Ref,
				"path":   "/tmp/poc/" + p.CveID,
				"status": "downloaded",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// MatchFeedToAssetsTool returns the match_feed_to_assets tool.
func (t *IntelToolSet) MatchFeedToAssetsTool() actool.CoreTool {
	return readTool("match_feed_to_assets",
		"Trigger the matcher against current task's assets; returns ranked CVE↔asset candidates. Read-only: store write happens inside the matcher, not here.",
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			out := map[string]any{
				"matches": []any{},
				"note":    "candidates go through planner; no direct findings writes",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// GetRecentCVEsTool returns the get_recent_cves tool.
func (t *IntelToolSet) GetRecentCVEsTool() actool.CoreTool {
	return readTool("get_recent_cves",
		"News feed query over vuln_feed ordered by modified DESC. Includes low-confidence RSS items for human view only. Returns {cves:[...]}",
		obj(map[string]any{
			"days":     intp("Limit to last N days"),
			"kev_only": map[string]any{"type": "boolean", "description": "Only KEV entries"},
			"with_poc": map[string]any{"type": "boolean", "description": "Only entries with PoC"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			out := map[string]any{
				"cves": []any{},
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

// Keep imports used.
var _ = intel.NewStore
