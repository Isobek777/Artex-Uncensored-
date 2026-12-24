package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ffufAdapter wraps ffuf for content discovery and parameter fuzzing. Output
// is JSON (-o /dev/stdout -of json). Each result is a matched URL with status,
// content-length, and the matched word. Parsed into endpoint assets + facts.
type ffufAdapter struct{}

func (a *ffufAdapter) Name() string { return "ffuf_fuzz" }
func (a *ffufAdapter) Description() string {
	return "Web content/parameter fuzzing via ffuf. Pass a target URL with FUZZ placeholder as `url`, a wordlist as `wordlist`, and optional method/headers/data. Discovers hidden paths, parameters, and virtual hosts. Results written as endpoint assets and facts."
}
func (a *ffufAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"url":        str("Target URL with FUZZ placeholder, e.g. https://example.com/FUZZ (required)"),
		"wordlist":   str("Path to wordlist file (required)"),
		"method":     str("HTTP method: GET|POST (default GET)"),
		"headers":    str("Headers as 'Key: Value' lines (optional)"),
		"data":       str("POST body data (optional)"),
		"matcher":    str("Status codes to match, e.g. '200,204,301,302,403' (default 200)"),
		"rate":       intp("Requests per second (default 50)"),
	}, "url", "wordlist")
}
func (a *ffufAdapter) Binary() string { return "ffuf" }
func (a *ffufAdapter) Command(params map[string]any) (string, error) {
	url, _ := params["url"].(string)
	wordlist, _ := params["wordlist"].(string)
	if strings.TrimSpace(url) == "" {
		return "", fmt.Errorf("url is required")
	}
	if strings.TrimSpace(wordlist) == "" {
		return "", fmt.Errorf("wordlist is required")
	}
	method := "GET"
	if v, ok := params["method"].(string); ok && v != "" {
		method = v
	}
	matcher := "200"
	if v, ok := params["matcher"].(string); ok && v != "" {
		matcher = v
	}
	rate := 50
	if v, ok := params["rate"].(float64); ok {
		rate = int(v)
	}
	extra := ""
	if h, ok := params["headers"].(string); ok && strings.TrimSpace(h) != "" {
		extra += " -H " + shellQuote(h)
	}
	if d, ok := params["data"].(string); ok && strings.TrimSpace(d) != "" {
		extra += " -d " + shellQuote(d)
	}
	cmd := "ffuf -u " + shellQuote(url) + " -w " + shellQuote(wordlist) + " -method " + method + " -mc " + matcher + "-rate " + itoa(rate) + " -of json -silent" + extra
	return cmd, nil
}

func (a *ffufAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *ffufAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// ffuf JSON output is a single object with "results" array, not JSONL.
	// Try JSONL first (per-line), then full object.
	dec := json.NewDecoder(strings.NewReader(raw))
	for {
		var entry struct {
			URL         string `json:"url"`
			Status      int    `json:"status"`
			ContentLen  int    `json:"content_length"`
			Redirect    string `json:"redirect"`
			Input       map[string]any `json:"input"`
		}
		if err := dec.Decode(&entry); err != nil {
			break
		}
		if entry.URL == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "ffuf hit: " + entry.URL + " (" + itoa(entry.Status) + ")",
			Detail:  "content_length=" + itoa(entry.ContentLen) + " redirect=" + entry.Redirect,
			Source:  "ffuf",
		})
		m := "GET"
		if in, ok := entry.Input["method"]; ok {
			if s, ok := in.(string); ok {
				m = s
			}
		}
		res.Assets = append(res.Assets, Asset{
			Type:   "endpoint",
			URL:    entry.URL,
			Method: m,
			Extra: map[string]any{
				"status_code":    entry.Status,
				"content_length": entry.ContentLen,
				"redirect":       entry.Redirect,
			},
		})
	}
	// If nothing parsed via stream, try full-object parse (ffuf -of json output)
	if len(res.Facts) == 0 && len(res.Assets) == 0 {
		var full struct {
			Results []struct {
				URL         string `json:"url"`
				Status      int    `json:"status"`
				ContentLen  int    `json:"content_length"`
				Redirect    string `json:"redirect"`
				Input       map[string]any `json:"input"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(raw), &full); err == nil {
			for _, r := range full.Results {
				if r.URL == "" {
					continue
				}
				res.Facts = append(res.Facts, Fact{
					Summary: "ffuf hit: " + r.URL + " (" + itoa(r.Status) + ")",
					Detail:  "content_length=" + itoa(r.ContentLen) + " redirect=" + r.Redirect,
					Source:  "ffuf",
				})
				res.Assets = append(res.Assets, Asset{
					Type:   "endpoint",
					URL:    r.URL,
					Method: "GET",
					Extra: map[string]any{
						"status_code":    r.Status,
						"content_length": r.ContentLen,
						"redirect":       r.Redirect,
					},
				})
			}
		}
	}
	return res, nil
}

func init() { Register(&ffufAdapter{}) }

var _ ToolAdapter = (*ffufAdapter)(nil)
var _ = actool.Build
