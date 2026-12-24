package adapters

import (
	"strings"
	"testing"
)

// TestCommandSyntax checks each adapter's generated shell command has sane
// spacing/flags (these run via `sh -c`, so a missing space silently breaks flags).
func TestCommandSyntax(t *testing.T) {
	cases := []struct {
		name    string
		adapter string
		params  map[string]any
		wants   []string
		rejects []string
	}{
		{
			name:    "subfinder spacing",
			adapter: "subfinder_scan",
			params:  map[string]any{"domain": "example.com"},
			wants:   []string{"-rl 50 ", "-max-enumeration 1000"},
			rejects: []string{"50-max-enumeration"},
		},
		{
			name:    "katana spacing",
			adapter: "katana_crawl",
			params:  map[string]any{"target": "https://example.com"},
			wants:   []string{"-depth 2 ", "-rate-limit 50"},
			rejects: []string{"2-rate-limit"},
		},
		{
			name:    "ffuf spacing",
			adapter: "ffuf_fuzz",
			params:  map[string]any{"url": "https://example.com/FUZZ", "wordlist": "/wl.txt"},
			wants:   []string{"-mc 200 ", "-rate 50"},
			rejects: []string{"200-rate"},
		},
		{
			name:    "nuclei tags flag",
			adapter: "nuclei_scan",
			params:  map[string]any{"target": "https://example.com", "tags": "cve,exposure"},
			wants:   []string{"-tags"},
			rejects: []string{"-t 'cve"},
		},
		{
			name:    "dalfox POST data flag",
			adapter: "dalfox_xss",
			params:  map[string]any{"url": "https://example.com", "method": "POST", "data": "q=1"},
			wants:   []string{"--data"},
			rejects: []string{" -b "},
		},
		{
			name:    "sqlmap no bogus format flag",
			adapter: "sqlmap_sqli",
			params:  map[string]any{"url": "https://example.com/?id=1"},
			rejects: []string{"--format json"},
		},
		{
			name:    "zap api key in query",
			adapter: "zap_scan",
			params:  map[string]any{"target": "https://example.com", "api_key": "secret"},
			wants:   []string{"http://127.0.0.1:8080/JSON/"},
			rejects: []string{"8080?apikey"},
		},
		{
			name:    "bloodhound domain not shell-quoted inside URL",
			adapter: "bloodhound_adgraph",
			params:  map[string]any{"api_url": "http://127.0.0.1:8080", "domain": "corp.local"},
			wants:   []string{"domain=corp.local"},
			rejects: []string{"domain='corp.local'"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := ByName(tc.adapter)
			if !ok {
				t.Fatalf("adapter %q not registered", tc.adapter)
			}
			cmd, err := a.Command(tc.params)
			if err != nil {
				t.Fatalf("Command: %v", err)
			}
			for _, w := range tc.wants {
				if !strings.Contains(cmd, w) {
					t.Errorf("command missing %q: %s", w, cmd)
				}
			}
			for _, r := range tc.rejects {
				if strings.Contains(cmd, r) {
					t.Errorf("command should not contain %q: %s", r, cmd)
				}
			}
		})
	}
}

func TestSQLMapParseNoFalsePositiveOnStatusLines(t *testing.T) {
	a, _ := ByName("sqlmap_sqli")
	raw := "[INFO] testing connection to the target URL\n[INFO] testing if the target URL content is stable\n[INFO] testing for SQL injection on GET parameter 'id'\n[INFO] GET parameter 'id' appears to be 'AND boolean-based blind' injectable\n"
	res, err := a.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the confirmed injectable), got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestCPEVersionDoesNotMatchBlankAssetVersion(t *testing.T) {
	// matcher lives in package intel; covered separately.
}
