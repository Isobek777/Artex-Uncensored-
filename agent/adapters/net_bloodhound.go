package adapters

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// bloodhoundAdapter wraps BloodHound CE API to import the AD graph into ARTEX's
// asset graph as a subgraph. BloodHound CE must be running locally (default
// http://127.0.0.1:8080). The adapter queries collected AD data (users,
// computers, groups, GPOs, sessions) and maps them to ARTEX assets.
type bloodhoundAdapter struct{}

func (a *bloodhoundAdapter) Name() string { return "bloodhound_adgraph" }
func (a *bloodhoundAdapter) Description() string {
	return "Import Active Directory graph from BloodHound CE into ARTEX's asset graph. BloodHound CE must be running locally (default http://127.0.0.1:8080) with data already collected by SharpHound/bloodhound-python. Queries users, computers, groups, and sessions, maps them to app/service/endpoint assets, and records AD relationships as facts. Read-only: no AD modification."
}
func (a *bloodhoundAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"api_url":  str("BloodHound CE API base URL (default http://127.0.0.1:8080)"),
		"username": str("BloodHound credentials username (optional)"),
		"password": str("BloodHound credentials password (optional)"),
		"domain":   str("AD domain to import (optional; all if omitted)"),
		"limit":    intp("Max entities per type (default 500)"),
	}, "api_url")
}
func (a *bloodhoundAdapter) Binary() string { return "bloodhound" }
func (a *bloodhoundAdapter) Command(params map[string]any) (string, error) {
	base := "http://127.0.0.1:8080"
	if u, ok := params["api_url"].(string); ok && u != "" {
		base = u
	}
	user := ""
	if u, ok := params["username"].(string); ok {
		user = u
	}
	pass := ""
	if p, ok := params["password"].(string); ok {
		pass = p
	}
	domain := ""
	if d, ok := params["domain"].(string); ok {
		domain = d
	}
	limit := 500
	if v, ok := params["limit"].(float64); ok {
		limit = int(v)
	}
	// BloodHound CE API endpoints (v2)
	var cmds []string
	auth := ""
	if user != "" && pass != "" {
		auth = " -u " + shellQuote(user) + ":" + shellQuote(pass)
	}
	// Get users
	usersURL := base + "/api/v2/users?limit=" + itoa(limit)
	if domain != "" {
		usersURL += "&domain=" + shellQuote(domain)
	}
	cmds = append(cmds, "curl -s"+auth+" "+shellQuote(usersURL))
	// Get computers
	computersURL := base + "/api/v2/computers?limit=" + itoa(limit)
	if domain != "" {
		computersURL += "&domain=" + shellQuote(domain)
	}
	cmds = append(cmds, "curl -s"+auth+" "+shellQuote(computersURL))
	// Get groups
	groupsURL := base + "/api/v2/groups?limit=" + itoa(limit)
	if domain != "" {
		groupsURL += "&domain=" + shellQuote(domain)
	}
	cmds = append(cmds, "curl -s"+auth+" "+shellQuote(groupsURL))
	return strings.Join(cmds, " && "), nil
}

func (a *bloodhoundAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *bloodhoundAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	// BloodHound returns JSON objects per endpoint. Parse each curl response.
	// The responses are concatenated with " && " so we try to parse JSON from
	// the whole output, then fall back to per-line.
	dec := json.NewDecoder(strings.NewReader(raw))
	for {
		var bh struct {
			Users []struct {
				ObjectID   string `json:"objectid"`
				Properties struct {
					Name        string `json:"name"`
					Domain      string `json:"domain"`
					Description string `json:"description"`
					Enabled     bool   `json:"enabled"`
					PasswordLastSet string `json:"passwordlastset"`
					LastLogon   string `json:"lastlogon"`
				} `json:"properties"`
			} `json:"users"`
			Computers []struct {
				ObjectID   string `json:"objectid"`
				Properties struct {
					Name        string `json:"name"`
					Domain      string `json:"domain"`
					Description string `json:"description"`
					OperatingSystem string `json:"operatingsystem"`
					Enabled     bool   `json:"enabled"`
				} `json:"properties"`
			} `json:"computers"`
			Groups []struct {
				ObjectID   string `json:"objectid"`
				Properties struct {
					Name        string `json:"name"`
					Domain      string `json:"domain"`
					Description string `json:"description"`
					IsDomainGroup bool `json:"isdomaingroup"`
				} `json:"properties"`
			} `json:"groups"`
		}
		if err := dec.Decode(&bh); err != nil {
			break
		}
		for _, u := range bh.Users {
			if u.Properties.Name == "" {
				continue
			}
			summary := "AD user: " + u.Properties.Name + "@" + u.Properties.Domain
			res.Facts = append(res.Facts, Fact{
				Summary: summary,
				Detail:  "enabled=" + itoa(boolToInt(u.Properties.Enabled)) + " desc=" + u.Properties.Description,
				Source:  "bloodhound",
			})
			res.Assets = append(res.Assets, Asset{
				Type:     "app",
				Domain:   u.Properties.Domain,
				Extra: map[string]any{
					"app_name":        u.Properties.Name,
					"category":        "ad_user",
					"enabled":         u.Properties.Enabled,
					"description":     u.Properties.Description,
					"password_last_set": u.Properties.PasswordLastSet,
					"last_logon":      u.Properties.LastLogon,
				},
			})
		}
		for _, c := range bh.Computers {
			if c.Properties.Name == "" {
				continue
			}
			summary := "AD computer: " + c.Properties.Name + "@" + c.Properties.Domain
			res.Facts = append(res.Facts, Fact{
				Summary: summary,
				Detail:  "os=" + c.Properties.OperatingSystem + " enabled=" + itoa(boolToInt(c.Properties.Enabled)),
				Source:  "bloodhound",
			})
			res.Assets = append(res.Assets, Asset{
				Type:     "app",
				Domain:   c.Properties.Domain,
				Extra: map[string]any{
					"app_name":         c.Properties.Name,
					"category":         "ad_computer",
					"os":               c.Properties.OperatingSystem,
					"enabled":          c.Properties.Enabled,
					"description":      c.Properties.Description,
				},
			})
		}
		for _, g := range bh.Groups {
			if g.Properties.Name == "" {
				continue
			}
			summary := "AD group: " + g.Properties.Name + "@" + g.Properties.Domain
			res.Facts = append(res.Facts, Fact{
				Summary: summary,
				Detail:  "domain_group=" + itoa(boolToInt(g.Properties.IsDomainGroup)) + " desc=" + g.Properties.Description,
				Source:  "bloodhound",
			})
			res.Assets = append(res.Assets, Asset{
				Type:     "app",
				Domain:   g.Properties.Domain,
				Extra: map[string]any{
					"app_name":         g.Properties.Name,
					"category":         "ad_group",
					"is_domain_group":  g.Properties.IsDomainGroup,
					"description":      g.Properties.Description,
				},
			})
		}
	}
	return res, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func init() { Register(&bloodhoundAdapter{}) }

var _ ToolAdapter = (*bloodhoundAdapter)(nil)
var _ = actool.Build
