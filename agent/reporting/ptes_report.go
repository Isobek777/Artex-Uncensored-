package reporting

import (
	"fmt"
	"sort"
	"strings"
)

// PTESReport is a complete PTES-formatted penetration test report.
type PTESReport struct {
	Title        string              `json:"title"`
	Client       string              `json:"client"`
	Target       string              `json:"target"`
	Date         string              `json:"date"`
	Tester       string              `json:"tester"`
	Scope        string              `json:"scope"`
	Executive    string              `json:"executive_summary"`
	Phases       []PTESPhaseResult   `json:"phases"`
	Findings     []FindingSummary    `json:"findings"`
	MITREMatrix  []MITREMapping      `json:"mitre_matrix"`
	CVSSSummary  CVSSSummary         `json:"cvss_summary"`
	Recommendations []string          `json:"recommendations"`
}

// PTESPhaseResult is the result of one PTES phase.
type PTESPhaseResult struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"` // completed, skipped, in_progress
	AdaptersRun []string `json:"adapters_run"`
	Findings    int      `json:"findings_count"`
	Notes       string   `json:"notes"`
}

// MITREMapping maps a finding to MITRE ATT&CK tactics/techniques.
type MITREMapping struct {
	FindingID   int64    `json:"finding_id"`
	VulnClass   string   `json:"vuln_class"`
	Tactics     []string `json:"tactics"`
	Techniques  []string `json:"techniques"`
}

// CVSSSummary aggregates CVSS 4.0 scores across findings.
type CVSSSummary struct {
	TotalFindings int     `json:"total_findings"`
	AverageScore  float64 `json:"average_score"`
	MaxScore      float64 `json:"max_score"`
	Critical      int     `json:"critical"`
	High          int     `json:"high"`
	Medium        int     `json:"medium"`
	Low           int     `json:"low"`
	Informational int     `json:"informational"`
}

// RenderPTES renders a PTES-formatted report as plain text.
func RenderPTES(r *PTESReport) string {
	var b strings.Builder

	fmt.Fprintf(&b, "%s\n", r.Title)
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", len(r.Title)))
	fmt.Fprintf(&b, "\nClient: %s\n", r.Client)
	fmt.Fprintf(&b, "Target: %s\n", r.Target)
	fmt.Fprintf(&b, "Date: %s\n", r.Date)
	fmt.Fprintf(&b, "Tester: %s\n", r.Tester)
	fmt.Fprintf(&b, "Scope: %s\n", r.Scope)

	fmt.Fprintf(&b, "\n---\n\n## Executive Summary\n\n%s\n", r.Executive)

	// CVSS summary
	fmt.Fprintf(&b, "\n---\n\n## CVSS 4.0 Summary\n\n")
	fmt.Fprintf(&b, "Total findings: %d\n", r.CVSSSummary.TotalFindings)
	fmt.Fprintf(&b, "Average score: %.1f\n", r.CVSSSummary.AverageScore)
	fmt.Fprintf(&b, "Maximum score: %.1f\n", r.CVSSSummary.MaxScore)
	fmt.Fprintf(&b, "Critical: %d | High: %d | Medium: %d | Low: %d | Informational: %d\n",
		r.CVSSSummary.Critical, r.CVSSSummary.High, r.CVSSSummary.Medium,
		r.CVSSSummary.Low, r.CVSSSummary.Informational)

	// MITRE ATT&CK matrix
	fmt.Fprintf(&b, "\n---\n\n## MITRE ATT&CK Mapping\n\n")
	if len(r.MITREMatrix) == 0 {
		fmt.Fprintf(&b, "No MITRE ATT&CK mappings available.\n")
	} else {
		fmt.Fprintf(&b, "| Finding ID | Vuln Class | Tactics |\n")
		fmt.Fprintf(&b, "|------------|------------|---------|\n")
		for _, m := range r.MITREMatrix {
			fmt.Fprintf(&b, "| %d | %s | %s |\n", m.FindingID, m.VulnClass, strings.Join(m.Tactics, ", "))
		}
	}

	// PTES phases
	fmt.Fprintf(&b, "\n---\n\n## PTES Phase Results\n\n")
	for _, p := range r.Phases {
		fmt.Fprintf(&b, "### %s (%s)\n", p.Name, p.Status)
		fmt.Fprintf(&b, "Adapters run: %s\n", strings.Join(p.AdaptersRun, ", "))
		fmt.Fprintf(&b, "Findings: %d\n", p.Findings)
		if p.Notes != "" {
			fmt.Fprintf(&b, "Notes: %s\n", p.Notes)
		}
		fmt.Fprintf(&b, "\n")
	}

	// Findings detail
	fmt.Fprintf(&b, "\n---\n\n## Findings\n\n")
	if len(r.Findings) == 0 {
		fmt.Fprintf(&b, "No findings.\n")
	} else {
		sort.Slice(r.Findings, func(i, j int) bool {
			return severityRank(r.Findings[i].Severity) < severityRank(r.Findings[j].Severity)
		})
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "### %s\n", f.Name)
			fmt.Fprintf(&b, "- ID: %d\n", f.FindingID)
			fmt.Fprintf(&b, "- Vuln class: %s\n", f.VulnClass)
			fmt.Fprintf(&b, "- Severity: %s", f.Severity)
			if f.CVSS4Score > 0 {
				fmt.Fprintf(&b, " (CVSS 4.0: %.1f)", f.CVSS4Score)
			}
			fmt.Fprintf(&b, "\n- Summary: %s\n", f.Summary)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "- Evidence: %s\n", f.Evidence)
			}
			if len(f.TrafficRefs) > 0 {
				fmt.Fprintf(&b, "- Traffic refs: %s\n", strings.Join(f.TrafficRefs, ", "))
			}
			fmt.Fprintf(&b, "\n")
		}
	}

	// Recommendations
	fmt.Fprintf(&b, "\n---\n\n## Recommendations\n\n")
	if len(r.Recommendations) == 0 {
		fmt.Fprintf(&b, "No recommendations.\n")
	} else {
		for i, rec := range r.Recommendations {
			fmt.Fprintf(&b, "%d. %s\n", i+1, rec)
		}
	}

	return b.String()
}

// severityRank returns a sort key where lower = more severe.
func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// BuildCVSSSummary aggregates CVSS data from findings.
func BuildCVSSSummary(findings []FindingSummary) CVSSSummary {
	var s CVSSSummary
	s.TotalFindings = len(findings)
	var total float64
	for _, f := range findings {
		if f.CVSS4Score > total {
			total = f.CVSS4Score
		}
		s.MaxScore = total
		switch strings.ToLower(f.Severity) {
		case "critical":
			s.Critical++
		case "high":
			s.High++
		case "medium":
			s.Medium++
		case "low":
			s.Low++
		default:
			s.Informational++
		}
	}
	if len(findings) > 0 {
		s.AverageScore = roundUp(total / float64(len(findings)))
	}
	return s
}

// MapVulnClassToMITRE returns MITRE ATT&CK tactic IDs for a vuln class.
func MapVulnClassToMITRE(vulnClass string) []string {
	for _, t := range MITREATTACKTactics() {
		for _, vc := range t.VulnClasses {
			if vc == vulnClass {
				return []string{t.ID + ": " + t.Name}
			}
		}
	}
	return nil
}
