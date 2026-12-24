package reporting

// This file defines report template data structures for PTES, MITRE ATT&CK,
// and CVSS 4.0 reporting. The actual rendering is done by the caller (planner
// report worker or main agent) using these structs.

// PTESPhase maps a PTES phase to its description and the adapter/tool
// categories that produce findings in that phase.
type PTESPhase struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Adapters    []string `json:"adapters"` // tool adapter names relevant to this phase
}

// PTESPhases returns the seven PTES phases with their adapter mappings.
func PTESPhases() []PTESPhase {
	return []PTESPhase{
		{
			Name:        "Pre-engagement Interactions",
			Description: "Scope definition, rules of engagement, legal agreements",
			Adapters:    []string{},
		},
		{
			Name:        "Intelligence Gathering",
			Description: "Reconnaissance, OSINT, target profiling",
			Adapters:    []string{"subfinder_scan", "httpx_probe", "naabu_ports", "cloudfox_cloud"},
		},
		{
			Name:        "Threat Modeling",
			Description: "Identify threats, attack surface, adversary emulation",
			Adapters:    []string{"bloodhound_adgraph", "netexec_ad", "prowler_cloud"},
		},
		{
			Name:        "Vulnerability Analysis",
			Description: "Identify and validate vulnerabilities",
			Adapters:    []string{"nuclei_scan", "dalfox_xss", "sqlmap_sqli", "ffuf_fuzz", "zap_scan", "exploit_synth"},
		},
		{
			Name:        "Exploitation",
			Description: "Validate vulnerabilities through controlled exploitation",
			Adapters:    []string{"impacket_ad", "pacu_cloud", "exploit_synth", "netexec_ad"},
		},
		{
			Name:        "Post Exploitation",
			Description: "Privilege escalation, lateral movement, data exfiltration",
			Adapters:    []string{"impacket_ad", "netexec_ad", "bloodhound_adgraph"},
		},
		{
			Name:        "Reporting",
			Description: "Document findings, recommendations, remediation",
			Adapters:    []string{},
		},
	}
}

// MITREATTACKTactic maps a MITRE ATT&CK tactic ID to its name and the
// vulnerability classes that map to it.
type MITREATTACKTactic struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	VulnClasses []string `json:"vuln_classes"`
}

// MITREATTACKTactics returns common MITRE ATT&CK tactics relevant to web/appsec findings.
func MITREATTACKTactics() []MITREATTACKTactic {
	return []MITREATTACKTactic{
		{ID: "TA0001", Name: "Initial Access", VulnClasses: []string{"sqli", "xss", "command_injection", "ssrf", "path_traversal"}},
		{ID: "TA0002", Name: "Execution", VulnClasses: []string{"command_injection", "ssti", "deserialization"}},
		{ID: "TA0003", Name: "Persistence", VulnClasses: []string{"misconfiguration", "ad_credential_exposure"}},
		{ID: "TA0004", Name: "Privilege Escalation", VulnClasses: []string{"misconfiguration", "ad_credential_exposure", "idor_bola"}},
		{ID: "TA0005", Name: "Defense Evasion", VulnClasses: []string{"misconfiguration", "web_vulnerability"}},
		{ID: "TA0006", Name: "Credential Access", VulnClasses: []string{"ad_credential_exposure", "misconfiguration"}},
		{ID: "TA0007", Name: "Discovery", VulnClasses: []string{"route_discovery", "subdomain_asset", "port_service"}},
		{ID: "TA0008", Name: "Lateral Movement", VulnClasses: []string{"ad_credential_exposure", "misconfiguration"}},
		{ID: "TA0009", Name: "Collection", VulnClasses: []string{"misconfiguration", "sensitive_data_exposure"}},
		{ID: "TA0010", Name: "Exfiltration", VulnClasses: []string{"misconfiguration", "sensitive_data_exposure"}},
		{ID: "TA0011", Name: "Command and Control", VulnClasses: []string{"command_injection", "web_vulnerability"}},
		{ID: "TA0040", Name: "Impact", VulnClasses: []string{"misconfiguration", "web_vulnerability"}},
	}
}

// CVSS4Vector represents a CVSS 4.0 base vector.
type CVSS4Vector struct {
	AttackVector             string // AV:N (Network), AV:A (Adjacent), AV:L (Local), AV:P (Physical)
	AttackComplexity         string // AC:L (Low), AC:H (High)
	AuthenticationRequired   string // ATR:N (None), ATR:L (Low), ATR:H (High)
	ConfidentialityImpact    string // VC:L (Low), VC:H (High)
	IntegrityImpact          string // VI:L (Low), VI:H (High)
	AvailabilityImpact       string // VA:L (Low), VA:H (High)
}

// CVSS4Score computes a CVSS 4.0 base score from the vector components.
// Returns a score from 0.0 to 10.0.
func CVSS4Score(v CVSS4Vector) float64 {
	// Simplified CVSS 4.0 base score calculation
	// Base = roundup(min(Impact + Exploitability, 10))
	impact := impactScore(v)
	exploitability := exploitabilityScore(v)
	score := impact + exploitability
	if score > 10 {
		score = 10
	}
	return roundUp(score)
}

// impactScore computes the impact sub-score.
func impactScore(v CVSS4Vector) float64 {
	confVal := impactVal(v.ConfidentialityImpact)
	intVal := impactVal(v.IntegrityImpact)
	availVal := impactVal(v.AvailabilityImpact)
	// Simplified: max of C/I/A impacts
	maxImpact := confVal
	if intVal > maxImpact {
		maxImpact = intVal
	}
	if availVal > maxImpact {
		maxImpact = availVal
	}
	return maxImpact * 3.5 // weight
}

// exploitabilityScore computes the exploitability sub-score.
func exploitabilityScore(v CVSS4Vector) float64 {
	avVal := attackVectorVal(v.AttackVector)
	acVal := attackComplexityVal(v.AttackComplexity)
	atrVal := authenticationRequiredVal(v.AuthenticationRequired)
	return avVal + acVal + atrVal
}

func impactVal(impact string) float64 {
	switch impact {
	case "L":
		return 0.5
	case "H":
		return 1.0
	default:
		return 0.0
	}
}

func attackVectorVal(av string) float64 {
	switch av {
	case "N":
		return 2.0
	case "A":
		return 1.5
	case "L":
		return 1.0
	case "P":
		return 0.5
	default:
		return 1.0
	}
}

func attackComplexityVal(ac string) float64 {
	switch ac {
	case "L":
		return 2.0
	case "H":
		return 1.0
	default:
		return 1.5
	}
}

func authenticationRequiredVal(atr string) float64 {
	switch atr {
	case "N":
		return 2.0
	case "L":
		return 1.5
	case "H":
		return 1.0
	default:
		return 1.5
	}
}

// roundUp rounds up to one decimal place (CVSS 4.0 convention).
func roundUp(v float64) float64 {
	scaled := v * 10
	rounded := float64(int(scaled+9)) / 10
	return rounded
}

// SeverityFromCVSS maps a CVSS 4.0 score to a qualitative severity rating.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0.0:
		return "low"
	default:
		return "informational"
	}
}

// VulnClassToCVSS maps an ARTEX vuln class to a recommended CVSS 4.0 vector.
func VulnClassToCVSS(vulnClass string) CVSS4Vector {
	switch vulnClass {
	case "sqli":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "command_injection":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "xss":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "L", ConfidentialityImpact: "L", IntegrityImpact: "L", AvailabilityImpact: "L"}
	case "ssrf":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "L", AvailabilityImpact: "L"}
	case "path_traversal":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "L"}
	case "ssti":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "deserialization":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "jwt":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "M", AuthenticationRequired: "N", ConfidentialityImpact: "M", IntegrityImpact: "M", AvailabilityImpact: "L"}
	case "misconfiguration":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "L", IntegrityImpact: "L", AvailabilityImpact: "L"}
	case "ad_credential_exposure":
		return CVSS4Vector{AttackVector: "A", AttackComplexity: "L", AuthenticationRequired: "H", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "binary_memory_corruption":
		return CVSS4Vector{AttackVector: "L", AttackComplexity: "H", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "binary_exploit_confirmed":
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "L", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "H"}
	case "mobile_insecure_config":
		return CVSS4Vector{AttackVector: "L", AttackComplexity: "M", AuthenticationRequired: "N", ConfidentialityImpact: "M", IntegrityImpact: "M", AvailabilityImpact: "L"}
	case "mobile_runtime_manipulation":
		return CVSS4Vector{AttackVector: "P", AttackComplexity: "H", AuthenticationRequired: "N", ConfidentialityImpact: "H", IntegrityImpact: "H", AvailabilityImpact: "M"}
	default:
		return CVSS4Vector{AttackVector: "N", AttackComplexity: "M", AuthenticationRequired: "L", ConfidentialityImpact: "L", IntegrityImpact: "L", AvailabilityImpact: "L"}
	}
}
