// Package hermes_skills implements a self-improving skill system inspired by
// Hermes Agent (Nous Research). Agents autonomously create skills from
// experience, improve them during use, and persist knowledge across sessions.
//
// Build: go build ./hermes/skills/...

package hermes_skills

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Skill represents a learned capability created by the agent from experience.
type Skill struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Category    string    `json:"category"` // recon, exploit, reverse, c2, exfil, opsec, vuln, general
	Body        string    `json:"body"`     // the skill procedure (markdown with YAML frontmatter)
	Version     int       `json:"version"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
	UseCount    int       `json:"use_count"`        // how many times this skill has been used
	SuccessCount int      `json:"success_count"`   // how many times it succeeded
	ImprovementNotes string `json:"improvement_notes"` // agent's notes on how to improve
	Source      string    `json:"source"`           // "autonomous", "manual", "imported", "hermes"
	Tags        []string  `json:"tags"`
}

// SkillCreateRequest is a request for the agent to create a new skill.
type SkillCreateRequest struct {
	TaskDescription string   `json:"task_description"` // what task led to this skill
	TaskOutcome     string   `json:"task_outcome"`     // what happened
	LessonsLearned  string   `json:"lessons_learned"`  // what the agent learned
	ProposedName    string   `json:"proposed_name"`
	ProposedCategory string  `json:"proposed_category"`
	ProposedBody    string   `json:"proposed_body"`
	Tags            []string `json:"tags"`
}

// SkillImproveRequest is a request to improve an existing skill.
type SkillImproveRequest struct {
	SkillName       string `json:"skill_name"`
	UseContext      string `json:"use_context"`      // how it was used
	Outcome         string `json:"outcome"`          // success/failure
	ImprovementIdea string `json:"improvement_idea"` // how to make it better
}

// Manager coordinates the self-improving skill system.
type Manager struct {
	skillsDir string
	skills    map[string]*Skill
	nextID    int
}

// NewManager creates a self-improving skill manager.
func NewManager(skillsDir string) *Manager {
	m := &Manager{
		skillsDir: skillsDir,
		skills:    make(map[string]*Skill),
	}
	m.loadSkills()
	return m
}

// loadSkills loads all skills from the skills directory.
func (m *Manager) loadSkills() {
	entries, err := os.ReadDir(m.skillsDir)
	if err != nil {
		log.Printf("[hermes-skills] could not read skills dir %s: %v", m.skillsDir, err)
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.skillsDir, e.Name()))
		if err != nil {
			continue
		}
		var s Skill
		if err := json.Unmarshal(data, &s); err != nil {
			continue
		}
		m.skills[s.Name] = &s
	}
	log.Printf("[hermes-skills] loaded %d skills", len(m.skills))
}

// ListSkills returns all known skill names.
func (m *Manager) ListSkills() []string {
	names := make([]string, 0, len(m.skills))
	for name := range m.skills {
		names = append(names, name)
	}
	return names
}

// GetSkill returns a skill by name, or nil if not found.
func (m *Manager) GetSkill(name string) *Skill {
	s, ok := m.skills[name]
	if !ok {
		return nil
	}
	return s
}

// CreateSkill autonomously creates a new skill from task experience.
// This is the core Hermes "closed learning loop" — after completing a complex
// task, the agent distills what it learned into a reusable skill.
func (m *Manager) CreateSkill(req *SkillCreateRequest) (*Skill, error) {
	skill := &Skill{
		Name:          req.ProposedName,
		Description:   req.TaskDescription,
		Category:      req.ProposedCategory,
		Body:          req.ProposedBody,
		Version:       1,
		Created:       time.Now(),
		Updated:       time.Now(),
		UseCount:      0,
		SuccessCount:  0,
		ImprovementNotes: req.LessonsLearned,
		Source:        "autonomous",
		Tags:          req.Tags,
	}

	m.skills[skill.Name] = skill
	if err := m.saveSkill(skill); err != nil {
		return nil, err
	}

	log.Printf("[hermes-skills] created skill %s (category=%s, source=autonomous)", skill.Name, skill.Category)
	return skill, nil
}

// ImproveSkill improves an existing skill based on usage experience.
// Skills self-improve during use — each use feeds back into refinement.
func (m *Manager) ImproveSkill(req *SkillImproveRequest) error {
	s, ok := m.skills[req.SkillName]
	if !ok {
		return fmt.Errorf("skill %s not found", req.SkillName)
	}

	s.UseCount++
	if strings.Contains(strings.ToLower(req.Outcome), "success") ||
		strings.Contains(strings.ToLower(req.Outcome), "completed") {
		s.SuccessCount++
	}

	// Append improvement notes
	note := fmt.Sprintf("\n---\n[use %d] context: %s\noutcome: %s\nimprovement: %s",
		s.UseCount, req.UseContext, req.Outcome, req.ImprovementIdea)
	s.ImprovementNotes += note
	s.Updated = time.Now()
	s.Version++

	// Regenerate the skill body with improvements
	s.Body = m.regenerateBody(s.Body, req.ImprovementIdea)

	if err := m.saveSkill(s); err != nil {
		return err
	}

	log.Printf("[hermes-skills] improved skill %s (v%d, uses=%d, successes=%d)",
		s.Name, s.Version, s.UseCount, s.SuccessCount)
	return nil
}

// regenerateBody rewrites the skill body incorporating improvement ideas.
func (m *Manager) regenerateBody(body, idea string) string {
	return body + "\n\n---\n## Auto-improvement (v" + fmt.Sprintf("%d", time.Now().Unix()) + ")\n" + idea + "\n"
}

// saveSkill persists a skill to disk.
func (m *Manager) saveSkill(s *Skill) error {
	if m.skillsDir == "" {
		return nil
	}
	if err := os.MkdirAll(m.skillsDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.skillsDir, s.Name+".json"), data, 0o644)
}

// RecordSkillUse records that a skill was used, feeding the improvement loop.
func (m *Manager) RecordSkillUse(skillName string, outcome string) error {
	s, ok := m.skills[skillName]
	if !ok {
		return fmt.Errorf("skill %s not found", skillName)
	}
	s.UseCount++
	if strings.Contains(strings.ToLower(outcome), "success") ||
		strings.Contains(strings.ToLower(outcome), "completed") {
		s.SuccessCount++
	}
	s.Updated = time.Now()
	return m.saveSkill(s)
}

// DefaultSkills returns a seed set of Hermes-style skills for ARTEX.
func DefaultSkills() []*Skill {
	return []*Skill{
		{
			Name:        "recon_enum_full",
			Description: "Full reconnaissance enumeration: subdomains, ports, services, tech fingerprint",
			Category:    "recon",
			Body: `# Recon Enumeration Full

Run comprehensive reconnaissance against a target:
1. Subdomain enumeration (subfinder, amass, crt.sh)
2. Port scanning (nmap, masscan)
3. Service version detection
4. Technology fingerprinting (whatweb, wappalyzer)
5. Output all findings to the knowledge graph

Tags: recon, enumeration, subdomain, port-scan, fingerprint
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"recon", "enumeration", "subdomain", "port-scan"},
		},
		{
			Name:        "vuln_discover_chain",
			Description: "Chain multiple vulnerabilities for deeper exploitation",
			Category:    "vuln",
			Body: `# Vulnerability Discovery Chain

Chain vulnerabilities for maximum impact:
1. Start with information disclosure (error messages, version banners)
2. Pivot to auth bypass or IDOR
3. Chain to RCE or privilege escalation
4. Verify each link with a live PoC
5. Record each step with measured impact

Tags: vuln, chain, exploit, PoC, verification
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"vuln", "chain", "exploit", "PoC"},
		},
		{
			Name:        "evasion_amsi_etw",
			Description: "AMSI/ETW bypass with indirect syscalls for EDR evasion",
			Category:    "evasion",
			Body: `# Evasion: AMSI/ETW Bypass

Neutralize EDR telemetry before payload execution:
1. Patch AmsiScanBuffer (xor rax, rax; ret)
2. Patch EtwEventWrite (ret)
3. Use indirect syscalls via isolated shellcode stubs
4. Execute payload through NtAllocateVirtualMemory + NtWriteVirtualMemory
5. Verify no telemetry events are generated

Tags: evasion, AMSI, ETW, EDR, syscall, shellcode
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"evasion", "AMSI", "ETW", "EDR"},
		},
		{
			Name:        "c2_malleable_profile",
			Description: "Create malleable C2 profiles for traffic obfuscation",
			Category:    "c2",
			Body: `# C2 Malleable Profile

Shape C2 beacon traffic to mimic legitimate protocols:
1. Choose fronting domain (CloudFront, Akamai, Fastly)
2. Set User-Agent and headers to mimic real browsers
3. Add jitter between beacons
4. Enable anti-scanning (404 for non-beacon requests)
5. Use mTLS for teamserver authentication

Tags: c2, malleable, beacon, obfuscation, fronting
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"c2", "malleable", "beacon"},
		},
		{
			Name:        "exfil_dns_stego",
			Description: "Covert data exfiltration via DNS tunneling and PNG steganography",
			Category:    "exfil",
			Body: `# Exfiltration: DNS + Steganography

Covertly extract data from compromised networks:
1. Encrypt data with AES-256-GCM
2. Encode as base32 subdomains for DNS tunneling
3. Alternatively embed in PNG LSB bits for steganographic exfil
4. Use hybrid mode: stego image → DNS tunnel the image
5. Rotate domains to avoid detection

Tags: exfil, DNS, steganography, AES, covert
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"exfil", "DNS", "stego", "covert"},
		},
		{
			Name:        "opsec_redguard",
			Description: "RedGuard traffic filtering and burn-on-compromise infrastructure",
			Category:    "opsec",
			Body: `# OpSec: RedGuard + Burn-on-Compromise

Protect C2 infrastructure and operator identity:
1. RedGuard: allow-list operator IPs, deny EDR/sandbox ASNs
2. Domain fronting through CDN providers
3. Proxy chain rotation for anonymity
4. Algorithmic domain generation for disposable C2
5. Burn signal: high alert count, sandbox hit, operator command, max age

Tags: opsec, RedGuard, proxy, burn, anonymity
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"opsec", "RedGuard", "proxy"},
		},
		{
			Name:        "lateral_bloodhound",
			Description: "BloodHound AD trust analysis and LOLBin lateral movement",
			Category:    "lateral",
			Body: `# Lateral Movement: BloodHound + LOLBin

Move through Active Directory networks:
1. Ingest SharpHound data into BloodHound/Neo4j
2. Query attack paths from compromised account to Domain Admin
3. Execute LOLBin techniques (WMI, DCOM, SMB, WinRS, schtasks)
4. Use mshta, rundll32, wmic for fileless execution
5. Maintain OpSec with RedGuard filtering

Tags: lateral, AD, BloodHound, LOLBin, WMI, DCOM
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"lateral", "AD", "BloodHound", "LOLBin"},
		},
		{
			Name:        "creds_mimikatz_rubeus",
			Description: "Credential extraction: hashes, Kerberos tickets, plaintext",
			Category:    "credentials",
			Body: `# Credential Access: Mimikatz/Rubeus

Extract credentials from compromised hosts:
1. LSASS dump: sekurlsa::logonpasswords, sekurlsa::tickets
2. SAM and LSA extraction: lsadump::sam, lsadump::lsa
3. Kerberos: Rubeus kerberoasting, AS-REP roasting, ticket harvesting
4. DPAPI master key and credential extraction
5. Bypass AMSI/ETW before execution

Tags: credentials, Mimikatz, Rubeus, Kerberos, LSASS, AMSI, ETW
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"credentials", "Mimikatz", "Kerberos"},
		},
		{
			Name:        "vuln_fuzz_triage",
			Description: "Fuzzing, crash triage, and exploit development for 0-day research",
			Category:    "vuln",
			Body: `# Vulnerability Research: Fuzzing + Exploit Dev

Find and weaponize vulnerabilities:
1. Fuzz targets with mutation strategies (bit flip, byte overwrite, insert, delete)
2. Triage crashes: classify type, extract signal, assess exploitability
3. Develop exploits: buffer overflow, format string, ROP chains
4. Generate shellcode (Windows/Linux x64/x86)
5. Bypass ASLR, DEP/NX, CFG, stack cookies

Tags: vuln, fuzzing, crash-triage, exploit, shellcode, ROP, 0-day
`,
			Version:   1,
			Source:    "hermes",
			Tags:      []string{"vuln", "fuzzing", "exploit", "0-day"},
		},
	}
}
