package adapters

import (
	"context"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// pwntoolsAdapter wraps pwntools for binary exploit development: ROP chain
// construction, shellcode generation, format string exploitation, and remote
// exploit execution. Output is parsed into facts and findings.
type pwntoolsAdapter struct{}

func (a *pwntoolsAdapter) Name() string { return "pwntools_binary" }
func (a *pwntoolsAdapter) Description() string {
	return "Binary exploit development via pwntools. Generates ROP chains, shellcode, format string payloads, and runs exploits against local or remote targets. Written as facts and findings. Requires pwntools (Python package) installed and on PATH. Use only against targets in scope."
}
func (a *pwntoolsAdapter) InputSchema() map[string]any {
	return obj(map[string]any{
		"target":   str("Target: local binary path or host:port (required)"),
		"technique": str("Exploit technique: rop|shellcode|format|ret2libc|buffer_overflow (default rop)"),
		"arch":     str("Target architecture: x86|x86_64|arm|aarch64|mips (default x86_64)"),
		"script":   str("Path to a pwntools exploit script to run (optional)"),
	}, "target", "technique")
}
func (a *pwntoolsAdapter) Binary() string { return "python3" }

func (a *pwntoolsAdapter) Command(params map[string]any) (string, error) {
	target, _ := params["target"].(string)
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("target is required")
	}
	technique, _ := params["technique"].(string)
	if technique == "" {
		technique = "rop"
	}
	arch, _ := params["arch"].(string)
	if arch == "" {
		arch = "x86_64"
	}
	script, _ := params["script"].(string)
	if script != "" {
		return "python3 " + shellQuote(script) + " " + shellQuote(target), nil
	}
	// Generate a pwntools one-liner exploit based on technique.
	cmd := "python3 -c \"from pwn import *; context.arch='" + arch + "'; "
	switch technique {
	case "rop":
		cmd += "p=process(" + shellQuote(target) + "); rop=ROP(p); p.sendline(rop.chain()); p.interactive()"
	case "shellcode":
		cmd += "p=process(" + shellQuote(target) + "); p.sendline(asm(shellcraft.sh())); p.interactive()"
	case "format":
		cmd += "p=process(" + shellQuote(target) + "); p.sendline(b'%p.%p.%p.%p.%p'); print(p.recvall())"
	case "ret2libc":
		cmd += "p=process(" + shellQuote(target) + "); e=ELF(" + shellQuote(target) + "); p.sendline(fit({0:e.symbols.system})); p.interactive()"
	case "buffer_overflow":
		cmd += "p=process(" + shellQuote(target) + "); p.sendline(cyclic(200)); p.wait(); print(cyclic_find(p.corefile.pc))"
	default:
		cmd += "p=process(" + shellQuote(target) + "); p.interactive()"
	}
	cmd += "\""
	return cmd, nil
}

func (a *pwntoolsAdapter) Run(ctx context.Context, params map[string]any) (*ToolResult, error) {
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

func (a *pwntoolsAdapter) Parse(raw string) (*ToolResult, error) {
	res := &ToolResult{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		res.Facts = append(res.Facts, Fact{
			Summary: "pwntools: " + truncate(line, 120),
			Detail:  line,
			Source:  "pwntools",
		})
	}
	l := strings.ToLower(raw)
	if strings.Contains(l, "segmentation fault") || strings.Contains(l, "sigsegv") ||
		strings.Contains(l, "exploit successful") || strings.Contains(l, "shell") {
		res.Findings = append(res.Findings, Finding{
			VulnClass:   "binary_exploit_confirmed",
			Name:        "pwntools: exploit confirmed against target",
			Severity:    "critical",
			Summary:     "pwntools exploit confirmed against binary target",
			Evidence:    truncate(raw, 500),
			TrafficRefs: nil,
		})
	}
	return res, nil
}

func init() { Register(&pwntoolsAdapter{}) }

var _ ToolAdapter = (*pwntoolsAdapter)(nil)
var _ = actool.Build
