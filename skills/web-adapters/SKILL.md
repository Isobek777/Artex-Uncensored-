---
name: web-adapters
description: "OSS web appsec tools as ARTEX adapters: ffuf (content/parameter fuzzing), dalfox (XSS scanning), sqlmap (SQL injection), nuclei (vulnerability scanning with community templates). Each runs through the intercept gate in a worker, returns structured Facts/Assets/Findings. sqlmap is in the always-allow deny list — gate approval still applies."
---

# web-adapters: OSS web application security testing under ARTEX gates

Four adapters wrap industry-standard web security tools as ARTEX domain tools.
They run **through the intercept gate** in a worker, so every invocation is
checked against task scope, block/allow rules, and approval policies before the
binary executes. Output is parsed into Facts/Assets/Findings that the caller
persists via `insert_assets` / `report_finding`.

## ffuf_fuzz — web content and parameter fuzzing

Fuzzes a target URL with a FUZZ placeholder using a wordlist. Discovers hidden
paths, parameters, and virtual hosts. Written as `endpoint` assets and facts.

**Input:**
- `url` (required): target URL with `FUZZ` placeholder, e.g. `https://example.com/FUZZ`
- `wordlist` (required): path to wordlist file
- `method` (optional, string): GET|POST, default GET
- `headers` (optional, string): headers as `Key: Value`
- `data` (optional, string): POST body data
- `matcher` (optional, string): status codes to match, default "200"
- `rate` (optional, int): req/s, default 50

**Example:**
```json
{ "url": "https://example.com/FUZZ", "wordlist": "/opt/wordlists/common.txt" }
```

## dalfox_xss — XSS vulnerability scanning

Tests reflected, stored, and DOM XSS with custom payloads. Returns confirmed
vulnerabilities with PoC payloads. Written as findings (vulnclass=xss) and facts.

**Input:**
- `url` (required): target URL to scan
- `method` (optional, string): GET|POST, default GET
- `data` (optional, string): POST body data
- `cookie` (optional, string): cookie header value
- `timeout` (optional, int): seconds, default 10

**Example:**
```json
{ "url": "https://example.com/search?q=test", "method": "GET" }
```

## sqlmap_sqli — SQL injection testing

Tests GET/POST parameters, headers, cookies for SQL injection. Returns confirmed
injection points with technique, payload, and evidence. Written as findings
(vulnclass=sqli) and facts.

**Input:**
- `url` (required): target URL to test
- `method` (optional, string): GET|POST, default GET
- `data` (optional, string): POST body data
- `cookie` (optional, string): cookie header value
- `level` (optional, int): test level 1-5, default 1
- `risk` (optional, int): risk level 1-3, default 1
- `timeout` (optional, int): seconds, default 30

**Example:**
```json
{ "url": "https://example.com/item?id=1", "level": 2, "risk": 1 }
```

> **sqlmap is in ARTEX's always-allow deny list** (it has flags that run
> caller-chosen code, e.g. `--os-shell`). Invoking it through this adapter still
> passes the intercept gate: argv deny/ask rules apply, and a shell spawned by
> sqlmap requires separate operator approval.

## nuclei_scan — vulnerability scanning with community templates

Runs nuclei templates against a target. Returns matched templates with severity,
evidence, extracted results, and CVE IDs. Written as findings (vulnclass from
template info) and facts.

**Input:**
- `target` (required): target URL or host
- `tags` (optional, string): comma-separated template tags, e.g. `cve,exposure,misconfig`
- `severity` (optional, string): minimum severity, default `info`
- `rate` (optional, int): req/s, default 50
- `timeout` (optional, int): seconds, default 10

**Example:**
```json
{ "target": "https://example.com", "tags": "cve,exposure", "severity": "high" }
```

## Persistence contract

Each adapter returns JSON:
```json
{
  "facts": [{ "summary": "...", "detail": "...", "source": "nuclei" }],
  "assets": [{ "type": "endpoint", "url": "https://example.com/path" }],
  "findings": [{ "vulnclass": "sqli", "name": "SQL Injection", "severity": "critical", "summary": "...", "evidence": "..." }],
  "raw": "...",
  "note": "findings are returned but not auto-registered; call report_finding to confirm and bind traffic evidence"
}
```

The caller must persist:
- `facts` → `record_fact` (anchored to the current intent node)
- `assets` → `insert_assets` (enforces scope/block/allow rules)
- `findings` → `report_finding` (human-confirmed, dedup-checked, evidence-bound)

Findings are **not auto-registered** — they require `report_finding` so the
self-proof protection and duplicate check apply. Each finding should be bound to
captured traffic evidence (`traffic_refs`) from the recording MITM proxy (`:8788`)
before it can close a goal via `prove_goal`.

## Scope discipline

All adapters run under the task's intercept gate. A target outside the task's
approved scope will be refused by `CheckTargets` before the binary executes. No
adapter widens scope — discovered assets are candidates, not scope expansions.
