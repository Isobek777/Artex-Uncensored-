---
name: recon-adapters
description: "OSS recon tools as ARTEX adapters: subfinder (subdomain enum), httpx (HTTP probing), katana (web crawling), naabu (port scanning). Each runs through the intercept gate in a worker, returns structured Facts/Assets/Findings, which the caller persists via insert_assets / report_finding. Bound to the worker and planner tool sets."
---

# recon-adapters: OSS reconnaissance under ARTEX gates

Four adapters wrap ProjectDiscovery tools (and equivalents) as ARTEX domain tools.
They run **through the intercept gate** in a worker, so every invocation is
checked against task scope, block/allow rules, and approval policies before the
binary executes. Output is parsed into Facts/Assets/Findings that the caller
persists via `insert_assets` / `report_finding`.

## subfinder_scan — passive subdomain enumeration

Queries public DNS sources (no direct target contact). Returns subdomains with
IPs. Written as `subdomain`/`ip` assets and facts.

**Input:**
- `domain` (required): root domain to enumerate
- `recursive` (optional, bool): recursive enumeration, default false
- `timeout` (optional, int): seconds, default 30
- `rate_limit` (optional, int): req/s, default 50
- `max_enumeration` (optional, int): max subdomains, default 1000

**Example:**
```json
{ "domain": "example.com", "recursive": true }
```

## httpx_probe — live HTTP(S) host detection

Probes hosts for live web services. Returns status code, title, technologies,
content-length, final URL. Written as `service`/`endpoint` assets and facts.

**Input:**
- `targets` (required): newline-separated domains/URLs
- `timeout` (optional, int): default 10
- `threads` (optional, int): default 50
- `status`, `title`, `tech`, `content_length` (optional, bool): default true

**Example:**
```json
{ "targets": "sub1.example.com\nsub2.example.com" }
```

## katana_crawl — web endpoint discovery

Crawls a target for endpoints, parameters, and JS files. Written as `endpoint`
assets and facts.

**Input:**
- `target` (required): single URL or domain
- `depth` (optional, int): default 2
- `rate` (optional, int): req/s, default 50
- `js` (optional, bool): crawl JS files, default true
- `forms` (optional, bool): extract forms, default true

**Example:**
```json
{ "target": "https://example.com", "depth": 3 }
```

## naabu_ports — port scanning

Scans a host/CIDR for open ports with service banners. Written as `ip`/`service`
assets and facts.

**Input:**
- `target` (required): single host or CIDR
- `ports` (optional, string): e.g. "1-1000" or "80,443,8080"
- `rate` (optional, int): packets/s, default 1000
- `timeout` (optional, int): seconds, default 10

**Example:**
```json
{ "target": "203.0.113.0/24", "ports": "80,443,8080,8443" }
```

## Persistence contract

Each adapter returns JSON:
```json
{
  "facts": [{ "summary": "...", "detail": "...", "source": "subfinder" }],
  "assets": [{ "type": "subdomain", "domain": "sub.example.com" }],
  "findings": [{ "vulnclass": "...", "name": "...", "severity": "...", "summary": "...", "evidence": "..." }],
  "raw": "..."
}
```

The caller must persist:
- `facts` → `record_fact` (anchored to the current intent node)
- `assets` → `insert_assets` (enforces scope/block/allow rules)
- `findings` → `report_finding` (human-confirmed, dedup-checked, evidence-bound)

Findings are **not auto-registered** — they require `report_finding` so the
self-proof protection and duplicate check apply.

## Scope discipline

All adapters run under the task's intercept gate. A target outside the task's
approved scope will be refused by `CheckTargets` before the binary executes. No
adapter widens scope — discovered assets are candidates, not scope expansions.
