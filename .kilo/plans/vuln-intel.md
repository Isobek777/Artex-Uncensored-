# Vulnerability Intelligence & Live Lookup — Phase 1.5 (Monster Edition)

Status: implementation-ready plan, revised
Owner: ARTEX agent (agent/, intel/, db/)
Additive only: existing planner.go / worker.go / engine.go / intercept/ / traffic/ / db/schema.sql are untouched beyond forward-only migration. Intel candidates flow through the planner, never direct DB writes to findings. Offensive execution stays behind the intercept gate, sandbox, MITM proxy, and evidence binding.

---

## Problem

ARTEX workers know vulnerabilities only from LLM training or static nuclei templates — stale and uncorrelated to the asset graph. The agent needs a live vuln-intel radar that pulls fresh CVE/KEV/EPSS/OSV/GHSA/RSS feeds, normalizes them, semantically matches against the asset graph (CPE + version ranges, not substrings), scores candidates, and runs the full closed loop feed → match → planner → intent → PoC pull → adapt → execute → evidence → finding → report. This phase ships both the radar and the offensive verification loop.

---

## Scope (in / out)

In scope:

    New intel/ package: types, normalizer, semantic matcher, scorer, fetchers, store, scheduler.

    New agent tools: lookup_vulns, search_poc, pull_poc, match_feed_to_assets, get_recent_cves.

    New offensive adapter: agent/adapters/exploit_synth.go — nuclei/PoC execution through intercept gate.

    Planner hook: intel candidates as a goal source, scored and prioritized; plan-template paragraph.

    Forward-only DB migration: vuln_feed, vuln_matches, vuln_poc.

    Unit tests for normalizer, semantic matcher, scorer, loop; migration test.

    Rollback procedure.

Out of scope (explicitly not touched):

    planner.go, worker.go, engine.go, intercept/, traffic/, db/schema.sql — no modifications.

    Direct findings table writes from intel tools (candidates go through planner; findings go through report_finding).

    Irreversible operations without operator confirmation (standing order).

    Age line — absolute, never crossed.

---

## 1. DB migration — db/migrations/0043_vuln_intel.sql

-- Vulnerability intelligence feed (normalized CVE/KEV/OSV/GHSA/RSS records).
CREATE TABLE IF NOT EXISTS vuln_feed (
    id             BIGSERIAL PRIMARY KEY,
    source         TEXT NOT NULL,                 -- nvd, kev, epss, osv, ghsa, cvelist, rss, patchdiff
    source_id      TEXT NOT NULL,                 -- CVE-2024-XXXX, GHSA-xxxx, osv id
    cve_id         TEXT,                          -- normalized CVE id when available
    cvss_v2        REAL,
    cvss_v3        REAL,
    cvss_v4        REAL,
    epss           REAL,
    kev            BOOLEAN NOT NULL DEFAULT FALSE,
    poc_available  BOOLEAN NOT NULL DEFAULT FALSE,
    severity       TEXT,
    summary        TEXT,
    description    TEXT,
    published      TIMESTAMPTZ,
    modified       TIMESTAMPTZ,
    references     JSONB NOT NULL DEFAULT '[]'::jsonb,  -- [{url, label}]
    cpes           JSONB NOT NULL DEFAULT '[]'::jsonb,  -- [{cpe, product, vendor, version}]
    affected       JSONB NOT NULL DEFAULT '[]'::jsonb,  -- [{ecosystem, package, version}]
    version_ranges JSONB NOT NULL DEFAULT '[]'::jsonb,  -- [{start_incl, start_excl, end_incl, end_excl}]
    confidence     TEXT NOT NULL DEFAULT 'high',        -- high | low (RSS without CVE = low)
    raw            JSONB NOT NULL DEFAULT '{}'::jsonb,  -- source payload for audit
    fetched_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_id)
);

CREATE INDEX IF NOT EXISTS idx_vuln_feed_cve ON vuln_feed(cve_id) WHERE cve_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vuln_feed_kev ON vuln_feed(kev, modified DESC) WHERE kev;
CREATE INDEX IF NOT EXISTS idx_vuln_feed_modified ON vuln_feed(modified DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_feed_conf ON vuln_feed(confidence, modified DESC);

-- CVE <-> asset matches emitted by the matcher (planner reads these as candidates).
CREATE TABLE IF NOT EXISTS vuln_matches (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL,
    vuln_feed_id BIGINT NOT NULL REFERENCES vuln_feed(id) ON DELETE CASCADE,
    asset_id     BIGINT NOT NULL,
    match_on     TEXT NOT NULL,                   -- cpe | version_range | vendor_product | keyword
    score        REAL NOT NULL,                   -- priority score 0..1
    reason       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, vuln_feed_id, asset_id)
);

CREATE INDEX IF NOT EXISTS idx_vuln_matches_task ON vuln_matches(task_id, score DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_matches_asset ON vuln_matches(asset_id);

-- PoC / exploit pointers per CVE.
CREATE TABLE IF NOT EXISTS vuln_poc (
    id           BIGSERIAL PRIMARY KEY,
    cve_id       TEXT NOT NULL,
    source       TEXT NOT NULL,                   -- trickest, nomi-sec, cvemon, searchsploit, msf, nuclei
    ref          TEXT NOT NULL,                   -- url or module path
    poc_type     TEXT,                            -- python, ruby, c, nuclei-template, msf-module
    verified     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cve_id, source, ref)
);

CREATE INDEX IF NOT EXISTS idx_vuln_poc_cve ON vuln_poc(cve_id);

Rollback: DROP TABLE IF EXISTS vuln_poc, vuln_matches, vuln_feed CASCADE;. Forward-only: no DROP COLUMN/ALTER on existing tables.

---

## 2. intel/ package

intel/types.go:

package intel

import "time"

type VulnRecord struct {
    ID            int64
    Source        string
    SourceID      string
    CveID         string
    CVSSv2        float64
    CVSSv3        float64
    CVSSv4        float64
    EPSS          float64
    KEV           bool
    PoC           bool
    Severity      string
    Summary       string
    Description   string
    Published     time.Time
    Modified      time.Time
    References    []Ref
    CPEs          []CPE
    Affected      []Affected
    VersionRanges []VersionRange
    Confidence    string // "high" | "low"
    Raw           map[string]any
    FetchedAt     time.Time
}

type Ref struct{ URL, Label string }
type CPE struct{ CPE, Product, Vendor, Version string }
type Affected struct{ Ecosystem, Package, Version string }
type VersionRange struct{ StartIncl, StartExcl, EndIncl, EndExcl string }

type AssetFingerprint struct {
    AssetID         int64
    Vendor          string
    Product         string
    Version         string
    CPE             string
    Service         string
    EnvTag          string // prod | staging | dev
    Exposed         bool   // reachable from outside
    AuthReq         bool   // auth required to reach the surface
}

type Match struct {
    FeedID  int64
    AssetID int64
    MatchOn string
    Score   float64
    Reason  string
}

type PriorityInputs struct {
    CVSS                float64
    EPSS                float64
    KEV                 bool
    PoC                 bool
    AssetCriticality    int     // 1..5
    ReachableExternally bool
    AuthRequired        bool
    FreshnessDays       int
}

intel/normalize.go — raw feed entries → VulnRecord. Pure, table-tested. Dedupe key (source, source_id). Extracts CVE id from CVE / GHSA alias / OSV id. Extracts VersionRanges from NVD configurations[].nodes[].cpeMatch (versionStartIncluding, versionStartExcluding, versionEndIncluding, versionEndExcluding). Normalizes vendor/product strings (normalizeProduct: lowercase, underscore→space, alias table e.g. http_server→httpd).

intel/match.go — semantic matcher only. No substring version matching.

Rules, first wins:

    CPE exact match (handle * and - wildcards per CPE 2.3) → 1.0, match_on="cpe".

    Version range membership — parse asset version with Masterminds/semver (or hashicorp/go-version), compare against VersionRanges → 0.9, match_on="version_range".

    Normalized vendor+product exact match → 0.5, match_on="vendor_product".

    Keyword in summary/description against asset service → 0.3, match_on="keyword".

Low-confidence records (RSS without CVE) are excluded from matching entirely.

intel/score.go — priority formula:

score = 0.30*norm(CVSSv4)
      + 0.20*EPSS
      + 0.15*KEV
      + 0.10*PoC
      + 0.10*reachability
      + 0.05*auth
      + 0.05*assetCriticality
      + 0.05*freshness

All terms normalized 0..1. KEV/PoC binary. Freshness = 1.0 if published <7 days ago, decaying to 0 by 90 days. Exported Priority(PriorityInputs) float64.

intel/fetchers/ — one file per source:

    nvd.go — NVD API 2.0, CPE + keyword + version ranges.

    kev.go — CISA KEV JSON.

    epss.go — FIRST EPSS API, backfills epss per CVE.

    osv.go — OSV.dev by package/ecosystem.

    ghsa.go — GitHub Advisory via GitHub API.

    cvelist.go — CVEProject/cvelistV5 raw JSON (recent/modified only).

    rss.go — BleepingComputer, The Hacker News, SANS ISC, CISA Alerts. Items without CVE get confidence="low" and never match.

    poc.go — trickest/cve, nomi-sec/PoC-in-GitHub, ARPSyndicate/cvemon, searchsploit mirror.

    patchdiff.go — GitHub compare API: patch diff → vulnerable version inference for N-day.

Interface:

type Fetcher interface {
    Name() string
    Fetch(ctx context.Context) ([]VulnRecord, error)
}

intel/store.go:

    UpsertFeed(recs []VulnRecord) (inserted, updated int, err error)

    StoreMatches(taskID int64, matches []Match) error

    StorePOC(cveID string, pocs []POCRef) error

    ListMatches(taskID int64, limit int) ([]MatchWithFeed, error)

    GetFeed(cveID string) (*VulnRecord, error)

intel/scheduler.go:

    Holds fetchers, store, interval.

    Run(ctx): fetch all fetchers concurrently, upsert, then if matcher + asset provider set, run matching for active tasks and write vuln_matches.

    SetAssetProvider(fn func(taskID int64) ([]AssetFingerprint, error)) — injected by host; nil disables matching.

    Scheduler/matcher owns vuln_matches writes. Tools do not write.

---

## 3. Agent tools — agent/intel_tool.go

    lookup_vulns({product?, version?, vendor?, cpe?, days?, kev_only?, with_poc?, fresh?}) — local-first read of vuln_feed; hits live fetchers only when fresh=true or local hits are empty. Returns ranked list {cve_id, cvss_v4, epss, kev, poc, summary, references, matched_on}. Read-only.

    search_poc(cve_id) — reads vuln_poc + live fetch from trickest/nomi-sec/cvemon/searchsploit. Returns {cve_id, pocs:[{source, ref, type, url}]}. Read-only.

    pull_poc(cve_id, source, ref) — downloads actual PoC content (GitHub raw / ExploitDB) into the sandbox workspace, sanitized, ready for adaptation. This is the tool the exploit adapter calls. Not read-only (writes to sandbox workspace, not DB).

    match_feed_to_assets() — triggers matcher against current task's assets, returns ranked candidates. Read-only: store write happens inside matcher, not here.

    get_recent_cves({days?, kev_only?, with_poc?}) — news feed query; includes low-confidence RSS items for human view only.

Findings never written by these tools; only report_finding writes findings, with evidence binding.

---

## 4. Offensive loop — agent/adapters/exploit_synth.go

Registered through the existing ToolAdapter interface. Executes through intercept gate, sandbox, and MITM proxy.

Flow:

    Planner sees intel_matches in graph_overview → emits intent verify CVE-X on asset-Y.

    Adapter selects execution path:

        Nuclei template exists for CVE → nuclei -t <template> -u <target>.

        Otherwise search_poc(cve_id) → pull_poc(...) → adapt to target using asset graph + recorded traffic (URL, params, auth headers).

        Python/C/Ruby PoC → run in sandbox (UID 10001, read-only rootfs, egress governor).

        MSF module → msfrpcd RPC in sandbox.

    Every HTTP request flows through the recording MITM proxy (:8788); evidence captured and bound.

    Success → report_finding with {vuln_class, cve_id, kev, poc_ref, cvss_v4, mitre_attack, traffic_ref}.

    Failure → automatic mutation (version check, encoding, param variation) up to N retries; if still failing → status unconfirmed with reason. Never silent success.

    KEV+PoC high-score match preempts coverage frontier: exploitable-and-known beats untested surface.

Constraints:

    All execution through intercept gate; target gate + PinnedDialer + RedirectCheck enforced.

    No direct DB writes; findings via report_finding with evidence binding.

    Irreversible ops require one voiced operator confirmation (standing order).

---

## 5. Planner integration

graph_overview gains optional intel_matches (top-N) gated behind intel.MatchLister interface on ToolSet (nil = omitted):

{cve_id, asset_id, score, reason, match_on, severity, kev, poc, version_range}

Planner system prompt additive paragraph:

**Vulnerability intelligence (live feed)**: intel matches appear under `intel_matches` in graph_overview — CVE ↔ asset pairs scored by CVSS + EPSS + KEV + PoC + reachability + auth + criticality + freshness. When the goal is unmet and a match points at an in-scope asset with no covering intent, dispatch a verification intent via exploit_synth: nuclei template → if none, search_poc → pull_poc → adapt → run through intercept gate + MITM proxy → evidence binding → report_finding bound to CVE + traffic snapshot. Priority: KEV + PoC first, then CVSS/EPSS, then reachability/auth/criticality, then freshness (<7d boost). Do not re-dispatch a CVE already covered by an open/running/done intent on the same asset unless new evidence appears (newer CVE modification or new PoC).

No planner.go signature change. Matches feed asset_ids and summary cites CVE.

---

## 6. Closed loop (shipped in this phase)

feed poll → upsert vuln_feed → semantic match to assets (vuln_matches)
→ planner situational block → add_intent "verify CVE-X on asset-Y"
→ exploit_synth: nuclei template OR search_poc → pull_poc → adapt to target
→ run via intercept gate + MITM proxy → evidence binding (traffic_ref)
→ report_finding (CVSS 4.0 + MITRE ATT&CK + CVE/KEV/PoC refs)
→ prove_goal / alert
→ on failure: mutate (version/params/encoding) or mark "unconfirmed"

All steps 1–7 are in scope for this phase. No deferral to phase 2.

---

## 7. Tests

    intel/normalize_test.go — NVD/KEV/EPSS/GHSA/OSV/RSS payloads → expected VulnRecord; version range extraction; dedupe; normalizeProduct.

    intel/match_test.go — semantic cases: 1.24.10 does NOT match range [1.2, 1.24.1]; 1.24.0 DOES match [1.20.0, 1.24.1]; CPE wildcards; vendor/product normalization; low-confidence RSS excluded; no-match cases.

    intel/score_test.go — KEV/PoC boost, freshness, reachability/auth, bounds 0..1.

    agent/intel_tool_test.go — mock store: lookup ranking, search_poc, pull_poc, match read-only behavior.

    agent/adapters/exploit_synth_test.go — mock nuclei/PoC run → evidence binding → report_finding payload; failure mutation path; unconfirmed status.

    Migration test: 0043_vuln_intel.sql applies cleanly against test PG; rollback drops tables.

---

## 8. Rollback

psql $DATABASE -f - <<'SQL'
DROP TABLE IF EXISTS vuln_poc, vuln_matches, vuln_feed CASCADE;
SQL

rm -rf intel/ agent/intel_tool.go agent/intel_tool_test.go agent/adapters/exploit_synth.go
# revert graphOverviewDataFor + planner paragraph additions in agent/tools.go & agent/planner.go

Additive only, zero-downtime compatible.

---

## 9. Deliverables checklist

- [ ] db/migrations/0043_vuln_intel.sql
- [ ] intel/types.go, intel/normalize.go, intel/match.go (semantic), intel/score.go (extended)
- [ ] intel/fetchers/{nvd,kev,epss,osv,ghsa,cvelist,rss,poc,patchdiff}.go
- [ ] intel/store.go, intel/scheduler.go
- [ ] intel/*_test.go (normalize, match semantic, score)
- [ ] agent/intel_tool.go, agent/intel_tool_test.go
- [ ] agent/adapters/exploit_synth.go, agent/adapters/exploit_synth_test.go
- [ ] agent/tools.go — intel_matches + MatchLister injection
- [ ] agent/planner.go — additive intel paragraph
- [ ] Rollback verified
- [ ] go build ./... and go test ./intel/... ./agent/... pass

---

Difference from the prior plan, one look

Prior: radar only (feed → match → candidates), PoC execution deferred to phase 2, substring version matching, no EPSS/reachability/auth/freshness scoring, no pull_poc, no exploit_synth.

This version: radar + offensive loop in one phase, semantic version-range matching, EPSS/reachability/auth/freshness in priority, pull_poc downloads real PoC content, exploit_synth.go runs nuclei/PoC through gate + MITM + evidence, mutation on failure, unconfirmed honesty. That is the pentest capability — autonomous, evidence-backed, scoped.

—docket
