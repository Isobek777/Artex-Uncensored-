-- Vulnerability intelligence feed (normalized CVE/KEV/OSV/GHSA/RSS records).
-- Forward-only: additive tables only, no ALTER/DROP on existing tables.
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
