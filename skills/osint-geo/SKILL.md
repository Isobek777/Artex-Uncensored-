---
name: osint-geo
description: "Invoke this skill when the task is OSINT, public-profile/username/entity information gathering, or geolocation (geo OSINT): Telegram and other public profiles, username enumeration, search engines and web archives, public images/EXIF, domain/IP pivots and map-based location analysis."
---

# osint-geo: public-source OSINT and geolocation

Use this skill for any information-gathering or geolocation intent. Work from
publicly reachable sources only, stay inside the task's authorized scope, and
record every useful observation as a fact with its source and evidence. Never
treat an HTTP 200 or a profile title as "complete information".

## Ground rules

1. **Public sources only.** Do not log in, bypass access controls, scrape private
   data, buy/use leaked databases, or contact the target. Do not probe third
   parties outside scope; treat third-party pages as intel only.
2. **Evidence or it did not happen.** Every fact must cite the URL/command tried,
   the key snippet/value observed, and when it was observed. Negative checks
   (404, no EXIF, no matching handle) are valid facts too.
3. **Confidence labels.** Use `observed` for values parsed directly from a
   response, `inferred` for correlation/enrichment, and `verified` only when two
   independent sources agree. Never invent personal data, locations or IDs.
4. **One intent, many pivots.** Complete the assigned intent, but note new
   promising leads in a fact summary for the planner.
5. **Minimize harm.** Report only what the task asks for; do not expose private
   addresses, credentials or sensitive personal data beyond the authorized goal.

## Workflow

### 1. Frame the question

- Extract the seed(s) from the task context: URL, handle, name, phone, email,
  image, domain or IP, plus any objective (identity, footprint, geolocation).
- Check existing facts/assets first (`list_facts` / `list_assets` if available)
  so you do not repeat finished work.
- Keep a small working file under the intent working directory for raw evidence
  (HTML/JSON/responses) so parsed values can be re-checked.

### 2. Collect from the seed

Use `WebFetch` or `Bash` (`curl -sSL -A 'Mozilla/5.0' ...`) and save the raw body.

**Telegram public profile / channel (`https://t.me/<handle>`):**

- Fetch the public preview page and parse metadata:
  - `og:title`, `og:description`, `og:image` (avatar URL), `og:url`
  - visible subscriber count, bio/description, t.me links, channel/user type
  - `https://t.me/s/<handle>` for public channel post previews (if it is a
    channel); record recent public post text, timestamps, links, media URLs.
- Extract everything from the response, not only headers. A `curl -I` only
  proves reachability; fetch and parse the body.
- Do not use private Telegram APIs, session files or login flows. If content
  requires login, record it as not publicly accessible and move on.

**Search engines and archives:**

- If the `web_search` tool is available, query exact handle, URL, name and
  combinations (`"<handle>"`, `"<handle>" telegram`, `site:t.me "<handle>"`).
- Keyless fallback via `Bash`: DuckDuckGo HTML endpoint
  (`https://html.duckduckgo.com/html/?q=<urlencoded>`), Bing HTML, or Yandex;
  parse result titles/snippets/URLs and save raw HTML.
- Check the Wayback Machine CDX API for the seed URL and linked profiles:
  `https://web.archive.org/cdx/search/cdx?url=<url>&output=json&filter=statuscode:200&collapse=digest`
  then fetch useful snapshots via `https://web.archive.org/web/<timestamp>/<url>`.
- Query public caches/indexes (e.g. urlscan, crt.sh) only for domains in scope.

**Username / handle enumeration (public pages only):**

- Derive variants from the handle/name; check public profile endpoints for each
  candidate platform with a single request each (e.g. GitHub public API
  `https://api.github.com/users/<handle>`), reading status code + public fields.
- Compare avatar/image hashes or bio text to link accounts; do not link accounts
  on weak coincidence alone. Record found + not-found results with URLs.
- Optional tools: `command -v` first, e.g. `sherlock`/`maigret` if installed. If
  absent, use the manual requests above.

**Images / avatars:**

- Download public image URLs into the working directory.
- Inspect metadata with `exiftool` if installed; otherwise Python Pillow
  (`PIL.Image.open(...).getexif()` / `_getexif()`) or `strings`. Record camera
  model, timestamps and GPS coordinates if present.
- Compute SHA-256 of images; record it so duplicates across profiles can be
  correlated. A reverse-image service may be used via its public web UI with
  `playwright-cli` if installed, without logging in.

**Domains / infrastructure pivots:**

- If the target exposes a domain, host or IP, invoke the `bbot-recon` skill and
  run passive modules first, respecting its policy gates. Ingest only in-scope
  events with `insert_assets`; out-of-scope events stay `source=third_party_intel`
  facts.
- Use public DNS (`dig`), WHOIS/RDAP (`https://rdap.org/domain/<domain>`), TLS
  certificates (`crt.sh` JSON) and HTTP headers/redirect chains as corroboration.

**Phone / email / name pivots (only if in scope):**

- Phone: parse country/region/timezone from E.164 country code; check public
  business/profile listings; never query private breach dumps.
- Email: Gravatar profile/hash lookup, domain DNS/MX/SPF, public profile links.
- Name: search exact quoted name plus known handles/locations; avoid common-name
  false positives.

### 3. Geolocation (geo OSINT)

- **EXIF GPS**: convert GPS tags to decimal degrees, then resolve with
  OpenStreetMap Nominatim reverse geocoding
  (`https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=..&lon=..`
  with a descriptive `User-Agent` and low rate) and cross-check on OpenStreetMap.
- **Profile/text clues**: declared city/country, timezone inferred from regular
  public post timestamps, language, currency/locale clues, public check-ins.
- **Media clues**: signage, landmarks, license plates, vegetation/terrain;
  describe observations and use map/street-view research via public web tools.
  State a confidence level and keep alternative hypotheses if ambiguous.
- **Infrastructure clues**: hosting/CDN geolocation is not the person's
  location; never present server IP geolocation as a personal location.
- Record coordinates as `lat,lon` with source, plus a human-readable place from
  reverse geocoding and the confidence. If no public location evidence exists,
  record that fact explicitly instead of guessing.

### 4. Write back while you work

- Call `record_fact` with `intent_id` for every observation cluster: one fact per
  finding (identity, handles found, image metadata, location, absence of data),
  including `evidence`, `source` (e.g. `tool_output`), `confidence` and a concise
  `summary`.
- Call `insert_assets` for discovered public assets/URLs/profiles that belong in
  the asset graph (scope_distance 0 only).
- Use `record_coverage` for completed checklist phases if the tool is available.
- Do not create a `finding` for plain OSINT; findings are for confirmed security
  issues. In your final debrief list what was verified, what was not found, and
  the next best pivots.

### 5. Stop condition

Stop only after all phases relevant to the intent were attempted or blocked
(explain the blocker: login wall, rate limit, missing tool, out of scope) and all
observations are written back. If the only observation is "HTTP 200", the intent
is not finished.
