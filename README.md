# Vulnscope-Pro

Vulnscope-Pro is a lightweight PHP vulnerability scanner for **asset discovery, web application assessment, and CVE intelligence**. It runs on plain PHP 8 + cURL + SQLite — no Composer, no framework, no Node build step. The Docker image bundles **Nmap** as the primary network engine; outside Docker, Nmap is auto-detected (PATH/`NMAP_PATH`) and the scanner falls back to an honest banner-based PHP socket probe when it is absent.

It combines these capabilities in one dashboard:

1. **Network recon** — DNS, whois/RDAP, port and service discovery (Nmap when installed, native async sockets otherwise).
2. **Web spider** — parallel crawler with form, parameter, JavaScript-endpoint and technology extraction.
3. **ZAP-style scanning** — passive rules (headers, cookies, CORS, disclosure) and active rules (SQLi, XSS, LFI, redirect, CRLF, SSTI, command injection, IDOR, backup files, NoSQL injection, LDAP/EL injection, XXE, SSRF/meta-data, JNDI/Log4Shell, JWT `alg:none`, auth-bypass heuristics).
4. **Vulnerability intelligence** — NVD, Vulnerability-Lookup (CIRCL), EPSS and CISA KEV correlation with local caching.
5. **Analyst workbench (Vulnerability-Lookup corridor)** — advisory feed, sightings, comments, bundles, vendor watchlists with webhook notifications, and a local **exploit-hazard model** (EPSS × KEV × compensating controls).
6. **Scanner operations (ZAP-parity)** — HTTP request history + replay/composer, authenticated scan contexts, and configurable scan policies.

### 🏢 Built By
**ZeroDay Security Services**

### 👨‍💻 Founder & Lead Developer
**Vijay Ishan Chowdhury**

---

## 🚀 Scan Modes

| Mode | Action | What it does |
|------|--------|--------------|
| **Deep Scan** | `?action=deep` | Full assessment: Nmap recon + NSE checks → spider → directory fuzz → passive rules → active rules → CPE-aware CVE/VulnLookup intel. Returns one unified, de-duplicated, scored finding set. |
| **Nmap Scan** | `?action=nmap` | Real port/service detection with Nmap `-sV`, CPE extraction and NSE vulnerability scripts. No dummy output: when Nmap is missing the response says so. |
| **Spider** | `?action=spider` | Crawl-only. Maps pages, links, forms, parameters, API endpoints and technologies. |
| **Passive Scan** | `?action=passive` | Crawl + passive analysis only (no attack payloads). |
| **Active Scan** | `?action=active` | Crawl + parameter/form injection testing. |
| **Full Pipeline** | `?action=full` | The original M1–M4 pipeline plus Nmap/NSE and CPE-aware CVE correlation. |
| **CVE Intelligence** | `?action=scan` | Nmap service scan + NSE + multi-source CVE engine. |
| **Nmap status** | `?action=nmap-status` | Engine availability, binary path, version and bundled NSE script count. |
| **Recon / Fuzz / Payloads** | `?action=recon` `fuzz` `payloads` | Individual modules. |
| **Intel Lookup** | `?action=cve` | CVE detail, keyword search, or `vendor:product` search with CVSS, CWE, EPSS and KEV. |
| **History** | `?action=history` | Recent stored scans. |
| **Report** | `?action=report&format=json\|sarif\|html\|pdf` | JSON, SARIF 2.1.0, standalone HTML or branded PDF report from the latest stored scan. The PDF/HTML reports use the ZeroDay Security Services logo and a clean print-ready layout. |

### Scan profiles

Deep scans accept `profile=quick|balanced|deep` (default `balanced`), which bounds crawl pages, request count and wall-clock budgets:

| Profile | Pages | Active requests | Depth | Use |
|---------|-------|-----------------|-------|-----|
| `quick` | 8 | 45 | 1 | Fast triage / CI |
| `balanced` | 20 | 100 | 2 | Default assessment |
| `deep` | 35 | 180 | 3 | Maximum coverage |

The UI exposes three scan modes: **Deep Scan** (`?action=deep`), **Nmap** (`?action=nmap`) and **CVE Intelligence** (`?action=scan`); the remaining endpoints stay available via the API.

Safe mode is **off by default** — scans run the full active rule set and the Nmap `vuln` NSE category. Send `POST safe=1` to opt into safe mode (disables time-based/blind differential active checks and limits NSE to the read-only allowlist). `POST skip_fuzz=1` skips directory brute forcing.
Deep scans additionally accept `POST context_id=<id>` (authenticated scan context) and `POST policy=<id|name>` (custom scan policy).

### Nmap profiles

`?action=nmap` and `?action=scan` accept:

| Field | Values | Notes |
|-------|--------|-------|
| `profile` | `fast`, `service`, `vuln`, `full` | `fast` = top 100 ports, `service` = top 1000 + `-sV`, `vuln` = service scan + full `vuln` NSE category, `full` = all 65,535 TCP ports |
| `ports` | `80,443,8000-8100`, `all` | Overrides the profile port selection |
| `scripts` | NSE expression | Custom scripts (validated); defaults to the `vuln` category (or the read-only subset with `safe=1`) |
| `nse` | `1` / `0` | Enable/disable NSE scripts |
| `safe` | `1` / `0` | Default `0`; `1` prevents an intrusive `vuln` profile/scripts from running |
| `os` | `1` / `0` | Enable OS detection (`-O`); requires raw-socket capability |
| `timeout` | seconds | Wall-clock budget (20–600) |
| `fallback` | `1` / `0` | Allow the native socket probe when Nmap is unavailable |

The deep-scan profiles map to Nmap as follows: `quick` uses `fast` (no NSE); `balanced` and `deep` use `service` with the full `vuln` NSE category by default, or the read-only NSE allowlist when `safe=1`. The scanner never invents a product/version from a port number; CVE lookup only runs on real Nmap CPEs or detected product/version strings.

---

## 🧭 Analyst workbench (Vulnerability-Lookup corridor)

These features mirror CIRCL Vulnerability-Lookup's analyst toolkit and are stored locally in SQLite:

| Feature | Action | Notes |
|---------|--------|-------|
| **Advisory feed** | `?action=recent` | Fresh advisories from every configured feeder (CIRCL/NVD/GitHub/PyPI…), filterable by source. Includes a most-sighted strip. |
| **Atom feed** | `?action=feed` | Public syndication of the newest advisories. The only action that does **not** require the token. |
| **Sightings** | `?action=sightings` | Record seen / exploited / confirmed / patched evidence per CVE (Sighting kinds mirror VL). Optional live mirroring to a VL instance via `VULNLOOKUP_SIGHTINGS_URL`. |
| **Comments** | `?action=comments` | Analyst notes per CVE with an optional severity vote. |
| **Bundles** | `?action=bundles` | Named case bundles grouping several CVEs. |
| **Watchlists** | `?action=watchlists` | vendor/product pairs polled daily/hourly/weekly; new advisories above a CVSS or **hazard** threshold queue notifications and (optionally) POST to an HTTPS webhooks (SSRF-safe). |
| **Notifications** | `?action=notifications` | Delivery queue with webhook status and last error. |
| **Exploit hazard** | `?action=hazard` | Local, deterministic implementation of the Shaffer & Voicu model (arXiv:2607.24618): EPSS → KEV weight/floor → compensating-controls multipliers → daily hazard → horizon probability. Single CVE (GET `vuln_id=`) or batch (POST JSON `instances:[...]`) with an aggregate **P(≥1 event)**. |

Hazard bands: `critical / high / elevated / moderate / low`, surfaced on vulnerability cards (`HAZARD n/100` chips) and inside the dashboard console.

---

## 🛠 Scanner operations (ZAP-parity consoles)

| Feature | Action | Notes |
|---------|--------|-------|
| **HTTP history** | `GET ?action=proxy` | Every request issued by the spider, scan engine, and manual replays is journaled (URL, method, status, size, latency, session). Supports `q=`, `host=`, `type=` filters and `do=purge`. |
| **Replay / compose** | `POST ?action=proxy` (`do=replay`) | Manually send any method + headers + body, view the full transcript. Targets are validated exactly like scan targets (RFC1918 blocked unless `ALLOW_INTERNAL_SCAN`). |
| **Scan contexts** | `?action=contexts` | Named auth sessions: form login with automatic session-cookie harvesting (custom payload template supported) or HTTP Basic, with scope. `do=test` performs a live login check; passwords are stored server-side and never echoed. Selecting a context on a deep scan makes the whole engine crawl and attack as that user. |
| **Scan policies** | `?action=policies` | Per rule-group strength (`off / low / default / high`), a global requests multiplier, and an optional default policy. Deep scans resolve the policy and scale active-request budgets accordingly. |


---

## 🔎 Detection coverage

**Recon**
- Real Nmap port/service/version detection (`-Pn -sV`, CPE extraction, OS matches, host scripts) with automatic `-sT` retry for unprivileged `www-data`
- Nmap NSE findings (EternalBlue, MS08-067, Heartbleed, POODLE, DROWN, Shellshock, Struts/Drupal/PHP-CGI/HTTP.sys, anonymous FTP, empty DB passwords, default web accounts) with CVSS mapping
- CPE 2.2→2.3 normalisation and version-aware correlation against NVD `virtualMatchString` and Vulnerability-Lookup CPE search
- Native async socket fallback that reports only banner-confirmed products/versions (never guesses "Apache" from port 80)
- DNS A/AAAA/MX/TXT/CNAME/NS, nameservers, whois referral chain, RDAP fallback
- Exposure analysis for database, cache, remote-admin and container ports

**Spider**
- Same-origin BFS crawl, robots.txt and sitemap discovery
- Form/parameter inventory (method, fields, CSRF token presence)
- Technology fingerprints (server, framework, CMS, JS libraries and versions)
- JavaScript endpoint harvesting (`/api/...`, fetch/axios/XHR targets)

**Passive rules**
- Missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Weak CSP (`unsafe-inline`/`unsafe-eval`), clickjacking, MIME sniffing
- Cookie Secure / HttpOnly / SameSite enforcement
- CORS wildcard, wildcard-with-credentials
- Server and `X-Powered-By` version disclosure, stack traces, sensitive comments
- Directory listing, mixed content, missing SRI, autocomplete on password fields
- Outdated jQuery/Bootstrap/PHP detection
- Exposed `.env`, `.git`, SQL dumps, database files, backups, `phpinfo`, `server-status`
- Insecure form actions and sensitive forms without CSRF tokens

**Active rules**
- SQL injection: error-based + boolean differential
- Reflected XSS with per-request markers
- LFI / path traversal (Linux and Windows targets)
- Open redirect
- HTTP header injection (CRLF / response splitting)
- SSTI (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`)
- Time-based command injection with confirmation
- IDOR heuristic on numeric object identifiers
- Risky HTTP methods, TRACE/XST, backup/source artifacts
- JNDI lookup / Log4Shell (`${jndi:...}` with DNS-verify marker)
- SSRF / cloud metadata probing (`169.254.169.254` paths with explicit metadata-response verification)
- XXE file-disclosure payloads on XML-accepting parameters
- NoSQL injection (Mongo `$ne`/`$regex` operators with error + differential signals)
- LDAP filter injection (FFE7 error-signature heuristic)
- Expression-Language / SpEL / OGNL / EL injection
- JWT tampering: `alg:none` acceptance and weak-claims check
- 403-forbidden bypass heuristics with differential verification
- Dev-only test endpoints (`/debug/phpinfo`, `/server-status`, `.env.development` …)
- By design, POST forms containing passwords or state-changing keywords are **never** fuzzed

**Intelligence**
- NVD 2.0 (public, keyless; optional key for higher rate limits), OpenCVE, Shodan, Censys (optional keys)
- Vulnerability-Lookup (CIRCL public API) for CVE detail, vendor/product search and references (CIRCL VL, EPSS and KEV need no API key)
- EPSS exploit probability and CISA KEV status, with automatic severity escalation for KEV entries
- Exploit-hazard enrichment on finding cards (30-day probability with band colouring)
- Local SQLite caching for all upstream lookups

---

## 🪶 Lightweight by design

- **No framework dependencies**: plain PHP 8, `curl`, `pdo_sqlite`. No Composer, npm, Python or Java runtime.
- **Nmap in the container**: installed by the Dockerfile with file capabilities so Apache can run real service/version scans; if Nmap is unavailable the fallback is explicitly labelled and only reports observed banners.
- **Bounded work**: every scan profile caps pages, requests, redirects, body size, JS files and wall-clock time.
- **Shared crawl data**: the spider fetches each page once; passive and active scanners reuse it.
- **Persistent intel cache**: CVE/EPSS/KEV/CPE lookups are cached in SQLite (15 min–24 h) to avoid rate limits.
- **Response compression** enabled in the container; the UI lazy-renders findings in batches and honours `prefers-reduced-motion`.

---

## 💻 Local deployment

### Docker (recommended)

```bash
docker build -t vulnscope-pro .
docker run -d -p 8080:80 --name vulnscope-app \
  -e SCAN_TOKEN="change-me" \
  -e ALLOW_INTERNAL_SCAN=true \
  vulnscope-pro
```

Open [http://localhost:8080](http://localhost:8080). The image includes Nmap (`?action=nmap-status` confirms the binary, version and NSE script count). Verify with:

```bash
curl -H "X-VulnScope-Token: change-me" "http://localhost:8080/?action=nmap-status"
```

The SQLite history DB lives outside the webroot at `/var/www/vulnscope_v2.sqlite`. Persist it with `-v vulnscope_data:/var/www`.

> If your container runtime drops `NET_RAW`/`NET_ADMIN`, the entrypoint probes Nmap at startup and strips its file capability (or installs a capability-free copy at `/usr/local/bin/nmap` when the runtime also blocks `setcap`). Nmap then automatically retries with a TCP connect scan (`-sT`), and OS detection (`os=1`) reports a warning instead of failing the scan.

### PHP built-in server

```bash
php -S localhost:8000 -t public
```

Requires PHP 8.x with `curl` and `pdo_sqlite` (`php -m`).

> The built-in server is single-threaded; parallel spider/fuzzer stages are faster under Docker/Apache.

---

## 🔑 Environment variables

| Variable | Purpose | Default |
|----------|---------|---------|
| `SCAN_TOKEN` | Frontend → backend auth token | `SECURE_SCAN_TOKEN_2024` |
| `ALLOW_INTERNAL_SCAN` | Allow RFC1918/loopback targets | `true` |
| `NMAP_PATH` | Explicit path to the Nmap binary (otherwise PATH/common locations) | auto |
| `NMAP_ENABLE` | Set `0` to force the native socket fallback | `true` |
| `DB_PATH` | SQLite database path | `vulnscope_v2.sqlite` |
| `VULNLOOKUP_API_BASE` | Vulnerability-Lookup API base | `https://vulnerability.circl.lu/api` |
| `VULNLOOKUP_SIGHTINGS_URL` | Full URL of a private VL sightings endpoint to mirror sightings to — leave unset for local-only | — |
| `VULNLOOKUP_SIGHTINGS_TOKEN` | Bearer token for the mirroring endpoint | — |
| `NVD_API_KEY` | NVD v2 key (higher rate limits) | — |
| `SHODAN_API_KEY` | Shodan exposure intelligence | — |
| `CENSYS_API_TOKEN` | Censys v2 bearer token | — |
| `OPENCVE_USER` / `OPENCVE_PASS` | OpenCVE credentials | — |

Vulnerability-Lookup, EPSS and CISA KEV need **no keys**.

---

## 📡 API examples

All actions require the `X-VulnScope-Token` header.

```bash
# Nmap engine status
curl "http://localhost:8080/?action=nmap-status" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024"

# Nmap service + NSE vulnerability scan
curl -X POST "http://localhost:8080/?action=nmap" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "target=example.com" \
     -d "profile=service" \
     -d "nse=1"

# Full deep scan (quick profile)
curl -X POST "http://localhost:8080/?action=deep" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "target=example.com" \
     -d "profile=quick"

# Authenticated scan
curl -X POST "http://localhost:8080/?action=active" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "target=example.com" \
     -d "cookie=PHPSESSID=abc123; security=low"

# CVE intelligence
curl "http://localhost:8080/?action=cve&q=CVE-2021-44228" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024"

# Exploit hazard (batch)
curl -X POST "http://localhost:8080/?action=hazard" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -H "Content-Type: application/json" \
     -d '{"instances":["CVE-2021-44228","CVE-2024-3400"],"horizon_days":30}'

# Record a sighting
curl -X POST "http://localhost:8080/?action=sightings" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "vuln_id=CVE-2024-3400" -d "kind=confirmed" -d "target=edge-fw-01"

# Save an authenticated scan context
curl -X POST "http://localhost:8080/?action=contexts" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "do=save" -d "name=app-admin" -d "auth_type=auto-cookie" \
     -d "scope=https://app.internal" -d "auth_url=https://app.internal/login" \
     -d "username=analyst" -d "password=***"

# Deep scan with that context + a custom policy
curl -X POST "http://localhost:8080/?action=deep" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "target=example.com" -d "profile=quick" -d "context_id=1" -d "policy=1"

# Replay a request through the jump host
curl -X POST "http://localhost:8080/?action=proxy" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" \
     -d "do=replay" -d "method=GET" -d "url=https://example.org/admin"

# SARIF report for CI
curl "http://localhost:8080/?action=report&format=sarif&target=example.com" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" -o report.sarif.json

# Branded PDF report (ZeroDay Security Services logo, clean A4 layout)
curl "http://localhost:8080/?action=report&format=pdf&target=example.com" \
     -H "X-VulnScope-Token: SECURE_SCAN_TOKEN_2024" -o vulnscope-report.pdf
```

---

## 📁 Project structure

```
public/index.php      dashboard + single-URL API entry
public/api.php        standalone JSON API entry
public/api_router.php action router (nmap, scan, deep, spider, passive, active, cve, hazard, sightings, bundles, watchlists, proxy, contexts, policies, report…)
src/NmapModule.php       real Nmap runner, XML/NSE parser, CPE helpers, socket fallback
src/CrawlerModule.php    spider / technology / endpoint discovery
src/PassiveScanModule.php ZAP-style passive rules (40 checks)
src/ActiveScanModule.php  ZAP-style active rules (incl. JNDI, SSRF, XXE, NoSQL, LDAP, EL, JWT, 403-bypass)
src/ScanEngine.php       deep-scan orchestration: policy/context resolution, hazard stage, reports
src/VulnLookupClient.php Vulnerability-Lookup / EPSS / KEV client + cache
src/HazardModule.php     Shaffer & Voicu exploit-hazard model (EPSS × KEV × controls)
src/CollabModule.php     sightings / comments / bundles + VL mirroring
src/WatchlistModule.php  vendor watchlists + webhook notification queue
src/ProxyModule.php      HTTP history journal + request replay
src/AuthContextModule.php authenticated scan contexts (form login / basic)
src/DbMigrate.php        additive schema migrations (ensure-column helper)
src/ReconModule.php      DNS / ports / banners / whois
src/FuzzModule.php       directory & sensitive-file fuzzer
src/PayloadModule.php    original M3 payload scanner
src/Intel.php            NVD / CIRCL / OpenCVE / Shodan / Censys clients
src/CveCorrelation.php   service → CVE correlation
src/Scoring.php          severity, risk scoring, API status
src/Http.php             HTTP helpers (curl_multi)
src/TargetValidator.php  target validation + banner-based socket fallback
config.php               environment-driven configuration
bootstrap.php            session / error handling / DB bootstrap + migration
schema.sql               SQLite schema (scans, caches, sightings, comments, bundles, watchlists, notifications, http_history, contexts, scan_policies)
Dockerfile               container build (docroot = public/)
```

`src/`, `config.php`, and the SQLite DB sit outside the webroot and are never served directly.

---

## ☁️ Production deployment (Render)

Render's native PHP environment does **not** include Nmap. Deploy as a **Docker** Web Service so the image installs Nmap and NSE scripts:

1. Connect the repository and create a **Web Service** with **Runtime: Docker** and Dockerfile path `./Dockerfile`. For an existing service: **Settings → Build → Source → Edit → Runtime: Docker**.
2. Set `SCAN_TOKEN` to a strong secret and set `ALLOW_INTERNAL_SCAN=false` for a public deployment. Optional API keys can be added as env vars; `NMAP_ENABLE=true` is the default and `NMAP_PATH` is not needed in Docker.
3. The container entrypoint binds Apache to Render's `$PORT` (default `10000`), and the `HEALTHCHECK` monitors the service.
4. Verify Nmap is active:
   ```bash
   curl -H "X-VulnScope-Token: $SCAN_TOKEN" \
     https://YOUR-SERVICE.onrender.com/?action=nmap-status
   ```
   Expect `"available":true`, `"engine":"nmap"`, `"binary":"/usr/bin/nmap"`.
5. Render's local filesystem is ephemeral. Attach a persistent disk mounted at `/var/www` if you want SQLite scan history/cache to survive deploys.

---

## ⚠️ Scope & responsible use

Vulnscope-Pro performs active scanning (port scans, directory brute-forcing, injection testing). Use it only against systems you own or are explicitly authorised to assess. `ALLOW_INTERNAL_SCAN` exists for lab use; disable it for internet-facing deployments.

---
*© ZeroDay Security Services. All rights reserved.*
