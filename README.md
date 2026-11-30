# Obscura Attack Intelligence

**English** | [日本語](README.ja.md)

A honeypot that observes attacks against HTTP / HTTPS / SSH / SMB / LDAP / WinRM, plus an admin UI for analysing them. It is a low-to-medium interaction honeypot that runs with Docker on Linux.

<table>
  <tr>
    <td width="33%" valign="top"><a href="docs/screenshots/dashboard-activity.jpg"><img src="docs/screenshots/thumbs/dashboard-activity.jpg" width="300" height="149" alt="Dashboard: totals and activity by protocol"></a></td>
    <td width="33%" valign="top"><a href="docs/screenshots/dashboard-sources.jpg"><img src="docs/screenshots/thumbs/dashboard-sources.jpg" width="300" height="149" alt="Dashboard: source countries and breakdown (search engines, scanners, clouds)"></a></td>
    <td width="33%" valign="top"><a href="docs/screenshots/ssh-session.jpg"><img src="docs/screenshots/thumbs/ssh-session.jpg" width="300" height="149" alt="SSH session: the attacker's commands in the emulated shell"></a></td>
  </tr>
  <tr>
    <td width="33%" valign="top"><sub>Dashboard: totals and activity by protocol</sub></td>
    <td width="33%" valign="top"><sub>Dashboard: source countries and breakdown (search engines, scanners, clouds)</sub></td>
    <td width="33%" valign="top"><sub>SSH session: the attacker's commands in the emulated shell</sub></td>
  </tr>
</table>

More screens with explanations: [Screenshots](#screenshots).

## Quick start

**Requirements**
- A Linux host (VPS or server) with Docker Engine 24+ and the Docker Compose v2 plugin (`docker compose`), `git` and `openssl`. Docker must manage iptables (default), because the `egress-guard` service adds its rules to the `DOCKER-USER` chain. Docker Desktop (macOS / Windows) works for testing, but every source IP then appears as the Docker gateway.
- Free host ports for the sensors (defaults, configurable in `.env`): 80, 443 and 22 (move the real sshd to another port first, or change `SSH_PORT`), and 445, 389, 636, 5985, 5986 for SMB / LDAP / WinRM.
- Disk: about 1 GB for raw logs and samples (50 MB × 6 log files and 200 MB of samples per sensor) plus the admin database (grows with traffic; retention 30 days by default).

**Install from the pre-built images** (recommended; [details](#installation-from-pre-built-images-ghcr))

```bash
git clone https://github.com/sixbyte/Obscura-Attack-Intelligence.git obscura && cd obscura
./scripts/install.sh                     # latest images, or: ./scripts/install.sh --version X.Y.Z
```

It creates `.env` (with a generated `ADMIN_PASSWORD`), pulls and starts the containers, waits until `egress-guard` has applied the firewall rules and runs `./scripts/verify-egress.sh`. Review `.env` (ports, `BIND_ADDR`) and run it again after changes.

**Or build from source** ([details](#setup))

```bash
cp .env.example .env && vi .env          # ports, ADMIN_PASSWORD, ...
docker compose up -d --build
./scripts/verify-egress.sh               # the sensors must not reach the internet
```

**Open the admin UI.** It listens on `127.0.0.1:8088` of the host only. From your PC:

```bash
ssh -L 8088:127.0.0.1:8088 <user>@<host>   # then open http://127.0.0.1:8088/
```

Log in as `ADMIN_USER` (default `admin`) with `ADMIN_PASSWORD` from `.env`. To publish the UI on the network with a source-IP allowlist, see [Admin UI on the network](#admin-ui-on-the-network-optional).

**Update**: images - `./scripts/install.sh --version <new>` (or without `--version` for latest; the script fetches the repository itself); source - `git pull && docker compose up -d --build`. Data stays in the Docker volumes.

> The product name appears only in the admin UI. It is never included in anything an attacker can see (banners, headers, certificates).

| Component | Role |
|---|---|
| `sensor` container | Listens on HTTP / HTTPS / SSH and records every interaction as JSON Lines |
| `winsensor` container | Listens on SMB / LDAP / LDAPS / WinRM (HTTP/HTTPS) — same image, separate container, network and log |
| `rules-updater` container | Fetches official rules from GitHub when requested in the UI (outbound HTTPS only) |
| `enricher` container | Looks up source IPs (RDAP whois, reverse DNS, ASN, Tor exit) for the admin UI (outbound HTTPS + DNS to fixed resolvers only) |
| `egress-guard` container | Applies the egress firewall rules automatically and re-applies them if they disappear; the sensors start only after the rules are in place |
| `admin` container | Ingests the logs read-only and shows statistics, IOCs, SSH transcripts and analysis views (published on **host 127.0.0.1 only**) |

## Features

### HTTP / HTTPS
- Answers **every request** (any method, any path, even malformed) with a page of the active decoy, normally `200 OK`. HEAD gets no body.
- Records: source IP/port, method, request target, path, parsed query, HTTP version, all headers (order preserved), Host, User-Agent, body (first 16 KB as base64, SHA-256/MD5 of the whole body), TLS SNI / version / cipher.
- Non-HTTP bytes (e.g. TLS sent to the plaintext port by scanners) are recorded as `raw` events.
- A self-signed TLS certificate is generated on first start (`TLS_CN` sets the CN). Replace `/data/tls/cert.pem` and `key.pem` to use your own.
- **Decoy sites** (`WEB_DECOY`, switchable at runtime on the admin **Settings** page, no restart):
  - `apache` — the Ubuntu Apache default page (default; `HTTP_RESPONSE_FILE` replaces it).
  - `wordpress` — a fresh WordPress install: front page with "Hello world!", `wp-login.php`, `/wp-admin/` redirect, `xmlrpc.php` (login fault), `/wp-json/` and a user list with `admin`.
  - `portal` — a customer portal sign-in page with password reset.
  - `admin` — an administration console login.
  All pages are static and rendered once at start-up; nothing the client sends is reflected, and logins always fail with "incorrect password" (the submitted credentials are in the logged request body). `WEB_SITE_NAME` sets the site / company name on the pages. Each request event records the decoy that answered it (`decoy`).

### SSH (full emulation)
- Regular SSH clients can log in and get an Ubuntu 22.04-style prompt and shell.
- **No command is ever executed.** More than 150 commands (`ls` `cat` `cd` `uname` `ps` `wget` `curl` `chmod` `crontab` `base64 -d | bash` …) are emulated in Python, display only (no `subprocess` / `os.system` / `eval`).
- File operations (`echo > file`, `cp`, `rm -rf /` …) act on an **in-memory virtual file system per session** that disappears when the session ends. The real file system is never modified.
- `wget` / `curl` / `tftp` / `nc` / `ping` / `ssh` fail as if name resolution failed, so **no outbound traffic happens**. URLs and hosts are still recorded as IOCs.
- Files the attacker creates or tries to run (scripts, binaries) are hashed (SHA-256 / MD5) and stored as samples in `/data/quarantine/<sha256>.bin` (not executable, size-capped).
- Refused and recorded: SFTP / SCP, local/remote port forwarding (targets recorded as IOCs), agent forwarding, X11 forwarding.
- Records: client version, every auth attempt (username, password, public-key fingerprint), each input line, commands and output, created files, download attempts, password changes (`chpasswd` …), crontab persistence attempts, and more.
- Login policy (`SSH_AUTH_MODE`): `any` (everything succeeds) / `list` (only `sensor/credentials.txt`) / `none` (always fail, credential collection only). `SSH_MIN_ATTEMPTS` / `SSH_MAX_ATTEMPTS` make each source IP succeed after a random number of password attempts in that range (counted across its connections for an hour; `1`/`1` = first attempt), so brute-forcers send more credentials before one "works"; the accepted credential keeps working for that IP. The range can also be changed at runtime on the **Settings** page. Auth events record `ip_attempt` and `attempts_needed`. (On Docker Desktop all clients share the gateway address and therefore one counter.)
- SSH host keys are generated once and kept in a volume, so they survive restarts.

### SMB / LDAP / WinRM (Windows services)
Common: the sensor poses as a Windows domain environment (default `CORP` / `corp.local` / host `FS01`). NTLM authentication **only issues a challenge and records the response**: no password verification, no session key derivation, no signing or sealing. Captured Net-NTLMv1/v2 responses are stored in hashcat format (`-m 5500` / `-m 5600`) and can be copied from the admin UI.

**SMB (TCP 445, SMB2 2.0.2 / 2.1)**
- Records: SMB1/SMB2 dialect lists, client GUID and capabilities (tool fingerprints), NTLM user / domain / workstation / hash, anonymous (null) sessions, Kerberos tokens, tree connects (share names), file and named-pipe opens (path, access mask, disposition), IOCTLs (DFS referrals etc.), write data (stored as samples).
- `SMB_AUTH_MODE=guest` (default): after recording the NTLM response the client is accepted as a **guest**, so connections to `C$`, `ADMIN$` etc. and file operations can be observed. **Every file / pipe open is refused with ACCESS_DENIED** (there is no file system and no DCE/RPC). `none` records the credentials and refuses.
- SMB1-only clients (EternalBlue / MS17-010 scanners etc.) have their negotiate recorded and are disconnected (SMB1 is not implemented).
- SMB3 is not offered because it requires signing (the server answers with 2.1 at most).

**LDAP (TCP 389) / LDAPS (TCP 636)**
- Records: simple bind DN and password (cleartext), NTLM via SASL (GSS-SPNEGO / NTLM) and Microsoft Sicily, searches (base DN, scope, **filter decoded back to a string**, requested attributes), contents of modify / add / delete / modDN / compare, extended operations (StartTLS, WhoAmI …).
- The RootDSE returns domain-controller-like values; every other search returns no entries. All write operations are refused with insufficient access rights.
- `LDAP_BIND_MODE`: `any` (default; simple binds succeed so follow-up searches can be observed) / `anonymous` / `none`. NTLM binds are always refused after recording.
- **CLDAP (UDP 389) is deliberately not implemented** (it is abused for DDoS reflection).

**WinRM (TCP 5985 / 5986)**
- Unauthenticated `Identify` requests are answered as Windows Server 2019.
- Basic auth: username and password are recorded. With `WINRM_AUTH_MODE=any` (default) the request is accepted and cmd shell creation, **commands and arguments**, stdin and decoded `powershell -EncodedCommand` payloads are recorded. `whoami` and a few others get plausible canned output; everything else gets "Access is denied." (nothing is executed).
- PowerShell Remoting (PSRP, evil-winrm etc.): the session-creation data is decoded and recorded, then refused.
- Negotiate / NTLM: the NTLM response is recorded and the request refused (the encrypted session could not be decrypted anyway). Kerberos tokens are recorded and refused.
- SOAP is never parsed with an XML parser; fields are extracted with length-bounded regular expressions (immune to XXE / entity expansion).

### Admin UI (http://127.0.0.1:8088/)
- **Dashboard**: a world map of source IPs by country and a source breakdown (share of IPs / events per category — search engine, scanner, cloud, … — and the top hosting providers / ASNs), both from the [source IP lookups](#source-ip-lookups-and-categories); pick a period (24 h, 48 h, 1 week, 2 weeks — the default, 1/3/6 months or a custom range); totals, a stacked timeline of Web / SSH / SMB / LDAP / WinRM activity (hourly, 6-hourly or daily depending on the period), top source IPs, usernames, passwords, credential pairs, SSH commands, HTTP paths, User-Agents, URLs, SSH clients, NTLM users, SMB shares, WinRM commands, recent successful logins.
- **Web analysis**: request list filterable by IP, method, path, Host, UA, Content-Type, attack tag, time range and full-text search over headers/body, with top paths / IPs / UAs. The detail page shows the raw / decoded / double-decoded path, GET parameters (raw and decoded), POST body parameters (form / JSON / multipart down to file names), all headers in received order, a hex dump of the body, and links to the previous/next request from the same IP.
- **Attacker timeline**: pick an IP to see a scatter timeline, request-interval distribution and statistics, hour-of-day distribution, "phases" split by idle time, and every request in time order (with time since the previous request and elapsed time within the phase). SSH / SMB / LDAP / WinRM activity can be overlaid.
- **SMB/LDAP/WinRM**: captured NTLM hashes (hashcat format), cleartext credentials, NTLM users and workstations, SMB shares and files, LDAP filters and base DNs, WinRM commands, and an event list.
- **Rules / Detections / CVEs / LLM-MCP**: see [Detection rules and LLM-assisted detection engineering](#detection-rules-and-llm-assisted-detection-engineering).
- **Events**: filter by protocol, event type, IP and keyword. The detail page shows headers, payload as text and hex dump, and the raw JSON.
- **SSH sessions**: session list and a terminal-style transcript (commands and output).
- **IOCs**: `source_ip` `credential` `username` `password` `password_set` `url` `domain` `ip_in_payload` `sha256` `md5` `user_agent` `ssh_client` `ssh_key` `tls_sni` `forward_target` `ntlm_hash` `ntlm_user` `ntlm_workstation` with counts and first/last seen, exportable as CSV / JSON.
- **Source IPs**: per-IP counts for Web / SSH / SMB / LDAP / WinRM, with category, network and AS. See [Source IP lookups and categories](#source-ip-lookups-and-categories).
- **Networks / ASNs**: activity grouped by registry network (CIDR) or origin AS: IPs, events, detections, SSH sessions, first/last seen, categories and top rules, with a drill-down to the IPs.
- **Delete data**: the Source IP, Attacker timeline and SSH session pages (and Settings) can delete everything stored for one IP or session after a confirmation page with per-table counts; **Reclaim space (VACUUM)** on Settings shrinks the database file afterwards.
- **Settings**: data retention in days (default **30**, `0` = keep forever) and the dashboard's default period. A job in the admin container deletes events, web requests, detections, sessions, per-IP statistics and IOCs older than the retention period every hour (and right after the setting is saved). Rules and settings are never deleted. Raw sensor logs are size-rotated (`LOG_MAX_BYTES` × `LOG_BACKUPS`) and samples are capped (`QUARANTINE_MAX_TOTAL`). `ADMIN_MAX_EVENTS` is an optional hard cap (0 = none).

Times in the analysis views are shown in `ADMIN_TZ` (default `Asia/Tokyo`). Time-range filters take `YYYY-MM-DD` or `YYYY-MM-DD HH:MM`.

### Source IP lookups and categories
Every source IP is looked up automatically and flagged, so that search-engine crawlers, attack-surface scanners (Censys, Shodan, …) and similar known traffic can be told apart from real attacks.

- **What is looked up**: the registry network (RDAP whois: CIDR / range, net name, organisation, country), the origin AS and AS name (Team Cymru IP-to-ASN over DNS), the reverse DNS name with forward confirmation (the name must resolve back to the IP) and whether the IP is a Tor exit (Tor Project DNS exit list). Results are cached per IP for 14 days (Settings → *Source IP lookups*); new IPs are queued as they arrive and **Re-lookup** on the Attacker timeline page refreshes one IP.
- **Categories**: `Search engine`, `Spoofed crawler`, `ASM / scanner`, `Research`, `Tor exit`, `Cloud / hosting`, `Unknown`. They are defined in [`admin/hpadmin/ipcategories.yml`](admin/hpadmin/ipcategories.yml) and match on ASN, CIDR, reverse DNS suffix / pattern, RDAP or AS name and HTTP User-Agent. To add a service, append an entry there and rebuild the admin image; existing IPs are re-categorised automatically.
- **Crawler verification**: search engines count only when the reverse DNS name belongs to the crawler (e.g. `*.googlebot.com`) **and** resolves back to the same IP. An IP that sends a crawler User-Agent without that proof is flagged **Spoofed crawler**. Reverse-DNS matches for scanners also need forward confirmation; User-Agent-only matches are shown as "(unverified)".
- **Where it shows**: category badges on Events, Source IPs, Attacker timeline, SSH sessions and the Networks / ASNs pages. Events, Source IPs, Networks and ASNs have a category filter and "Hide" checkboxes (e.g. hide search engines and scanners). The category of an IP can be set manually on its Attacker timeline page; the manual choice is stored separately and always wins.
- **Isolation**: the admin UI still has no internet access. Lookups run in the separate `enricher` container (same image, non-root, read-only, no ports) that exchanges JSON files with the admin UI through the `enrich-sync` volume. `egress-guard` limits its network (`hp-enr0`) to outbound TCP 443 to public addresses and DNS to the resolvers in `ENRICH_DNS` (default `1.1.1.1,9.9.9.9`); the container has no system resolver. HTTPS goes only to `data.iana.org` and the five RIR RDAP servers (`rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net`, `rdap.afrinic.net`) with TLS verification, size caps and redirects only between those hosts. Nothing but the IP is sent (plus, for forward confirmation, the reverse DNS name the IP itself returned). All answers are treated as untrusted: they are type-checked and length-limited in both containers and shown as escaped text, never as links.
- Deleting an IP's data also deletes its lookup result and automatic category; the retention job removes them together with the IP's statistics. A manual category is kept. `ENRICH_ENABLED=false` stops new lookups.

## Detection rules and LLM-assisted detection engineering

Every event is evaluated against the enabled detection rules as it is ingested.

### Official rules and local rules
- **Official rules** live in [`rules/`](rules/) (one YAML file per rule, with embedded tests) and are shared through this repository. The admin UI loads them on start and reloads them whenever the files change, so `git pull` is all it takes to get new or improved rules. Official rules are read-only in the UI; you can **disable** any of them locally (the choice survives updates) or **copy** one into a local rule to tweak it.
- **Updating only the rules**: **Rules → Update official rules → Check for updates** fetches the latest `rules/` from GitHub (`RULES_REPO` / `RULES_BRANCH`) without updating the software. The page shows the source commit, a per-file diff and the validation result; **Apply** is only possible when every rule passes the same checks as CI (syntax, RE2, metadata, embedded tests, sensitive data). The previous set is backed up and can be restored with one click (last 10 kept). Failed checks or downloads leave the active rules untouched.
  - The download runs in a separate `rules-updater` container (same image, non-root, read-only, no ports) on its own network, which `egress-guard` limits to outbound TCP 443. It only contacts `api.github.com` and `codeload.github.com` with TLS verification, refuses redirects, caps sizes and copies only regular `rules/<service>/<name>.yml` files out of the archive. The sensors stay fully cut off from the internet.
  - After `git pull` and `docker compose up -d --build`, the repository's bundled `rules/` is installed automatically when it changed (also with a backup).
- **Local rules** are created in the UI or proposed by an LLM and stay in your installation's database.
- To share a local rule, click **PR ↗** in the rule list (or **Contribute** on the rule page): enter your author name and a description, the page runs the same checks as CI, and **Open pull request on GitHub** opens GitHub's "create new file" page with `rules/<service>/<name>.yml` and its content pre-filled (GitHub forks the repository for non-collaborators; choose *Propose new file* → *Create pull request*). No GitHub token is stored in the honeypot and it makes no outbound request; your browser does it. Long rules fall back to a copy box plus a pre-filled file name. `RULES_CONTRIB_REPO` changes the target repository. Several rules at once: when enabled local rules have not been contributed yet, the Dashboard shows a banner; **Send as pull request** lists them all ticked, you untick what you do not want to share, and the next page has one **Open PR ↗** link per rule (one pull request each) plus *Mark as submitted*. Rules can also be marked as already submitted or "don't ask again"; rules that reach the official set (same id or the same detection logic) drop out automatically. From a clone: `./scripts/export-rules.sh`. Exports never include captured data: rules that reference attacker IPs, credentials, hashes or e-mail addresses are refused, and generated test events are redacted. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/rule-guide.md](docs/rule-guide.md). CI validates every rule (`scripts/validate_rules.py`). Matches are listed on **Detections**, rules on **Rules**, and **CVEs** shows which CVEs are covered and how often they fired.

### Rule format: a Sigma subset
Rules are written in a subset of [Sigma](https://github.com/SigmaHQ/sigma) (YAML) instead of Suricata/Snort:

- The honeypot produces structured events (decoded HTTP requests, SSH commands, SMB opens, LDAP filters, WinRM commands), not packets. Sigma is the open standard for detections on events; Suricata/Snort describe packets and flows and cannot express e.g. "an LDAP search with this filter" or "a decoded PowerShell command".
- One syntax covers every protocol, and fields are named after the event fields (`path_decoded`, `header.user-agent`, `command`, `filter`, `decoded_powershell` …).
- CVE and MITRE ATT&CK references are native tags (`cve.2021-44228`, `attack.t1190`), which drive the CVE view.
- It is easy for both people and LLMs to read, write and review, and rules can be shared with SIEM pipelines that already use Sigma.

```yaml
title: Log4Shell JNDI lookup in HTTP request
logsource: {product: obscura, service: http, category: request}   # service: http|ssh|smb|ldap|winrm|any
detection:
  jndi:                                  # a list of maps = OR, a map = AND of its fields
    - target|contains: '${jndi:'
    - headers_text|contains: '${jndi:'
    - body|contains: '${jndi:'
  condition: jndi                        # and / or / not / ( ) / 1 of sel* / all of them
level: critical                          # informational|low|medium|high|critical
tags: [cve.2021-44228, attack.t1190]
```

Modifiers: `contains` `startswith` `endswith` `re` `cidr` `all` `exists` (string matching is case-insensitive). The full field list is on the **LLM/MCP** page.

Safety of the engine: YAML is loaded with `safe_load` and size-limited; regular expressions run on **RE2** (linear time, no ReDoS); values, selections and condition depth are bounded; evaluation only compares strings. Every save runs a **validation + backtest** over recent events (`RULE_BACKTEST_EVENTS`, default 20 000) that reports the match count, distinct IPs and flags **noisy** rules (more than `RULE_NOISY_RATIO` of in-scope events).

Rule states: `proposed` → `enabled` / `rejected`, and `enabled` ⇄ `disabled`. Rules can be created, tested, edited, approved and deleted on the **Rules** page (POST forms protected by a loopback Origin check and a CSRF token).

### MCP interface
The admin app exposes an [MCP](https://modelcontextprotocol.io) server at `http://127.0.0.1:${ADMIN_PORT}/mcp` (Streamable HTTP). It is reachable on 127.0.0.1 only and requires `Authorization: Bearer <MCP_TOKEN>` (generated on first start and shown on the **LLM/MCP** page; set `MCP_TOKEN` to choose one, `MCP_ENABLED=false` to turn it off).

| Tool | Purpose |
|---|---|
| `overview` | event counts by protocol/event, rule status, recent detections |
| `uncovered_patterns` | groups recent events that **no rule detects yet**, ranked by distinct source IPs |
| `search_events`, `get_event`, `top_values` | inspect observations |
| `list_rules`, `get_rule`, `list_detections` | existing coverage |
| `rule_schema` | syntax, fields, modifiers and an example |
| `test_rule` | validate + backtest without storing |
| `propose_rule` | store a rule as `proposed` (or `enabled` when auto-approval allows it) |

The LLM can only read, test and propose. It cannot enable, disable or delete rules, and it has no other capabilities. Attacker-controlled values are returned inside `untrusted` objects, stripped of control/bidi characters and truncated, and the server instructions tell the model to treat them as data only (prompt-injection defence).

Connect Claude Code:

```bash
claude mcp add --transport http obscura http://127.0.0.1:8088/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

### Automatic loop (attack → LLM → rule)
`scripts/llm-rule-loop.sh` runs one headless pass with Claude Code: `uncovered_patterns` → inspect → write rule → `test_rule` → `propose_rule`, and saves a summary under `llm-loop-logs/`. The model is given **only** the Obscura MCP tools (no shell, files or web).

```bash
SINCE_HOURS=24 ./scripts/llm-rule-loop.sh
```

Schedule it with cron on Linux (`0 */6 * * * cd /path/to/repo && SINCE_HOURS=6 ./scripts/llm-rule-loop.sh`) or with launchd on macOS (`scripts/com.obscura.rule-loop.plist.example`). Claude Code must be logged in (`claude` → `/login`) or have `ANTHROPIC_API_KEY` set. Any other MCP client can run the same loop with the `detection_loop` prompt.

`RULE_AUTO_APPROVE=false` (default): LLM rules wait for a person to approve them on the **Rules** page. `true`: a proposed rule is enabled immediately when it validates, matches at least one observed event and is not noisy; everything else still waits for review.

## Screenshots

Real data from a test sensor (attacker IPs, credentials and URLs are shown as captured).

**Dashboard: totals and activity.** Pick a period (24 hours to 6 months, or a custom range). The tiles count events, web requests, SSH connections / commands, Windows-protocol connections and detections. The Activity chart stacks Web / SSH / SMB / LDAP / WinRM per hour, 6 hours or day; hover a bar for the numbers.

![Dashboard: totals and activity](docs/screenshots/dashboard-activity.jpg)

**Dashboard: where attacks come from.** A world map of source IPs per country (from the whois / RDAP lookups) with the top countries (each links to the filtered Source IP list), and the source breakdown: share of IPs and events per category (search engine, scanner, cloud, …) and the top hosting providers / ASNs.

![Dashboard: countries and source breakdown](docs/screenshots/dashboard-sources.jpg)

**Networks.** Source IPs grouped by registry network (ASNs work the same way per AS), with IPs, events, detections, SSH sessions, categories and the rules they hit. "Hide" removes known search engines, scanners or clouds so that real attackers stand out; click a network to see its IPs.

![Networks](docs/screenshots/networks.jpg)

**Web request analysis.** Filter HTTP/HTTPS requests by source IP, method, path, Host, User-Agent, Content-Type, attack tag, time or full text; the panels show the top paths, IPs and methods. *Timeline for this source* opens the attacker timeline for the IP.

![Web request analysis](docs/screenshots/web-analysis.jpg)

**SSH session.** The emulated terminal transcript of a session: what the attacker typed and what the fake shell answered (here a bot that probes the architecture, tries to download a binary and then writes it with `echo -e "\x.."`). Nothing is executed and downloads always fail. **Delete data** removes everything stored for the session.

![SSH session](docs/screenshots/ssh-session.jpg)

**Detection rules.** Official and local Sigma-style rules with level, service, ATT&CK tags, hits and last hit. Filter by status, CVE, service, level or source, enable / disable rules, review rules proposed by an LLM, and **Update official rules** to fetch the latest rule set from GitHub.

![Detection rules](docs/screenshots/rules.jpg)

**Source IPs.** Every source IP with its category, network / AS and counts per protocol; sort by total, last seen, SSH attempts or web requests, filter by country or category. The links on each row open its timeline (with whois details, manual category and data deletion), events and SSH sessions.

![Source IPs](docs/screenshots/source-ips.jpg)

## Setup

Requirements: Docker Engine 24+ and Docker Compose v2.

```bash
cp .env.example .env
vi .env            # set ports, ADMIN_PASSWORD etc.
docker compose up -d --build

# confirm the sensors cannot reach the outside
./scripts/verify-egress.sh
```

### Installation from pre-built images (GHCR)
GitHub Actions (`.github/workflows/docker-publish.yml`) publishes three images on every push to `main` and every release tag (`1.2.3` or `v1.2.3`):
`ghcr.io/sixbyte/obscura-attack-intelligence-sensor`, `-admin` and `-egress-guard` (tags: `latest` = newest `main`, `X.Y.Z`, `X.Y`, `sha-…`).
`docker-compose.release.yml` is the same stack as `docker-compose.yml`, but pulls these images instead of building them.

```bash
git clone https://github.com/sixbyte/Obscura-Attack-Intelligence.git obscura && cd obscura
./scripts/install.sh                    # latest images
./scripts/install.sh --version 1.2.0    # or pin a release (images, rules/ and scripts of that tag)
```

`install.sh` is idempotent: it switches the checkout to the requested release (skipped when there are local changes), creates `.env` from `.env.example` with a generated `ADMIN_PASSWORD` (existing values are never overwritten) and sets `HP_VERSION`, runs `docker compose pull` / `up -d` with `docker-compose.release.yml`, waits until `egress-guard` has applied the firewall rules (it does that automatically; the sensors only start after it) and runs `scripts/verify-egress.sh`. Review `.env` (ports, `BIND_ADDR`) before exposing the sensors. By hand:

```bash
cp .env.example .env && vi .env         # HP_VERSION=latest or X.Y.Z, ADMIN_PASSWORD, ports
export COMPOSE_FILE=docker-compose.release.yml
docker compose pull && docker compose up -d
./scripts/verify-egress.sh
```

- **Pin a version** (`HP_VERSION=1.2.0`) on production hosts so an update only happens when you change it; `latest` follows `main`. Keep the checkout on the same tag, because `rules/` and the scripts are taken from it. Update: `./scripts/install.sh --version <new>`.
- **Switching an existing source install** (`docker compose up -d --build`) to the images keeps all data: the compose project name and volumes are the same. Run `docker compose -f docker-compose.release.yml up -d` once (or set `COMPOSE_FILE`), and keep using that file afterwards.
- **Making the images public**: GHCR packages start private. On GitHub open your profile → **Packages** → each `obscura-attack-intelligence-*` package → **Package settings** → **Change visibility** → **Public**. In the same page, **Manage Actions access** should list this repository with *Write* (it does when the package was created by this repository's workflow), and **Connect repository** links the package to the repository page. Private images need `docker login ghcr.io` with a token that has `read:packages`.
- Releases created before the workflow existed (e.g. `1.0.0`) have no images; use `latest` or a newer tag.

### Egress blocking (automatic)
The `egress-guard` service applies the egress rules every time the stack starts, so **no manual step is needed after cloning, rebooting or restarting Docker / Docker Desktop**.

- It runs in the Docker host's network namespace (`network_mode: host`). On Linux that is the host itself; on Docker Desktop (macOS / Windows) it is the Docker VM, so the same setup works everywhere.
- It detects whether dockerd uses the nf_tables or the legacy iptables backend and uses the same one.
- It checks the rules every `EGRESS_CHECK_INTERVAL` seconds (default 30) and re-applies them if they were removed (e.g. by a firewall reload).
- The `rules-updater` network (`hp-upd0`) may open outbound TCP 443 only; the `enricher` network (`hp-enr0`) outbound TCP 443 to public addresses plus DNS to `ENRICH_DNS`. After changing `ENRICH_DNS`, restart the guard: `docker compose up -d --force-recreate egress-guard enricher`.
- **Fail closed**: `sensor`, `winsensor` and `admin` depend on `egress-guard` being healthy, so they do not start until the rules are in place.
- It only has `NET_ADMIN` / `NET_RAW`, a read-only root filesystem and no published ports; it never receives attacker traffic.
- Stopping the stack leaves the rules in place. To remove them manually: `sudo ./scripts/egress-firewall.sh remove` (on Docker Desktop, run it inside the VM as shown under Operational notes).

`scripts/egress-firewall.sh apply|remove|status|check` can still be used by hand.

### Ports
Host ports are configurable in `.env` (`HTTP_PORT` `HTTPS_PORT` `SSH_PORT` `SMB_PORT` `LDAP_PORT` `LDAPS_PORT` `WINRM_PORT` `WINRMS_PORT`). Inside the containers everything listens on unprivileged ports (8080 / 8443 / 2222 / 4445 / 10389 / 10636 / 5985 / 5986).
If the real sshd uses port 22, **move it to another port and confirm you can log in there first**, then set `SSH_PORT=22`.

### Accessing the admin UI
By default the admin UI is published only on the host's `127.0.0.1:${ADMIN_PORT}`. Use an SSH tunnel to view it remotely:

```bash
ssh -L 8088:127.0.0.1:8088 <real-sshd-user>@<server> -p <real-sshd-port>
# then open http://127.0.0.1:8088/ in your local browser
```

If `ADMIN_PASSWORD` is empty, a password is generated on first start and shown in `docker compose logs admin` (it is also stored in the `admin-data` volume).

### Admin UI on the network (optional)
By default the admin UI is published on `127.0.0.1` only (`ADMIN_BIND=127.0.0.1`); an SSH tunnel is the safest way to reach it. To publish it on the network:

1. In `.env` set `ADMIN_BIND=0.0.0.0` (or one interface address) and `ADMIN_ALLOWED_HOSTS` to the name(s) / IP(s) you will type in the browser, e.g. `ADMIN_ALLOWED_HOSTS=admin.example.com,203.0.113.5`. Other Host headers are refused with 421 (DNS-rebinding protection), so without this list nothing from the network gets in.
2. Restrict who may connect: either `ADMIN_ALLOW_CIDRS=198.51.100.10/32,2001:db8::/48` in `.env`, or **Settings → Admin UI access** (one IP/CIDR per line). The check runs on every request before the password (403 otherwise); loopback is always allowed; both lists are merged; both empty = no source restriction. The page shows the address it sees for you and refuses to save a list that would lock you out.
3. `docker compose up -d` (or `./scripts/install.sh --admin-bind 0.0.0.0` on a new install - it never changes an existing `ADMIN_BIND` silently).
4. Put TLS in front. Basic auth over plain HTTP sends the password in clear text, and the UI shows a warning banner when it is used that way. Example with Caddy on the same host (keep `ADMIN_BIND=127.0.0.1`, publish only Caddy):

   ```
   admin.example.com {
       reverse_proxy 127.0.0.1:8088
   }
   ```
   With a proxy in front, set `ADMIN_ALLOWED_HOSTS=admin.example.com` and, so that the allowlist sees real client addresses, `ADMIN_TRUSTED_PROXIES` to the address the proxy connects from (shown as "Your address" in Settings, typically the Docker gateway such as `172.31.251.1`). `X-Forwarded-For` is ignored unless the peer is a trusted proxy.

- **Client addresses**: the allowlist uses the TCP peer address. On Linux, connections from other hosts keep their real address; connections from the host itself and everything on Docker Desktop arrive from the Docker gateway. Settings warns when that happens - then restrict access with the host firewall, e.g. `iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8088 ! -s 198.51.100.10 -j DROP` (Docker bypasses ufw for published ports).
- **Failed logins** are throttled per client address (10 per 5 minutes, plus a global cap).
- **Lost access?** `docker compose exec admin python -m hpadmin.cli reset-allowlist` removes the Settings list, or add your address to `ADMIN_ALLOW_CIDRS` and run `docker compose up -d admin`. Going back to `ADMIN_BIND=127.0.0.1` always works through an SSH tunnel.

## Security design

| Threat | Mitigation |
|---|---|
| Host compromise through the honeypot | All commands are emulated in Python. No execution APIs (subprocess / eval / exec / outbound sockets). The virtual FS lives in memory only |
| Container escape / privilege escalation | Non-root users (UID 10001/10002), `read_only` root FS, `cap_drop: ALL`, `no-new-privileges`, Docker default seccomp, `/tmp` mounted `noexec,nosuid,nodev`, `pids_limit`, memory and CPU limits, core dumps disabled, pip/apt removed from the runtime image |
| Being used as a pivot (outbound attacks, C2) | Sensor networks have NAT (masquerade) and inter-container traffic disabled, and DNS disabled. The `egress-guard` service additionally drops new outbound connections in the host firewall (replies are allowed) and the sensors only start once those rules exist |
| External access to the admin UI | Published on 127.0.0.1 by default. Host header must be a loopback name or listed in `ADMIN_ALLOWED_HOSTS` (DNS rebinding); optional source-IP allowlist checked before authentication (loopback always allowed, self-lockout refused, X-Forwarded-For only from trusted proxies); Basic auth with constant-time comparison and per-address throttling; warning banner for plain HTTP over the network |
| XSS etc. in the admin UI | Jinja2 autoescaping; control, bidi and zero-width characters are made visible (e.g. `‮`); attacker data is never used as a link or attribute URL; no JavaScript at all and a CSP that forbids scripts; `X-Frame-Options: DENY`; the only state-changing requests (rule management) are POST forms that must be same-origin (`Sec-Fetch-Site`, Origin/Referer matching the admin's own loopback host:port) and carry a CSRF token |
| CSV injection | Cells starting with `=` `+` `-` `@` are prefixed with `'` |
| Disk exhaustion / DoS | Log rotation (default 50 MB × 6), per-field length caps, HTTP header 32 KB / body 1 MB caps, connection timeouts, concurrent connection limits (global and per IP), SSH session / idle / command limits, virtual FS 4 MB per session, samples capped at 200 MB total, admin DB pruned beyond the maximum event count |
| Parser attacks on SMB / LDAP / WinRM | Minimal in-house implementations with length/offset checks on every field. Frame caps (SMB 256 KB, LDAP 128 KB, WinRM header 16 KB / body 512 KB), LDAP filters limited to depth 24 and 600 nodes, per-connection command and time limits, no XML parser, no large server stacks such as impacket |
| Compromise through the Windows services | There are no files, pipes, DCE/RPC or command execution (everything is refused or answered with canned output). Separate container and network (`hp-win0`, no NAT) from both the HTTP/SSH sensor and the admin UI |
| ReDoS | The fake shell's `grep` uses substring matching only; detection rules use RE2 (linear time) |
| Prompt injection via attacker data (LLM loop) | MCP returns attacker data in `untrusted` envelopes, sanitised and truncated; the LLM only has read / test / propose tools (no shell, file or web access in the provided loop); LLM rules are validated and backtested and, by default, need human approval |
| Abuse of the MCP / rule endpoints | 127.0.0.1 only, bearer token (MCP) or Basic auth + CSRF token + loopback Origin (rule forms), shared lockout after repeated failures, request size 256 KB |
| Hostile whois / reverse DNS data | Looked up in the separate `enricher` container (egress limited to HTTPS to public addresses and DNS to fixed resolvers); bounded DNS / JSON parsing, field validation and length limits in both containers, escaped display, no automatic links; spoofed PTR names only count when forward-confirmed |
| Spill-over from a compromised sensor to the admin UI | The admin container is on a separate network, not reachable from the sensors. Logs are mounted read-only; invalid JSON and oversized lines are discarded |

### Operational notes
- A honeypot invites attacks. Run it on a dedicated VM / server **separated from production systems and data**.
- Docker-published ports bypass host firewalls such as ufw. The admin UI is limited to 127.0.0.1, but close unneeded ports on the host as well.
- iptables rules are lost on reboot (and when Docker Desktop restarts); `egress-guard` re-applies them automatically when the stack starts (`restart: unless-stopped`).
- Stored samples (`quarantine/` in the sensor volumes) may be malware. Handle them with care. The admin UI deliberately offers no way to download them.
- **Docker Desktop for Mac**: ports below 1024 (445 / 389 / 636 …) published on `127.0.0.1` were observed to be reachable from the LAN. On a laptop use host ports ≥ 1024 in `.env` (e.g. `SMB_PORT=4445` `LDAP_PORT=10389` `LDAPS_PORT=10636`). Docker Desktop also records every source IP as the Docker gateway. To run `egress-firewall.sh` by hand, run it inside the Docker VM:
  `docker run --rm --privileged --pid host -i alpine nsenter -t 1 -m -u -n -i bash -s apply < scripts/egress-firewall.sh`
- When testing from the host itself (e.g. `curl http://127.0.0.1:80/`) the source IP is recorded as the Docker gateway (e.g. 172.31.250.1). Traffic from outside records the real source IP.

## Layout

```
docker-compose.yml            containers, networks, hardening
.env.example                  configuration
sensor/hp/web.py              HTTP/HTTPS honeypot
sensor/hp/ssh_server.py       SSH server (asyncssh)
sensor/hp/fakeshell.py        emulated shell and commands
sensor/hp/vfs.py              in-memory virtual file system
sensor/hp/eventlog.py         JSONL log (rotation, truncation), sample quarantine, connection limits
sensor/hp/winmain.py          entry point of the Windows-service sensor (winsensor container)
sensor/hp/ntlm.py             NTLM challenge issuing and response capture (hashcat format)
sensor/hp/smb.py              SMB2 honeypot
sensor/hp/ldap.py             LDAP/LDAPS honeypot (BER parsing, filter decoding)
sensor/hp/winrm.py            WinRM honeypot (WS-Management)
sensor/credentials.txt        credentials accepted when SSH_AUTH_MODE=list
admin/hpadmin/ingest.py       log ingestion and IOC extraction (SQLite)
admin/hpadmin/webanalysis.py  web request parsing, attack tags, timeline maths
admin/hpadmin/app.py          admin UI (aiohttp + Jinja2)
admin/hpadmin/rules.py        detection rule engine (Sigma subset, RE2)
admin/hpadmin/detect.py       rule storage, validation/backtest, detection
admin/hpadmin/ruleviews.py    Rules / Detections / CVEs / MCP setup pages
admin/hpadmin/mcp.py          MCP server (tools for LLM detection engineering)
scripts/llm-rule-loop.sh      headless LLM detection loop (Claude Code)
scripts/export-rules.sh       export local rules into rules/ for a pull request
scripts/validate_rules.py     rule validator (syntax, tests, sensitive data) used by CI
admin/hpadmin/contrib.py      rule export, redaction and embedded rule tests
admin/hpadmin/officialset.py  active official rule set: bundle install, GitHub updates, diff, apply, rollback
admin/hpadmin/updater.py      rules-updater container (fetches rules/ from GitHub)
admin/hpadmin/enricher.py     enricher container (RDAP, reverse DNS, ASN, Tor exit lookups)
admin/hpadmin/dnsclient.py    minimal DNS client used by the enricher
admin/hpadmin/ipcat.py        lookup queue / results, IP categorisation
admin/hpadmin/ipcategories.yml  source IP categories (search engines, scanners, clouds, ...)
admin/hpadmin/ipviews.py      Networks / ASNs pages, category override, re-lookup
admin/hpadmin/access.py       admin exposure: allowed Host names, source-IP allowlist, login throttling
admin/hpadmin/cli.py          maintenance commands (reset-allowlist)
admin/hpadmin/datadelete.py   delete the stored data of one IP or session, VACUUM
admin/hpadmin/dashgeo.py      Dashboard world map and source breakdown
admin/hpadmin/worldmap.json   country shapes for the map (Natural Earth 1:110m, public domain)
scripts/build_worldmap.py     regenerates worldmap.json from Natural Earth GeoJSON
rules/                        official detection rules (one YAML file per rule)
docs/rule-guide.md            how to write rules
.github/                      CI workflow, PR and issue templates
scripts/egress-firewall.sh    egress-blocking firewall rules (apply / remove / status / check)
scripts/egress-guard.sh       entry point of the egress-guard service (apply + periodic re-check)
scripts/Dockerfile.egress-guard  image for the egress-guard service
scripts/verify-egress.sh      egress check
scripts/install.sh            install / update from the GHCR images (docker-compose.release.yml)
docker-compose.release.yml    the stack with pre-built images instead of local builds
tests/                        robustness tests (fake shell, web analysis, SMB/LDAP/WinRM parsers) and escaping tests
```

## Reading the logs directly

```bash
docker compose exec admin sh -c 'tail -f /sensor/logs/events.jsonl'      # HTTP/HTTPS/SSH
docker compose exec admin sh -c 'tail -f /sensor/winlogs/events.jsonl'   # SMB/LDAP/WinRM
```

Each line is one JSON event (`ts` `sensor` `proto` `event` `src_ip` …). Forward these files to ship events to a SIEM.

## Tests

```bash
pip install pytest asyncssh cryptography jinja2 aiohttp PyYAML google-re2
python -m pytest -q tests
```
