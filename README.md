# Obscura Attack Intelligence

A honeypot that observes attacks against HTTP / HTTPS / SSH / SMB / LDAP / WinRM, plus an admin UI for analysing them. It is a low-to-medium interaction honeypot that runs with Docker on Linux.

> The product name appears only in the admin UI. It is never included in anything an attacker can see (banners, headers, certificates).

| Component | Role |
|---|---|
| `sensor` container | Listens on HTTP / HTTPS / SSH and records every interaction as JSON Lines |
| `winsensor` container | Listens on SMB / LDAP / LDAPS / WinRM (HTTP/HTTPS) — same image, separate container, network and log |
| `egress-guard` container | Applies the egress firewall rules automatically and re-applies them if they disappear; the sensors start only after the rules are in place |
| `admin` container | Ingests the logs read-only and shows statistics, IOCs, SSH transcripts and analysis views (published on **host 127.0.0.1 only**) |

## Features

### HTTP / HTTPS
- Answers **every request with `200 OK`** (any method, any path, even malformed). HEAD gets no body.
- Records: source IP/port, method, request target, path, parsed query, HTTP version, all headers (order preserved), Host, User-Agent, body (first 16 KB as base64, SHA-256/MD5 of the whole body), TLS SNI / version / cipher.
- Non-HTTP bytes (e.g. TLS sent to the plaintext port by scanners) are recorded as `raw` events.
- A self-signed TLS certificate is generated on first start (`TLS_CN` sets the CN). Replace `/data/tls/cert.pem` and `key.pem` to use your own.
- The response body imitates the Ubuntu Apache default page.

### SSH (full emulation)
- Regular SSH clients can log in and get an Ubuntu 22.04-style prompt and shell.
- **No command is ever executed.** More than 150 commands (`ls` `cat` `cd` `uname` `ps` `wget` `curl` `chmod` `crontab` `base64 -d | bash` …) are emulated in Python, display only (no `subprocess` / `os.system` / `eval`).
- File operations (`echo > file`, `cp`, `rm -rf /` …) act on an **in-memory virtual file system per session** that disappears when the session ends. The real file system is never modified.
- `wget` / `curl` / `tftp` / `nc` / `ping` / `ssh` fail as if name resolution failed, so **no outbound traffic happens**. URLs and hosts are still recorded as IOCs.
- Files the attacker creates or tries to run (scripts, binaries) are hashed (SHA-256 / MD5) and stored as samples in `/data/quarantine/<sha256>.bin` (not executable, size-capped).
- Refused and recorded: SFTP / SCP, local/remote port forwarding (targets recorded as IOCs), agent forwarding, X11 forwarding.
- Records: client version, every auth attempt (username, password, public-key fingerprint), each input line, commands and output, created files, download attempts, password changes (`chpasswd` …), crontab persistence attempts, and more.
- Login policy (`SSH_AUTH_MODE`): `any` (everything succeeds) / `list` (only `sensor/credentials.txt`) / `none` (always fail, credential collection only). `SSH_MIN_ATTEMPTS` makes login succeed from the Nth attempt.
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
- **Dashboard**: totals and 24-hour counts, 48-hour timeline, top source IPs, usernames, passwords, credential pairs, SSH commands, HTTP paths, User-Agents, URLs, SSH clients, NTLM users, SMB shares, WinRM commands, recent successful logins.
- **Web analysis**: request list filterable by IP, method, path, Host, UA, Content-Type, attack tag, time range and full-text search over headers/body, with top paths / IPs / UAs. The detail page shows the raw / decoded / double-decoded path, GET parameters (raw and decoded), POST body parameters (form / JSON / multipart down to file names), all headers in received order, a hex dump of the body, and links to the previous/next request from the same IP.
- **Attacker timeline**: pick an IP to see a scatter timeline, request-interval distribution and statistics, hour-of-day distribution, "phases" split by idle time, and every request in time order (with time since the previous request and elapsed time within the phase). SSH / SMB / LDAP / WinRM activity can be overlaid.
- **SMB/LDAP/WinRM**: captured NTLM hashes (hashcat format), cleartext credentials, NTLM users and workstations, SMB shares and files, LDAP filters and base DNs, WinRM commands, and an event list.
- **Events**: filter by protocol, event type, IP and keyword. The detail page shows headers, payload as text and hex dump, and the raw JSON.
- **SSH sessions**: session list and a terminal-style transcript (commands and output).
- **IOCs**: `source_ip` `credential` `username` `password` `password_set` `url` `domain` `ip_in_payload` `sha256` `md5` `user_agent` `ssh_client` `ssh_key` `tls_sni` `forward_target` `ntlm_hash` `ntlm_user` `ntlm_workstation` with counts and first/last seen, exportable as CSV / JSON.
- **Source IPs**: per-IP counts for Web / SSH / SMB / LDAP / WinRM.

Times in the analysis views are shown in `ADMIN_TZ` (default `Asia/Tokyo`).

## Setup

Requirements: Docker Engine 24+ and Docker Compose v2.

```bash
cp .env.example .env
vi .env            # set ports, ADMIN_PASSWORD etc.
docker compose up -d --build

# confirm the sensors cannot reach the outside
./scripts/verify-egress.sh
```

### Egress blocking (automatic)
The `egress-guard` service applies the egress rules every time the stack starts, so **no manual step is needed after cloning, rebooting or restarting Docker / Docker Desktop**.

- It runs in the Docker host's network namespace (`network_mode: host`). On Linux that is the host itself; on Docker Desktop (macOS / Windows) it is the Docker VM, so the same setup works everywhere.
- It detects whether dockerd uses the nf_tables or the legacy iptables backend and uses the same one.
- It checks the rules every `EGRESS_CHECK_INTERVAL` seconds (default 30) and re-applies them if they were removed (e.g. by a firewall reload).
- **Fail closed**: `sensor`, `winsensor` and `admin` depend on `egress-guard` being healthy, so they do not start until the rules are in place.
- It only has `NET_ADMIN` / `NET_RAW`, a read-only root filesystem and no published ports; it never receives attacker traffic.
- Stopping the stack leaves the rules in place. To remove them manually: `sudo ./scripts/egress-firewall.sh remove` (on Docker Desktop, run it inside the VM as shown under Operational notes).

`scripts/egress-firewall.sh apply|remove|status|check` can still be used by hand.

### Ports
Host ports are configurable in `.env` (`HTTP_PORT` `HTTPS_PORT` `SSH_PORT` `SMB_PORT` `LDAP_PORT` `LDAPS_PORT` `WINRM_PORT` `WINRMS_PORT`). Inside the containers everything listens on unprivileged ports (8080 / 8443 / 2222 / 4445 / 10389 / 10636 / 5985 / 5986).
If the real sshd uses port 22, **move it to another port and confirm you can log in there first**, then set `SSH_PORT=22`.

### Accessing the admin UI
The admin UI is published only on the host's `127.0.0.1:${ADMIN_PORT}`. Use an SSH tunnel to view it remotely:

```bash
ssh -L 8088:127.0.0.1:8088 <real-sshd-user>@<server> -p <real-sshd-port>
# then open http://127.0.0.1:8088/ in your local browser
```

If `ADMIN_PASSWORD` is empty, a password is generated on first start and shown in `docker compose logs admin` (it is also stored in the `admin-data` volume).

## Security design

| Threat | Mitigation |
|---|---|
| Host compromise through the honeypot | All commands are emulated in Python. No execution APIs (subprocess / eval / exec / outbound sockets). The virtual FS lives in memory only |
| Container escape / privilege escalation | Non-root users (UID 10001/10002), `read_only` root FS, `cap_drop: ALL`, `no-new-privileges`, Docker default seccomp, `/tmp` mounted `noexec,nosuid,nodev`, `pids_limit`, memory and CPU limits, core dumps disabled, pip/apt removed from the runtime image |
| Being used as a pivot (outbound attacks, C2) | Sensor networks have NAT (masquerade) and inter-container traffic disabled, and DNS disabled. The `egress-guard` service additionally drops new outbound connections in the host firewall (replies are allowed) and the sensors only start once those rules exist |
| External access to the admin UI | Published on 127.0.0.1 only. Requests whose Host header is not a loopback name are rejected (DNS rebinding), Basic auth with constant-time comparison and lockout after repeated failures |
| XSS etc. in the admin UI | Jinja2 autoescaping; control, bidi and zero-width characters are made visible (e.g. `‮`); attacker data is never used as a link or attribute URL; no JavaScript at all and a CSP that forbids scripts; `X-Frame-Options: DENY`; GET/HEAD only (no state changes, so no CSRF surface) |
| CSV injection | Cells starting with `=` `+` `-` `@` are prefixed with `'` |
| Disk exhaustion / DoS | Log rotation (default 50 MB × 6), per-field length caps, HTTP header 32 KB / body 1 MB caps, connection timeouts, concurrent connection limits (global and per IP), SSH session / idle / command limits, virtual FS 4 MB per session, samples capped at 200 MB total, admin DB pruned beyond the maximum event count |
| Parser attacks on SMB / LDAP / WinRM | Minimal in-house implementations with length/offset checks on every field. Frame caps (SMB 256 KB, LDAP 128 KB, WinRM header 16 KB / body 512 KB), LDAP filters limited to depth 24 and 600 nodes, per-connection command and time limits, no XML parser, no large server stacks such as impacket |
| Compromise through the Windows services | There are no files, pipes, DCE/RPC or command execution (everything is refused or answered with canned output). Separate container and network (`hp-win0`, no NAT) from both the HTTP/SSH sensor and the admin UI |
| ReDoS | The fake shell's `grep` uses substring matching only, no regular expressions |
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
scripts/egress-firewall.sh    egress-blocking firewall rules (apply / remove / status / check)
scripts/egress-guard.sh       entry point of the egress-guard service (apply + periodic re-check)
scripts/Dockerfile.egress-guard  image for the egress-guard service
scripts/verify-egress.sh      egress check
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
pip install pytest asyncssh cryptography jinja2 aiohttp
python -m pytest -q tests
```
