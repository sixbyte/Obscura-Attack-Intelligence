# Contributing to Obscura Attack Intelligence

Thanks for helping! The most valuable contributions are **detection rules** built from what your honeypot sees. Code fixes and new protocol emulations are welcome too.

## How official rules and your local rules fit together

| | Official rules | Local rules |
|---|---|---|
| Where | `rules/` in this repository | the admin database of your installation |
| Who changes them | pull requests, reviewed by maintainers | you, in the **Rules** page, or an LLM through MCP |
| Updates | `git pull` — the admin UI reloads `rules/` automatically | stay on your installation |
| Local control | you can **disable** any official rule; that choice survives updates | full control |

To tweak an official rule, open it and use **Copy as local rule**.

## Contributing a detection rule

1. Create or refine the rule in the admin UI (**Rules → New rule**, or let an LLM propose one). Use **Validate & backtest** until it matches the attack without being noisy.
2. Click **PR ↗** next to the rule (or **Contribute** on its page), fill in author and description, and press **Open pull request on GitHub** once all checks pass — GitHub opens a pre-filled "new file" page in your fork. Alternatively export all enabled local rules:
   ```bash
   ./scripts/export-rules.sh
   ```
   This writes `rules/<service>/<name>.yml`, removes internal fields and adds a redacted test event when possible. Rules that contain sensitive data are refused.
3. Fill in `description`, `author` and the `tests` (see [docs/rule-guide.md](docs/rule-guide.md)).
4. Validate:
   ```bash
   pip install PyYAML==6.0.4 google-re2==1.1.20251105
   python scripts/validate_rules.py rules/<service>/<name>.yml
   ```
5. Commit on a branch of your fork and open a pull request. CI runs the same validation and the unit tests.

### Never publish captured data

Honeypot data is attacker data, and it can also reveal your own deployment. A rule file must not contain:

- real IP addresses — use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (the validator rejects other public IPs)
- usernames/passwords, NTLM hashes, tokens, cookies, e-mail addresses
- your hostnames, domains, ports or anything that identifies your sensor

Rules should describe the **technique** (paths, parameters, command patterns), not a specific attacker. Matching on `src_ip` or on credential fields is rejected.

### What makes a good rule

- One technique per rule, precise enough not to fire on normal scanning noise.
- A CVE tag only when you are confident the pattern is that CVE; otherwise use ATT&CK tags.
- `level`: `critical` for working exploit payloads, `high` for exploitation attempts, `medium` for targeted reconnaissance, `low`/`informational` for generic scanning.
- At least one `tests.match` and, ideally, one `tests.nomatch` for the closest benign request.

## Code contributions

- Run `python -m pytest -q tests` and keep the security properties described in the README (nothing executed, bounded parsing, escaped output).
- All repository text is in English (README.ja.md is the Japanese translation of README.md; please keep both in sync when you change the README).
