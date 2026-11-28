## What does this change?

<!-- New detection rule / rule fix / code change. One rule per file. -->

## Detection rules

- [ ] File is at `rules/<service>/<lowercase-name>.yml` with a new UUID `id`
- [ ] `title`, `description`, `author`, `level`, `status` and `tags` are filled in (CVE as `cve.YYYY-NNNN` only when confident)
- [ ] `tests.match` has at least one event the rule must detect; `tests.nomatch` covers a likely false positive
- [ ] **No sensitive data**: no captured attacker IPs (use 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), credentials, hashes, e-mail addresses, or details of my own deployment
- [ ] `python scripts/validate_rules.py` reports 0 errors
- [ ] I ran the rule against my honeypot and it was not noisy

## Evidence / references

<!-- Which attack does it catch? Public advisories, write-ups, CVE links. Do not paste raw captured traffic. -->
