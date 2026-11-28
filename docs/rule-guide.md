# Writing detection rules

Rules use a subset of [Sigma](https://github.com/SigmaHQ/sigma). One rule per file in `rules/<service>/<lowercase-name>.yml`.

## Skeleton

```yaml
title: PHPUnit eval-stdin.php remote code execution   # short, specific
id: 6f1c0e9a-....                                     # new UUID (uuidgen)
status: experimental                                  # experimental | test | stable
description: Requests to PHPUnit's eval-stdin.php, which executes PHP code from the request body.
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2017-9841
author: your-github-handle
date: 2026-11-28
logsource:
  product: obscura
  service: http          # http | ssh | smb | ldap | winrm | any
  category: request      # optional: the event type the rule applies to
detection:
  sel:
    path_decoded|contains: /phpunit/src/util/php/eval-stdin.php
  condition: sel
falsepositives:
  - none expected on a honeypot
level: high              # informational | low | medium | high | critical
tags: [cve.2017-9841, attack.initial_access, attack.t1190]
tests:
  match:
    - {proto: http, event: request, method: POST, path: /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php}
  nomatch:
    - {proto: http, event: request, method: GET, path: /vendor/autoload.php}
```

## Detection logic

- A **selection** is a map of `field|modifier: value`. All fields in a map must match (AND).
- A list of maps is an OR; a list of values is an OR (add `|all` to require all of them).
- `condition` combines selections: `and`, `or`, `not`, parentheses, `1 of sel_*`, `all of sel_*`, `1 of them`, `all of them`.
- String comparison is case-insensitive.

| Modifier | Meaning |
|---|---|
| (none) | equals |
| `contains` / `startswith` / `endswith` | substring tests |
| `re` | regular expression, RE2 syntax (no backreferences or look-around), max 512 characters |
| `cidr` | IP address in network |
| `all` | every listed value must match |
| `exists` | field present (`true`) or absent (`false`) |

## Fields

Common: `proto` `event` `src_ip` `dst_port` `session`

| Service | Event categories | Fields |
|---|---|---|
| http | `request`, `raw` | `method` `target` `path` `path_decoded` `query` `query_decoded` `version` `host` `user_agent` `header.<lowercase-name>` `headers_text` `body` `params.<name>` `tls.sni` `raw` |
| ssh | `auth_password`, `auth_publickey`, `command`, `shell_*` | `username` `password` `command` `client_version` `fingerprint` `urls` `hosts` `path` |
| smb | `negotiate`, `auth`, `tree_connect`, `create`, `ioctl`, `write` | `smb_version` `dialects` `upgrade` `user` `domain` `workstation` `share` `path` `write` `desired_access` `ctl_name` |
| ldap | `bind`, `search`, `modify`, `add`, `delete`, `extended`, `auth` | `dn` `method` `sasl_mech` `base` `scope` `filter` `attributes` `oid` `name` `changes` |
| winrm | `identify`, `auth`, `shell_create`, `command`, `stdin`, `soap` | `user` `mechanism` `command` `decoded_powershell` `arguments` `resource_uri` `action` `psrp_strings` `text` |

The **Events** page shows every field of a real event (raw JSON), and the MCP tool `get_event` returns the flattened field names.

## Tests

`tests.match` events must be detected, `tests.nomatch` events must not. Use the same field names as real events; `body` can be plain text and `headers` a list of `[name, value]` pairs. Use documentation IP ranges and invented values only.

## Validate

```bash
python scripts/validate_rules.py rules/http/my-rule.yml
```

The validator checks syntax, RE2 regexes, metadata, file location, unique ids, the tests, and rejects sensitive data (public IPs, credentials, hashes, e-mail addresses, matching on `src_ip` or credential fields).
