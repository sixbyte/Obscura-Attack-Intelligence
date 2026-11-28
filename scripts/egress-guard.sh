#!/usr/bin/env bash
# egress-guard: applies the honeypot egress rules in the Docker host's network
# namespace (network_mode: host) and re-applies them if they disappear
# (e.g. after a firewall reload). On Docker Desktop the "host" namespace is the
# Docker VM, so the same container works on Linux, macOS and Windows.
set -uo pipefail

# use the same iptables backend as dockerd (nf_tables or legacy)
if iptables-nft -S DOCKER-USER >/dev/null 2>&1; then
  export IPTABLES=iptables-nft IP6TABLES=ip6tables-nft
elif iptables-legacy -S DOCKER-USER >/dev/null 2>&1; then
  export IPTABLES=iptables-legacy IP6TABLES=ip6tables-legacy
else
  echo "[egress-guard] DOCKER-USER chain not found; is dockerd managing iptables?" >&2
  exit 1
fi
FW=/usr/local/bin/egress-firewall.sh
INTERVAL=${EGRESS_CHECK_INTERVAL:-30}
echo "[egress-guard] backend: $IPTABLES"
until $FW apply; do echo "[egress-guard] apply failed, retrying" >&2; sleep 5; done
$FW status
trap 'echo "[egress-guard] stopping (rules are left in place)"; exit 0' TERM INT
while true; do
  sleep "$INTERVAL" & wait $!
  if ! $FW check; then
    echo "[egress-guard] rules missing - re-applying" >&2
    $FW apply || echo "[egress-guard] re-apply failed" >&2
  fi
done
