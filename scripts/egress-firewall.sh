#!/usr/bin/env bash
# Drops NEW outbound connections from the honeypot bridges in the host firewall.
# (Replies to incoming attacks are allowed as ESTABLISHED.)
#
#   sudo ./scripts/egress-firewall.sh apply    # apply (run after docker compose up)
#   sudo ./scripts/egress-firewall.sh remove   # remove
#   sudo ./scripts/egress-firewall.sh status
#
# Note: iptables rules are lost on reboot; persist them with iptables-persistent or similar.
# Docker Desktop (macOS/Windows): run inside the Docker VM, e.g.
#   docker run --rm --privileged --pid host -i alpine nsenter -t 1 -m -u -n -i bash -s apply < scripts/egress-firewall.sh
set -euo pipefail

CHAIN=HONEYPOT-EGRESS
BRIDGES=(hp-sensor0 hp-win0 hp-admin0)
IPT=${IPTABLES:-iptables}

need_root() { [[ $EUID -eq 0 ]] || { echo "must be run as root" >&2; exit 1; }; }

apply() {
  need_root
  $IPT -N "$CHAIN" 2>/dev/null || $IPT -F "$CHAIN"
  $IPT -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  $IPT -A "$CHAIN" -j LOG --log-prefix "honeypot-egress-drop: " --log-level 4 -m limit --limit 10/min
  $IPT -A "$CHAIN" -j DROP
  for br in "${BRIDGES[@]}"; do
    # container -> outside / other containers (FORWARD)
    $IPT -C DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null || $IPT -I DOCKER-USER -i "$br" -j "$CHAIN"
    # container -> host itself (INPUT)
    $IPT -C INPUT -i "$br" -j "$CHAIN" 2>/dev/null || $IPT -I INPUT -i "$br" -j "$CHAIN"
  done
  if command -v ip6tables >/dev/null; then
    for br in "${BRIDGES[@]}"; do
      ip6tables -C FORWARD -i "$br" -j DROP 2>/dev/null || ip6tables -I FORWARD -i "$br" -j DROP
      ip6tables -C INPUT -i "$br" -j DROP 2>/dev/null || ip6tables -I INPUT -i "$br" -j DROP
    done
  fi
  echo "applied"
}

remove() {
  need_root
  for br in "${BRIDGES[@]}"; do
    while $IPT -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    while $IPT -D INPUT -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    if command -v ip6tables >/dev/null; then
      while ip6tables -D FORWARD -i "$br" -j DROP 2>/dev/null; do :; done
      while ip6tables -D INPUT -i "$br" -j DROP 2>/dev/null; do :; done
    fi
  done
  $IPT -F "$CHAIN" 2>/dev/null || true
  $IPT -X "$CHAIN" 2>/dev/null || true
  echo "removed"
}

status() {
  $IPT -S "$CHAIN" 2>/dev/null || echo "chain $CHAIN not present"
  $IPT -S DOCKER-USER | grep -E "hp-(sensor|win|admin)0" || true
  $IPT -S INPUT | grep -E "hp-(sensor|win|admin)0" || true
}

case "${1:-}" in
  apply) apply ;;
  remove) remove ;;
  status) status ;;
  *) echo "usage: $0 apply|remove|status" >&2; exit 2 ;;
esac
