#!/usr/bin/env bash
# Drops NEW outbound connections from the honeypot bridges in the host firewall.
# (Replies to incoming attacks are allowed as ESTABLISHED.)
#
#   sudo ./scripts/egress-firewall.sh apply    # apply (run after docker compose up)
#   sudo ./scripts/egress-firewall.sh remove   # remove
#   sudo ./scripts/egress-firewall.sh status
#   sudo ./scripts/egress-firewall.sh check    # exit 0 only if every rule is in place
#
# The egress-guard service in docker-compose.yml runs this automatically (apply + periodic check).
#
# Note: iptables rules are lost on reboot; persist them with iptables-persistent or similar.
# Docker Desktop (macOS/Windows): run inside the Docker VM, e.g.
#   docker run --rm --privileged --pid host -i alpine nsenter -t 1 -m -u -n -i bash -s apply < scripts/egress-firewall.sh
set -euo pipefail

CHAIN=HONEYPOT-EGRESS
BRIDGES=(hp-sensor0 hp-win0 hp-admin0)
if [[ -z "${IPTABLES:-}" ]]; then
  # match dockerd's backend when both variants are installed (egress-guard image)
  if command -v iptables-nft >/dev/null && iptables-nft -S DOCKER-USER >/dev/null 2>&1; then
    IPTABLES=iptables-nft; IP6TABLES=${IP6TABLES:-ip6tables-nft}
  elif command -v iptables-legacy >/dev/null && iptables-legacy -S DOCKER-USER >/dev/null 2>&1; then
    IPTABLES=iptables-legacy; IP6TABLES=${IP6TABLES:-ip6tables-legacy}
  fi
fi
IPT=${IPTABLES:-iptables}
IP6T=${IP6TABLES:-ip6tables}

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
  if command -v "$IP6T" >/dev/null; then
    for br in "${BRIDGES[@]}"; do
      $IP6T -C FORWARD -i "$br" -j DROP 2>/dev/null || $IP6T -I FORWARD -i "$br" -j DROP || echo "ip6tables FORWARD rule failed" >&2
      $IP6T -C INPUT -i "$br" -j DROP 2>/dev/null || $IP6T -I INPUT -i "$br" -j DROP || echo "ip6tables INPUT rule failed" >&2
    done
  fi
  echo "applied"
}

remove() {
  need_root
  for br in "${BRIDGES[@]}"; do
    while $IPT -D DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    while $IPT -D INPUT -i "$br" -j "$CHAIN" 2>/dev/null; do :; done
    if command -v "$IP6T" >/dev/null; then
      while $IP6T -D FORWARD -i "$br" -j DROP 2>/dev/null; do :; done
      while $IP6T -D INPUT -i "$br" -j DROP 2>/dev/null; do :; done
    fi
  done
  $IPT -F "$CHAIN" 2>/dev/null || true
  $IPT -X "$CHAIN" 2>/dev/null || true
  echo "removed"
}

check() {
  $IPT -S "$CHAIN" 2>/dev/null | grep -q -- "-A $CHAIN -j DROP" || return 1
  for br in "${BRIDGES[@]}"; do
    $IPT -C DOCKER-USER -i "$br" -j "$CHAIN" 2>/dev/null || return 1
    $IPT -C INPUT -i "$br" -j "$CHAIN" 2>/dev/null || return 1
  done
  return 0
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
  check) check ;;
  *) echo "usage: $0 apply|remove|status|check" >&2; exit 2 ;;
esac
