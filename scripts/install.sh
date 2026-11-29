#!/usr/bin/env bash
# Installs or updates Obscura Attack Intelligence from the pre-built GHCR images.
#
#   ./scripts/install.sh                     # latest images (main branch), in the current checkout
#   ./scripts/install.sh --version 1.1.0     # pin a release (image tag + matching rules/ and scripts)
#   ./scripts/install.sh --dir /opt/obscura  # clone the repository there first if needed
#   ./scripts/install.sh --admin-bind 0.0.0.0  # publish the admin UI on the network (default 127.0.0.1)
#
# What it does (safe to run again; it never overwrites an existing .env value):
#   1. clone the repository (or use the existing checkout) and switch to the requested release
#   2. create .env from .env.example with a generated ADMIN_PASSWORD, set HP_VERSION
#   3. docker compose -f docker-compose.release.yml pull && up -d
#      (the egress-guard service applies the egress firewall itself; sensors start only after it)
#   4. run scripts/verify-egress.sh
# Nothing is downloaded except this repository (git) and the images from ghcr.io.
set -euo pipefail

REPO_URL=${OBSCURA_REPO_URL:-https://github.com/sixbyte/Obscura-Attack-Intelligence.git}
VERSION=latest
DIR=""
ADMIN_BIND_OPT=""
COMPOSE_FILE_NAME=docker-compose.release.yml

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die() { echo "install: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION=${2:-}; shift 2 ;;
    --dir) DIR=${2:-}; shift 2 ;;
    --admin-bind) ADMIN_BIND_OPT=${2:-}; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 2 ;;
  esac
done
[[ "$VERSION" =~ ^(latest|v?[0-9]+\.[0-9]+\.[0-9]+)$ ]] || die "--version must be 'latest' or X.Y.Z"
VERSION=${VERSION#v}
if [[ -n "$ADMIN_BIND_OPT" ]]; then
  [[ "$ADMIN_BIND_OPT" =~ ^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$ \
     || "$ADMIN_BIND_OPT" =~ ^\[?[0-9A-Fa-f:]{2,39}\]?$ ]] || die "--admin-bind must be an IPv4 or IPv6 address"
fi
[[ "$REPO_URL" =~ ^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(\.git)?$ ]] || die "invalid OBSCURA_REPO_URL"

for cmd in git docker openssl; do command -v "$cmd" >/dev/null || die "$cmd is required"; done
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 (docker compose) is required"

# ------------------------------------------------------------------ checkout
if [[ -n "$DIR" ]]; then
  [[ "$DIR" != *$'\n'* ]] || die "invalid --dir"
  if [[ ! -d "$DIR/.git" ]]; then
    [[ ! -e "$DIR" || -z "$(ls -A "$DIR" 2>/dev/null)" ]] || die "$DIR exists and is not a git checkout"
    git clone --quiet "$REPO_URL" "$DIR"
  fi
  cd "$DIR"
else
  cd "$(dirname "$0")/.."
fi
[[ -f docker-compose.release.yml && -f .env.example ]] || die "not an Obscura checkout: $(pwd)"

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "install: local changes in $(pwd) - not switching versions (commit or stash them to update)" >&2
else
  git fetch --quiet --tags origin
  if [[ "$VERSION" == latest ]]; then
    git checkout --quiet main && git merge --quiet --ff-only origin/main
  else
    tag=$VERSION; git rev-parse -q --verify "refs/tags/$tag" >/dev/null || tag="v$VERSION"
    git rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "release $VERSION not found"
    git checkout --quiet "refs/tags/$tag"
  fi
fi

# ----------------------------------------------------------------------- .env
created_env=0
if [[ ! -f .env ]]; then
  (umask 077; cp .env.example .env); created_env=1
  echo "install: created .env from .env.example - review ports / BIND_ADDR before exposing the sensors"
fi
chmod 600 .env
set_env() {  # set KEY=VALUE only when the key is missing or empty
  local key=$1 value=$2
  if grep -qE "^${key}=.+" .env; then return; fi
  if grep -qE "^${key}=" .env; then
    sed -i.bak "s|^${key}=.*|${key}=${value}|" .env && rm -f .env.bak
  else
    printf '%s=%s\n' "$key" "$value" >> .env
  fi
}
set_env ADMIN_PASSWORD "$(openssl rand -base64 24 | tr -d '/+=\n' | cut -c1-24)"
current_bind=$(grep -E '^ADMIN_BIND=' .env | tail -1 | cut -d= -f2- || true)
if [[ -n "$ADMIN_BIND_OPT" && "$created_env" == 1 ]]; then
  sed -i.bak "s|^ADMIN_BIND=.*|ADMIN_BIND=${ADMIN_BIND_OPT}|" .env && rm -f .env.bak   # fresh .env from the example
elif [[ -n "$ADMIN_BIND_OPT" && -n "$current_bind" && "$current_bind" != "$ADMIN_BIND_OPT" ]]; then
  die "ADMIN_BIND is already ${current_bind} in .env - edit .env yourself to change it (not changed)"
fi
set_env ADMIN_BIND "${ADMIN_BIND_OPT:-127.0.0.1}"
bind=$(grep -E '^ADMIN_BIND=' .env | tail -1 | cut -d= -f2-)
if [[ "$bind" != 127.* && "$bind" != "::1" && "$bind" != "[::1]" ]]; then
  cat >&2 <<WARN
install: WARNING - the admin UI will be published on ${bind} (reachable from the network).
         - list the names/IPs used to reach it in ADMIN_ALLOWED_HOSTS (otherwise remote requests get 421)
         - restrict source addresses: Settings -> Admin UI access, or ADMIN_ALLOW_CIDRS in .env
         - Basic auth over plain HTTP sends the password unencrypted: put an HTTPS reverse proxy in front
           or keep 127.0.0.1 and use an SSH tunnel (README "Admin UI on the network")
WARN
  grep -qE '^ADMIN_ALLOWED_HOSTS=.+' .env || echo "install: WARNING - ADMIN_ALLOWED_HOSTS is empty in .env" >&2
fi
if grep -qE '^HP_VERSION=' .env; then
  sed -i.bak "s|^HP_VERSION=.*|HP_VERSION=${VERSION}|" .env && rm -f .env.bak
else
  printf 'HP_VERSION=%s\n' "$VERSION" >> .env
fi

# -------------------------------------------------------------------- start
export COMPOSE_FILE=$COMPOSE_FILE_NAME
docker compose pull
docker compose up -d --remove-orphans
echo "install: waiting for egress-guard to apply the firewall rules..."
for _ in $(seq 1 30); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q egress-guard)" 2>/dev/null || true)
  [[ "$state" == healthy ]] && break
  sleep 2
done
[[ "${state:-}" == healthy ]] || die "egress-guard is not healthy - see: docker compose logs egress-guard"
./scripts/verify-egress.sh

port=$(grep -E '^ADMIN_PORT=' .env | cut -d= -f2); port=${port:-8088}
echo
echo "install: done (images: ${VERSION}). Admin UI: http://127.0.0.1:${port}/ (user/password in .env)"
if [[ "$bind" == 127.* || "$bind" == "::1" || "$bind" == "[::1]" ]]; then
  echo "         from another machine use an SSH tunnel: ssh -L ${port}:127.0.0.1:${port} <this host>"
else
  echo "         published on ${bind}:${port} - see the warnings above"
fi
