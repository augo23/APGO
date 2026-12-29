#!/usr/bin/env bash
#
# easy-deploy.sh: run APGO on one Linux machine, with podman or docker. It builds
# the two images from this folder, starts them, and helps you make a network or
# join one. Run it again after an update; your network and settings stay.
#
#   ./easy-deploy.sh                 build and start; asks: new network, or join?
#   ./easy-deploy.sh --create NAME   ... make the network NAME
#   ./easy-deploy.sh --join [CODE]   ... join with a join code
#   ./easy-deploy.sh --rebuild       build everything again, without the cache
#   ./easy-deploy.sh --down          stop it (the network and its keys are kept)
#
# Everything after that is one command: apgo help
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "easy-deploy: $*" >&2; exit 1; }

mode="" arg="" no_cache=""
while [ $# -gt 0 ]; do
  case "$1" in
    --create) mode=create; arg="${2:-}"; [ -n "$arg" ] || die "--create needs a name for the network"; shift ;;
    --join) mode=join; case "${2:-}" in ''|--*) ;; *) arg="$2"; shift ;; esac ;;
    --rebuild) no_cache="--no-cache" ;;
    --down) mode=down ;;
    -h|--help) sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

if command -v podman >/dev/null 2>&1; then
  engine=podman
  if command -v podman-compose >/dev/null 2>&1; then compose=(podman-compose); else compose=(podman compose); fi
  # The node adds a network interface to this machine, which only root may do.
  [ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" != true ] || die "podman needs root for this: sudo $0 ..."
elif command -v docker >/dev/null 2>&1; then
  engine=docker
  compose=(docker compose)
else
  die "podman or docker is needed. For example: sudo apt install podman podman-compose"
fi
compose+=(-f easy-compose.yml)

if [ ! -f .env ]; then
  (umask 077; cat > .env <<ENV
# Settings of APGO on this machine, one NAME=value per line. All of them are in
# docs/cli.md. They apply after: ./easy-deploy.sh
FRIENDLY_NAME=$(hostname | cut -d. -f1 | tr -dc 'A-Za-z0-9_-')

# Let your other devices use this machine's internet connection:
#EXIT_NODE=1

# Send this machine's own internet traffic through another device
# (docs/cli.md#full-vpn-on-linux):
#USE_EXIT=1
#VPN_ROUTES=1

# Encrypt the files APGO keeps, with the key in secrets/state-key
# (docs/encryption-at-rest.md):
#APGO_STATE_KEY_FILE=/run/secrets/apgo/state-key
ENV
  )
fi
(umask 077; mkdir -p secrets)

if [ "$mode" = down ]; then
  "${compose[@]}" down
  exit 0
fi

echo "==> Building the images with $engine"
"$engine" build $no_cache -f apgo-client.containerfile -t apgo-client:latest .
"$engine" build $no_cache -f apgo-admin.containerfile -t apgo-admin:latest .

echo "==> Starting"
"${compose[@]}" up -d --force-recreate   # also when only the images are new

# As root, make apgo a command that works in every folder.
apgo=./apgo
if [ "$(id -u)" = 0 ] && [ -d /usr/local/bin ] && { [ -L /usr/local/bin/apgo ] || [ ! -e /usr/local/bin/apgo ]; }; then
  ln -sfn "$PWD/apgo" /usr/local/bin/apgo && apgo=apgo
fi

# The node answers after a few seconds; without a network it says so.
info=""
for _ in $(seq 1 60); do
  info="$(./apgo get /api/info 2>/dev/null </dev/null)" && break
  sleep 1
done
[ -n "$info" ] || die "the node does not answer. Its log: $engine logs overlay-client"

case "$info" in *'"needs_setup": true'*) new=1 ;; *) new="" ;; esac
if [ -z "$new" ]; then
  [ -z "$mode" ] || echo "==> This machine is on a network already; it stays on it."
elif [ -z "$mode" ] && [ -t 0 ]; then
  echo
  echo "This machine is not on a network yet."
  echo "  1) make a new network"
  echo "  2) join one with a join code"
  read -r -p "1 or 2? " answer
  case "$answer" in
    1) mode=create; read -r -p "A name for the network: " arg ;;
    2) mode=join ;;
  esac
fi
if [ -n "$new" ]; then
  case "$mode" in
    create) ./apgo create "$arg" ;;
    join) if [ -n "$arg" ]; then ./apgo join "$arg"; else ./apgo join; fi ;;
    *) echo; echo "Next:  $apgo create NAME   or   $apgo join" ;;
  esac
fi

echo
echo "Command line:  $apgo help"
echo "Dashboard:     http://127.0.0.1:8788   (set its login with: $apgo dashboard-login)"
