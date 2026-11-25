#!/usr/bin/env bash
# The control plane on one laptop. Needs Docker (Docker Desktop, OrbStack or Colima); nothing else.
#
#   demo/demo.sh            start everything, then run the guided tour (pauses between chapters)
#   demo/demo.sh up         start everything and print where it is
#   demo/demo.sh tour [chapter ...]   run the tour, or chosen chapters (demo/demo.sh tour --list)
#   demo/demo.sh outage     stop the control plane, show the databases keep serving, start it again
#   demo/demo.sh tokens     the tokens to sign in to the console as each persona
#   demo/demo.sh psql [dev|acme]   a psql session on that tenant's database (no psql needed on the Mac)
#   demo/demo.sh status     what is running
#   demo/demo.sh logs       follow the API and controller logs
#   demo/demo.sh down       stop everything, keep the data
#   demo/demo.sh reset      stop everything and delete the data
#   demo/demo.sh ci         the full show without pauses; fails if any check fails
#
# Ports (override with DEMO_API_PORT, DEMO_PG_PORT, DEMO_VAULT_PORT, DEMO_MAIL_PORT):
#   8080 API and console   15432 Postgres   8200 Vault   8025 Mailpit
set -euo pipefail  # (bash 3.2 compatible: macOS ships it)

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
API_PORT="${DEMO_API_PORT:-8080}"
AUTO="${DEMO_AUTO:-}"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
dim() { printf '\033[2m%s\033[0m\n' "$*"; }

compose() { docker compose -f "$here/compose.yaml" "$@"; }

pause() {
  if [ -z "$AUTO" ] && [ -t 0 ]; then
    printf '\n\033[2m  ⏎ %s \033[0m' "$1"
    read -r _ </dev/tty
  fi
}

tour() {
  if [ -n "$AUTO" ]; then
    compose run --rm -T tour --auto "$@"
  elif [ -t 0 ]; then
    compose run --rm tour "$@"
  else
    compose run --rm -T tour "$@"  # input is piped: no terminal to attach
  fi
}

preflight() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is needed: install Docker Desktop (https://www.docker.com/products/docker-desktop/) or OrbStack."
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "Docker is installed but not running: start Docker Desktop (or OrbStack) and try again."
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    echo "This needs Docker Compose v2 ('docker compose'). Update Docker Desktop."
    exit 1
  fi
  if [ ! -f "$here/.env" ]; then
    # A Fernet key: 32 random bytes, URL-safe base64. Kept, so the data stays readable across restarts.
    key="$(openssl rand -base64 32 | tr '+/' '-_')"
    printf 'CP_MASTER_KEY=%s\nCP_ADMIN_TOKEN=demo-admin\n' "$key" >"$here/.env"
    dim "created demo/.env (the platform's master key; delete it only with 'demo/demo.sh reset')"
  fi
}

up() {
  preflight
  bold "Building and starting the control plane (first run: a few minutes to build the image) ..."
  if ! compose build api; then
    # Offline (conference Wi-Fi): the build can't reach the registry, but an image built earlier works.
    if docker image inspect control-plane:demo >/dev/null 2>&1; then
      printf '\033[33m%s\033[0m\n' "Couldn't rebuild the image (offline?): starting the one built earlier."
    else
      echo "The image couldn't be built, and none was built earlier: connect to the network and try again."
      exit 1
    fi
  fi
  compose up -d --wait --wait-timeout 300
  echo
  bold "Ready."
  echo "  Console        http://localhost:${API_PORT}/console    (token: demo-admin, or any the tour prints)"
  echo "  API docs       http://localhost:${API_PORT}/docs"
  echo "  Email (Mailpit) http://localhost:${DEMO_MAIL_PORT:-8025}"
  echo "  Vault UI       http://localhost:${DEMO_VAULT_PORT:-8200}/ui    (token: demo-root)"
  echo "  Postgres       localhost:${DEMO_PG_PORT:-15432}    (customer databases; credentials come from the API)"
  echo
}

outage() {
  tour outage-prep
  pause "stop the control plane (API and controller)"
  bold "docker compose stop api controller"
  compose stop api controller
  tour outage-check
  pause "start the control plane again"
  bold "docker compose start api controller"
  compose start api controller
  tour outage-after
}

psql_session() {
  # The URI as the compose network reaches Postgres; psql runs inside the Postgres container.
  # </dev/null: `compose run` forwards stdin, and must not swallow SQL piped in for psql.
  uri="$(compose run --rm -T tour uri "${1:-dev}" </dev/null)"
  if [ -t 0 ]; then
    compose exec mercury psql "$uri"
  else
    compose exec -T mercury psql "$uri"  # e.g. echo 'SELECT 1' | demo/demo.sh psql
  fi
}

show() {
  up
  pause "start the tour"
  tour --reset intro signup branches scale guardrails agents pitr keys orchestration
  pause "next: the control plane goes down"
  outage
  pause "next: the operator's view"
  tour operator
  echo
  bold "That's the tour. Everything is still running: explore the console at http://localhost:${API_PORT}/console"
  dim  "demo/demo.sh tour <chapter> to repeat a part; demo/demo.sh down to stop; demo/demo.sh reset to start over."
}

cmd="${1:-show}"
[ $# -gt 0 ] && shift
case "$cmd" in
  show) show ;;
  up) up ;;
  tour) tour "$@" ;;
  outage) outage ;;
  tokens) compose run --rm -T tour tokens ;;
  psql) psql_session "$@" ;;
  status) compose ps ;;
  logs) compose logs -f api controller ;;
  down) compose down ;;
  reset) compose --profile tour down -v --remove-orphans && rm -f "$here/.env" && echo "reset: data and keys removed" ;;
  ci) AUTO=1 show ;;
  -h|--help|help) sed -n '2,18p' "$here/demo.sh" | sed 's/^# \{0,1\}//' ;;
  *) echo "unknown command: $cmd (see demo/demo.sh help)"; exit 2 ;;
esac
