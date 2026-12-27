#!/bin/sh
# Install a new node or upgrade a stopped node in place. Never replace an
# existing identity or start it before its operator approves.
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

check=0
upgrade=0
allow_db=0
registry_url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --check) check=1; shift ;;
        --upgrade) upgrade=1; shift ;;
        --allow-db) allow_db=1; shift ;;
        --private-registry-url)
            [ -n "${2:-}" ] || fail "Missing private registry URL"
            registry_url=$2
            shift 2 ;;
        *) break ;;
    esac
done
if [ "$upgrade" -eq 1 ]; then
    [ "$allow_db" -eq 0 ] && [ -z "$registry_url" ] && [ "$#" -eq 1 ] ||
        fail "Usage: $0 [--check] --upgrade BIN_DIR"
else
    [ "$#" -eq 7 ] || fail "Usage: $0 [--check] --private-registry-url URL [--allow-db] BIN_DIR AGENT HTTPS_ORIGIN TENANT ENVIRONMENT POOL BINDING"
    [ -n "$registry_url" ] || fail 'A private registry URL is required for the native service.'
fi
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'Requires Linux x86-64'
if [ "$upgrade" -eq 0 ] && [ "$allow_db" -eq 1 ]; then
    command -v odbcinst >/dev/null && odbcinst -q -d -n 'PostgreSQL Unicode' >/dev/null ||
        fail 'Install the x64 PostgreSQL Unicode ODBC driver and unixODBC first.'
fi

src=$(CDPATH='' cd -- "$1" && pwd -P)
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
shift
[ -x "$src/pipecraft-agent" ] && [ -x "$src/pipecraft-runner" ] || fail 'Provide both executable binaries in BIN_DIR'
[ -f "$here/pipecraft-agent.service" ] || fail 'Install the service unit beside this script'

initialize() {
    set -- "$1/pipecraft-agent" init --root "$2" --agent "$3" --endpoint "$4" \
        --tenant "$5" --environment "$6" --pool "$7" --binding "$8"
    set -- "$@" --private-registry-url "$registry_url"
    if [ "$allow_db" -eq 1 ]; then set -- "$@" --allow-db; fi
    "$@"
}

# Exercise the real child sandbox and the exact configuration before creating
# persistent users or writing system files. Never contact the endpoint.
scratch=$(mktemp -d /tmp/pipecraft-agent.XXXXXXXXXX)
account=pipecraft-agent
bin=/opt/pipecraft-agent
state=/var/lib/pipecraft-agent
unit=/etc/systemd/system/pipecraft-agent.service
modified=0
committed=0
cleanup() {
    rc=$?
    if [ "$modified" -eq 1 ] && [ "$committed" -eq 0 ]; then
        printf '%s\n' 'Upgrade failed; restoring previous binaries and service unit.' >&2
        install -m 0755 -o root -g root "$scratch/backup/pipecraft-agent" "$scratch/backup/pipecraft-runner" "$bin/" || true
        install -m 0644 -o root -g root "$scratch/backup/pipecraft-agent.service" "$unit" || true
        systemctl daemon-reload || true
    fi
    rm -rf -- "$scratch"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

if [ "$upgrade" -eq 1 ]; then
    "$src/pipecraft-agent" demo --root "$scratch/demo"
    if [ "$check" -eq 1 ]; then
        printf '%s\n' 'Upgrade preflight passed. Offline sandbox verified.'
        exit 0
    fi
    [ "$(id -u)" -eq 0 ] || fail 'Upgrade requires root. Use --check --upgrade to verify as an ordinary user.'
    [ -d /run/systemd/system ] || fail 'Upgrade requires a running systemd host'
    for cmd in install cp systemctl systemd-analyze; do
        command -v "$cmd" >/dev/null || fail "Missing $cmd"
    done
    if ! command -v runuser >/dev/null && ! command -v su >/dev/null; then
        fail 'Missing runuser or su to run service-check as pipecraft-agent'
    fi
    for path in "$bin" "$state" "$unit"; do
        [ ! -L "$path" ] || fail "Refusing to upgrade through symlink at $path."
    done
    [ -d "$bin" ] && [ -x "$bin/pipecraft-agent" ] && [ -x "$bin/pipecraft-runner" ] ||
        fail "Missing existing installation at $bin."
    [ -f "$state/agent.json" ] && [ ! -L "$state/agent.json" ] ||
        fail "Missing existing configuration at $state/agent.json."
    [ -f "$unit" ] || fail "Missing existing service unit at $unit."
    [ "$src" != "$bin" ] || fail "BIN_DIR must be separate from $bin for an in-place upgrade."
    if systemctl is-active --quiet pipecraft-agent.service; then
        fail 'pipecraft-agent.service is active. Stop it before upgrading.'
    fi
    case "$(systemctl is-active pipecraft-agent.service 2>/dev/null || true)" in
        inactive|failed|unknown) ;;
        *) fail 'pipecraft-agent.service is not stopped. Wait until it is inactive before upgrading.' ;;
    esac
    systemd-analyze verify "$here/pipecraft-agent.service"
    mkdir -m 0700 "$scratch/backup"
    cp -p "$bin/pipecraft-agent" "$bin/pipecraft-runner" "$unit" "$scratch/backup/"
    modified=1
    install -m 0755 -o root -g root "$src/pipecraft-agent" "$src/pipecraft-runner" "$bin/"
    install -m 0644 -o root -g root "$here/pipecraft-agent.service" "$unit"
    systemd-analyze verify "$unit"
    systemctl daemon-reload
    if command -v runuser >/dev/null; then
        runuser -u "$account" -- "$bin/pipecraft-agent" service-check --config "$state/agent.json"
    else
        su -s /bin/sh "$account" -c 'exec "$1" service-check --config "$2"' sh "$bin/pipecraft-agent" "$state/agent.json"
    fi
    committed=1
    printf '%s\n' 'Upgraded and stopped. Service configuration, trust and offline sandbox verified; start pipecraft-agent.service when ready.'
    exit 0
fi

initialize "$src" "$scratch/settings" "$@" >/dev/null
"$src/pipecraft-agent" demo --root "$scratch/demo"
if [ "$check" -eq 1 ]; then
    printf '%s\n' 'Preflight passed. Configuration and offline sandbox verified.'
    exit 0
fi

[ "$(id -u)" -eq 0 ] || fail 'Installation requires root. Use --check to verify as an ordinary user.'
[ -d /run/systemd/system ] || fail 'Installation requires a running systemd host'
for cmd in install useradd systemctl getent chown systemd-analyze; do
    command -v "$cmd" >/dev/null || fail "Missing $cmd"
done

for path in "$bin" "$state" "$unit"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        fail "Existing installation or state at $path. Refusing to overwrite."
    fi
done
if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then
    fail 'Dedicated identity pipecraft-agent already exists. Refusing to reuse it.'
fi

useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$account"
install -d -m 0755 -o root -g root "$bin"
install -m 0755 -o root -g root "$src/pipecraft-agent" "$src/pipecraft-runner" "$bin/"
install -d -m 0700 -o root -g root "$state"
initialize "$bin" "$state" "$@"
install -m 0600 /dev/null "$state/.agent.lock"
chown -R "$account:$account" "$state"
install -m 0644 -o root -g root "$here/pipecraft-agent.service" "$unit"
systemd-analyze verify "$unit"
systemctl daemon-reload
printf '%s\n' "Installed and stopped. Provision $state/trust and enroll the agent before enabling pipecraft-agent.service."
