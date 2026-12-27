#!/bin/sh
# Install a new node only. Never replace an existing identity or start it
# before its operator has provisioned trust and the matching control record.
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

check=0
if [ "$#" -eq 0 ]; then
    fail "Usage: $0 [--check] BIN_DIR AGENT HTTPS_ORIGIN TENANT ENVIRONMENT POOL BINDING"
fi
if [ "$1" = --check ]; then
    check=1
    shift
fi
[ "$#" -eq 7 ] || fail "Usage: $0 [--check] BIN_DIR AGENT HTTPS_ORIGIN TENANT ENVIRONMENT POOL BINDING"
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'Requires Linux x86-64'

src=$(CDPATH='' cd -- "$1" && pwd -P)
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
shift
[ -x "$src/pipecraft-agent" ] && [ -x "$src/pipecraft-runner" ] || fail 'Provide both executable binaries in BIN_DIR'
[ -f "$here/pipecraft-agent.service" ] || fail 'Install the service unit beside this script'

initialize() {
    "$1/pipecraft-agent" init --root "$2" --agent "$3" --endpoint "$4" \
        --tenant "$5" --environment "$6" --pool "$7" --binding "$8"
}

# Exercise the real child sandbox and the exact configuration before creating
# persistent users or writing system files. Never contact the endpoint.
scratch=$(mktemp -d /tmp/pipecraft-agent.XXXXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' INT TERM
initialize "$src" "$scratch/settings" "$@" >/dev/null
"$src/pipecraft-agent" demo --root "$scratch/demo"
if [ "$check" -eq 1 ]; then
    printf '%s\n' 'Preflight passed. Configuration and offline sandbox verified.'
    exit 0
fi

[ "$(id -u)" -eq 0 ] || fail 'Installation requires root. Use --check to verify as an ordinary user.'
[ -d /run/systemd/system ] || fail 'Installation requires a running systemd host'
for cmd in install useradd systemctl getent chown; do
    command -v "$cmd" >/dev/null || fail "Missing $cmd"
done

account=pipecraft-agent
bin=/opt/pipecraft-agent
state=/var/lib/pipecraft-agent
unit=/etc/systemd/system/pipecraft-agent.service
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
systemctl daemon-reload
printf '%s\n' "Installed and stopped. Provision $state/trust and enroll the agent before enabling pipecraft-agent.service."
