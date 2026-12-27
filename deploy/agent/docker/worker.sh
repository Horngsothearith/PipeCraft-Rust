#!/bin/sh
set -eu
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

# Serialize provisioning as well as serving. The supervisor takes its own lock too.
exec 9</state
flock -n 9 || fail 'This worker volume is already in use.'
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

# Exercise the real runner before accepting work, including Docker's kernel restrictions.
pipecraft-agent demo --root "$scratch/test" >/dev/null ||
    fail 'Sandbox preflight failed. Check the Linux x86-64 kernel, Landlock and seccomp.'

if [ "${1:-}" = external ]; then
    for name in ca.pem client.pem release.pub approval.pub; do
        src=/provision/trust/$name
        [ -f "$src" ] && [ ! -L "$src" ] && [ -r "$src" ] && [ -s "$src" ] ||
            fail "Missing or unreadable worker file: $src"
        [ "$(wc -c < "$src")" -le 65536 ] || fail "Oversized file: $src"
        install -m 0600 "$src" "$scratch/$name"
    done
    [ "$(wc -c < "$scratch/release.pub")" -eq 32 ] &&
        [ "$(wc -c < "$scratch/approval.pub")" -eq 32 ] &&
        ! cmp -s "$scratch/release.pub" "$scratch/approval.pub" ||
        fail 'Supply two distinct raw 32-byte signing public keys.'

    initialize() {
        set -- pipecraft-agent init --root "$1" --agent "$AGENT_ID" --endpoint "$ENDPOINT" \
            --tenant "$TENANT" --environment "$ENVIRONMENT" --pool "$POOL" --binding "$BINDING"
        if [ -n "${PRIVATE_REGISTRY_URL:-}" ]; then
            set -- "$@" --private-registry-url "$PRIVATE_REGISTRY_URL"
        fi
        case "${ALLOW_DB:-false}" in
            true) set -- "$@" --allow-db ;;
            false) ;;
            *) fail 'PIPECRAFT_ALLOW_DB must be true or false.' ;;
        esac
        "$@"
    }

    if [ ! -e /state/agent.json ]; then
        initialize /state
        cp /state/agent.json /state/.initial-config
    else
        # Compare against the original assignment, leaving live revocations and limits intact.
        initialize "$scratch/requested" >/dev/null
        cmp -s "$scratch/requested/agent.json" /state/.initial-config ||
            fail 'Worker assignment changed. Use the original settings or a separate Compose project.'
    fi
    for name in ca.pem client.pem release.pub approval.pub; do
        install -m 0600 "$scratch/$name" "/state/trust/.$name.new"
        mv -f "/state/trust/.$name.new" "/state/trust/$name"
    done
    # Verify releases and stage closed CSVs before accepting the first claim.
    for bundle in /provision/releases/*; do
        [ -d "$bundle" ] || continue
        pipecraft-agent install-release --config /state/agent.json \
            --digest "${bundle##*/}" --from "$bundle"
    done
    for input in /provision/input/*.csv; do
        [ -f "$input" ] || continue
        pipecraft-agent stage-input --config /state/agent.json --input "$input"
    done
    if [ -d /provision/connections ]; then
        install -d -m 0700 /state/connections
        for conn in /provision/connections/*.db.json; do
            [ -f "$conn" ] && [ ! -L "$conn" ] && [ -r "$conn" ] || continue
            [ "$(wc -c < "$conn")" -le 65536 ] || fail "Oversized file: $conn"
            name=${conn##*/}
            install -m 0600 "$conn" "/state/connections/.$name.new"
            mv -f "/state/connections/.$name.new" "/state/connections/$name"
        done
    fi
fi

rm -rf -- "$scratch"
trap - EXIT
echo 'Sandbox preflight passed. Starting PipeCraft agent.'
exec pipecraft-agent serve --config /state/agent.json
