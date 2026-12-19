#!/usr/bin/env bash
# Licensed under the Apache-2.0 license

set -euo pipefail

if [[ ! "${SOURCE_COMMIT:-}" =~ ^[0-9a-fA-F]{40}$ ]]; then
    echo "::error::Transport comparison requires a full 40-character source commit."
    exit 2
fi

probe() {
    printf '\n=== %s ===\n' "$*"
    if timeout --signal=TERM --kill-after=3s 20s "$@"; then
        echo 'Probe exit status: 0'
    else
        status=$?
        printf '::warning::Probe exited with status %s: %s\n' "$status" "$*"
    fi
}

snapshot() {
    date -u
    probe getent ahosts github.com
    probe curl -q --head --silent --show-error --output /dev/null \
        --connect-timeout 8 --max-time 15 \
        --write-out 'remote_ip=%{remote_ip} http=%{http_code} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} total=%{time_total}\n' \
        https://github.com/
    probe sudo -A traceroute -4 -n -T -p 443 -m 16 -q 1 -w 1 github.com
    echo 'Missing traceroute replies do not establish that a hop is down.'
}

require_default_http() {
    if git config --get-regexp '^http(\..*)?\.version$' > /dev/null; then
        echo "::error::Runner has an existing http.version override; refusing a confounded comparison."
        exit 2
    else
        status=$?
        if [[ "$status" != 1 ]]; then
            echo "::error::Cannot inspect Git's existing HTTP version configuration (exit $status)."
            exit "$status"
        fi
    fi
}

if [[ "${1:-}" == --snapshot ]]; then
    snapshot
    exit 0
fi

if [[ "${1:-}" == --validate ]]; then
    require_default_http
    exit 0
fi

if [[ "${1:-}" == --trial || "${1:-}" == --resume ]]; then
    directory=$2
    transport=$3
    options=(-c protocol.version=2)
    if [[ "$transport" == http1 ]]; then
        options+=(-c http.version=HTTP/1.1)
    elif [[ "$transport" != default ]]; then
        echo "::error::Unknown transport: $transport"
        exit 2
    fi
    if [[ "$1" == --trial ]]; then
        git -C "$directory" init --quiet
        git -C "$directory" remote add origin https://github.com/chipsalliance/caliptra-mcu-sw.git
        printf 'phase=root-fetch utc=%s\n' "$(date -u +%FT%TZ)"
        git "${options[@]}" -C "$directory" fetch --no-tags --depth=1 origin "$SOURCE_COMMIT"
        git -C "$directory" checkout --detach "$SOURCE_COMMIT"
    elif [[ ! -f "$directory/.git/diagnostic-root-ready" ]] \
        || [[ "$(< "$directory/.git/diagnostic-root-ready")" != "$SOURCE_COMMIT" ]]; then
        echo "::error::Cannot resume without a successfully prepared pinned root checkout."
        exit 2
    fi
    if [[ "$(git -C "$directory" rev-parse HEAD)" != "$SOURCE_COMMIT" ]]; then
        echo "::error::Root HEAD does not match the pinned source; refusing submodule fetch."
        exit 2
    fi
    printf '%s\n' "$SOURCE_COMMIT" > "$directory/.git/diagnostic-root-ready"
    printf 'phase=recursive-submodules utc=%s\n' "$(date -u +%FT%TZ)"
    git "${options[@]}" -C "$directory" submodule update --init --recursive --depth=1 --jobs=1
    exit 0
fi

results="$RUNNER_TEMP/network-diagnostics"
mkdir -p "$results"
script=$(realpath "${BASH_SOURCE[0]}")

require_default_http

{
    date -u
    git --version
    curl -q --version
    openssl version
    printf 'Source commit: %s\n' "$SOURCE_COMMIT"
    echo 'Default HTTP version: no existing override'
    echo 'Each trial uses a fresh repository, depth=1, recursive submodules, jobs=1, and a 5-minute cap.'
    echo 'Three pairs alternate order to reduce ordering bias. Cargo fetch is not part of this comparison.'
} > "$results/experiment.txt"

echo 'pair,position,transport,source_commit,started_utc,elapsed_seconds,status,exit_code' > "$results/results.csv"
{
    echo '## Repeated pinned Git transport comparison'
    printf 'Source commit: `%s`\n\n' "$SOURCE_COMMIT"
    echo '| Pair | Position | Transport | Seconds | Result | Exit |'
    echo '|---|---|---|---|---|---|'
} >> "$GITHUB_STEP_SUMMARY"

failed=0
for pair in 1 2 3; do
    order=(default http1)
    if [[ "$pair" == 2 ]]; then order=(http1 default); fi
    position=0
    for transport in "${order[@]}"; do
        position=$((position + 1))
        label="pair-$pair-$position-$transport"
        directory=$(mktemp -d "$RUNNER_TEMP/git-http-trial.XXXXXX")
        started_utc=$(date -u +%FT%TZ)
        start=$SECONDS
        echo "::group::$label"
        if timeout --signal=TERM --kill-after=15s 5m \
            bash "$script" --trial "$directory" "$transport" > "$results/$label.log" 2>&1; then
            code=0
            status=success
        else
            code=$?
            failed=1
            case "$code" in
                124) status=timeout ;;
                137) status=killed ;;
                *) status=failure ;;
            esac
            echo "::warning::$label ended with exit $code ($status); continuing the remaining trials."
        fi
        elapsed=$((SECONDS - start))
        cat "$results/$label.log"
        printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$pair" "$position" "$transport" "$SOURCE_COMMIT" "$started_utc" "$elapsed" "$status" "$code" \
            >> "$results/results.csv"
        printf '| %s | %s | %s | %s | %s | %s |\n' \
            "$pair" "$position" "$transport" "$elapsed" "$status" "$code" >> "$GITHUB_STEP_SUMMARY"
        echo '::endgroup::'

        snapshot > "$results/$label-network.log" 2>&1
        cat "$results/$label-network.log"
    done
done

echo 'This small, time-ordered experiment does not by itself prove a root cause or a production fix.' \
    >> "$GITHUB_STEP_SUMMARY"
exit "$failed"
