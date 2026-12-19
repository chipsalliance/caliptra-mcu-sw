#!/usr/bin/env bash
# Licensed under the Apache-2.0 license

set -euo pipefail

helper=$(realpath "$(dirname "${BASH_SOURCE[0]}")/compare-git-transports.sh")
results="$RUNNER_TEMP/network-diagnostics"
mkdir -p "$results"
bash "$helper" --validate

{
    date -u
    git --version
    printf 'Pinned source: %s\n' "$SOURCE_COMMIT"
    echo 'Three fresh runs, up to three attempts each, default HTTP negotiation, three minutes per attempt.'
    echo 'After a recursive-fetch failure, retry only submodule update in the same directory.'
    echo 'Never delete partial clones, refetch the root, change pins, or switch HTTP transport between retries.'
    echo 'A root-bootstrap failure is reported separately and is not counted as a submodule recovery.'
} > "$results/retry-experiment.txt"

echo 'run,attempt,repository,source_commit,elapsed_seconds,status,exit_code' > "$results/attempts.csv"
echo 'run,repository,attempts,result,last_exit_code' > "$results/runs.csv"
{
    echo '## Recursive submodule retry recovery'
    printf 'Pinned source: `%s`\n\n' "$SOURCE_COMMIT"
    echo '| Run | Attempts | Result | Last exit |'
    echo '|---|---|---|---|'
} >> "$GITHUB_STEP_SUMMARY"

failed=0
for run in 1 2 3; do
    directory=$(mktemp -d "$RUNNER_TEMP/git-retry-trial.XXXXXX")
    repository=$(basename "$directory")
    result=exhausted
    for attempt in 1 2 3; do
        label="run-$run-attempt-$attempt"
        mode=--trial
        if [[ "$attempt" != 1 ]]; then mode=--resume; fi
        echo "::group::$label ($repository)"
        start=$SECONDS
        if timeout --signal=TERM --kill-after=15s 3m \
            bash "$helper" "$mode" "$directory" default > "$results/$label.log" 2>&1; then
            code=0
            status=success
        else
            code=$?
            case "$code" in
                124) status=timeout ;;
                137) status=killed ;;
                *) status=failure ;;
            esac
            echo "::warning::$label returned $code ($status)."
        fi
        elapsed=$((SECONDS - start))
        cat "$results/$label.log"
        printf '%s,%s,%s,%s,%s,%s,%s\n' \
            "$run" "$attempt" "$repository" "$SOURCE_COMMIT" "$elapsed" "$status" "$code" \
            >> "$results/attempts.csv"
        echo '::endgroup::'
        bash "$helper" --snapshot > "$results/$label-network.log" 2>&1
        cat "$results/$label-network.log"

        if [[ "$code" == 0 ]]; then
            result=first-attempt-success
            if [[ "$attempt" != 1 ]]; then result=recovered; fi
            break
        fi
        if [[ "$code" == 2 ]]; then
            result=configuration-failed
            echo "::error::$label rejected the checkout configuration; retrying cannot establish a valid pin."
            break
        fi
        if [[ ! -f "$directory/.git/diagnostic-root-ready" ]]; then
            result=bootstrap-failed
            echo "::error::$label did not finish preparing the root checkout; no recursive clone is available to resume."
            break
        fi
        if [[ "$attempt" != 3 ]]; then
            delay=$((attempt * 15))
            echo "Retrying the same partial checkout after $delay seconds."
            sleep "$delay"
        fi
    done
    printf '%s,%s,%s,%s,%s\n' "$run" "$repository" "$attempt" "$result" "$code" >> "$results/runs.csv"
    printf '| %s | %s | %s | %s |\n' "$run" "$attempt" "$result" "$code" >> "$GITHUB_STEP_SUMMARY"
    if [[ "$code" != 0 ]]; then failed=1; fi
done

echo 'First-attempt successes do not demonstrate retry recovery; only failed attempts followed by a successful resume do.' \
    >> "$GITHUB_STEP_SUMMARY"
exit "$failed"
