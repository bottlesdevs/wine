#!/usr/bin/env bash
# Select an unexpired x86_64 candidate built without PGO from this commit or one of its ancestors.
set -euo pipefail

repository="${GITHUB_REPOSITORY:?}"
revision="${GITHUB_SHA:?}"
requested="${1:-}"

candidate_artifact() {
    gh api --paginate "repos/$repository/actions/runs/$1/artifacts?per_page=100" --jq \
        '.artifacts[] | select((.expired | not) and (.name | test("^soda-.*-[0-9a-f]{7}-x86_64$"))) | .name'
}

if [[ -n "$requested" ]]; then
    [[ "$requested" =~ ^[0-9]+$ ]]
    runs="$requested"
else
    runs="$(gh api "repos/$repository/actions/workflows/build-soda.yml/runs?event=workflow_dispatch&status=success&per_page=100" \
        --jq '.workflow_runs[] | "\(.id):\(.head_sha)"')"
fi

for run in $runs; do
    id="${run%%:*}"
    artifact="$(candidate_artifact "$id")"
    [[ -n "$artifact" && "$artifact" != *$'\n'* ]] || continue
    if [[ -z "$requested" ]]; then
        relation="$(gh api "repos/$repository/compare/${run#*:}...$revision" --jq .status)" || continue
        [[ "$relation" == ahead || "$relation" == identical ]] || continue
    fi
    printf 'run_id=%s\nartifact=%s\n' "$id" "$artifact"
    exit 0
done

echo "No unexpired x86_64 candidate was built from an ancestor of $revision. Run build-soda for x86_64 without PGO first." >&2
exit 1
