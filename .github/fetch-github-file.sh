#!/bin/bash

# Usage: fetch-github-file.sh OWNER/REPOSITORY REVISION PATH OUTPUT

set -euo pipefail

repository="$1"
revision="$2"
path="$3"
output="$4"
headers=(--header 'Accept: application/vnd.github.raw+json')
token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
if [[ -n "$token" ]]; then
  headers+=(--header "Authorization: Bearer $token")
fi

mkdir -p "$(dirname "$output")"
trap 'rm -f "$output.part"' EXIT
if ! curl --fail --location --silent --show-error --retry 4 --retry-all-errors \
    --output "$output.part" "https://raw.githubusercontent.com/$repository/$revision/$path"; then
  printf 'Trying the GitHub API for %s\n' "$path" >&2
  curl --fail --location --silent --show-error --retry 8 --retry-all-errors "${headers[@]}" \
    --output "$output.part" "https://api.github.com/repos/$repository/contents/$path?ref=$revision"
fi
test -s "$output.part"
mv "$output.part" "$output"
