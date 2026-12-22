#!/usr/bin/env bash
set -euo pipefail

# Pushes a packaged Helm chart to an OCI registry:
#   HELM_USER=<user> HELM_PASSWORD=<token> deploy/scripts/push-helm-chart.sh <chart>-<version>.tgz <registry>/<path>
# Docker must be signed in to the registry too.
#
# Helm uploads the chart, reads it back and only then tags it. GHCR answers
# "not found" to that read. Another `helm push` does not help: it uploads a new
# manifest, which carries the time, and meets the same answer. So the chart
# that Helm uploaded is tagged here, once the registry has it.

package="${1:?path of the packaged chart}"
target="${2:?registry and path, without oci://}"
: "${HELM_USER:?}" "${HELM_PASSWORD:?}"
export HELM_USER HELM_PASSWORD

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helm_image="$("$repo_root/deploy/scripts/resolve-tool-image.sh" helm)"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

if docker run --rm --network host --entrypoint sh -e HELM_USER -e HELM_PASSWORD \
  -v "$(cd "$(dirname "$package")" && pwd)":/charts:ro "$helm_image" -c '
    set -eu
    echo "$HELM_PASSWORD" | helm registry login "${2%%/*}" -u "$HELM_USER" --password-stdin
    helm push "/charts/$1" "oci://$2"
  ' sh "$(basename "$package")" "$target" 2>&1 | tee "$log"; then
  exit 0
fi

digest="$(sed -n 's/^Error: .*"Tag" on destination: \(sha256:[0-9a-f]\{64\}\): not found$/\1/p' "$log")"
[[ -n "$digest" ]] || exit 1

[[ "$(basename "$package" .tgz)" =~ ^(.+)-([0-9]+\.[0-9]+\.[0-9]+.*)$ ]]
chart="$target/${BASH_REMATCH[1]}"
version="${BASH_REMATCH[2]}"
for _ in {1..12}; do
  sleep 5
  if docker buildx imagetools create --prefer-index=false -t "$chart:$version" "$chart@$digest"; then
    echo "Tagged $chart:$version ($digest)"
    exit 0
  fi
done
echo "$chart@$digest was uploaded and could not be tagged $version" >&2
exit 1
