#!/usr/bin/env bash
# Runs a command with the PostgreSQL and Valkey the API tests need, and removes both when it ends:
#   scripts/with-test-services.sh go -C api test ./...
# Docker picks the ports, so runs in several checkouts of one machine do not meet.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -p "ohmyrasp-tests-$$" -f "$root/deploy/docker-compose.ci-services.yml")
trap '"${compose[@]}" down -v' EXIT
"${compose[@]}" up -d --wait

postgres="$("${compose[@]}" port postgres 5432)"
valkey="$("${compose[@]}" port valkey 6379)"
export OHMYRASP_POSTGRES_TEST_DSN="postgres://ohmyrasp:ohmyrasp@$postgres/ohmyrasp?sslmode=disable"
export OHMYRASP_VALKEY_TEST_ADDR="$valkey"

"$@" || { status=$?; "${compose[@]}" logs --no-color; exit "$status"; }
