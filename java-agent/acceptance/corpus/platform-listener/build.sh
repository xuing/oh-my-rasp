#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
source acceptance/lib/agent-build.sh
ohmyrasp_build :shared:corpusPlatformListenerJar
