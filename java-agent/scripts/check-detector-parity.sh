#!/usr/bin/env bash
#
# check-detector-parity.sh
#
# Guards against false-positive-suppression drift between the backport decisions
# (one copy for agents/java8, agents/java11 and agents/java17, in
# shared/src/main/java/io/ohmyrasp/agent/backport/BackportHooks.java) and, where
# applicable, the agents/java21 detect/ package.
#
# It asserts, purely via grep, that the three benign-path carve-outs added in
# commit 8920474 are present in every module that must carry them:
#
#   1. isMavenRepositoryArtifactWrite   (benign ~/.m2/repository/*.jar writes)
#   2. isBenignInternalServicePath      (benign Nacos internal maintenance path)
#   3. isKnownLiferayPortalInclude      (benign Liferay portal .jsp includes)
#
# Fails (non-zero exit) if any expected symbol is missing, so CI blocks the drift.

set -euo pipefail

# Resolve the java-agent root regardless of where the script is invoked from.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

fail=0

# Passes when "$symbol(" is called in a .java file under "$where": on a line that is neither a comment nor
# the helper's own declaration. A definition alone, or a mention in a comment, guards nothing. The bracket
# expression lists "]" first and holds no backslash, so it means the same to every POSIX grep.
require_symbol() {
  local where="$1"
  local symbol="$2"
  if [[ ! -e "$where" ]]; then
    echo "PARITY FAIL: file not found: $where" >&2
    fail=1
    return
  fi
  if ! grep -rhE --include='*.java' "\\b${symbol}\\(" "$where" \
      | grep -vE '^[[:space:]]*(//|/?\*)' \
      | grep -vE "^[[:space:]]*((public|private|protected|static|final|synchronized)[[:space:]]+)+[][A-Za-z0-9_<>?,. ]+[[:space:]]${symbol}[[:space:]]*\\(" \
      | grep -q .; then
    echo "PARITY FAIL: no call of '$symbol' in $where (a definition or a comment is not a guard)" >&2
    fail=1
  fi
}

# ---------------------------------------------------------------------------
# The backport decisions, one copy for the three backport lines.
# Each carve-out must be called, not only defined.
# ---------------------------------------------------------------------------
hooks="$ROOT/shared/src/main/java/io/ohmyrasp/agent/backport"

# Symbol 1: Maven .m2 artifact write carve-out. It lives in the shared script-write rule, which the backport
# decisions call for every write and the primary for the writes made outside an HTTP request.
script_write="$ROOT/shared/src/main/java/io/ohmyrasp/agent/file/ScriptFileWrite.java"
require_symbol "$script_write" "isMavenRepositoryArtifactWrite"
require_symbol "$hooks" "ScriptFileWrite.protectedWriteBasis"
# Symbol 2: Nacos internal maintenance-path carve-out.
require_symbol "$hooks" "isBenignInternalServicePath"
# Symbol 3: Liferay portal internal-include carve-out (+ its companion helper).
require_symbol "$hooks" "isKnownLiferayPortalInclude"
require_symbol "$hooks" "isKnownLiferayInternalIncludePath"

# ---------------------------------------------------------------------------
# agents/java21 uses a different architecture (one class per rule family in detect/) and a
# different symbol set:
#
#   * Nacos    -> isBenignInternalServicePath   (same name; guards looksLikeInternalIdentityBypass)
#   * Liferay  -> isKnownLiferayPortalInclude   (same name; guards detectServletIncludeAttributes)
#   * Maven    -> Inside a request java21's SCRIPT_FILE pattern does NOT include
#                 jar/war/ear/class, so a benign ~/.m2/repository/*.jar write is
#                 never classified as a script write. Outside a request java21
#                 decides with the shared ScriptFileWrite, which carries the
#                 carve-out checked above.
# ---------------------------------------------------------------------------
primary_detectors="$ROOT/agents/java21/src/main/java/io/ohmyrasp/agent/detect"
require_symbol "$primary_detectors" "ScriptFileWrite.protectedWriteBasis"
require_symbol "$primary_detectors" "isBenignInternalServicePath"
require_symbol "$primary_detectors" "isKnownLiferayPortalInclude"
require_symbol "$primary_detectors" "isKnownLiferayInternalIncludePath"

if [[ "$fail" -ne 0 ]]; then
  echo "" >&2
  echo "Detector false-positive-suppression parity check FAILED." >&2
  echo "shared/.../backport/*.java holds the backport decisions; port missing carve-outs to the files above." >&2
  exit 1
fi

echo "Detector false-positive-suppression parity check passed (java8/java11/java17 + java21)."
