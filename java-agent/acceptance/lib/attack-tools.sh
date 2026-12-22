#!/usr/bin/env bash
# The tools that make the attacks' payloads: one released file each, checked against the checksum written here. A
# script builds none of them, because a Maven build needs hundreds of downloads and one refusal fails the script.
# Source this file; do not run it:
#
#   source acceptance/lib/attack-tools.sh
#   ohmyrasp_attack_tool ysoserial "${payload_dir}/ysoserial.jar"

# Put the released file of a tool at <file>, unless a file is there.
#   ohmyrasp_attack_tool <ysoserial|apereo-cas-attack|coldfusionpwn> <file>
ohmyrasp_attack_tool() {
  local tool=$1 file=$2 url checksum
  local github=https://github.com
  case $tool in
    ysoserial)
      url=$github/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar
      checksum=2c9bddd6a1a4ec66c1078ea97dacb61eb66d1c41aec7b6d21e3c72214ce170f1 ;;
    apereo-cas-attack)
      url=$github/vulhub/Apereo-CAS-Attack/releases/download/v1.0.0/apereo-cas-attack-1.0-SNAPSHOT-all.jar
      checksum=a0249eb213406cab863517275bcbf23b8d25bec3e57935f64b2d9c30efd87af9 ;;
    coldfusionpwn)
      url=$github/codewhitesec/ColdFusionPwn/releases/download/0.0.1/ColdFusionPwn-0.0.1-SNAPSHOT-all.jar
      checksum=76d7e8477fbc3237da1057e673431cbb6b2a64f1a6cb3096f832dc36b6892c86 ;;
    *)
      echo "ohmyrasp_attack_tool: no such tool: ${tool}" >&2
      return 2 ;;
  esac
  [[ ! -s "$file" ]] || return 0
  mkdir -p "$(dirname "$file")" || return 1
  if ! curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "${file}.part" "$url"; then
    echo "${tool}: could not download ${url}" >&2
    return 1
  fi
  if ! sha256sum --check --status <<< "${checksum}  ${file}.part"; then
    rm -f "${file}.part"
    echo "${tool}: ${url} does not have the checksum ${checksum}" >&2
    return 1
  fi
  mv "${file}.part" "$file"
}
