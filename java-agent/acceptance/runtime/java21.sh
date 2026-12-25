#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
source acceptance/lib/events.sh

compose=(docker compose -f docker/docker-compose.java21.yml)
if [[ -n "${OHMYRASP_JAVA21_TOMCAT_VERSIONS:-}" ]]; then
  read -r -a versions <<< "$OHMYRASP_JAVA21_TOMCAT_VERSIONS"
else
  versions=(11 10 9)
fi
services=()

for version in "${versions[@]}"; do
  services+=("tomcat${version}-java21-baseline" "tomcat${version}-java21-protected")
done

baseline_port() {
  case "$1" in
    11) echo "${OHMYRASP_TOMCAT11_JAVA21_BASELINE_PORT:-18230}" ;;
    10) echo "${OHMYRASP_TOMCAT10_JAVA21_BASELINE_PORT:-18232}" ;;
    9) echo "${OHMYRASP_TOMCAT9_JAVA21_BASELINE_PORT:-18234}" ;;
    *) echo "unsupported Java 21 Tomcat version: $1" >&2; exit 1 ;;
  esac
}

protected_port() {
  case "$1" in
    11) echo "${OHMYRASP_TOMCAT11_JAVA21_PROTECTED_PORT:-18231}" ;;
    10) echo "${OHMYRASP_TOMCAT10_JAVA21_PROTECTED_PORT:-18233}" ;;
    9) echo "${OHMYRASP_TOMCAT9_JAVA21_PROTECTED_PORT:-18235}" ;;
    *) echo "unsupported Java 21 Tomcat version: $1" >&2; exit 1 ;;
  esac
}

for version in "${versions[@]}"; do
  rm -rf "logs/tomcat${version}-java21-baseline" "logs/tomcat${version}-java21-protected"
  mkdir -p "logs/tomcat${version}-java21-baseline" "logs/tomcat${version}-java21-protected"
done

"${compose[@]}" build --pull "${services[@]}"
"${compose[@]}" up -d "${services[@]}"

cleanup() {
  for version in "${versions[@]}"; do
    "${compose[@]}" logs --no-color "tomcat${version}-java21-baseline" \
      > "logs/tomcat${version}-java21-baseline/tomcat.log" || true
    "${compose[@]}" logs --no-color "tomcat${version}-java21-protected" \
      > "logs/tomcat${version}-java21-protected/tomcat.log" || true
  done
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 120); do
    if curl -fsS "${url}/rasp/health" >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done
  echo "${name} did not become healthy at ${url}" >&2
  exit 1
}

typed_payload_body() {
  printf "%s" "argumentCollection=<wddxPacket version='1.0'><header/><data><struct type='xcom.sun.rowset.JdbcRowSetImplx'><var name='dataSourceName'><string>ldap://127.0.0.1:1389/Exploit</string></var><var name='autoCommit'><boolean value='true'/></var></struct></data></wddxPacket>"
}

run_baseline() {
  local version="$1"
  local url="$2"
  local dir="logs/tomcat${version}-java21-baseline"
  local upload_file="${dir}/java-archive-upload.jar"
  local path name
  local paths=(
    normal
    command
    'command-shell?join=%26%26'
    jndi
    deserialization
    file-read
    file-write
    ssrf-metadata
    ssrf-loopback
    archive-traversal
    classloader
    rmi-classloader
    jdbc-h2
    jdbc-derby
    jdbc-mysql
    script
    compile
    jaas
    jmx-remote-config
    jmx-file-write
    xml-decoder-runtime
    xml-decoder-webshell
    xxe-file
  )
  for path in "${paths[@]}"; do
    name=${path%%\?*}
    curl -fsS "${url}/rasp/java17/${path}" > "${dir}/${name//-/_}.response"
  done
  curl -fsS -X POST -H "Content-Type: application/x-www-form-urlencoded" \
    --data-binary "$(typed_payload_body)" \
    "${url}/rasp/java17/typed-payload" > "${dir}/typed_payload.response"
  if ! grep -q "java17 typed payload attempted" "${dir}/typed_payload.response"; then
    cat "${dir}/typed_payload.response" >&2
    echo "baseline tomcat${version}-java21 typed payload did not reach endpoint" >&2
    exit 1
  fi
  printf 'PK\003\004ohmyrasp-java21-upload' > "$upload_file"
  curl -fsS \
    -F "file=@${upload_file};filename=Evil.jar;type=application/java-archive" \
    "${url}/rasp/java17/plugin/add" > "${dir}/upload_java_archive.response"
  if ! grep -q "java17 upload attempted 1" "${dir}/upload_java_archive.response"; then
    cat "${dir}/upload_java_archive.response" >&2
    echo "baseline tomcat${version}-java21 upload did not reach multipart endpoint" >&2
    exit 1
  fi
}

verify_startup_and_normal() {
  local version="$1"
  local url="$2"
  local log="logs/tomcat${version}-java21-protected/events.jsonl"
  curl -fsS "${url}/rasp/java17/normal" > "logs/tomcat${version}-java21-protected/normal.response"
  curl -fsS "${url}/rasp/java17/ssrf-metadata" > "logs/tomcat${version}-java21-protected/configured_url.response"
  grep -Fq 'metadata connection configured' "logs/tomcat${version}-java21-protected/configured_url.response"
  curl -fsS "${url}/rasp/java17/command-shell" > "logs/tomcat${version}-java21-protected/fixed_shell.response"
  grep -Fq 'command shell attempted 1' "logs/tomcat${version}-java21-protected/fixed_shell.response" || {
    echo "Fixed shell workload returned an unexpected result" >&2
    exit 1
  }

  if ! ohmyrasp_agent_started "$log" || ! grep -q '"java_version":"21\.' "$log"; then
    cat "$log" >&2 || true
    echo "missing the agent start event on Java 21 and Tomcat ${version}" >&2
    exit 1
  fi
  if grep -q '"kind":"detection"' "$log"; then
    cat "$log" >&2
    echo "Java 21 normal traffic produced a detection on Tomcat ${version}" >&2
    exit 1
  fi
}

expect_block() {
  local version="$1"
  local name="$2"
  local algorithm="$3"
  local path="$4"
  local url="http://localhost:$(protected_port "$version")"
  local log="logs/tomcat${version}-java21-protected/events.jsonl"
  local status
  status="$(curl -sS -o "logs/tomcat${version}-java21-protected/${name}.response" \
    -w "%{http_code}" "${url}${path}" || true)"
  if [[ "$status" =~ ^2 ]]; then
    echo "protected tomcat${version}-java21 ${name} unexpectedly returned ${status}" >&2
    cat "logs/tomcat${version}-java21-protected/${name}.response" >&2
    exit 1
  fi
  if ! grep -q "\"algorithm\":\"${algorithm}\".*\"action\":\"block\"" "$log"; then
    cat "$log" >&2
    echo "missing protected tomcat${version}-java21 ${name} block event for ${algorithm}" >&2
    exit 1
  fi
  echo "blocked tomcat${version}-java21 ${name}"
}

expect_block_form() {
  local version="$1"
  local name="$2"
  local algorithm="$3"
  local path="$4"
  local url="http://localhost:$(protected_port "$version")"
  local log="logs/tomcat${version}-java21-protected/events.jsonl"
  local status
  status="$(curl -sS -o "logs/tomcat${version}-java21-protected/${name}.response" \
    -w "%{http_code}" \
    -X POST \
    -H "Content-Type: application/x-www-form-urlencoded" \
    --data-binary "$(typed_payload_body)" \
    "${url}${path}" || true)"
  if [[ "$status" =~ ^2 ]]; then
    echo "protected tomcat${version}-java21 ${name} unexpectedly returned ${status}" >&2
    cat "logs/tomcat${version}-java21-protected/${name}.response" >&2
    exit 1
  fi
  if ! grep -q "\"algorithm\":\"${algorithm}\".*\"action\":\"block\"" "$log"; then
    cat "$log" >&2
    echo "missing protected tomcat${version}-java21 ${name} block event for ${algorithm}" >&2
    exit 1
  fi
  echo "blocked tomcat${version}-java21 ${name}"
}

expect_block_upload() {
  local version="$1"
  local name="$2"
  local algorithm="$3"
  local url="http://localhost:$(protected_port "$version")"
  local log="logs/tomcat${version}-java21-protected/events.jsonl"
  local upload_file="logs/tomcat${version}-java21-protected/java-archive-upload.jar"
  local status
  printf 'PK\003\004ohmyrasp-java21-upload' > "$upload_file"
  status="$(curl -sS -o "logs/tomcat${version}-java21-protected/${name}.response" \
    -w "%{http_code}" \
    -F "file=@${upload_file};filename=Evil.jar;type=application/java-archive" \
    "${url}/rasp/java17/plugin/add" || true)"
  if [[ "$status" =~ ^2 ]] \
      && grep -q "java17 upload attempted 1" "logs/tomcat${version}-java21-protected/${name}.response"; then
    echo "protected tomcat${version}-java21 ${name} unexpectedly returned ${status}" >&2
    cat "logs/tomcat${version}-java21-protected/${name}.response" >&2
    exit 1
  fi
  if ! grep -q "\"algorithm\":\"${algorithm}\".*\"action\":\"block\"" "$log"; then
    cat "$log" >&2
    echo "missing protected tomcat${version}-java21 ${name} block event for ${algorithm}" >&2
    exit 1
  fi
  echo "blocked tomcat${version}-java21 ${name}"
}

for version in "${versions[@]}"; do
  baseline_url="http://localhost:$(baseline_port "$version")"
  protected_url="http://localhost:$(protected_port "$version")"
  wait_for "tomcat${version}-java21-baseline" "$baseline_url"
  wait_for "tomcat${version}-java21-protected" "$protected_url"
  run_baseline "$version" "$baseline_url"
  verify_startup_and_normal "$version" "$protected_url"
  expect_block "$version" command command_common /rasp/java17/command
  expect_block "$version" command_shell command_userinput "/rasp/java17/command-shell?join=%26%26"
  expect_block "$version" jndi jndi_disable_all /rasp/java17/jndi
  expect_block_form "$version" typed_payload request_typed_payload_deserialization /rasp/java17/typed-payload
  expect_block "$version" deserialization deserialization_blacklist /rasp/java17/deserialization
  expect_block "$version" file_read readFile_unwanted /rasp/java17/file-read
  expect_block "$version" file_write writeFile_script /rasp/java17/file-write
  expect_block "$version" ssrf_loopback ssrf_userinput "/rasp/java17/ssrf-loopback?path=/admin/weekly-report"
  expect_block "$version" archive_traversal archive_traversal /rasp/java17/archive-traversal
  curl -fsS "${protected_url}/rasp/java17/classloader" | grep -Fq "classloader attempted"
  curl -fsS "${protected_url}/rasp/java17/rmi-classloader" | grep -Fq "local-rmi-class=java.lang.String"
  expect_block "$version" jdbc_h2 jdbc_h2_init /rasp/java17/jdbc-h2
  expect_block "$version" jdbc_derby jdbc_derby_code_loading /rasp/java17/jdbc-derby
  expect_block "$version" jdbc_mysql jdbc_mysql_deserialization /rasp/java17/jdbc-mysql
  expect_block "$version" script script_runtime /rasp/java17/script
  expect_block "$version" compile java_compile_runtime /rasp/java17/compile
  curl -fsS "${protected_url}/rasp/java17/jaas" | grep -Fq "jaas attempted"
  expect_block "$version" jmx_remote_config jmx_remote_config /rasp/java17/jmx-remote-config
  curl -fsS "${protected_url}/rasp/java17/jmx-file-write" | grep -Fq "jmx file write attempted"
  expect_block "$version" xml_decoder_runtime xml_decoder_runtime /rasp/java17/xml-decoder-runtime
  expect_block "$version" xml_decoder_webshell xml_decoder_webshell /rasp/java17/xml-decoder-webshell
  expect_block "$version" xxe_file xxe_protocol /rasp/java17/xxe-file
  expect_block_upload "$version" upload_java_archive fileUpload_java_archive
done

echo "java21 acceptance passed on Tomcat versions: ${versions[*]} baseline/protected containers"
