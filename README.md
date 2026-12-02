# OhMyRASP

Self-hosted Java RASP built on bytecode instrumentation, call-stack analysis, and request-context correlation. Runs inside the JVM across JDK 8–25 LTS releases (with intermediate JDK 11+ releases supported by default), either paired with a Rust host daemon and Go/React control plane, or standalone as signed [shirudo](https://github.com/shirudo-dev/shirudo) Java upatches.

[![CI](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml/badge.svg)](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml)
[![Release](https://img.shields.io/github/v/release/xuing/oh-my-rasp?include_prereleases)](https://github.com/xuing/oh-my-rasp/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java agents](https://img.shields.io/badge/Java-8%20%7C%2011%20%7C%2017%20%7C%2021%2B-ED8B00?logo=openjdk&logoColor=white)](java-agent/)
[![Exploit scenarios](https://img.shields.io/badge/exploit_replay-Vulhub-success)](docs/development/vulhub-coverage.md)

**Languages:** English | [简体中文](README.zh-CN.md)

## Try the local demo

Start Tomcat 11 with the agent in `block` mode and the Rust daemon's local console (first source build typically takes 1–2 minutes depending on network and CPU):

```bash
cd java-agent
docker compose -f docker-compose.daemon.yml up -d --build --wait

# Send a SQL injection payload
curl -i -G --data-urlencode "value=' OR '1'='1" "http://localhost:18090/rasp/sql"
# -> HTTP/1.1 302 redirecting to /rasp/blocked?hook=sql&algorithm=sql_userinput&message=SQL+query+structure+appears+altered+by+request+input

# Query recent attack events from the daemon API
curl -s "http://localhost:7070/api/events?limit=5"
```

Open `http://localhost:7070` in a browser for the daemon's live attack events, hook latency, and runtime mode switching (`off` / `monitor` / `block`).

> The demo app uses port `18090`, which is also the control-plane API port. Set `OHMYRASP_DEMO_PORT` if you run both together.

> The mode lives in `control.json` on the demo's volume and survives restarts. If the attack returns `200 rows=1` instead of `302`, the volume still holds `monitor` from an earlier run or a console switch: reset it with `docker compose -f docker-compose.daemon.yml down -v`.

For a side-by-side baseline vs. protected comparison across Tomcat 9, 10, and 11, see [docs/getting-started.md](docs/getting-started.md).

## When to use OhMyRASP

OhMyRASP fits self-hosted Java services on JDK 8–25 LTS (and intermediate JDK 11+ releases) where you want sink-level blocking inside the JVM, optionally backed by host-daemon telemetry and a centralized policy console, or deployed daemonless via shirudo.

**Trade-offs and limits:**

- **Signature-based detection, not bytecode taint tracking:** Sinks correlate arguments against `ThreadLocal<RequestContext>` request parameters via substring matching and inspect live call stacks. Arbitrary multi-hop string transformations or async executor boundaries without HTTP context are outside taint correlation unless covered by a stack or sink rule.
- **JVM-process trust boundary:** A `-javaagent` runs inside the JVM it protects. `root` or the JVM-launching user can omit `-javaagent` or override environment variables unless you deploy signed shirudo JARs (`lock_config=true`) alongside kernel enforcement (such as shirudo BPF upatches).
- **Pre-release status:** OhMyRASP is experimental pre-1.0 software. APIs, policy schemas, and packaging formats may change before `1.0`.

## By the numbers

All Java/JVM vulnerabilities in upstream [Vulhub](https://github.com/vulhub/vulhub) achieve **100% coverage and full real-container acceptance verification (zero false negatives, zero false positives)** — see the full matrix in [vulhub-coverage.md](docs/development/vulhub-coverage.md). Every hook, detector, and Vulhub replay script lives in this repository and runs in CI.

<!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) — do not edit between markers -->
| Metric | Value | Source |
|---|---|---|
| Instrumented sink families | 35 ASM hook modules (`agents/java21`); 25 ASM transformers per backport (`agents/java8`, `agents/java11`, `agents/java17`) | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Detection engine | 63 detector capabilities, 192 algorithm signatures asserted in acceptance scripts (all catalog rule ids wired) | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Exploit replay suite | 139 scenarios across 53 [Vulhub](https://github.com/vulhub/vulhub) roots (130 CVEs tracked) | [vulhub-coverage.md](docs/development/vulhub-coverage.md) |
| Benign corpus precision | `0 / 416` false positives across 33 categories | [FALSE-POSITIVE-REPORT.md](java-agent/docs/FALSE-POSITIVE-REPORT.md) |
| Supported JVMs | Builds for JDK 8, 11, 17, and a shared JDK 21/25 build (`javax.servlet` & `jakarta.servlet`) | [docs/agent.md](docs/agent.md) |
<!-- END GENERATED metrics -->

**Verified CVEs and exploit classes blocked:**
- **OpenJDK Base64 AVX-512 tail-underflow (Java2Shell / Java4Shell, CVE-2026-114938)** across JDK 8–25
- **JNDI & Deserialization:** Log4Shell (CVE-2021-44228), Fastjson `autoType` and [1.2.83 `getResourceAsStream`](https://github.com/midisec/fastjson-1.2.83-gadget-rce), Shiro `rememberMe` (CVE-2016-4437), ActiveMQ OpenWire (CVE-2023-46604), XStream, WebLogic XMLDecoder
- **Expression & Template RCE:** Struts2 OGNL advisories (S2-001 and later), Spring4Shell (CVE-2022-22965), Spring Cloud Gateway SpEL (CVE-2022-22947), GeoServer (CVE-2024-36401), DataEase (2024–2025)
- **Servlet, File & SQL:** Tomcat Ghostcat (CVE-2020-1938), Shiro/GlassFish/Jetty path confusion, standalone & driver-wide JDBC `Statement` SQLi

## How detection works

OhMyRASP intercepts execution inside JDK sinks rather than matching regexes on HTTP payloads at a proxy:

- **Token-boundary, multi-representation input correlation:** Sink detectors correlate suspect arguments against live HTTP request parameters and bodies through shared [`InputCorrelation`](java-agent/shared/src/main/java/io/ohmyrasp/agent/http/InputCorrelation.java), enforcing word boundaries on short alphanumeric tokens (`id`, `or`, `in`, `10`) to prevent substring collisions while decoding bounded URL, Unicode, HTML-entity, and printable Base64 transforms.
- **Hot-updatable declarative rules & continuous CVE/FP loop:** Operators can push zero-day declarative rules (`arg`, lazy `stack`, `request.*` predicates, defaulting to `log`) via `control.json` (`custom_rules`) or cloud policies with zero allocation when inactive, export redacted regression cases from the control plane or host daemon into [`scripts/import_feedback.py`](scripts/import_feedback.py), and verify updates through the real-JVM `benign-app-replay` probe and [`scripts/cve_loop.py`](scripts/cve_loop.py).
- **Call-stack classification:** At sinks such as `ProcessBuilder.start`, the agent inspects live stack frames to distinguish Struts2 OGNL, Spring SpEL, MVEL, Groovy, and XStream gadget chains from normal application calls.
- **Six-form path confusion decoding:** Incoming URIs are normalized simultaneously across raw, single-decoded, double-decoded, low-byte Unicode, overlong UTF-8, and lenient percent forms to catch traversal mismatches without per-framework rules.
- **Cryptographic token checks:** Default-secret JWTs are verified by real HMAC execution, and Shiro `rememberMe` cookies are decrypted under known default keys to check for Java serialization magic bytes.
- **Zero-allocation Java2Shell guard (CVE-2026-114938):** Instruments `java.util.Base64$Decoder.decode0` with a pure arithmetic boundary check (`length >= 65`, `1 <= (length & 63) <= 3`, `1 <= padding <= 2`, `padding <= remainder`, strict Base64 alphabet, `!isMIME`) before the native x86-64 AVX-512 stub can write out of bounds. Fires even outside HTTP requests and logs metadata only.
- **Fastjson 1.2.83 class-resource boundary:** Hooks `ClassLoader.getResourceAsStream` inside `ParserConfig.checkAutoType` to block remote (`http(s)://`, `jar:http(s)://`) and `jar:file:/proc/self/fd/` gadgets while keeping normal classpath and Spring Boot `jar:nested:` loads quiet.
- **Same block scope on every Java version:** Every agent line decides the same way whether a finding is inside an HTTP request, including work a request handed to another thread, and what it shows outside one. A finding whose argument is the exploit itself (a remote JNDI name, a gadget class in a stream) blocks everywhere in block mode; the rest, a remote class, a remote DTD and the cloud metadata address included, blocks outside a request by default, except a cloud provider's own credential client reading instance metadata, which is logged. Setting `outside_request` to `log` (on the console's Protection page per application or environment, on the host console, or baked into a standalone JAR) records those findings and lets the operation run. [Outside an HTTP request](docs/detection.md#outside-an-http-request)
- **Non-blocking hot path:** Findings queue asynchronously to a local NDJSON spool (`stderr` in shirudo standalone mode). Runtime mode switches (`off` / `monitor` / `block`) apply without restarting the JVM.

Full specification: [docs/detection.md](docs/detection.md).

## Shirudo Java Upatch Packages

OhMyRASP ships ready-to-sign **[shirudo](https://github.com/shirudo-dev/shirudo) Java upatch packages** in [`deploy/shirudo/`](deploy/shirudo/README.md) for targets managed by shirudo's pull-based, ML-DSA-87 signed, TPM2-measured deployment model.

Install one package, **`ohmyrasp`**. It holds every agent line, and each JVM on the host, from Java 8 to Java 25, starts the line that fits its Java version. A JVM that fits no line writes one JSON line to `stderr` and starts without protection; the launcher never stops a JVM. A second OhMyRASP package on the same host is harmless: one line starts per JVM.

| Package | Starts on | Upatch JAR | Gradle module |
|---|---|---|---|
| **`ohmyrasp`** (default) | Java 8 to 25, the line that fits | `ohmyrasp.jar` | `:agents:all` |
| `ohmyrasp-java8` | Java 8 only | `ohmyrasp-java8.jar` | `:agents:java8` |
| `ohmyrasp-java11` | Java 11 and later | `ohmyrasp-java11.jar` | `:agents:java11` |
| `ohmyrasp-java17` | Java 17 and later | `ohmyrasp-java17.jar` | `:agents:java17` |
| `ohmyrasp-java21` | Java 21 and later (including Java 25) | `ohmyrasp-java21.jar` | `:agents:java21` |

The per-line packages are for hosts pinned to one Java version. The universal package also lists the advisories whose tested exploit path the agent blocks in its Beefile (`fixes`, read by shirudo's backend); the list is in [deploy/shirudo/ohmyrasp/README.md](deploy/shirudo/ohmyrasp/README.md).

Each shirudo JAR embeds `META-INF/ohmyrasp-shirudo.properties` (`standalone=true`, `lock_config=true`, `mode=block`, `control=none`, `log=stderr`, `latency_sample=0`):

- Starts **zero background threads** (no control-file poller, no spool writer).
- Ignores `/tmp/ohmyrasp-control.json` and hostile `OHMYRASP_MODE` / `OHMYRASP_CONTROL` overrides (`lock_config=true` is read strictly from the signed JAR).
- Emits structured JSON detections directly to `stderr` without creating `/tmp/ohmyrasp-events.jsonl` or `hook_latency` noise.
- Blocks findings outside an HTTP request as inside one, except a cloud provider's own credential client reading instance metadata and a few request-defined rules of the primary line ([Outside an HTTP request](docs/detection.md#outside-an-http-request)). The universal `ohmyrasp.jar` also bakes `outside_request` (`block`, or `log` when built with `--outside-request log`).

Build and sign all `.bee` packages from source, or grab `ohmyrasp-shirudo-upatches-<version>.tar.gz` from [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases):

```sh
# Build & sign all .bee packages with your operator ML-DSA-87 keys
./deploy/shirudo/build-all.sh "<version>" --keys-dir "<keys>"

# Or build JARs only and run Beefile/JAR checks + Temurin 8/11/17/21/25 smoke tests
./deploy/shirudo/build-all.sh --jar-only
./deploy/shirudo/verify-shirudo-upatch.sh
./deploy/shirudo/smoke-test.sh
```

See [deploy/shirudo/README.md](deploy/shirudo/README.md) for `shirudo bpm install`, Java 8 `JAVA_TOOL_OPTIONS` limits, container bind-mounts, and security boundaries.

## Quick Start

### Option A: Download pre-built artifacts

Each release on [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases) publishes the universal agent JAR `ohmyrasp-agent-all.jar` (start here) and the per-line standard Java agent JARs, the universal shirudo upatch JAR `ohmyrasp.jar` and the per-line standalone shirudo upatch JARs and Shirudo bundle, the Rust daemon tarball, the Helm chart archive, and `SHA256SUMS.txt`; the full asset list is in the [release runbook](docs/runbooks/release.md).

Container images (`ghcr.io/xuing/control-api`, `ghcr.io/xuing/control-web`) and the OCI Helm chart (`oci://ghcr.io/xuing/charts/ohmyrasp-control`) are published alongside the release assets. Verify checksums and GitHub artifact attestations before deploying:

```bash
VERSION="<version>"   # the release you downloaded, without the leading v
sha256sum -c SHA256SUMS.txt
gh attestation verify "ohmyrasp-shirudo-upatches-${VERSION}.tar.gz" -R xuing/oh-my-rasp
gh attestation verify "ohmyrasp-control-${VERSION}.tgz" -R xuing/oh-my-rasp
```

### Option B: Build the agent locally (Docker only)

```bash
cd java-agent
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' Dockerfile)"
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar
# -> agents/all/build/libs/ohmyrasp-agent-all.jar
```

`ohmyrasp-agent-all.jar` runs on Java 8 to 25. Use `:agents:java21:agentJava21Jar` for a JAR that holds only the Java 21 and later line, `:agents:java8:agentJava8Jar`, `:agents:java11:agentJava11Jar`, or `:agents:java17:agentJava17Jar` for one earlier line, `:agents:all:shirudoUpatchJar` for the universal daemonless shirudo JAR (`ohmyrasp.jar`), or `:agents:java21:shirudoUpatchJar` (and the matching `java8`/`java11`/`java17` project) for a per-line one.

### Attach to an application

Standalone (no control plane; works on JDK 8 and JDK 11+):

```bash
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.mode=monitor \
     -Dohmyrasp.log=/var/log/ohmyrasp/events.jsonl \
     -jar your-app.jar
```

With the full self-hosted control plane:

```bash
cp .env.example .env
# Fill empty secrets in .env (e.g. openssl rand -hex 18)
docker compose --env-file .env -f docker-compose.yml up -d --build
```

| Service | Default URL |
|---|---|
| Web console | `http://<host>:18091` |
| Control API | `http://<host>:18090` |
| Grafana / Prometheus / Alertmanager | `:13000` / `:19090` / `:19093` |
| ClickHouse HTTP | `http://<host>:18123` |

Sign in as `admin@ohmyrasp.local` with `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD`, create an application to obtain `app_id`, `app_secret`, and `environment_id`, then start the [host daemon](daemon/README.md) alongside your JVM (both default to `/tmp/ohmyrasp-events.jsonl` and `/tmp/ohmyrasp-control.json`):

```bash
# 1. Start the host daemon (handles registration, policy sync, offline buffering, and event upload)
OHMYRASP_APP_ID=<app-id> \
OHMYRASP_APP_SECRET=<secret> \
OHMYRASP_ENVIRONMENT_ID=<env-id> \
ohmyrasp-daemon --backend-url http://<host>:18090 --default-mode block

# 2. Start your JVM (works on JDK 8 and JDK 11+)
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.log=/tmp/ohmyrasp-events.jsonl \
     -jar your-app.jar
```

Full walkthrough: [docs/getting-started.md](docs/getting-started.md).

### Optional semantic decision model (e.g. Jev)

Every semantic hook family (`command`, `deserialization`, `expression`, `fileupload`, `jndi`, `readfile`, `request`, `sql`, `ssrf`, `writefile`, `xxe`) supports an optional, **default-OFF** semantic decision model detector (`*_semantic_decision`). Binary bounds checks such as `base64` are excluded. When disabled (the default), hooks take a single volatile-read fast path with zero allocations or network calls.

To isolate external network traffic, TLS, provider compatibility, and upstream API keys from the protected JVM, the **Rust host daemon** acts as the semantic decision broker:

- The daemon talks to the configured upstream provider (`jev` via TypeSafe AI System One `https://api.typesafe.ai/v1/systemone` by default, `openai_decisions` via OpenAI Decisions API `https://api.openai.com/v1/decisions` with `gpt-6-luna`, `generic_http`, or `openai_compatible`), keeps `OHMYRASP_DECISION_MODEL_API_KEY` strictly host-daemon-local (never stored in cloud policies, written to `control.json`, or forwarded across provider/origin changes), separates host baseline from cloud overlay ownership, disables upstream HTTP redirects, enforces public `https://` resolution on cloud-configured endpoints, enforces URI exclude/allowlists before upstream submission, bounds in-flight evaluations, and maintains a shared TTL cache, circuit breaker, and Prometheus metrics.
- Local broker transport (`unix_socket` and/or loopback `endpoint`) and the rotated 32-byte broker authentication secret live exclusively in a restricted `decision-broker.json` bootstrap file (`0600`/`0640`, never written to `control.json` or `control.json.bak`); `control.json` carries only non-secret policy. On Unix domain sockets the daemon also verifies kernel `SO_PEERCRED` peer identity.
- The Java agent (primary and backport lines) guards disabled hooks with a single volatile read before touching `currentRequest()`, thread-locals, or servlet getters, verifies ancestor/owner/mode trust without following symlinks (rejecting an untrusted `control.json` whole and hot-reloading rotated `decision-broker.json` across daemon restarts), and uses non-blocking `SocketChannel` I/O (bypassing JVM HTTP/SOCKS proxies and DNS, bounded end-to-end by `timeout_ms`) to complete an authenticated two-step handshake (`POST /api/decision/challenge` -> `POST /api/decision/evaluate` or `POST /api/decision/observe`, single-use replay rejection, per-exchange `hmac-ctr-v2` Encrypt-then-MAC confidentiality) before sending redacted, body-projected, bounded context.
- Within an active HTTP servlet dispatch, the agent lazily attaches a bounded structural breadcrumb ring of prior eligible sink activity (`request_chain`, cleared automatically on dispatch exit and isolated across nested dispatches) with a per-request sink-diversity evaluation budget (retaining prior semantic blocks for retries and honoring `fail_mode=closed` on budget exhaustion) so multi-stage chains (e.g. `fileupload -> readfile -> command`) preserve prior context without amplifying noisy loops. When a hook cannot block (such as `monitor` mode, policy-configured `log` rules, or non-blocking scopes), the agent routes to non-blocking `POST /api/decision/observe` (`202 Accepted` after verified `observation_id`, short local admission cap `<= 150ms` covering preparation and handshake, zero extra JVM threads), moving remote model latency off the business thread while the daemon scores in a bounded volatile worker pool (under a dedicated observe permit cap so synchronous blocking always keeps reserved capacity and an isolated circuit breaker) and persists findings (`action="log"`) through its durable WAL outbox.
- Triggering is gated by a per-entry-point hook whitelist (`enabled_hooks`; empty disables all hooks), optional URI allowlist/excludelist, a fast local suspicious pre-filter (`require_suspicious=true` by default), and `trigger_mode` (`suspicious_miss`, `adjudicate_findings`, or `both`).
- Calibrated probability gates default to **`block_threshold = 0.85`** (block in block mode when `p >= 0.85`) and **`log_threshold = 0.50`** (emit an advisory `log` event with `decision_probability` when `0.50 <= p < 0.85`; allow silently below `0.50`), with `timeout_ms = 1500` and `fail_mode = open` (`closed` is optional).

| Configuration surface | How to configure |
|---|---|
| Web console | **Protection Config -> Semantic Decision Model** (`protection.decision_model` per application/environment with scoped reset to inherit/host defaults; public `https://` endpoints without credentials/query/fragment only; upstream API keys remain host-daemon-local) |
| Host daemon env / TOML / CLI | `OHMYRASP_DECISION_MODEL_ENABLED=true`, `OHMYRASP_DECISION_MODEL_PROVIDER=jev` (or `openai_decisions`, `generic_http`, `openai_compatible`), `OHMYRASP_DECISION_MODEL_API_KEY=<key>`, `OHMYRASP_DECISION_MODEL_MODEL=jev-latest` (or `gpt-6-luna`), `OHMYRASP_DECISION_MODEL_UNIX_SOCKET=/run/ohmyrasp/decision-broker.sock`, `OHMYRASP_DECISION_MODEL_BOOTSTRAP_PATH=/run/ohmyrasp/decision-broker.json`, `OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85`, `OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50`, `OHMYRASP_DECISION_MODEL_HOOKS=sql,command,request`, `OHMYRASP_DECISION_MODEL_URI_ALLOWLIST=/api/*`, `OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST=/healthz` (or `[decision_model]` in `ohmyrasp-daemon.toml`, or `POST /api/decision/config` on the daemon console) |
| Standalone Java agent (custom local broker / pinned bootstrap) | `OHMYRASP_DECISION_MODEL_ENABLED=true`, `OHMYRASP_DECISION_BROKER_BOOTSTRAP=/run/ohmyrasp/decision-broker.json` (or `OHMYRASP_DECISION_BROKER_UNIX_SOCKET` / `OHMYRASP_DECISION_BROKER_ENDPOINT=http://127.0.0.1:19801/api/decision/evaluate` + `OHMYRASP_DECISION_BROKER_TOKEN=<token>`, plus optional `OHMYRASP_DECISION_BROKER_UID=<uid>`; matching `-Dohmyrasp.decision_broker.*` / `-Dohmyrasp.decision_model.*` JVM properties; locked Shirudo JARs ignore external overrides unless baked) |

```bash
# Enable TypeSafe AI Jev on the host daemon (Java agent picks it up automatically via control.json)
OHMYRASP_DECISION_MODEL_ENABLED=true \
OHMYRASP_DECISION_MODEL_PROVIDER=jev \
OHMYRASP_DECISION_MODEL_MODEL=jev-latest \
OHMYRASP_DECISION_MODEL_API_KEY=<typesafe-api-key> \
OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85 \
OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50 \
OHMYRASP_DECISION_MODEL_HOOKS=sql,command,expression,jndi,ssrf \
ohmyrasp-daemon --default-mode block
```

## Architecture

![OhMyRASP Architecture](docs/images/architecture.svg)

| Component | Stack | Role |
|---|---|---|
| `java-agent/` | Java 8/11/17/21+, ASM (shaded) | In-JVM sink hooks, detection engine, NDJSON spool, shirudo standalone JARs |
| `daemon/` | Rust (edition 2024) | Tails agent spools, forwards events, serves local live console, injects agents |
| `api/` | Go, OpenAPI 3.1 | RBAC, app/fleet inventory, policy rollout/canary/rollback, telemetry ingestion |
| `console/` | React, Vite, TypeScript, Tailwind CSS | Fleet dashboards, threat triage, policy editor, latency & posture views (EN/中文/日本語) |
| `deploy/` | Helm, Compose, shirudo | Kubernetes Helm chart, observability assets, [shirudo Java upatch packages](deploy/shirudo/README.md) |

More detail: [docs/architecture.md](docs/architecture.md).

## Development & Documentation

Use the layered test runner (`scripts/test-suite.py` / `Makefile`) for quick local verification, while heavy multi-container suites run sharded in nightly CI (`.github/workflows/vulhub-nightly.yml`) or on demand with external image-archive caching (`OHMYRASP_CACHE_DIR`):

```bash
# Fast local verification (parallel across docs, daemon, cached API, console build, and all Java agent lines + benign FP check)
make test-fast            # or: make test-changed

# Standard pre-merge regression (+ Playwright E2E, Helm/observability, rule-cases; add --with-vulhub-smoke via make test-smoke)
make test-standard
make test-smoke

# Full acceptance (all JDK probes, Tomcat runtime matrix, and all Vulhub Java targets with external image cache + root disk cleanup)
OHMYRASP_CACHE_DIR=/path/to/large-disk/oh-my-rasp make test-full
```

Component-level commands:

```bash
# Go control plane
GO_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^golang:/ { print $2; exit }' api/Dockerfile)"
docker run --rm -v "$PWD/api":/src -w /src "$GO_IMAGE" go test ./...

# Web console
(cd console && npm ci && npm run build && npm test)

# Rust daemon
(cd daemon && cargo test --locked)

# Java agent unit tests + Vulhub Docker acceptance suite
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' java-agent/Dockerfile)"
docker run --rm -v "$PWD/java-agent":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java21:check
(cd java-agent && bash acceptance/runtime/java25.sh)

# Shirudo upatch Beefile/JAR checks + Temurin 8/11/17/21/25 smoke tests
./deploy/shirudo/build-all.sh --jar-only
./deploy/shirudo/verify-shirudo-upatch.sh
./deploy/shirudo/smoke-test.sh
```

- [Documentation index](docs/README.md) · [Getting started](docs/getting-started.md) · [Architecture](docs/architecture.md) · [Detection engine](docs/detection.md)
- [Java agent](docs/agent.md) · [Shirudo upatch packages](deploy/shirudo/README.md) · [Console](docs/console.md) · [API reference](docs/api-reference.md)
- [Operations runbooks](docs/runbooks/) · [Algorithm coverage](docs/development/algorithm-coverage.md) · [Vulhub coverage](docs/development/vulhub-coverage.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) (detection bypasses are explicitly in scope)

## Acknowledgements

Built on [ASM](https://asm.ow2.io/) for bytecode instrumentation, informed by [OpenRASP](https://github.com/baidu/openrasp), validated against [Vulhub](https://github.com/vulhub/vulhub), and packaged for [shirudo](https://github.com/shirudo-dev/shirudo).

## License

Apache License 2.0. See [LICENSE](LICENSE).
