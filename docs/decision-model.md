# Semantic decision model

**Languages:** English | [简体中文](decision-model.zh-CN.md)

The semantic decision model is an optional detector that asks an external model provider to judge a call. It is off by default. [Detection pipeline](detection.md#detection-pipeline) shows where the detector runs among the other detectors.

## Supported hooks

Every semantic hook family supports an optional `*_semantic_decision` detector. Those families are `command`, `deserialization`, `expression`, `fileupload`, `jndi`, `readfile`, `request`, `sql`, `ssrf`, `writefile`, and `xxe`. Binary bounds checks such as `base64` are excluded.

When the detector is off, each hook takes a single volatile-read fast path before touching `currentRequest()`, thread-locals, or servlet getters. That fast path allocates no memory and makes no network calls.

## Broker architecture and trust boundary

The Rust host daemon, `ohmyrasp-daemon`, acts as the local decision broker. This keeps external network traffic, TLS, provider protocols, and upstream API keys outside the protected JVM.

- **Upstream providers.** The daemon supports `jev` via TypeSafe AI System One at `https://api.typesafe.ai/v1/systemone` by default. It also supports `openai_decisions` via OpenAI Decisions API at `https://api.openai.com/v1/decisions` with `gpt-6-luna`, `generic_http`, and `openai_compatible`.
- **Credential and egress isolation.** `OHMYRASP_DECISION_MODEL_API_KEY` stays local to the host daemon. The daemon never stores it in cloud policies, never writes it to `control.json`, and never forwards it across provider or origin changes. The daemon also separates host baseline settings from cloud overlays, disables upstream HTTP redirects, and requires cloud-configured endpoints to resolve to public `https://` addresses.
- **What the provider is told.** The call with its arguments redacted, the stack, the request the call belongs to without its body, and that request's earlier calls. Every agent line sends the same, with one exception below.
  - **Headers.** The first twelve, credentials redacted: a header can be where the input came from.
  - **A finding under review** (`trigger_mode` `adjudicate_findings` or `both`). The details its event shows. On a request with a body, those name the one input the rule matched, **which can be a field of the body**, and give up to 256 characters of its value, unless the rule withholds it. No other field of the body is sent, and the call's argument goes only as its kind and its length. A field named like a credential shows `[redacted]` in place of its value. One named with a word the redaction lists, such as `password` or `cmd`, shows it in place of its name too.
  - **A call that leaves its request's thread.** For an HTTP call or a directory listing that runs on another thread, a JDK 8, 11 or 17 agent sends neither the request nor the input. A JDK 21 or 25 agent sends both.
  - **Not who sent the request.** The daemon keeps the peer's address, which an agent sends only beside an [observation](#request-chains-and-non-blocking-observation), and drops the headers a proxy repeats it in, such as `X-Forwarded-For`. An address that the application itself puts in the arguments is part of the call.
- **Broker controls.** Before sending a request upstream, the daemon enforces URI allowlists and excludelists, caps in-flight evaluations, and maintains a shared TTL cache, a circuit breaker, and Prometheus metrics.
- **Local bootstrap and authentication.** Local broker transport settings (`unix_socket`, loopback `endpoint`, or both) and the 32-byte broker authentication secret live only in a restricted `decision-broker.json` file with mode `0600` or `0640`. The daemon generates a fresh secret on each start and never writes it to `control.json` or `control.json.bak`; `control.json` carries only non-secret policy. On Unix domain sockets, the daemon verifies kernel `SO_PEERCRED` peer identity.
- **Agent transport.** Both primary and backport agent lines verify ancestor directory ownership and file modes without following symlinks. They reject an untrusted `control.json` whole and hot-reload a rotated `decision-broker.json` after daemon restarts. The agent uses non-blocking `SocketChannel` I/O, bypasses JVM HTTP and SOCKS proxies and DNS, and enforces an end-to-end `timeout_ms` deadline. Every call first authenticates the broker with `POST /api/decision/challenge` (single-use replay rejection), then sends redacted, body-projected, bounded context encrypted under per-exchange `hmac-ctr-v2` Encrypt-then-MAC in `POST /api/decision/evaluate` or `POST /api/decision/observe`, and authenticates the reply.

## Request chains and non-blocking observation

During an active HTTP servlet dispatch, the agent lazily attaches a bounded ring of prior eligible sink activity named `request_chain`. The ring clears on dispatch exit and stays isolated across nested dispatches. A per-request sink-diversity evaluation budget keeps multi-stage chains such as `fileupload` to `readfile` to `command` connected without amplifying noisy loops. The budget retains prior semantic blocks for retries and honors `fail_mode=closed` when exhausted.

When a hook cannot block, such as in `monitor` mode, under a `log` rule, or in a non-blocking scope, the agent routes to `POST /api/decision/observe`. The local admission path enforces a `<= 150 ms` deadline covering preparation and handshake, waits for a verified `observation_id` and `202 Accepted` acknowledging admission into the daemon's bounded in-memory worker pool, and creates zero extra JVM threads. The daemon scores queued items under a dedicated observe concurrency cap and isolated circuit breaker so synchronous blocking keeps reserved capacity, and persists `action="log"` findings through its durable WAL outbox. The agent sends the address of the request's peer beside the observation, so the finding names it as `request.remote_addr` like any other.

## Triggering and probability gates

Evaluation is gated by four controls.

- `enabled_hooks`: per-entry-point hook whitelist. An empty list disables all hooks.
- URI filters: optional allowlist and excludelist.
- `require_suspicious`: fast local suspicious pre-filter, set to `true` by default.
- `trigger_mode`: `suspicious_miss`, `adjudicate_findings`, or `both`.

Calibrated probability gates default to `block_threshold = 0.85` and `log_threshold = 0.50`, with `timeout_ms = 1500` and `fail_mode = open` (`closed` is optional). In `block` mode, `p >= 0.85` blocks the call. When `0.50 <= p < 0.85`, the agent emits an advisory `log` event with `decision_probability`. Below `0.50`, the call passes silently.

## Configuration

| Configuration surface | How to configure |
|---|---|
| Web console | **Protection -> Decision model** (`protection.decision_model` per application or environment, with scoped reset to inherit or host defaults; cloud endpoints must be public `https://` URLs without credentials, query strings, or fragments; API keys stay local to each host daemon) |
| Host daemon env, TOML, or CLI | `OHMYRASP_DECISION_MODEL_ENABLED=true`, `OHMYRASP_DECISION_MODEL_PROVIDER=jev` (or `openai_decisions`, `generic_http`, `openai_compatible`), `OHMYRASP_DECISION_MODEL_API_KEY=<key>`, `OHMYRASP_DECISION_MODEL_MODEL=jev-latest` (or `gpt-6-luna`), `OHMYRASP_DECISION_MODEL_UNIX_SOCKET=/run/ohmyrasp/decision-broker.sock`, `OHMYRASP_DECISION_MODEL_BOOTSTRAP_PATH=/run/ohmyrasp/decision-broker.json`, `OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85`, `OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50`, `OHMYRASP_DECISION_MODEL_HOOKS=sql,command,request`, `OHMYRASP_DECISION_MODEL_URI_ALLOWLIST=/api/*`, `OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST=/healthz`, `[decision_model]` in `ohmyrasp-daemon.toml`, or `POST /api/decision/config` on the daemon console |
| Standalone Java agent | `OHMYRASP_DECISION_MODEL_ENABLED=true`, `OHMYRASP_DECISION_BROKER_BOOTSTRAP=/run/ohmyrasp/decision-broker.json` (or `OHMYRASP_DECISION_BROKER_UNIX_SOCKET` or `OHMYRASP_DECISION_BROKER_ENDPOINT=http://127.0.0.1:19801/api/decision/evaluate` with `OHMYRASP_DECISION_BROKER_TOKEN=<token>`, plus optional `OHMYRASP_DECISION_BROKER_UID=<uid>`, or matching `-Dohmyrasp.decision_broker.*` and `-Dohmyrasp.decision_model.*` JVM properties; locked Shirudo JARs ignore external overrides unless baked) |

Example daemon startup with TypeSafe AI Jev enabled (a daemon-connected Java agent picks up the non-secret policy automatically via `control.json`):

```bash
OHMYRASP_DECISION_MODEL_ENABLED=true \
	OHMYRASP_DECISION_MODEL_PROVIDER=jev \
	OHMYRASP_DECISION_MODEL_MODEL=jev-latest \
	OHMYRASP_DECISION_MODEL_API_KEY=<typesafe-api-key> \
	OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85 \
	OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50 \
	OHMYRASP_DECISION_MODEL_HOOKS=sql,command,expression,jndi,ssrf \
	ohmyrasp-daemon --default-mode block
```
