# Control plane and console subsystem

## Responsibilities and sources of truth

| Responsibility | Owning source |
|---|---|
| HTTP API schema and Go server bindings | [openapi.yaml](../../api/api/openapi.yaml), verified by [openapi_contract_test.go](../../api/internal/generated/openapi_contract_test.go) |
| Generated Go policy algorithm catalogue and alias lookup | [catalogue_gen.go](../../api/internal/control/catalogue_gen.go), generated from [registry.json](../../java-agent/rules/registry.json) |
| Request edge: route registration, canonical parameters, admission of request bodies | [server.go](../../api/internal/httpapi/server.go), [canonical.go](../../api/internal/httpapi/canonical.go), [admission.go](../../api/internal/httpapi/admission.go) |
| Reading a request by a plan compiled from the contract: body decoding, limits, field errors, cost | [plan.go](../../api/internal/plan/plan.go), [decode.go](../../api/internal/plan/decode.go), [cost.go](../../api/internal/plan/cost.go) |
| Registry-driven authorization of every operation | [operations.go](../../api/internal/httpapi/operations.go) |
| Modular domain HTTP handlers | [strict.go](../../api/internal/httpapi/strict.go) and domain files `strict_{alerts,apps,auth,events,inventory,policies,system}.go` |
| Semantic decision-model application setting validation, masking, and scoped reset | [decision_model.go](../../api/internal/control/decision_model.go), [decision_model.go](../../api/internal/storage/postgres/decision_model.go) |
| Trusted proxy parsing and post-auth rate limiting | [server.go](../../api/internal/httpapi/server.go), [login_throttle.go](../../api/internal/httpapi/login_throttle.go), [cache.go](../../api/internal/storage/valkey/cache.go) |
| Lease-based background workers and webhook SSRF guard | [alert_delivery_worker.go](../../api/internal/httpapi/alert_delivery_worker.go), [event_outbox_worker.go](../../api/internal/httpapi/event_outbox_worker.go) |
| Serialized schema migrations | [migrations.go](../../api/internal/storage/migrations/migrations.go), [036_add_worker_leases.sql](../../api/internal/storage/migrations/postgres/036_add_worker_leases.sql), [008_replace_rule_overhead_rollups.sql](../../api/internal/storage/migrations/clickhouse/008_replace_rule_overhead_rollups.sql) |
| Low-cardinality Prometheus exposition | [metrics.go](../../api/internal/httpapi/metrics.go) |
| Generated Console TypeScript API types and RBAC matrix | [api-types.gen.ts](../../console/src/lib/api-types.gen.ts), [gen-api-types.ts](../../console/scripts/gen-api-types.ts), [rbac.ts](../../console/src/lib/rbac.ts), [rbac-parity.ts](../../console/scripts/rbac-parity.ts) |
| Helm deployment and nginx proxy | [api-deployment.yaml](../../deploy/helm/ohmyrasp-control/templates/api-deployment.yaml), [web-nginx-configmap.yaml](../../deploy/helm/ohmyrasp-control/templates/web-nginx-configmap.yaml), [nginx.conf](../../console/nginx.conf) |

## Failure semantics and design contracts

- **One request, read once by a plan compiled from the contract.** The server serves the routes the generated router binds, each behind the edge of its operation, and starts only when the routes it serves are exactly the operations of the spec the generated package embeds and each compiles to a plan (`internal/plan`): how its parameters are checked and how its body is read. A schema that uses a keyword the plan does not read, a generated type that is not the one its schema describes, or a body whose declared limits (`x-body-limits` in `api/api/openapi.yaml`) do not hold the largest body its schema allows stops the server from starting. On each request the edge unescapes path parameters once, as the generated binder does, and holds every declared parameter to its schema. It reads a body only when the operation declares one, once, from the connection into the Go value the handler takes, and the generated handler is handed that value: nothing decodes the body again. The same pass enforces the body's limits where they are crossed, the size of each collection at the item that crosses it, and each member's type, format and range; the body must be one JSON document, with no trailing data, no named member given twice, and text that is UTF-8 without NUL or half a surrogate pair. Every member that breaks the contract is reported at its JSON pointer with a field code; a member the contract does not name is read past. A request with a body is admitted by what reading it can cost, computed from its plan and declared length (`ohmyrasp_request_bodies_*` on `/metrics`). Text no store can hold names nothing in a path (404) and is a field error in a declared query parameter or a body. Undeclared query parameters are ignored. Agent requests are read by the same plan compiled for shape alone: their frozen contract answers `invalid_json`, and their handlers hold them to the rest. After binding, the operations registry authorizes the caller.
- **Single-source policy vocabulary.** `catalogue_gen.go` separates `AuthorablePolicyAlgorithms`, `DefaultPolicyAlgorithms` (for Restore Defaults), and `CanonicalAlgorithm` alias lookup so authoring covers wired rules without altering default blocking or breaking historical JSONB policies.
- **Multi-replica safety.** `ohmyrasp-migrate` holds a PostgreSQL advisory lock across Postgres and ClickHouse migrations inside the API pod `initContainer`. Background alert and outbox workers claim rows with `FOR UPDATE SKIP LOCKED` and durable `lease_until` tokens, perform external I/O outside the transaction, and verify lease ownership on completion.
- **Idempotent batch ingest.** `POST /api/v1/events/batch` enforces a full-body size cap, scopes `client_event_id` deduplication to `(application_id, environment_id, agent_id)`, inserts with `ON CONFLICT (id) DO NOTHING RETURNING id`, and evaluates alert rules only for newly inserted rows. Unknown agent lookups after valid app credentials return `404` (`agent_not_found`) so daemons re-register cleanly.
- **Outbound webhook isolation.** `AlertDeliveryWorker` resolves DNS inside a hardened `DialContext` blocking loopback, private, link-local, metadata, and multicast ranges, rejects all `3xx` redirects before `Location` parsing, and retries transient failures with bounded exponential backoff.
- **Authoritative auth and RBAC parity.** PostgreSQL is authoritative for session validity and current roles on every authenticated request; `POST /api/v1/auth/logout` and role mutations revoke sessions across tabs and Valkey. `console/scripts/rbac-parity.ts` checks Console route and `/access` tab permissions against [rbac.go](../../api/internal/httpapi/rbac.go).
- **Additive timing rollups.** `POST /api/v1/telemetry/rule-overhead` writes directly to ClickHouse `rule_overhead_rollups_v2` (`AggregatingMergeTree` with additive `executions`, `blocked`, `total_ns`, and `max_ns`), bypassing Postgres outbox and audit tables. Delivery is intentionally best-effort for observability rollups to avoid introducing Postgres dedup writes on the telemetry path.
- **Host-local semantic credentials, cloud SSRF guard, and scoped reset.** `protection.decision_model` is strictly non-secret in the cloud control plane: writes reject non-empty `api_key`, embedded URL userinfo, query parameters, fragments, `.local`/private/loopback hosts, and oversized URI patterns; `/api/v1/system-settings` rejects and filters application-scoped keys; `MaskDecisionModelSetting` strips legacy secrets and drops malformed legacy endpoints on reads and Valkey cache hits; unconfigured apps omit `config.decision_model` from `GetAgentPolicy`; and `DELETE /api/v1/applications/{appID}/[environments/{envID}/]settings/{key}` withdraws scoped overrides back to inheritance or host-local defaults while invalidating policy caches.

## Verification commands

```bash
python3 scripts/gates.py run api deploy docs
cd console && npm run build && npm test
```

## Application entitlements

Administrators assign application access under **Access → Operators**. Existing accounts retain organization-wide access on upgrade. On a user update, omitting `allowed_application_ids` preserves the assignment. An explicit empty array restores organization-wide access. Administrators have organization-wide access regardless of their assignment. A restricted account whose last application is deleted stays restricted.

An organization-wide operator with policy-management permission can manage shared policies. A restricted security engineer can create and manage policies owned by an entitled application. An application-owned policy can roll out only to its owning application or an environment within it. Existing shared policies retain their assignments. Each operation's scope rule in [operations.go](../../api/internal/httpapi/operations.go) enforces this for queries and writes alike.


A configured Prometheus scrape token authorizes a fleet-wide scrape. Without a configured scrape token, creating a restricted operator closes anonymous access to `/metrics`. An operator can then scrape with a session token and receive metrics for their entitled applications. Restricted scrapes bypass the fleet-wide response cache.
