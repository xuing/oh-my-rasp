# Control-Plane API Reference

The OhMyRASP control-plane API (`ohmyrasp-api`, module `github.com/ohmyrasp/control-plane`, Go version pinned in [`api/go.mod`](../api/go.mod)) is an OpenAPI 3.1 HTTP service built with `net/http`, `chi`, `oapi-codegen` strict-server bindings, and `slog`. Source of truth: [openapi.yaml](../api/api/openapi.yaml), [server.go](../api/internal/httpapi/server.go), and [main.go](../api/cmd/ohmyrasp-api/main.go).

## Authentication Models

| Caller | Mechanism | Headers / Env | Scope |
|---|---|---|---|
| Operator / Console | Bearer session token from `POST /api/v1/auth/login` | `Authorization: Bearer <token>` | All `/api/v1/*` operator routes (RBAC-enforced) |
| Java Agent / Host Daemon | Application credentials | `X-OhMyRasp-App-ID`, `X-OhMyRasp-App-Secret` | Agent lifecycle, policy pull, event/dependency/baseline ingest |
| Prometheus Scraper | Optional static bearer token | `Authorization: Bearer <OHMYRASP_METRICS_TOKEN>` | `GET /metrics`. See [scrape access](#application-entitlements) |

Operators have the role `admin`, `security_engineer` or `viewer`. [RBAC and audit boundaries](architecture.md#rbac-and-audit-boundaries) says what each may do.

## Application entitlements

An installation is one tenant: there is no organization in the data model, and "everything" means every application of the installation. Administrators assign application access under **Access → Operators**: a user's `access` is `{"mode": "all"}` or `{"mode": "selected", "application_ids": [...]}`, and `selected` with no ids means no application. Administrators always have `all`. A user update that omits `access` keeps the assignment. A restricted account whose last application is deleted stays restricted.

A user with access to all applications and policy-management permission can manage shared policies. A restricted security engineer can create and manage policies owned by an entitled application. An application-owned policy can roll out only to its owning application or an environment within it. Each operation's scope rule in [operations.go](../api/internal/httpapi/operations.go) enforces this for queries and writes alike.

A configured Prometheus scrape token authorizes a fleet-wide scrape. Without a configured scrape token, creating a restricted operator closes anonymous access to `/metrics`. An operator can then scrape with a session token and receive metrics for their entitled applications. Restricted scrapes bypass the fleet-wide response cache.

## Rate Limiting and Login Protection

- **API rate limit**: Valkey-backed atomic fixed-window limit configured by `OHMYRASP_RATE_LIMIT` (default `600` requests) and `OHMYRASP_RATE_LIMIT_WINDOW` (default `1m`). A caller whose credentials verify is limited by its own bucket (`user:<userID>`, `agent:<agentID>`, or `app:<appID>`) and by nothing else, so people behind one proxy and agents behind one gateway do not use up each other's requests. The `ip:<clientIP>` bucket counts what names no caller: sign-ins, the public routes, `/metrics`, and requests whose credentials are refused. An address that has used it up is answered `429` before its credentials are read. Forwarded client IP headers (`X-Forwarded-For`, `X-Real-IP`) are honored only when the direct peer matches `OHMYRASP_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty by default). Applies to all routes except `/healthz` and `/readyz`. Fails open on Valkey errors, except `POST /api/v1/auth/login` which fails closed (`503 rate_limiter_unavailable`).
- **Login throttle**: Per-IP+email backoff (`loginThrottle`) backed by Valkey when configured (with a bounded in-memory fallback) locks out `POST /api/v1/auth/login` for `15m` after `5` failed (`401`) attempts (`429 login_locked`).
- **Request body limits**: each operation that takes a body declares its limits as `x-body-limits` in [openapi.yaml](../api/api/openapi.yaml) (bytes, JSON values, nesting depth). A body over any of them is answered `400 batch_too_large` before the rest of it is read.

## Revisions and Stale Edits

Every resource an operator edits carries a `revision`. An update names the revision it was prepared against, and the server refuses it when the resource has changed since, so two operators cannot silently overwrite each other. Only operator edits advance a revision; a sign-in, a heartbeat or an agent's report never does.

| Resource | Read `revision` from | Update | Sent back as | Stale answer |
|---|---|---|---|---|
| User | `GET /api/v1/users/{userID}` or the user list | `PATCH /api/v1/users/{userID}`, `PUT /api/v1/users/{userID}/password` | `expected_revision` | `409` with `current` |
| Application | `GET /api/v1/applications/{appID}` | `PATCH /api/v1/applications/{appID}` | `expected_revision` | `409` with `current` |
| Environment | the application's `environments` | `PATCH /api/v1/applications/{appID}/environments/{envID}` | `expected_revision` | `409` with `current` |
| Agent | `GET /api/v1/agents/{agentID}` | `PATCH /api/v1/agents/{agentID}` | `expected_revision` | `409` with `current` |
| Policy | `GET /api/v1/policies/{policyID}` | `PATCH /api/v1/policies/{policyID}` | `expected_revision` | `409` with `current` |
| Policy versions | the policy's `latest_version` | `POST /api/v1/policies/{policyID}/versions`, `POST /api/v1/policies/{policyID}/restore-default` | `based_on_latest` | `409` with `current` (the policy) |
| Alert rule | `GET /api/v1/alert-rules/{alertRuleID}` | `PATCH /api/v1/alert-rules/{alertRuleID}` | `expected_revision` | `409` with `current` |
| System settings | `GET /api/v1/system-settings` | `PATCH /api/v1/system-settings` | `expected_revision` | `409` with `current` |
| Application or environment settings | the scope's `GET .../settings` (a string) | `PATCH .../settings` | `expected_revision` | `409`; read again |
| Policy assignments (one revision for the installation) | `GET /api/v1/policy-assignments` | `POST /api/v1/policy-assignments` | `expected_revision` | `409`; read again |

- `expected_revision` is required in every update body above. Send the `revision` you loaded; an update without it is `400 invalid_request` with field `/expected_revision` (`required`).
- `based_on_latest` is the policy's `latest_version` when the draft was started, `0` for a policy with no version yet. Capture it when editing begins and do not refresh it. Once another version has been created, the draft is refused, even when its rules equal an existing version's. `restore-default` takes the same member as its only body member.
- A stale edit is `409` with `error: "conflict"` and one field, `/expected_revision` (or `/based_on_latest`) with code `conflict`. Where the table says so, the body also carries `current`: the resource exactly as its `GET` answers now, with its new `revision`. A client can show the difference and retry with `current.revision` without another read. Other `409`s of these operations (the last active admin, a name in use, an archived policy) carry no `current`.
- `PUT /api/v1/users/{userID}/password` answers `200` with the user and its new revision.

## REST API Endpoints

All paths from [openapi.yaml](../api/api/openapi.yaml) are listed below by domain.

### Health, Version, and Metrics

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/healthz` | None | Process liveness (`{"status":"ok"}`) |
| `GET` | `/readyz` | None | Store/dependency readiness (`200` ready or `503` unavailable) |
| `GET` | `/metrics` | Optional `OHMYRASP_METRICS_TOKEN` | Prometheus text exposition (cached by `OHMYRASP_METRICS_CACHE_TTL`, default `10s`) |
| `GET` | `/v1/version` | None | Public component version metadata |

### Auth and Users

| Method | Path | Auth | Notes |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | None | Exchange email/password for operator session token and user object |
| `GET` | `/api/v1/me` | Bearer | Current authenticated user and the capabilities they hold (any signed-in user) |
| `GET` | `/api/v1/users` | Bearer (`admin`) | List users (`search`, `role`, `status` filters) |
| `POST` | `/api/v1/users` | Bearer (`admin`) | Create user (`201`) |
| `GET` | `/api/v1/users/{userID}` | Bearer (`admin`) | Get one user as the list shows them |
| `PATCH` | `/api/v1/users/{userID}` | Bearer (`admin`) | Update name, roles, application access or disabled status at `expected_revision` (disabling ends the user's sessions) |
| `DELETE` | `/api/v1/users/{userID}` | Bearer (`admin`) | Remove a user and their sessions (`204`; `409` for the caller and the last active admin) |
| `PUT` | `/api/v1/users/{userID}/password` | Bearer (`admin`) | Set another user's password at `expected_revision` and end their sessions (`200` with the user) |

### Applications and Environments

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/applications` | Bearer | List applications |
| `POST` | `/api/v1/applications` | Bearer (`admin`, `security_engineer`) | Create application (`201`) |
| `GET` | `/api/v1/applications/{appID}` | Bearer | Get one application with its environments |
| `PATCH` | `/api/v1/applications/{appID}` | Bearer (`admin`, `security_engineer`) | Rename or describe an application at `expected_revision` |
| `DELETE` | `/api/v1/applications/{appID}` | Bearer (`admin`, `security_engineer`) | Remove application (`204`) |
| `POST` | `/api/v1/applications/{appID}/environments` | Bearer (`admin`, `security_engineer`) | Create environment under an application (`201`) |
| `PATCH` | `/api/v1/applications/{appID}/environments/{envID}` | Bearer (`admin`, `security_engineer`) | Rename an environment or change its kind at `expected_revision` |
| `DELETE` | `/api/v1/applications/{appID}/environments/{envID}` | Bearer (`admin`, `security_engineer`) | Remove an environment (`204`; `409` while agents are registered in it) |
| `GET` | `/api/v1/applications/{appID}/settings` | Bearer | Read an application's settings: the values in effect, the ones set here, what each would be if cleared (`inherited`), and the environments that set something themselves (`environments_with_own`) |
| `PATCH` | `/api/v1/applications/{appID}/settings` | Bearer (`admin`, `security_engineer`) | Set or `clear` application settings at `expected_revision` |
| `GET` | `/api/v1/applications/{appID}/environments/{envID}/settings` | Bearer | Read an environment's settings: the values in effect, the ones set here, and what each would be if cleared (`inherited`) |
| `PATCH` | `/api/v1/applications/{appID}/environments/{envID}/settings` | Bearer (`admin`, `security_engineer`) | Set or `clear` environment settings at `expected_revision` |
| `POST` | `/api/v1/applications/{appID}/secret/rotate` | Bearer (`admin`, `security_engineer`) | Rotate application secret |

### Agents

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/agents` | Bearer | List agent views, one page at a time (`application_id`, `environment_id`, `status`, `version_status`, `policy_status`, `q`, `ignored` filters); each view carries the effective policy, the installed policy its daemon reported (`installed_policy`), and its derived states. An agent whose daemon has reported no installed policy is `not_reported`, not `drift` |
| `GET` | `/api/v1/agents/{agentID}` | Bearer | Get one agent view |
| `PATCH` | `/api/v1/agents/{agentID}` | Bearer (`admin`, `security_engineer`) | Update the operator alias and the ignored state at `expected_revision` |
| `POST` | `/api/v1/agents/batch-delete` | Bearer (`admin`, `security_engineer`) | Batch-delete agents from active inventory |
| `DELETE` | `/api/v1/agents/{agentID}` | Bearer (`admin`, `security_engineer`) | Delete single agent |
| `POST` | `/api/v1/agents/register` | App headers | Register Java Agent (`201`) |
| `POST` | `/api/v1/agents/{agentID}/heartbeat` | App headers | Report agent heartbeat; the response carries the assigned policy id and version |
| `GET` | `/api/v1/agents/{agentID}/policy` | App headers | Fetch the policy and configuration assigned to the agent as one snapshot, read from PostgreSQL (`503` while stored assignments are inconsistent) |

### Policies

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/policies` | Bearer | List policies visible to the caller, with their latest version and assignment count |
| `POST` | `/api/v1/policies` | Bearer (`admin`, `security_engineer`) | Create a policy and its first version (`201`). Without `rules` it starts with the default rules, all with `action` (`block`, or `log` for a first rollout that only reports) |
| `GET` | `/api/v1/policies/algorithms` | Bearer | List the detection algorithms a rule can name, by hook, each with its `id`, `title` and `description` |
| `GET` | `/api/v1/policies/{policyID}` | Bearer | Get a policy with its versions and the assignments that use it |
| `PATCH` | `/api/v1/policies/{policyID}` | Bearer (`admin`, `security_engineer`) | Rename, describe or archive a policy at `expected_revision` (archiving is `409` while an assignment uses it) |
| `POST` | `/api/v1/policies/{policyID}/versions` | Bearer (`admin`, `security_engineer`) | Create an immutable version drafted at `based_on_latest`; rules whose stored form matches an existing version return that version (`200`) |
| `GET` | `/api/v1/policies/{policyID}/versions/{version}` | Bearer | Get one version with its rules |
| `POST` | `/api/v1/policies/{policyID}/restore-default` | Bearer (`admin`, `security_engineer`) | Create a version of the default rules, all with `action` (`block` or `log`), at `based_on_latest`, or return the existing one that holds them (`200`) |
| `POST` | `/api/v1/policies/validate` | Bearer (`admin`, `security_engineer`) | Validate rules (built-in and declarative `arg.*` / `stack.*` / `request.*` predicates). A built-in rule that names an algorithm needs no `expression`; one whose expression excludes the rule's own hook or algorithm can never match and is refused at `/expression` |
| `POST` | `/api/v1/policies/test` | Bearer (`admin`, `security_engineer`) | Test a built-in or declarative rule against a sample security event. `checks` lists everything the rule asks of the event, in order, with what the event holds and whether it matched |
| `GET` | `/api/v1/policy-assignments` | Bearer | List the current assignments and the installation's assignment revision |
| `GET` | `/api/v1/policy-coverage` | Bearer | What runs in each environment (`application_id` filter): the assignment in force, the number of agents on each version, and how many only report (`503` while stored assignments are inconsistent) |
| `GET` | `/api/v1/policy-assignments/history` | Bearer | Page one scope's assignment history |
| `POST` | `/api/v1/policy-assignments/preview` | Bearer | Say what a change would do at the current revision: how many agents go from which version to which (`changes`), and the smallest canary percentage that reaches one of them |
| `POST` | `/api/v1/policy-assignments` | Bearer (`admin`, `security_engineer`) | Assign, unassign or restore at `expected_revision` for a scope of kind `installation`, `application` or `environment`; a stale revision is `409` |

### Events and Recycle Bin

`GET /api/v1/events` and `GET /api/v1/events/facets` take the same filters: `application_id`, `environment_id`, `type`, `severity`, `action`, `hook`, `algorithm`, `agent_id`, `policy_id`, `remote_addr`, `q`, `from`, `to` and `deleted` (`true` selects the recycle bin). `remote_addr` is one IPv4 or IPv6 address in any spelling, compared exactly with the [address of the request's peer](agent.md#request-address); anything else is `400`. `q` matches the message, the request URI or the address. All `POST` ingest routes return `202 Accepted`.

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/events` | Bearer | List events, newest first, a page at a time (`limit`, `cursor`), each with the agent that reported it and the policy it was judged by |
| `GET` | `/api/v1/events/facets` | Bearer | Count the events the filters select, by type, severity, action and hook |
| `POST` | `/api/v1/events/attack` | App headers | Ingest attack event (`202`) |
| `POST` | `/api/v1/events/hook` | App headers | Ingest hook event (`202`) |
| `POST` | `/api/v1/events/performance` | App headers | Ingest performance event (`202`) |
| `POST` | `/api/v1/events/crash` | App headers | Ingest crash event (`202`) |
| `POST` | `/api/v1/events/error` | App headers | Ingest error event (`202`) |
| `POST` | `/api/v1/events/{event_id}/export-case` | Bearer | Export an offline regression case (`benign` or `attack`) with optional `rule-cases` TOML preview. It holds the detector's inputs as observed, which can include credentials or personal data: review it before you share it |
| `POST` | `/api/v1/events/recycle-bin/delete` | Bearer (`admin`, `security_engineer`) | Soft-delete events (excluded from normal lists/overview) |
| `POST` | `/api/v1/events/recycle-bin/restore` | Bearer (`admin`, `security_engineer`) | Restore soft-deleted events |
| `POST` | `/api/v1/events/recycle-bin/purge` | Bearer (`admin`, `security_engineer`) | Permanently purge deleted events |

### Dependencies and Baseline Findings

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/dependencies` | Bearer | List dependencies, the most severe vulnerability first (`application_id`, `environment_id`, `q`, `ecosystem`, `min_severity`, `vulnerable`, `known_exploited`, `limit`, `offset`) |
| `POST` | `/api/v1/dependencies` | App headers | Ingest dependency observation (`202`) |
| `GET` | `/api/v1/dependencies/export` | Bearer | Export dependencies as CSV (the same filters, no paging) |
| `GET` | `/api/v1/dependencies/summary` | Bearer | Aggregate dependency summary (the same filters, no paging) |
| `GET` | `/api/v1/baseline-checks` | Bearer | List baseline findings by check, the worst first (`application_id`, `environment_id`, `severity`, `status`, `q`, `limit`, `offset`), each with its number of findings by status |
| `GET` | `/api/v1/baseline-findings` | Bearer | List baseline findings (the same filters, and `check_id` for the hosts of one check) |
| `POST` | `/api/v1/baseline-findings` | App headers | Ingest baseline finding (`202`) |

### Analytics and Observability

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/analytics/overview` | Bearer | Control-plane overview counts (`application_id`, `environment_id`) |
| `GET` | `/api/v1/analytics/observability` | Bearer | Rule overhead, hook latency, agent overhead, and policy performance (`application_id`, `policy_id`) |

### System, Settings, Alerts, and Audit

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/api/v1/system-settings` | Bearer | Read the installation's settings (`public_url`, `agent_minimum_version`) |
| `PATCH` | `/api/v1/system-settings` | Bearer (`admin`) | Set or `clear` system settings at `expected_revision` |
| `GET` | `/api/v1/system/version` | Bearer | Control-plane component version metadata |
| `POST` | `/api/v1/maintenance/cleanup` | Bearer (`admin`) | Preview (`dry_run`) or apply operational data cleanup before a cutoff, for `scope` `installation` or `application` (`confirmation: DELETE` required to apply; the deletions and the `maintenance.cleanup` audit entry commit together; `events` takes the rule timings of its time with it) |
| `GET` | `/api/v1/alert-rules` | Bearer | List alert rules (`application_id` filter) |
| `POST` | `/api/v1/alert-rules` | Bearer (`admin`, `security_engineer`) | Create alert rule (`201`) |
| `GET` | `/api/v1/alert-rules/{alertRuleID}` | Bearer | Get one alert rule |
| `PATCH` | `/api/v1/alert-rules/{alertRuleID}` | Bearer (`admin`, `security_engineer`) | Update alert rule at `expected_revision` |
| `DELETE` | `/api/v1/alert-rules/{alertRuleID}` | Bearer (`admin`, `security_engineer`) | Delete alert rule and cancel its queued deliveries (`204`) |
| `GET` | `/api/v1/alert-deliveries` | Bearer | List alert deliveries, newest first, a page at a time (`application_id`, `rule_id`, `status`, `limit`, `cursor`), each with its application's name and what its event says happened |
| `GET` | `/api/v1/audit-logs` | Bearer (`admin`) | List operation audit logs |

## Running the API

The API keeps its state in PostgreSQL, so `OHMYRASP_POSTGRES_DSN` is required. The Compose stack starts the API with PostgreSQL and Valkey in one command, once `.env` is set up as in [Getting Started](getting-started.md#configure-environment):

```bash
docker compose --env-file .env -f docker-compose.yml up -d --build api
```

To run the API from source instead, start only the stack's data services and point the API at their ports. Run from the repository root; `.env` supplies the credentials, ports and bootstrap settings:

```bash
docker compose --env-file .env -f docker-compose.yml up -d --wait postgres valkey
set -a; . ./.env; set +a
cd api
OHMYRASP_POSTGRES_DSN="postgres://$POSTGRES_USER:$POSTGRES_PASSWORD@localhost:$POSTGRES_PORT/$POSTGRES_DB?sslmode=disable" \
OHMYRASP_VALKEY_ADDR="localhost:$VALKEY_PORT" OHMYRASP_VALKEY_PASSWORD="$VALKEY_PASSWORD" \
OHMYRASP_AUTO_MIGRATE=true OHMYRASP_API_ADDR=127.0.0.1:8080 \
go run ./cmd/ohmyrasp-api
```

- `OHMYRASP_POSTGRES_DSN`: required; holds control-plane state, RBAC, policies, settings, audit logs, events, and rule timings.
- `OHMYRASP_VALKEY_ADDR`: optional for local experiments, recommended in production. Several API replicas then share one count of requests and of failed sign-ins.
- `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD`: required only on the first start, which initializes an empty database (admin and default application); a database that is already initialized starts without it.
- `OHMYRASP_BOOTSTRAP_APP_SECRET`: optional agent secret of that default application, read only when an empty database is initialized; when it is unset, the API generates a random one.

## Migrations

The embedded PostgreSQL schema is applied via `cmd/ohmyrasp-migrate` (or automatically at API startup when `OHMYRASP_AUTO_MIGRATE=true`):

```bash
OHMYRASP_POSTGRES_DSN='postgres://ohmyrasp:ohmyrasp@localhost:15432/ohmyrasp?sslmode=disable' \
go run ./cmd/ohmyrasp-migrate
```

Flags: `-postgres-dsn`, `-preflight` (print what an upgrade would apply and refuse, and write nothing), `-timeout` (how long to wait for the database to answer, default `30s`; the migrations themselves have no time limit). An upgrade that would change what an Agent enforces is refused before it writes; see the [upgrade runbook](runbooks/upgrade-downgrade.md#what-an-upgrade-refuses).

Without `OHMYRASP_AUTO_MIGRATE=true` the API only checks the database when it starts, and exits unless it is exactly at its schema.

The migrator records the checksum of each migration it applies in `schema_migrations`. A migration a release shipped never changes ([released_test.go](../api/internal/storage/migrations/released_test.go) fails if one does). A migration no release has shipped yet may be edited in place, and a development database that applied its earlier text is then refused by the migrator and the API, which name the migration. So is a development database that applied unreleased migrations before checksums were recorded. Drop that database, create it empty, and migrate again.

Without a host Go toolchain (the builder image is resolved from `api/Dockerfile`, as CI does):

```bash
GO_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^golang:/ { print $2; exit }' Dockerfile)"   # run from api/
docker run --rm --network host \
  -e OHMYRASP_POSTGRES_DSN='postgres://ohmyrasp:ohmyrasp@localhost:15432/ohmyrasp?sslmode=disable' \
  -v "$PWD":/src -w /src "$GO_IMAGE" \
  go run ./cmd/ohmyrasp-migrate
```

## OpenAPI Code Generation

After editing `api/api/openapi.yaml`, regenerate `api/internal/generated/openapi.gen.go` from `api/`:

```bash
GO_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^golang:/ { print $2; exit }' Dockerfile)"   # run from api/
docker run --rm -v "$PWD":/src -w /src "$GO_IMAGE" go generate ./...
```

`go test ./...` verifies `internal/generated/openapi.gen.go` stays aligned with `api/openapi.yaml`. `/metrics` stays hand-written outside strict JSON codegen.

## Local and Integration Tests

The tests run against PostgreSQL and Valkey, and a test whose service variable is unset fails. [Go control-plane API](../CONTRIBUTING.md#go-control-plane-api) in `CONTRIBUTING.md` shows how to start the services and run the suite or one package.
