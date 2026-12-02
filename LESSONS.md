# Engineering lessons

<!-- reviewed-through: d777c4f (2026-12-01) -->

Recurring architectural and review lessons captured from real defects. Any pattern seen repeatedly is encoded as an executable gate or shrink-only ratchet rather than left as prose.

| Lesson | Failure mode caught | Structural enforcement |
|---|---|---|
| Empty or partial cloud policies must never default to `ignore` | Real API returns `status: "empty", canary_percent: 0`; `inCanary` and unmatched fallback silently dropped built-in detections | [AgentPolicyTest.java](java-agent/agents/java21/src/test/java/io/ohmyrasp/agent/policy/AgentPolicyTest.java), [OhMyRaspHooksPolicyTest.java](java-agent/agents/java21/src/test/java/io/ohmyrasp/agent/hook/OhMyRaspHooksPolicyTest.java) |
| Scope every policy update and batch dedup key explicitly | `RollbackPolicy` lacked `WHERE policy_id = $1`; global `client_event_id` PK let distinct agents suppress each other's alerts | [rollback_policy_test.go](api/internal/storage/postgres/rollback_policy_test.go), [batch_runtime_test.go](api/internal/storage/postgres/batch_runtime_test.go) |
| Never rate-limit an unauthenticated URL parameter | Charging `chi.URLParam(r, "agentID")` pre-auth allowed quota exhaustion of valid agents | [rate_limit_test.go](api/internal/httpapi/rate_limit_test.go) |
| Never sum averages or maxes in ClickHouse `SummingMergeTree` or reuse source column aliases in nested aggregates | `rule_overhead_rollups` summed `avg_latency_us` on merge and nested-aggregate alias collision blanked observability | [008_replace_rule_overhead_rollups.sql](api/internal/storage/migrations/clickhouse/008_replace_rule_overhead_rollups.sql), [analytics_test.go](api/internal/storage/clickhouse/analytics_test.go) |
| Serialize multi-replica migrations and verify worker leases on completion | Concurrent Helm `initContainer` migrations and long serial webhook batches raced across replicas | [migrations_test.go](api/internal/storage/migrations/migrations_test.go), [worker_lease_test.go](api/internal/storage/postgres/worker_lease_test.go) |
| Commit daemon spool cursors only after fsynced WAL append and validate `202` batch accounting | Failed WAL appends advanced the cursor; truncated `202` bodies silently dropped rejected items | [tailer.rs](daemon/src/tailer.rs), [outbox.rs](daemon/src/outbox.rs), [uploader.rs](daemon/src/uploader.rs) |
| Keep single-source generators checked into git with top-level freshness checks | Local `api` Docker gate mounts only `api/`, so cross-directory Go tests fail locally | [gen-rule-registry.py](java-agent/scripts/gen-rule-registry.py), [gen-api-types.ts](console/scripts/gen-api-types.ts), [check-docs.py](scripts/check-docs.py) |
| Enforce monolith splits and recorded FP ceilings with shrink-only ratchets | Flat line caps allow god files to regrow silently and naive regex stripping treats URLs in strings as comments; static report ceilings pair with live benign corpus execution in CI and `rasp-loop.py --mode standard` | [ratchet_baseline.py](scripts/ratchet_baseline.py), [ratchets.json](scripts/ratchets.json), [rasp-loop.py](scripts/rasp-loop.py) |
