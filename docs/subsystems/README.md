# Subsystem contracts

Each page in this directory documents one architectural boundary of OhMyRASP. Pages stay short and link directly to source-of-truth files, generators, and executable verification commands instead of repeating volatile counts or version pins.

| Subsystem | Scope | Contract page |
|---|---|---|
| Java agent | Rule registry, shared Java 8 decision core, ASM hooks, redaction, and per-rule timing | [Java agent](java-agent.md) |
| Control plane and console | Single-source Go rule catalogue, lease workers, batch ingest, rule-timing rollups, OpenAPI TS, and RBAC | [Control plane](control-plane.md) |
| Host daemon | Two-file contract, atomic writes, local console auth, inode cursor, WAL outbox, and batch shipper | [Host daemon](daemon.md) |
| Continuous quality loop | North-star metrics, zero-FP invariant, shrink-only ratchets, A/B startup benchmarks, and lessons escalation | [Quality loop](quality-loop.md) |

## Maintenance contract

1. Update the owning subsystem page in the same change whenever a runtime boundary, wire contract, or failure semantic changes.
2. Link to tracked source symbols and generated reports rather than writing counts or version numbers in prose.
3. Run `python3 scripts/check-docs.py` and `python3 scripts/ratchet_baseline.py --check` before merging.
