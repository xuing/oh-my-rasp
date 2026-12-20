# Backup and Restore Runbook

This runbook covers backup and restore for the self-hosted OhMyRASP control plane. PostgreSQL is the authoritative control-plane store, ClickHouse holds analytics (a projection of events without their content, which the API rebuilds from PostgreSQL, plus dependency observations and rule-overhead rollups), and Valkey caches sessions, agent policies, and rate-limit state (rebuilt automatically from PostgreSQL and live traffic).

## Backup Scope

Back up these components together under one timestamp:

- **PostgreSQL**: users, sessions, applications, environments, Agents, policies, dependency inventory, event ingest outbox, settings, alert rules, alert deliveries, and audit logs.
- **ClickHouse**: the event projection (`security_events` and `performance_events`, which PostgreSQL can rebuild), dependency observations, and overhead rollups.
- **Valkey**: optional. Restore is not required for correctness; logins and policy pulls repopulate it.

Take PostgreSQL and ClickHouse with the API stopped across both. PostgreSQL records, for each month of events, which version of the month ClickHouse was last rebuilt from. With the API stopped nothing changes between the two snapshots, so a pair taken this way restores consistently. A pair that is not consistent is repaired by [rebuilding the event projection](#inconsistent-restore-rebuild-the-event-projection). Use a maintenance window.

## Docker Compose Backup

Run from the repository root:

```bash
export COMPOSE_FILE=docker-compose.yml
export TS="$(date -u +%Y%m%dT%H%M%SZ)"
export BACKUP_DIR="$PWD/backups/$TS"
mkdir -p "$BACKUP_DIR"
```

Stop the API, and keep it stopped until both backups below are finished:

```bash
docker compose -f "$COMPOSE_FILE" stop api web migrate
```

Create a logical PostgreSQL dump:

```bash
docker compose -f "$COMPOSE_FILE" exec -T postgres \
  pg_dump -U ohmyrasp -d ohmyrasp --format=custom --no-owner \
  > "$BACKUP_DIR/postgres.dump"
```

Create a consistent ClickHouse cold backup, then start the stack again:

```bash
docker compose -f "$COMPOSE_FILE" stop clickhouse

docker run --rm \
  -v ohmyrasp-control_clickhouse-data:/data:ro \
  -v "$BACKUP_DIR":/backup \
  busybox sh -c 'tar czf /backup/clickhouse-data.tgz -C /data .'

docker compose -f "$COMPOSE_FILE" up -d clickhouse api web
```

Optionally capture Valkey for a faster warm restore:

```bash
docker compose -f "$COMPOSE_FILE" exec -T valkey \
  sh -c 'valkey-cli -a "$VALKEY_PASSWORD" BGSAVE'
docker cp "$(docker compose -f "$COMPOSE_FILE" ps -q valkey)":/data/dump.rdb \
  "$BACKUP_DIR/valkey-dump.rdb"
```

Record the running image and source revision with the backup:

```bash
docker compose -f "$COMPOSE_FILE" images > "$BACKUP_DIR/images.txt"
git rev-parse HEAD > "$BACKUP_DIR/source-revision.txt" 2>/dev/null || true
```

## Docker Compose Restore

Test restores in an isolated environment first when possible. Stop API and web before replacing database contents:

```bash
export COMPOSE_FILE=docker-compose.yml
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-ohmyrasp-control}"
export BACKUP_DIR="$PWD/backups/<timestamp>"
export CLICKHOUSE_VOLUME="${COMPOSE_PROJECT_NAME}_clickhouse-data"

docker compose -f "$COMPOSE_FILE" stop api web migrate
```

Restore PostgreSQL:

```bash
docker compose -f "$COMPOSE_FILE" exec -T postgres dropdb -U ohmyrasp --if-exists ohmyrasp
docker compose -f "$COMPOSE_FILE" exec -T postgres createdb -U ohmyrasp ohmyrasp
docker compose -f "$COMPOSE_FILE" exec -T postgres \
  pg_restore -U ohmyrasp -d ohmyrasp --no-owner --clean --if-exists \
  < "$BACKUP_DIR/postgres.dump"
```

Restore the ClickHouse volume from the cold backup:

```bash
docker compose -f "$COMPOSE_FILE" stop clickhouse
docker compose -f "$COMPOSE_FILE" rm -sf clickhouse
docker volume rm "$CLICKHOUSE_VOLUME"
docker volume create \
  --label "com.docker.compose.project=$COMPOSE_PROJECT_NAME" \
  --label "com.docker.compose.volume=clickhouse-data" \
  "$CLICKHOUSE_VOLUME"

docker run --rm \
  -v "$CLICKHOUSE_VOLUME":/data \
  -v "$BACKUP_DIR":/backup \
  busybox sh -c 'tar xzf /backup/clickhouse-data.tgz -C /data'
```

Flush Valkey instead of restoring stale cache entries:

```bash
docker compose -f "$COMPOSE_FILE" up -d valkey
docker compose -f "$COMPOSE_FILE" exec -T valkey \
  sh -c 'valkey-cli -a "$VALKEY_PASSWORD" FLUSHDB'
```

Start the databases and migrate them:

```bash
docker compose -f "$COMPOSE_FILE" up -d postgres clickhouse valkey
docker compose -f "$COMPOSE_FILE" run --rm migrate
```

If the two snapshots are not a pair taken together (see [Inconsistent restore](#inconsistent-restore-rebuild-the-event-projection)), rebuild the event projection now, before the API starts. Then start the stack and verify:

```bash
docker compose -f "$COMPOSE_FILE" up -d api web prometheus alertmanager grafana

curl -fsS http://localhost:18090/healthz
curl -fsS http://localhost:18090/readyz
curl -fsS http://localhost:18091/
curl -fsS http://localhost:19093/-/ready
curl -fsS http://localhost:13000/api/health
deploy/scripts/smoke-control-plane.sh
```

Log in with an admin account and verify applications, Agents, policies, events, alert deliveries, and audit logs are visible.

## Inconsistent Restore: Rebuild the Event Projection

Analytics holds `security_events` and `performance_events` as a projection of the PostgreSQL table `event_ingest_outbox` that holds no event content. The API rebuilds a month of the projection from PostgreSQL whenever that month's events change, and records in `event_months` which version of each month ClickHouse holds. Rebuild the projection whenever PostgreSQL and ClickHouse are not a pair taken together with the API stopped:

- the snapshots are from different moments, for example a PostgreSQL dump taken before the API was stopped for the ClickHouse backup, or a ClickHouse volume backed up on another day;
- ClickHouse was replaced by an empty or older one, so months PostgreSQL records as projected are missing from it or differ;
- you cannot tell which of the above applies.

The rebuild empties the two event tables and marks every month unprojected. When the API starts, it rebuilds every month from the events PostgreSQL holds. Nothing is lost that PostgreSQL does not hold, and events purged before the restore stay out. Dependency observations and rule overhead rollups are not events and are not touched. The two files are [`deploy/restore/rebuild-event-projection.clickhouse.sql`](../../deploy/restore/rebuild-event-projection.clickhouse.sql) and [`deploy/restore/rebuild-event-projection.postgres.sql`](../../deploy/restore/rebuild-event-projection.postgres.sql); an integration test runs exactly these statements.

With the API stopped, the databases migrated and running, from the repository root (set `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD` and `CLICKHOUSE_DB` as in your `.env`):

```bash
docker compose -f "$COMPOSE_FILE" exec -T clickhouse \
  clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --database "$CLICKHOUSE_DB" --multiquery \
  < deploy/restore/rebuild-event-projection.clickhouse.sql

docker compose -f "$COMPOSE_FILE" exec -T postgres \
  psql -U ohmyrasp -d ohmyrasp -v ON_ERROR_STOP=1 --single-transaction \
  < deploy/restore/rebuild-event-projection.postgres.sql
```

Both steps are safe to repeat, so run both again if either fails; do not start the API until both have succeeded. Then start the API and watch the months being rebuilt:

```bash
docker compose -f "$COMPOSE_FILE" up -d api web
docker compose -f "$COMPOSE_FILE" exec -T postgres \
  psql -U ohmyrasp -d ohmyrasp -tAc 'SELECT count(*) FROM event_months WHERE generation <> projected_generation'
```

The count falls to zero as the API rebuilds months, newest first (the `ohmyrasp_event_projection_unprojected_months` metric shows the same count); until then the console's event overview and observability views show fewer events than PostgreSQL holds. For a Helm deployment, scale the API to zero as in the restore order below, run the same two files with `clickhouse-client` and `psql` against your ClickHouse and PostgreSQL endpoints, and scale the API back up.

## Compose Volume Notes

- The `postgres` service mounts `postgres-data` at `/var/lib/postgresql` (not `/var/lib/postgresql/data`) in [docker-compose.yml](../../docker-compose.yml); the image stores its cluster under a per-major subdirectory (`<major>/docker`) inside that volume. For existing PostgreSQL 18 installations, follow the [18 to 19 migration](./upgrade-downgrade.md#postgresql-18-to-19) before starting the new stack.
- Prometheus reads `deploy/prometheus/prometheus.yml`, and alert rules, Grafana dashboards, and Alertmanager configs are mounted from `deploy/helm/ohmyrasp-control/files/`. Keep those host files readable by container users (`0755` directories, `0644` files):

```bash
chmod 755 deploy deploy/prometheus deploy/helm deploy/helm/ohmyrasp-control deploy/helm/ohmyrasp-control/files
chmod 755 deploy/helm/ohmyrasp-control/files/prometheus deploy/helm/ohmyrasp-control/files/grafana
chmod 755 deploy/helm/ohmyrasp-control/files/alertmanager deploy/helm/ohmyrasp-control/files/alertmanager/templates
chmod 644 deploy/prometheus/prometheus.yml deploy/helm/ohmyrasp-control/files/prometheus/*.yml
chmod 644 deploy/helm/ohmyrasp-control/files/grafana/*.json
chmod 644 deploy/helm/ohmyrasp-control/files/alertmanager/*.yml
chmod 644 deploy/helm/ohmyrasp-control/files/alertmanager/templates/*.tmpl
```

## Helm Backup and Restore

The `ohmyrasp-control` Helm chart does not deploy PostgreSQL, ClickHouse, or Valkey. Back up and restore those backing services using your cluster or managed-service procedures. Minimum backup set:

- PostgreSQL logical dump or managed snapshot.
- ClickHouse snapshot or volume backup.
- Helm release values and manifest:

```bash
helm -n ohmyrasp get values ohmyrasp-control --all > "$BACKUP_DIR/helm-values.yaml"
helm -n ohmyrasp get manifest ohmyrasp-control > "$BACKUP_DIR/helm-manifest.yaml"
```

Take both backups with `deploy/ohmyrasp-api` and `deploy/ohmyrasp-web` scaled to zero across both, as in the Compose procedure, and scale them back up afterwards. Managed snapshots of the two services taken at different moments are not a pair: rebuild the event projection after restoring them.

Restore order:

1. Scale `deploy/ohmyrasp-api` and `deploy/ohmyrasp-web` to zero.
2. Restore PostgreSQL and ClickHouse.
3. Rebuild the event projection if the snapshots are not a pair.
4. Flush or restore Valkey.
5. Reinstall the matching chart version and image tags with the saved values.

```bash
kubectl -n ohmyrasp scale deploy/ohmyrasp-api deploy/ohmyrasp-web --replicas=0

helm upgrade --install ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp --create-namespace \
  -f "$BACKUP_DIR/helm-values.yaml" \
  --wait

kubectl -n ohmyrasp rollout status deploy/ohmyrasp-api
kubectl -n ohmyrasp rollout status deploy/ohmyrasp-web
```

## Restore Acceptance Checks

Verify before reopening traffic:

- `/healthz` and `/readyz` return HTTP 200.
- Admin login succeeds and records an audit entry.
- Applications, Agents, Policies, System Settings, Alert Rules, Alert Deliveries, and Audit Logs load in the console.
- Recent event counts match the recovery point objective; after a rebuild, the unprojected count above is zero first.
- Agents can heartbeat and pull policy.
