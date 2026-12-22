# Backup and Restore Runbook

This runbook covers backup and restore for the self-hosted OhMyRASP control plane. PostgreSQL holds all of its state: users, sessions, applications, environments, Agents, policies, dependency inventory, events, rule timings, settings, alert rules, alert deliveries, and audit logs. Valkey holds only the counts of requests and of failed sign-ins, which need no backup.

`pg_dump` reads one consistent snapshot, so the API can keep running while it does. For the backup before an upgrade, stop the API first: what it writes after the snapshot is not in the backup.

## Docker Compose Backup

Run from the repository root:

```bash
export COMPOSE_FILE=docker-compose.yml
export TS="$(date -u +%Y%m%dT%H%M%SZ)"
export BACKUP_DIR="$PWD/backups/$TS"
mkdir -p "$BACKUP_DIR"
```

Create a logical PostgreSQL dump:

```bash
docker compose -f "$COMPOSE_FILE" exec -T postgres \
  pg_dump -U ohmyrasp -d ohmyrasp --format=custom --no-owner \
  > "$BACKUP_DIR/postgres.dump"
```

Record the running image and source revision with the backup:

```bash
docker compose -f "$COMPOSE_FILE" images > "$BACKUP_DIR/images.txt"
git rev-parse HEAD > "$BACKUP_DIR/source-revision.txt" 2>/dev/null || true
```

## Docker Compose Restore

Test restores in an isolated environment first when possible. Stop the API before replacing database contents:

```bash
export COMPOSE_FILE=docker-compose.yml
export BACKUP_DIR="$PWD/backups/<timestamp>"

docker compose -f "$COMPOSE_FILE" stop api migrate
```

Restore PostgreSQL:

```bash
docker compose -f "$COMPOSE_FILE" exec -T postgres dropdb -U ohmyrasp --if-exists ohmyrasp
docker compose -f "$COMPOSE_FILE" exec -T postgres createdb -U ohmyrasp ohmyrasp
docker compose -f "$COMPOSE_FILE" exec -T postgres \
  pg_restore -U ohmyrasp -d ohmyrasp --no-owner --clean --if-exists \
  < "$BACKUP_DIR/postgres.dump"
```

Flush Valkey. The counts start again, and an earlier release that you go back to finds no signed-in session there that has ended since:

```bash
docker compose -f "$COMPOSE_FILE" up -d valkey
docker compose -f "$COMPOSE_FILE" exec -T valkey \
  sh -c 'valkey-cli -a "$VALKEY_PASSWORD" FLUSHDB'
```

Migrate the restored database, in case the backup is from an earlier release:

```bash
docker compose -f "$COMPOSE_FILE" run --rm migrate
```

Then start the stack and verify:

```bash
docker compose -f "$COMPOSE_FILE" up -d api prometheus alertmanager grafana

curl -fsS http://localhost:18090/healthz
curl -fsS http://localhost:18090/readyz
curl -fsS http://localhost:18090/
curl -fsS http://localhost:19093/-/ready
curl -fsS http://localhost:13000/api/health
deploy/scripts/smoke-control-plane.sh
```

Log in with an admin account and verify applications, Agents, policies, events, alert deliveries, and audit logs are visible.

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

The `ohmyrasp-control` Helm chart does not deploy PostgreSQL or Valkey. Back up and restore PostgreSQL using your cluster or managed-service procedures. Minimum backup set:

- PostgreSQL logical dump or managed snapshot.
- Helm release values and manifest:

```bash
helm -n ohmyrasp get values ohmyrasp-control --all > "$BACKUP_DIR/helm-values.yaml"
helm -n ohmyrasp get manifest ohmyrasp-control > "$BACKUP_DIR/helm-manifest.yaml"
```

Restore order:

1. Scale `deploy/ohmyrasp-api` to zero.
2. Restore PostgreSQL.
3. Flush Valkey.
4. Reinstall the matching chart version and image tags with the saved values.

```bash
kubectl -n ohmyrasp scale deploy/ohmyrasp-api --replicas=0

helm upgrade --install ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp --create-namespace \
  -f "$BACKUP_DIR/helm-values.yaml" \
  --wait

kubectl -n ohmyrasp rollout status deploy/ohmyrasp-api
```

## Restore Acceptance Checks

Verify before reopening traffic:

- `/healthz` and `/readyz` return HTTP 200.
- Admin login succeeds and records an audit entry.
- Applications, Agents, Policies, System Settings, Alert Rules, Alert Deliveries, and Audit Logs load in the console.
- Recent event counts match the recovery point objective.
- Agents can heartbeat and pull policy.
