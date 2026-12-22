# Upgrade and Downgrade Runbook

This runbook covers control-plane upgrades and downgrades for Docker Compose and Helm deployments. Database migrations are forward-only: if an upgrade applies a schema change, downgrade requires restoring the pre-upgrade PostgreSQL backup before starting the previous version.

## What an Upgrade Does

`ohmyrasp-migrate` (or the API itself, when it starts with `OHMYRASP_AUTO_MIGRATE=true`) upgrades the database in one run:

1. It takes the installation lock in PostgreSQL, which every request that writes also takes. Writes already running finish first; a write that arrives during the upgrade waits up to 5 seconds and is answered `503 unavailable`. If something else holds the lock for 30 seconds, another upgrade for example, it gives up, having written nothing, and says so.
2. It reads the database and checks that every Agent will go on enforcing what it enforces now. If anything cannot be carried over unchanged, it refuses: nothing is written, and it lists each item with the reason and what to do.
3. It applies the pending migrations. If it stops part way, run it again and it continues.

The migrations have no time limit, because an upgrade that rewrites the events table takes longer the more events PostgreSQL holds. PostgreSQL then also needs free disk for a second copy of the table and its indexes, and for its write-ahead log. The upgrade notes of each release in the [changelog](../../CHANGELOG.md) say what to allow for. The log names each migration as it starts, so its last line shows what is running.

The API starts only on a database that is exactly at its own schema. Otherwise it exits and says why.

An upgrade starts from the release before it. From an older installation, upgrade to that release first.

> [!IMPORTANT]
> The release before the installation lock existed does not take it, so nothing in the database stops that API from writing during the upgrade. Always stop the old API first. The steps below do that, and the Helm chart does it for you.

## ClickHouse Is No Longer Used

Earlier releases also ran ClickHouse. This version keeps everything in PostgreSQL, and the upgrade neither reads nor changes ClickHouse. PostgreSQL already held every event, so the Observability page covers the events from before the upgrade. The rule timings recorded before it were only in ClickHouse and are not carried over: the rule cost table starts empty and fills as Agents report.

Once you no longer intend to go back to the earlier release, remove ClickHouse:

- Docker Compose: `--remove-orphans` in the steps below removes the container. Delete its data with `docker volume rm ohmyrasp-control_clickhouse-data`, and the `CLICKHOUSE_*` and `OHMYRASP_EVENT_OUTBOX_DRAIN_*` lines from `.env`.
- Helm: delete `clickhouseDsn` and `eventOutboxDrain*` from your values, and `OHMYRASP_CLICKHOUSE_DSN` from an existing Secret. The chart ignores them. Then remove your ClickHouse service.

If you do go back, the earlier release finds ClickHouse as it left it.

## Pre-Upgrade Checklist

1. Review release notes and check whether migrations changed (`api/internal/storage/migrations/`).
2. Pin the target image tag or Git revision; record exact digests rather than relying on floating tags.
3. Back up PostgreSQL using [backup-restore.md](./backup-restore.md).
4. Confirm the current stack is healthy:

```bash
curl -fsS http://localhost:18090/healthz
curl -fsS http://localhost:18090/readyz
curl -fsS http://localhost:18090/
```

5. Pause scheduled cleanup jobs or external automation that mutates policies, users, settings, or alert rules during the window.
6. Run the preflight below and settle what it reports while the current release still runs.

## Preflight

`ohmyrasp-migrate -preflight` runs the checks of step 2 and nothing else. It writes nothing and does not hold up Agents, so run it with the target version while the current release still serves. It prints the migrations the upgrade would apply and what it would refuse, as JSON, and exits 1 if it would refuse. The upgrade runs the same checks again, so a change made in between is still caught.

With Docker Compose, from the repository root on the target revision:

```bash
docker compose -f docker-compose.yml build migrate
docker compose -f docker-compose.yml run --rm --no-deps migrate -preflight
```

With Helm, run the target API image once, with the DSNs of the release's Secret (`secrets.name`, or `secrets.existingSecret`):

```bash
kubectl -n ohmyrasp apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: ohmyrasp-preflight
spec:
  restartPolicy: Never
  containers:
    - name: preflight
      image: <api-image-repository>:<target-api-tag>
      command: ["/ohmyrasp-migrate", "-preflight"]
      envFrom:
        - secretRef:
            name: <secret-name>
EOF
kubectl -n ohmyrasp wait pod/ohmyrasp-preflight --for=jsonpath='{.status.containerStatuses[0].state.terminated}' --timeout=2m
kubectl -n ohmyrasp logs ohmyrasp-preflight
kubectl -n ohmyrasp delete pod ohmyrasp-preflight
```

### What an Upgrade Refuses

Each refusal names the item (`subject`), the reason (`problem`) and the way out (`remedy`). Settle them on the release that is running, in its console or API, and run the preflight again.

| Refused | Why | What to do |
|---|---|---|
| A policy version that is a canary below 100% | The previous release picks the hosts inside a canary by a hash this version does not use, so the same hosts cannot be kept in it | Finish the rollout at 100%, or roll the policy back |
| A policy version that is still assigned but not active (`rolled_back`, for example) | Agents ignore every detection under it. A rollout to one application does this to the version the organization still names | Roll out the version that should run at that scope |
| Agents that run another version than their environment, application or organization names | After the upgrade an Agent runs what the nearest scope is assigned, so these would change policy | Roll out the version they should run to their environment or application |
| An assigned policy that is archived, or belongs to another application | It cannot be assigned to that scope | Roll out a policy the scope may run |
| An assigned version without rules, or one that no longer exists, below a scope that has a policy | Its Agents run no policy now, and would inherit one | Roll out the version they should run to that scope |
| A protection setting that cannot be read back unchanged | It was edited in the database, or stored by a much older release | Save the setting again in the console, or delete the row |
| Accounts whose emails differ only in letter case | They would sign in as one account | Delete all but one, or give the others another email |
| An organization other than `org_default` | The installation is one tenant, and the data would merge into it | Move that organization's data to an installation of its own and delete it here |
| A database whose migration record this version cannot build on | An older release, a newer version, or a development build wrote it | As the report says: upgrade to the named release first, run the newer version, or restore a backup |

## PostgreSQL 18 to 19

New Compose installations initialize PostgreSQL 19 on first start. For an
existing PostgreSQL 18 deployment, use a maintenance window to restore the
control-plane database onto a fresh volume. These steps assume the single
database and role created by the standard Compose stack. Provision any custom
roles, databases, or extensions on the target as part of your migration.

1. On the deployed 18 revision, keep the same Compose project and `.env`.
   Pause external writers and stop the application. Run the following in one
   Bash session. The backup directory is private to the current user.

   ```bash
   set -euo pipefail
   backup_dir=$(mktemp -d "$HOME/ohmyrasp-pg18-XXXXXXXX")
   old_volume=$(docker inspect "$(docker compose ps -q postgres)" \
     --format '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql"}}{{.Name}}{{end}}{{end}}')
   test -n "$old_volume"
   git rev-parse HEAD > "$backup_dir/source-revision"
   printf '%s\n' "$old_volume" > "$backup_dir/source-volume"

   docker compose stop web api migrate
   pg() {
     docker compose exec -T postgres sh -ec 'exec "$@" -U "$POSTGRES_USER" -d "$POSTGRES_DB"' sh "$@"
   }
   counts='SELECT (SELECT count(*) FROM schema_migrations), (SELECT count(*) FROM users), (SELECT count(*) FROM applications), (SELECT count(*) FROM policies)'
   pg psql -XAt -v ON_ERROR_STOP=1 -c "$counts" > "$backup_dir/before.counts"
   pg pg_dump --format=custom --no-owner > "$backup_dir/postgres.dump"
   docker compose exec -T postgres pg_restore --list < "$backup_dir/postgres.dump" > /dev/null
   docker compose stop postgres
   ```

2. Check out the target revision containing PostgreSQL 19. Preserve the project
   name and credentials. Start only PostgreSQL and restore the dump. The new
   volume name includes the unique backup directory suffix.

   ```bash
   export POSTGRES_VOLUME_NAME="${old_volume}-19-${backup_dir##*-}"
   docker compose up -d --no-deps --wait postgres
   pg psql -XAt -c 'SHOW server_version'
   pg pg_restore --no-owner --exit-on-error --single-transaction < "$backup_dir/postgres.dump"
   pg psql -XAt -v ON_ERROR_STOP=1 -c "$counts" > "$backup_dir/after.counts"
   diff -u "$backup_dir/before.counts" "$backup_dir/after.counts"
   printf 'POSTGRES_VOLUME_NAME=%s\n' "$POSTGRES_VOLUME_NAME"
   ```

3. Save the printed `POSTGRES_VOLUME_NAME` setting in the deployment's `.env`
   for subsequent Compose invocations. Start the stack with
   `docker compose up -d --build`, check `/readyz`, and verify the expected
   applications and policies before reopening traffic. Keep the 18 volume and
   dump through the rollback window.

If validation fails before writes resume, stop the new services, check out
the revision recorded in `source-revision`, and restore the original volume
setting in `.env` and the shell. Run `docker compose up -d --build` with the
original 18 volume. After 19 accepts writes, reconcile those writes before
rolling back to the 18 snapshot.

## Docker Compose Upgrade

When upgrading from PostgreSQL 18, complete the [database migration](#postgresql-18-to-19) first.
For routine application upgrades, run from the repository root on the target revision:

```bash
set -e
export COMPOSE_FILE=docker-compose.yml

docker compose -f "$COMPOSE_FILE" build migrate api
docker compose -f "$COMPOSE_FILE" run --rm --no-deps migrate -preflight
docker compose -f "$COMPOSE_FILE" stop api
docker compose -f "$COMPOSE_FILE" run --rm --no-deps migrate
docker compose -f "$COMPOSE_FILE" up -d --remove-orphans api
```

The API serves the console now, on `API_PORT` (`18090` by default). `--remove-orphans` removes the `web` container that an earlier release served it from. `WEB_PORT` in `.env` is no longer read.

If the preflight or the migration refuses, nothing was written. Start the previous version again (`docker compose start api`, before anything recreates the containers), settle what the report names, and repeat.

Verify the upgrade:

```bash
curl -fsS http://localhost:18090/healthz
curl -fsS http://localhost:18090/readyz
curl -fsS http://localhost:18090/metrics | head
curl -fsS http://localhost:18090/
deploy/scripts/smoke-control-plane.sh
```

Log in to the console and verify:

- Overview shows current application, Agent, and event counts.
- Applications, Instances, Policies, Threats, Observability, Users, and Audit log pages load.
- An Agent heartbeat and policy pull succeed.
- The test login appears in the audit log.

## Docker Compose Downgrade

If no database migrations were applied, roll back only the application containers. If any were, the previous version does not run on the migrated database.

```bash
export COMPOSE_FILE=docker-compose.yml

git checkout <previous-source-revision>
docker compose -f "$COMPOSE_FILE" build
docker compose -f "$COMPOSE_FILE" up -d
```

If migrations were applied, restore the pre-upgrade backup first:

```bash
export COMPOSE_FILE=docker-compose.yml
export BACKUP_DIR="$PWD/backups/<pre-upgrade-timestamp>"

docker compose -f "$COMPOSE_FILE" stop api migrate
# Restore PostgreSQL using backup-restore.md.
git checkout <previous-source-revision>
docker compose -f "$COMPOSE_FILE" build
docker compose -f "$COMPOSE_FILE" run --rm migrate
docker compose -f "$COMPOSE_FILE" up -d
```

Do not delete `schema_migrations` rows or reverse schema changes manually in place.

## Helm Upgrade

Preview the upgrade diff before applying:

```bash
helm upgrade --install ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp --create-namespace \
  --set api.image.tag=<target-api-tag> \
  --dry-run
```

Apply the upgrade (replace `deploy/helm/ohmyrasp-control` with `oci://ghcr.io/<namespace>/charts/ohmyrasp-control --version <version>` when installing published charts):

```bash
helm upgrade --install ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp --create-namespace \
  --set api.image.tag=<target-api-tag> \
  --wait
```

The API serves the console now, and the chart no longer has the Deployment and Service `ohmyrasp-web`. An ingress that names `ohmyrasp-web` is refused before anything changes: set its `serviceName` to `ohmyrasp-api` and its `servicePort` to `8080`. With `networkPolicy.enabled=true`, move the sources of `networkPolicy.ingress.web.from` to `networkPolicy.ingress.api.from`. Other values under `web` are no longer read.

When `migrations.enabled=true`, `deploy/ohmyrasp-api` runs `/ohmyrasp-migrate` in a `migrate` initContainer before starting the API container (so the release ServiceAccount and Secret are already present on fresh installs). The Deployment then uses the `Recreate` strategy: every old replica stops before the first new one migrates, so the API and the console are unavailable from then until the new replicas are ready. Agents keep enforcing the policy they hold meanwhile.

With more than one replica, the first pod to take the installation lock migrates. The others give up after 30 seconds and Kubernetes restarts their initContainer until the upgrade is done, so `Init:Error` or `Init:CrashLoopBackOff` on them is expected while the first one works. `--wait` stops waiting after 5 minutes by default. That does not stop the migration, but with many events pass a longer `--timeout`.

If the `migrate` initContainer refuses the upgrade, the new pods do not start and the report is in its log. Nothing was written, so `helm rollback` brings the previous version back; settle what the report names, then upgrade again.

```bash
kubectl -n ohmyrasp logs deploy/ohmyrasp-api -c migrate
```

With `migrations.enabled=false` the Deployment rolls replicas one by one, and you run `/ohmyrasp-migrate` yourself, with the API scaled to zero. Use it to deploy without downtime when the new version has no migrations (`"pending"` is empty in the preflight).

Verify rollout and health:

```bash
kubectl -n ohmyrasp rollout status deploy/ohmyrasp-api
kubectl -n ohmyrasp get pods
```

Use your ingress or `kubectl port-forward` to verify `/healthz`, `/readyz`, the console root, login, and main views.

## Helm Downgrade

List release history:

```bash
helm -n ohmyrasp history ohmyrasp-control
```

If no migrations were applied, roll back the Helm release:

```bash
helm -n ohmyrasp rollback ohmyrasp-control <revision> --wait
kubectl -n ohmyrasp rollout status deploy/ohmyrasp-api
```

If migrations were applied:

1. Scale `deploy/ohmyrasp-api` to zero.
2. Restore the pre-upgrade PostgreSQL backup using [backup-restore.md](./backup-restore.md).
3. Flush Valkey.
4. Roll back the Helm release or reinstall the previous chart and image tags.
5. Run the upgrade verification checks.

```bash
kubectl -n ohmyrasp scale deploy/ohmyrasp-api --replicas=0
# Restore PostgreSQL using backup-restore.md.
helm -n ohmyrasp rollback ohmyrasp-control <revision> --wait
```

## Post-Upgrade Monitoring

Watch these signals for 30 minutes after an upgrade or downgrade:

- API error rate and `/metrics` (`ohmyrasp_api_up`, `ohmyrasp_metrics_scrape_error`).
- PostgreSQL connection errors.
- Migration initContainer logs (`kubectl -n ohmyrasp logs deploy/ohmyrasp-api -c migrate`).
- Login success and audit-log entries.
- Agent heartbeat freshness and policy-pull latency (`ohmyrasp_policy_pull_latency_seconds`).
- Event ingest lag (`ohmyrasp_event_ingest_lag_seconds`) and alert delivery status.
