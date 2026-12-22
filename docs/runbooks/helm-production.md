# Helm Production Install Runbook

This runbook covers installing the `ohmyrasp-control` Helm chart ([deploy/helm/ohmyrasp-control](../../deploy/helm/ohmyrasp-control)) into a Kubernetes cluster with existing PostgreSQL, ClickHouse, Valkey, ingress, and TLS infrastructure. The chart deploys `ohmyrasp-api` (with an optional `migrate` initContainer), `ohmyrasp-web`, Services, optional Secret, and optional Ingress/NetworkPolicy/HPA/monitoring ConfigMaps.

## Backing Service Secret

Keep DSNs, Valkey credentials, the bootstrap admin password, and optional metrics bearer token in a Kubernetes Secret in production. Either let the chart create it:

```yaml
secrets:
  create: true
  name: ohmyrasp-control-env
  data:
    postgresDsn: postgres://ohmyrasp:<password>@postgres.example:5432/ohmyrasp?sslmode=require
    clickhouseDsn: clickhouse://ohmyrasp:<password>@clickhouse.example:9000?database=ohmyrasp
    valkeyAddr: valkey.example:6379
    valkeyUsername: ohmyrasp
    valkeyPassword: <password>
    bootstrapAdminPassword: <strong-admin-password>
    metricsToken: <optional-metrics-bearer-token>
```

Or reference an existing Secret:

```yaml
secrets:
  existingSecret: ohmyrasp-control-env
```

An existing Secret must provide these keys. `OHMYRASP_METRICS_TOKEN` is optional, and so is `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD` once the database is initialized: only the first start needs it, so a running installation can remove the key from the Secret.

```text
OHMYRASP_POSTGRES_DSN
OHMYRASP_CLICKHOUSE_DSN
OHMYRASP_VALKEY_ADDR
OHMYRASP_VALKEY_USERNAME
OHMYRASP_VALKEY_PASSWORD
OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD
OHMYRASP_METRICS_TOKEN
```

When `secrets.create=false` and `secrets.existingSecret=""`, the chart falls back to plain `api.env` values (for local rendering and non-sensitive development installs only); `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD` still references `ohmyrasp-control-env` (optionally, as above) unless `api.env.bootstrapAdminPassword` is explicitly set.

Background worker tuning (`api.env.alertDelivery*`, `api.env.eventProjection*`), `api.env.metricsCacheTtl`, and `api.env.trustedProxies` (`OHMYRASP_TRUSTED_PROXIES`, comma-separated proxy/ingress IPs or CIDRs; empty by default so forwarded headers are ignored unless explicitly trusted) are exposed in `values.yaml`. `api.replicas` supports multi-replica HA (default pinned in `deploy/helm/ohmyrasp-control/values.yaml`) because alert delivery workers coordinate via Postgres `FOR UPDATE SKIP LOCKED` leases and one replica at a time rebuilds the analytics event projection under a Postgres advisory lock.

## Ingress and TLS

Enable ingress for `ohmyrasp-api`, which serves both the console and the API. Set `api.env.trustedProxies` to the addresses of your ingress controller. Without it every visitor has the ingress's address: five wrong passwords for one account then lock that account for everyone, not only for the person who typed them.

```yaml
api:
  env:
    trustedProxies: "10.0.0.0/8"

ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
    nginx.ingress.kubernetes.io/proxy-body-size: "16m"
  hosts:
    - host: rasp.example.com
      paths:
        - path: /
          pathType: Prefix
          serviceName: ohmyrasp-api
          servicePort: 8080
  tls:
    - secretName: rasp-example-com-tls
      hosts:
        - rasp.example.com
```

If pulling from a private registry, configure `imagePullSecrets`:

```yaml
imagePullSecrets:
  - name: ghcr-pull
```

## Pod Hardening and Availability

The chart sets `runAsNonRoot: true`, `seccompProfile.type: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`, and `automountServiceAccountToken: false` by default.

Set resource requests and limits before enabling autoscaling:

```yaml
api:
  resources:
    requests:
      cpu: 250m
      memory: 256Mi
    limits:
      cpu: "1"
      memory: 1Gi
```

A PodDisruptionBudget (`minAvailable: 1`) is enabled by default for `ohmyrasp-api`:

```yaml
podDisruptionBudgets:
  api:
    enabled: true
    minAvailable: 1
```

Enable HPA when `metrics-server` is available:

```yaml
autoscaling:
  api:
    enabled: true
    minReplicas: 2
    maxReplicas: 6
    targetCPUUtilizationPercentage: 70
```

Spread replicas across nodes with `topologySpreadConstraints`:

```yaml
api:
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: kubernetes.io/hostname
      whenUnsatisfiable: ScheduleAnyway
      labelSelector:
        matchLabels:
          app.kubernetes.io/name: ohmyrasp-api
```

`networkPolicy.enabled` defaults to `false` because ingress-controller and database peers vary by cluster. An empty `networkPolicy.ingress.api.from` admits every source to port `8080`. List your ingress controller, your Prometheus and the hosts whose daemons connect from inside the cluster. With `networkPolicy.egress.enabled=true` the API reaches only `networkPolicy.egress.api.to`:

```yaml
networkPolicy:
  enabled: true
  ingress:
    api:
      from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
  egress:
    enabled: true
    api:
      to:
        - ipBlock:
            cidr: 10.0.0.0/8
```

If a service mesh or workload identity controller requires a mounted token, set:

```yaml
serviceAccount:
  automountServiceAccountToken: true
```

## Monitoring Assets

The chart packages Prometheus alert rules (`ohmyrasp-prometheus-rules`), the Grafana dashboard (`ohmyrasp-grafana-dashboard`), and optional Alertmanager examples (`ohmyrasp-alertmanager-examples`) as ConfigMaps:

```yaml
monitoring:
  prometheusRules:
    enabled: true
    labels:
      prometheus: platform
  grafanaDashboard:
    enabled: true
    labels:
      grafana_dashboard: "1"
  alertmanagerExamples:
    enabled: true
    labels:
      alertmanager_config: "1"
```

Do not apply `alertmanager.enterprise.example.yml` directly in production without replacing placeholder webhooks, SMTP credentials, Slack URLs, and PagerDuty routing keys with managed Secrets.

## Render and Install

Render and inspect production manifests:

```bash
helm template ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp \
  -f values.production.yaml
```

Run the CI kubeconform validation across default, production, and hardened profiles:

```bash
deploy/scripts/validate-helm-manifests.sh
```

Install or upgrade from the local chart (or from `oci://ghcr.io/<namespace>/charts/ohmyrasp-control --version <version>`):

```bash
helm upgrade --install ohmyrasp-control deploy/helm/ohmyrasp-control \
  -n ohmyrasp --create-namespace \
  -f values.production.yaml \
  --wait
```

Before upgrading an existing release, run the [preflight](./upgrade-downgrade.md#preflight).

Verify rollout (when `migrations.enabled=true`, the old API replicas stop first, and the `migrate` initContainer in `ohmyrasp-api` runs `/ohmyrasp-migrate` after the release ServiceAccount and Secret exist, before the API container starts):

```bash
kubectl -n ohmyrasp rollout status deploy/ohmyrasp-api
kubectl -n ohmyrasp get pods
```

Log in via the ingress hostname and verify Applications, Agents, Policies, Events, Observability, and Access & Audit.
