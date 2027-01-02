# Getting Started

**Languages:** English | [简体中文](getting-started.zh-CN.md)

This guide covers two ways to run OhMyRASP: downloading pre-built release artifacts or building and running the control plane and Java agents locally with Docker.

## 1. Prerequisites

### Option A: Pre-built releases

Download immutable release artifacts from [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases). Each release ships the artifacts listed in the [Release Runbook](runbooks/release.md) (the Java agent JAR, the standalone shirudo upatch JAR and its bundle, the Rust host daemon tarball, the Helm chart archive, and checksums) plus GHCR container images (`ghcr.io/<namespace>/control-api:<version>`, the API with the web console) and an OCI Helm chart (`oci://ghcr.io/<namespace>/charts/ohmyrasp-control`).

The agent JAR is `ohmyrasp-agent-all.jar`: one file for Java 8 and every later version. For shirudo, install the `ohmyrasp` package (`ohmyrasp.jar`), which is the same agent with its settings baked in.

Verify checksums and GitHub provenance attestations after downloading:

```bash
VERSION="<version>"   # the release you downloaded, without the leading v
sha256sum -c SHA256SUMS.txt
gh attestation verify ohmyrasp-agent-all.jar -R xuing/oh-my-rasp
gh attestation verify "ohmyrasp-shirudo-upatches-${VERSION}.tar.gz" -R xuing/oh-my-rasp
gh attestation verify ohmyrasp-daemon-linux-amd64.tar.gz -R xuing/oh-my-rasp
gh attestation verify "ohmyrasp-control-${VERSION}.tgz" -R xuing/oh-my-rasp
```

See the [Release Runbook](runbooks/release.md) and [Helm Production Runbook](runbooks/helm-production.md) to deploy the published chart and images to Kubernetes.

### Option B: Docker-from-source path

Building and running the entire stack locally requires only:

- Docker 24+
- Docker Compose v2

No local JDK, Gradle, Go, Node.js, or Rust installation is required. The control-plane Compose file builds the Go API and the React console, and the agent builds, inside the builder images pinned in each component's `Dockerfile` (`api/`, `console/`, `java-agent/`).

### Local toolchain (development only)

Contributing to individual components directly on the host uses these versions (read them from the pin files):

| Tool | Required version | Source of truth / notes |
|---|---|---|
| Go | version pinned in `api/go.mod` | Builder image pinned in `api/Dockerfile`; set `GOTOOLCHAIN=auto` if the host Go is older |
| Node.js | range in `console/package.json` (`engines.node`) | Builder image pinned in `api/Dockerfile` |
| JDK | `25` | Full JDK with `javac`, not JRE only |
| Gradle | version of the image pinned in `java-agent/Dockerfile` | Gradle on JDK 25; distro packages (for example Ubuntu's) are too old |
| Rust / Cargo | toolchain pinned in `daemon/rust-toolchain.toml` | Edition 2024 (`daemon/Cargo.toml`) |

#### Installing Gradle locally (no sudo required)

Run from the repository root. The version comes from the Gradle image pinned in `java-agent/Dockerfile`, and the checksum is fetched from Gradle's own distribution server:

```bash
GRADLE_VERSION="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { sub(/^gradle:/, "", $2); sub(/-.*/, "", $2); print $2; exit }' java-agent/Dockerfile)"
GRADLE_URL="https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"
mkdir -p "$HOME/.local/opt" "$HOME/.local/bin"
curl -fsSL "$GRADLE_URL" -o "/tmp/gradle-${GRADLE_VERSION}-bin.zip" &&
  GRADLE_SHA256="$(curl -fsSL "${GRADLE_URL}.sha256")" &&
  printf '%s  %s\n' "$GRADLE_SHA256" "/tmp/gradle-${GRADLE_VERSION}-bin.zip" | sha256sum -c - &&
  unzip -q "/tmp/gradle-${GRADLE_VERSION}-bin.zip" -d "$HOME/.local/opt" &&
  ln -sfn "$HOME/.local/opt/gradle-${GRADLE_VERSION}/bin/gradle" "$HOME/.local/bin/gradle"
```

#### Installing JDK 25 locally (no sudo required)

If the host only has a JRE, Gradle fails with `Toolchain installation ... does not provide the required capabilities: [JAVA_COMPILER]`. Extract the JDK packages locally:

```bash
mkdir -p /tmp/ohmyrasp-jdk
cd /tmp/ohmyrasp-jdk
apt-get download openjdk-25-jdk-headless openjdk-25-jre-headless openjdk-25-jre
rm -rf "$HOME/.local/jdks/openjdk-25"
mkdir -p "$HOME/.local/jdks/openjdk-25"
for deb in *.deb; do
  dpkg-deb -x "$deb" "$HOME/.local/jdks/openjdk-25"
done
export JAVA_HOME="$HOME/.local/jdks/openjdk-25/usr/lib/jvm/java-25-openjdk-amd64"
export PATH="$HOME/.local/bin:$JAVA_HOME/bin:$PATH"
```

## 2. Start the Control Plane

### Configure environment

Create `.env` from the example file and fill every blank password field:

```bash
cp .env.example .env
```

Generate a URL-safe password for each blank field:

```bash
openssl rand -hex 18
```

> **Warning (slash in passwords):** `docker-compose.yml` interpolates passwords directly into `OHMYRASP_POSTGRES_DSN`. A password containing `/` causes the `migrate` container to fail at startup with a DSN parse error. Use hex output from `openssl rand -hex 18`.

Blank password fields required in `.env`:

```text
POSTGRES_PASSWORD=
VALKEY_PASSWORD=
GRAFANA_ADMIN_PASSWORD=
OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD=
```

Optional fields in `.env.example` include `OHMYRASP_BOOTSTRAP_APP_SECRET` and `OHMYRASP_METRICS_TOKEN` (see [scrape access](api-reference.md#application-entitlements)).

### Start the stack

Existing Compose installations with PostgreSQL 18 data should complete the
[18 to 19 migration](runbooks/upgrade-downgrade.md#postgresql-18-to-19) before starting this version.
Any other existing installation is upgraded by the [upgrade runbook](runbooks/upgrade-downgrade.md#docker-compose-upgrade), which stops the old API first.

```bash
docker compose --env-file .env -f docker-compose.yml up -d --build
docker compose --env-file .env -f docker-compose.yml ps
```

The first build compiles the API, the migration tool and the console from source and takes several minutes. Verify the API is healthy:

```bash
curl -fsS http://127.0.0.1:18090/healthz
```

### Service URLs

Ports come from `.env.example` and `docker-compose.yml`:

| Service | Default port | URL |
|---|---|---|
| Console and API (`api`) | `18090` (`API_PORT`) | `http://<host>:18090` |
| Grafana | `13000` (`GRAFANA_PORT`) | `http://<host>:13000` |
| Prometheus | `19090` (`PROMETHEUS_PORT`) | `http://<host>:19090` |
| Alertmanager | `19093` (`ALERTMANAGER_PORT`) | `http://<host>:19093` |
| PostgreSQL | `15432` (`POSTGRES_PORT`) | `localhost:15432` |
| Valkey | `16379` (`VALKEY_PORT`) | `localhost:16379` |

### Default credentials

| Interface | Username | Password |
|---|---|---|
| Console | `admin@ohmyrasp.local` | value of `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD` |
| Grafana | `admin` | value of `GRAFANA_ADMIN_PASSWORD` |

### Stop or reset the stack

```bash
# Stop and remove containers:
docker compose --env-file .env -f docker-compose.yml down

# Also remove volumes (clean slate):
docker compose --env-file .env -f docker-compose.yml down -v
```

## 3. Protect a Java Application

Skip the build commands below if you downloaded a pre-built JAR from GitHub Releases.

### Build the agent JAR

Run the build inside the Gradle Docker image pinned in `java-agent/Dockerfile`:

```bash
cd java-agent
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' Dockerfile)"
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar
```

Output: `java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar`, the JAR to attach on any supported Java.

> **Note:** Always attach the JAR that `agentAllJar` builds. The plain `jar` task of `agents/java21` packs Java 21 classes without the ASM library the agent needs, so its JAR cannot run as an agent.

### Attach the agent: standalone mode

Standalone mode requires no control plane. The agent runs in `monitor` or `block` mode on JDK 8, 11, 17, 21, and 25 and writes NDJSON events locally:

```bash
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.mode=monitor \
     -Dohmyrasp.log=/var/log/ohmyrasp/events.jsonl \
     -jar your-app.jar
```

Switch mode at runtime without restarting the JVM by updating the polled control file (`/tmp/ohmyrasp-control.json` by default):

```bash
echo '{"mode":"block"}' > /tmp/ohmyrasp-control.json
```

### Attach the agent: daemonless shirudo mode

For immutable, daemonless deployments without `/tmp/ohmyrasp-control.json` or `/tmp/ohmyrasp-events.jsonl`, install the shirudo upatch `ohmyrasp` (`ohmyrasp.jar`, built by `:agents:all:shirudoUpatchJar`): it protects the JVMs on the host from Java 8 on. The JAR embeds signed `META-INF/ohmyrasp-shirudo.properties` (`standalone=true`, `lock_config=true`, `mode=block`, `outside_request=block`, `control=none`, `log=stderr`, `latency_sample=0`), starts no control poller, and no file-writer thread unless `log` is overridden to a file at start-up, and writes detections to the standard error of the JVM.

```bash
sudo shirudo bpm install <repository>/java-agent   # shirudo's own agent, which runs the package in each JVM
sudo shirudo bpm install <repository>/ohmyrasp
```

JVMs that already run take the package without a restart, and give it up again when you uninstall it. System services and containers need shirudo's agent in their own options ([Which JVMs get it](../deploy/shirudo/README.md#which-jvms-get-it)). On a machine without shirudo, attach the same JAR yourself: `-javaagent:/opt/ohmyrasp/ohmyrasp.jar`.

### Attach the agent: connected to the control plane

Create an application and an environment for it in the console (`http://<host>:18090` -> Applications) to obtain an `app_id`, `app_secret`, and `environment_id`. Connect the host through the [Rust Host Daemon](../daemon/README.md), which keeps control-plane network I/O, retries, and offline buffering out of the JVM and works uniformly across JDK 8, 11, 17, 21, and 25:

```bash
# 1. Start the host daemon
OHMYRASP_APP_ID=<app-id> \
OHMYRASP_APP_SECRET=<secret> \
OHMYRASP_ENVIRONMENT_ID=<env-id> \
ohmyrasp-daemon \
  --backend-url http://127.0.0.1:18090 \
  --default-mode block

# 2. Attach the agent to your JVM
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.log=/tmp/ohmyrasp-events.jsonl \
     -jar your-app.jar
```

| Setting | Daemon CLI / env var | JVM system property / env var |
|---|---|---|
| Control plane URL | `--backend-url` / `OHMYRASP_BACKEND_URL` | - |
| App ID | `OHMYRASP_APP_ID` | - |
| App secret | `OHMYRASP_APP_SECRET` | - |
| Environment ID | `OHMYRASP_ENVIRONMENT_ID` | - |
| Event spool path | `--spool` / `OHMYRASP_DAEMON_SPOOL_PATH` | `-Dohmyrasp.log` / `OHMYRASP_LOG` |
| Control file path | `--control` / `OHMYRASP_DAEMON_CONTROL_PATH` | `-Dohmyrasp.control` / `OHMYRASP_CONTROL` |
| Initial mode | `--default-mode` / `OHMYRASP_DAEMON_DEFAULT_MODE` | `-Dohmyrasp.mode` / `OHMYRASP_MODE` |

#### Which user runs the daemon

Run the daemon as **root**, or as the **same user as the application**. The agent follows the daemon's control file only when no other user could have written it. With a daemon of another ordinary user it keeps its start-up mode, which only records, and says so on the application's standard error: `The control file ... is not followed`.

If the daemon has to run as another ordinary user, give it a directory of its own, and name the file on both sides:

```bash
sudo install -d -o <daemon-user> -m 0755 /var/lib/ohmyrasp

# the daemon, in addition to the settings above
OHMYRASP_DAEMON_CONTROL_FILE_MODE=0644 ohmyrasp-daemon --control /var/lib/ohmyrasp/control.json ...

# the JVM, in addition to the options above
-Dohmyrasp.control=/var/lib/ohmyrasp/control.json
```

#### Which JVMs are protected

Then check that no JVM was left out. Open the daemon's console, `http://127.0.0.1:7070` by default, and look at **JVMs on this host**. It lists every JVM that the daemon sees, says whether the agent runs in it, and if not, what to do. A JVM that ran before you added the option has to restart. See [Which JVMs the agent protects](../daemon/README.md#which-jvms-the-agent-protects).

## 4. See It Block an Attack

### Option A: Daemon demo

> **Port collision warning:** `java-agent/docker-compose.daemon.yml` binds the protected Tomcat app to port `18090` by default, which collides with the control-plane `api` port. If the control plane is running, set `OHMYRASP_DEMO_PORT` first:
>
> ```bash
> export OHMYRASP_DEMO_PORT=18095
> ```

Start the daemon demo (building the Rust daemon and Tomcat 11 playground images from source takes a few minutes on first run):

```bash
cd java-agent
docker compose -f docker-compose.daemon.yml up -d --build --wait
```

`--wait` waits for Tomcat's `/rasp/health` healthcheck to pass before returning, and the demo starts `ohmyrasp-daemon` with `--default-mode=block` so a fresh volume enters blocking mode immediately (if you previously switched modes in the console, `down -v` resets the persisted `control.json`). This starts one agent-protected Tomcat 11 container and `ohmyrasp-daemon` sharing a volume for `events.jsonl` and `control.json`, with no control plane required.

| Endpoint | URL |
|---|---|
| Protected application | `http://localhost:${OHMYRASP_DEMO_PORT:-18090}` |
| Daemon console | `http://localhost:${OHMYRASP_DAEMON_CONSOLE_PORT:-7070}` |

Trigger a SQL injection attempt against `/rasp/sql`:

```bash
curl -i -G --data-urlencode "value=' OR '1'='1" \
  "http://localhost:${OHMYRASP_DEMO_PORT:-18090}/rasp/sql"
```

Expected result: `HTTP/1.1 302` with `Location: /rasp/blocked?hook=sql&algorithm=query_grammar&...`. The request decided the grammar of a query, not only a value in it ([how the agent decides](detection.md)). Inspect the logged `query_grammar` block event from the daemon API or view it in a browser at `http://localhost:7070`:

```bash
curl -s "http://localhost:${OHMYRASP_DAEMON_CONSOLE_PORT:-7070}/api/events?limit=5"
```

If the request returns `200 rows=2`, the volume still holds `monitor` from an earlier run or a console switch. Reset the volume with `docker compose -f docker-compose.daemon.yml down -v`.

Open `http://localhost:7070` in a browser. The daemon console shows the JVMs it sees and whether the agent protects them, the attack log, a switch for the mode, and switches for the detection algorithms that fired most often. The **Business latency impact** panel shows percentiles of the time that single hook calls took. The samples come from live traffic, including the demo's health check. In this demo the daemon runs in a container of its own, so it sees no JVM and says so.

![The daemon console after a run of attacks and benign requests](images/daemon-console.png)

### Option B: Full comparative playground

`java-agent/docker-compose.yml` starts three Tomcat version pairs (baseline without agent, and protected with the agent in `block` mode):

```bash
cd java-agent
docker compose up -d --build
```

| Tomcat version | Baseline | Protected |
|---|---|---|
| 9 | `http://localhost:18080/rasp/ui` | `http://localhost:18081/rasp/ui` |
| 10 | `http://localhost:18082/rasp/ui` | `http://localhost:18083/rasp/ui` |
| 11 | `http://localhost:18084/rasp/ui` | `http://localhost:18085/rasp/ui` |

`/rasp/ui` lists test cases for SQL and command injection, JNDI, deserialization, XXE, file access, SSRF and expression injection. Each has an attack and an ordinary request, and you can change what is sent. On a protected port, a blocked attack leads to `/rasp/blocked`, and its event is in `java-agent/logs/tomcat{9,10,11}-protected/events.jsonl`.

## 5. Local Development Setup

Install console dependencies (Node.js range in `console/package.json` `engines.node`):

```bash
cd console
npm ci
```

Download Go module dependencies:

```bash
cd api
go mod download
```

If your host Go is older than the version in `api/go.mod`, add `GOTOOLCHAIN=auto` before running `go` commands so Go downloads the required toolchain automatically.

### Run tests

Backend (`api/`): the tests run against PostgreSQL and Valkey and fail without them. [Go control-plane API](../CONTRIBUTING.md#go-control-plane-api) in `CONTRIBUTING.md` shows how to start the services and run `go generate ./...` and `go test ./...`.

Console (`console/`):

```bash
cd console
npm test        # generated code, formatting, lint, typecheck, unit tests
npm run build   # production build into dist/
```

The live browser suite runs against the Compose stack; [the console guide](console.md#verification) says how.

Java agent (`java-agent/`, requires `JAVA_HOME` pointing to JDK 25 and the Gradle version from Prerequisites):

```bash
cd java-agent
export JAVA_HOME="$HOME/.local/jdks/openjdk-25/usr/lib/jvm/java-25-openjdk-amd64"
export PATH="$HOME/.local/bin:$JAVA_HOME/bin:$PATH"
gradle test
```

Rust daemon (`daemon/`, uses the Rust toolchain pinned in `rust-toolchain.toml`):

```bash
cd daemon
cargo test
cargo clippy --all-targets
```

### Troubleshooting

- **The database migration fails at startup**: check that none of the `.env` passwords contain `/`. Regenerate with `openssl rand -hex 18`.
- **`migrate` exits with `the upgrade wrote nothing: refused`**: the databases are unchanged. The message names what the upgrade cannot carry over and what to do about it; see [what an upgrade refuses](runbooks/upgrade-downgrade.md#what-an-upgrade-refuses).
- **`gradle test` fails with `[JAVA_COMPILER]`**: the host has a JRE instead of a JDK. Set `JAVA_HOME` to a JDK 25 installation as shown in Prerequisites.
- **`gradle` not found or wrong version**: Ubuntu's packaged `gradle` is too old to build this project. Install the Gradle version from Prerequisites under `$HOME/.local` or use the Gradle image pinned in `java-agent/Dockerfile` via Docker.
- **`npm ci` fails after pulling changes**: ensure the active Node.js satisfies `engines.node` in `console/package.json` and re-run `npm ci` inside `console/`.
- **`oapi-codegen` warns about OpenAPI 3.1**: expected upstream warning during `go generate ./...`; it does not affect the generated bindings or build.
