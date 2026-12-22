# 快速上手

**语言：** [English](getting-started.md) | 简体中文

本指南介绍运行 OhMyRASP 的两种方式：直接下载预构建的 Release 制品，或者使用 Docker 在本地构建并运行控制平面与 Java Agent。

## 1. 环境准备

### 方式 A：使用预构建 Release 制品

从 [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases) 下载不可变的发布制品。每个版本都会发布[发布手册](runbooks/release.md)中列出的全部资产（通用与按线路拆分的标准 Java Agent JAR、通用与按线路拆分的独立 shirudo upatch JAR 及打包制品、Rust 宿主机守护进程压缩包、Helm chart 压缩包和校验和文件），同时发布 GHCR 容器镜像（`ghcr.io/<namespace>/control-api:<version>`、`ghcr.io/<namespace>/control-web:<version>`）以及 OCI Helm chart（`oci://ghcr.io/<namespace>/charts/ohmyrasp-control`）。

首选通用 Agent JAR `ohmyrasp-agent-all.jar`：它可在 Java 8 以及从 Java 11 起的各版本上运行，并自动启动最匹配当前 JVM 的线路。如需固定某一条线路，请选择与目标 JDK 对应的标准 Agent JAR：`ohmyrasp-agent-java21.jar`（JDK 21 与 JDK 25）、`ohmyrasp-agent-java17.jar`（JDK 17）、`ohmyrasp-agent-java11.jar`（JDK 11）、`ohmyrasp-agent-java8.jar`（JDK 8）。对于 shirudo，首选通用 upatch `ohmyrasp`（`ohmyrasp.jar`）；按线路拆分的 shirudo upatch JAR 命名规律相同（`ohmyrasp-{java21,java17,java11,java8}.jar`）。

下载后校验哈希值与 GitHub 构建证明：

```bash
VERSION="<version>"   # 下载的 Release 版本号，不含开头的 v
sha256sum -c SHA256SUMS.txt
gh attestation verify ohmyrasp-agent-java21.jar -R xuing/oh-my-rasp
gh attestation verify "ohmyrasp-shirudo-upatches-${VERSION}.tar.gz" -R xuing/oh-my-rasp
gh attestation verify ohmyrasp-daemon-linux-amd64.tar.gz -R xuing/oh-my-rasp
gh attestation verify "ohmyrasp-control-${VERSION}.tgz" -R xuing/oh-my-rasp
```

将已发布的 chart 和镜像部署到 Kubernetes 时，见[发布手册](runbooks/release.md)与 [Helm 生产部署手册](runbooks/helm-production.md)。

### 方式 B：通过 Docker 从源码构建

在本地构建并运行完整服务栈仅需：

- Docker 24+
- Docker Compose v2

无需在宿主机安装 JDK、Gradle、Go、Node.js 或 Rust。控制平面 Compose 文件会使用各组件 `Dockerfile`（`api/`、`console/`、`java-agent/`）中固定的构建镜像编译 Go API、React 控制台与 Java Agent。

### 本地工具链（仅开发需要）

如果直接在宿主机参与单个组件的开发，所需版本如下（从各固定版本文件读取）：

| 工具 | 所需版本 | 事实来源 / 说明 |
|---|---|---|
| Go | `api/go.mod` 中固定的版本 | 构建镜像固定在 `api/Dockerfile`；若宿主机 Go 偏旧可设置 `GOTOOLCHAIN=auto` |
| Node.js | `console/package.json`（`engines.node`）指定的范围 | 构建镜像固定在 `console/Dockerfile` |
| JDK | `25` | 需完整 JDK（含 `javac`），不能仅装 JRE |
| Gradle | `java-agent/Dockerfile` 中固定镜像对应的版本 | 运行在 JDK 25 上的 Gradle；发行版仓库（例如 Ubuntu）自带版本过旧 |
| Rust / Cargo | `daemon/rust-toolchain.toml` 中固定的工具链 | Edition 2024（`daemon/Cargo.toml`） |

#### 在本地安装 Gradle（无需 sudo）

在仓库根目录执行。版本号从 `java-agent/Dockerfile` 固定的 Gradle 镜像中提取，校验和直接从 Gradle 官方分发服务器获取：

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

#### 在本地安装 JDK 25（无需 sudo）

如果宿主机只有 JRE，Gradle 会报错 `Toolchain installation ... does not provide the required capabilities: [JAVA_COMPILER]`。可在本地解包 JDK 软件包：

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

## 2. 启动控制平面

### 配置环境变量

从示例文件复制生成 `.env`，并填写所有空白密码字段：

```bash
cp .env.example .env
```

为每个空白字段生成 URL 安全的随机密码：

```bash
openssl rand -hex 18
```

> **警告（密码中不可包含斜杠 `/`）：** `docker-compose.yml` 会把密码直接拼入 `OHMYRASP_POSTGRES_DSN` 和 `OHMYRASP_CLICKHOUSE_DSN`。若密码包含 `/`，`migrate` 容器会在启动时报 DSN 解析错误。请使用 `openssl rand -hex 18` 生成的十六进制字符串。

`.env` 中必须填写的空白密码字段：

```text
POSTGRES_PASSWORD=
CLICKHOUSE_PASSWORD=
VALKEY_PASSWORD=
GRAFANA_ADMIN_PASSWORD=
OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD=
```

`.env.example` 中的可选字段包括 `OHMYRASP_BOOTSTRAP_APP_SECRET` 和 `OHMYRASP_METRICS_TOKEN`（见[指标抓取访问控制](subsystems/control-plane.md#application-entitlements)）。

### 启动服务栈

如果已有基于 PostgreSQL 18 数据的旧 Compose 部署，启动当前版本前请先完成 [PostgreSQL 18 到 19 迁移](runbooks/upgrade-downgrade.md#postgresql-18-to-19)。
其他已有部署请按[升级手册](runbooks/upgrade-downgrade.md#docker-compose-upgrade)升级，其中会先停止旧版本 API。

```bash
docker compose --env-file .env -f docker-compose.yml up -d --build
docker compose --env-file .env -f docker-compose.yml ps
```

首次构建会从源码编译 `api`、`migrate` 与 `web`，需要几分钟。验证 API 健康状态：

```bash
curl -fsS http://127.0.0.1:18090/healthz
```

### 服务地址

端口定义在 `.env.example` 和 `docker-compose.yml` 中：

| 服务 | 默认端口 | 访问地址 |
|---|---|---|
| 控制台（`web`） | `18091`（`WEB_PORT`） | `http://<host>:18091` |
| API（`api`） | `18090`（`API_PORT`） | `http://<host>:18090` |
| Grafana | `13000`（`GRAFANA_PORT`） | `http://<host>:13000` |
| Prometheus | `19090`（`PROMETHEUS_PORT`） | `http://<host>:19090` |
| Alertmanager | `19093`（`ALERTMANAGER_PORT`） | `http://<host>:19093` |
| ClickHouse HTTP | `18123`（`CLICKHOUSE_HTTP_PORT`） | `http://<host>:18123` |
| ClickHouse Native | `19000`（`CLICKHOUSE_NATIVE_PORT`） | `localhost:19000` |
| PostgreSQL | `15432`（`POSTGRES_PORT`） | `localhost:15432` |
| Valkey | `16379`（`VALKEY_PORT`） | `localhost:16379` |

### 默认凭据

| 界面 | 用户名 | 密码 |
|---|---|---|
| 控制台 | `admin@ohmyrasp.local` | `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD` 的值 |
| Grafana | `admin` | `GRAFANA_ADMIN_PASSWORD` 的值 |

### 停止或重置服务栈

```bash
# 停止并移除容器：
docker compose --env-file .env -f docker-compose.yml down

# 同时删除数据卷（彻底清空）：
docker compose --env-file .env -f docker-compose.yml down -v
```

## 3. 保护一个 Java 应用

如果已从 GitHub Releases 下载预构建 JAR，可跳过下面的构建命令。

### 构建 Agent JAR

在 `java-agent/Dockerfile` 固定的 Gradle Docker 镜像内执行构建：

```bash
cd java-agent
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' Dockerfile)"
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar
```

产物为 `java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar`，即适用于所有受支持 Java 版本的通用 JAR。如需只包含 Java 21 及更高版本线路（JDK 21 与 JDK 25）的 JAR，请改跑 `:agents:java21:agentJava21Jar`（产物 `java-agent/agents/java21/build/libs/ohmyrasp-agent-java21.jar`）。

> **注意：** 请始终使用 `agentAllJar` 或 `agentJava{8,11,17,21}Jar` 产出的 shade 胖包。普通 `jar` 任务产出的瘦包（`ohmyrasp-agent-java21-thin.jar`）缺少重定位后的 ASM 依赖。

#### 按线路拆分构建（Java 8 / 11 / 17 / 21+）

在 `java-agent/` 目录下执行，并按上面方式设置好 `GRADLE_IMAGE`。

```bash
# Java 8：
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java8:agentJava8Jar
# 产物：java-agent/agents/java8/build/libs/ohmyrasp-agent-java8.jar

# Java 11：
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java11:agentJava11Jar
# 产物：java-agent/agents/java11/build/libs/ohmyrasp-agent-java11.jar

# Java 17：
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java17:agentJava17Jar
# 产物：java-agent/agents/java17/build/libs/ohmyrasp-agent-java17.jar

# Java 21+（JDK 21 与 JDK 25）：
docker run --rm -u "$(id -u):$(id -g)" -e GRADLE_USER_HOME=/tmp/gradle-home \
  -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java21:agentJava21Jar
# 产物：java-agent/agents/java21/build/libs/ohmyrasp-agent-java21.jar
```

### 挂载 Agent：独立模式

独立模式无需控制平面。Agent 可在 JDK 8、11、17、21 与 25 上以 `monitor` 或 `block` 模式运行，并在本地写入 NDJSON 事件：

```bash
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.mode=monitor \
     -Dohmyrasp.log=/var/log/ohmyrasp/events.jsonl \
     -jar your-app.jar
```

无需重启 JVM，更新被轮询的控制文件（默认 `/tmp/ohmyrasp-control.json`）即可实时切换运行模式：

```bash
echo '{"mode":"block"}' > /tmp/ohmyrasp-control.json
```

### 挂载 Agent：无守护进程 shirudo 模式

如需不依赖 `/tmp/ohmyrasp-control.json` 或 `/tmp/ohmyrasp-events.jsonl` 的不可变、无守护进程部署，请安装通用 shirudo upatch `ohmyrasp`（`ohmyrasp.jar`，由 `:agents:all:shirudoUpatchJar` 构建）：主机上每个 JVM 都会启动匹配自身 Java 版本的线路。固定单一 Java 版本的主机也可以使用 `:agents:java{8,11,17,21}:shirudoUpatchJar` 构建的单线路 upatch JAR（`ohmyrasp-{java8,java11,java17,java21}.jar`）。这些包内置已签名的 `META-INF/ohmyrasp-shirudo.properties`（`standalone=true`、`lock_config=true`、`mode=block`、`control=none`、`log=stderr`、`latency_sample=0`），默认不启动控制文件轮询线程和日志写盘线程（除非启动时将 `log` 覆盖为文件），可通过 `shirudo bpm install` 或 `-javaagent:/run/shirudo-java/<name>.jar` 安装。详见 [Shirudo Java Upatches](../deploy/shirudo/README.md)（英文）。

### 挂载 Agent：接入控制平面

在控制台（`http://<host>:18091` -> 应用）中创建一个应用并为它创建一个环境，以获取 `app_id`、`app_secret` 和 `environment_id`。通过 [Rust 宿主机守护进程](../daemon/README.md)连接宿主机，可将控制平面网络 I/O、重试与离线缓冲隔离在 JVM 之外，并在 JDK 8、11、17、21 和 25 上一致工作：

```bash
# 1. 启动宿主机守护进程
OHMYRASP_APP_ID=<app-id> \
OHMYRASP_APP_SECRET=<secret> \
OHMYRASP_ENVIRONMENT_ID=<env-id> \
ohmyrasp-daemon \
  --backend-url http://127.0.0.1:18090 \
  --default-mode block

# 2. 将 Agent 挂载到目标 JVM
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar \
     -Dohmyrasp.log=/tmp/ohmyrasp-events.jsonl \
     -jar your-app.jar
```

| 配置项 | 守护进程 CLI / 环境变量 | JVM 系统属性 / 环境变量 |
|---|---|---|
| 控制平面地址 | `--backend-url` / `OHMYRASP_BACKEND_URL` | - |
| 应用 ID | `OHMYRASP_APP_ID` | - |
| 应用密钥 | `OHMYRASP_APP_SECRET` | - |
| 环境 ID | `OHMYRASP_ENVIRONMENT_ID` | - |
| 事件 spool 路径 | `--spool` / `OHMYRASP_DAEMON_SPOOL_PATH` | `-Dohmyrasp.log` / `OHMYRASP_LOG` |
| 控制文件路径 | `--control` / `OHMYRASP_DAEMON_CONTROL_PATH` | `-Dohmyrasp.control` / `OHMYRASP_CONTROL` |
| 初始运行模式 | `--default-mode` / `OHMYRASP_DAEMON_DEFAULT_MODE` | `-Dohmyrasp.mode` / `OHMYRASP_MODE` |

## 4. 体验一次实时拦截

### 方式 A：Daemon 演示栈

> **端口冲突提示：** `java-agent/docker-compose.daemon.yml` 默认将受保护的 Tomcat 应用绑定到 `18090` 端口，与控制平面 `api` 端口冲突。如果控制平面正在运行，请先设置 `OHMYRASP_DEMO_PORT`：
>
> ```bash
> export OHMYRASP_DEMO_PORT=18095
> ```

启动 daemon 演示栈（首次从源码构建 Rust 守护进程与 Tomcat 11 演示镜像需要几分钟）：

```bash
cd java-agent
docker compose -f docker-compose.daemon.yml up -d --build --wait
```

`--wait` 会等到 Tomcat 的 `/rasp/health` 健康检查通过后再返回，且演示栈以 `--default-mode=block` 启动 `ohmyrasp-daemon`，因此新建的数据卷会立即进入阻断模式（如果之前在控制台切换过模式，`down -v` 可重置持久化的 `control.json`）。该命令启动一个挂载了 Agent 的 Tomcat 11 容器和 `ohmyrasp-daemon`，双方通过共享卷读写 `events.jsonl` 与 `control.json`，无需控制平面。

| 端点 | 地址 |
|---|---|
| 受保护应用 | `http://localhost:${OHMYRASP_DEMO_PORT:-18090}` |
| Daemon 控制台 | `http://localhost:${OHMYRASP_DAEMON_CONSOLE_PORT:-7070}` |

向 `/rasp/sql` 发送一条 SQL 注入尝试：

```bash
curl -i -G --data-urlencode "value=' OR '1'='1" \
  "http://localhost:${OHMYRASP_DEMO_PORT:-18090}/rasp/sql"
```

预期结果：返回 `HTTP/1.1 302`，`Location: /rasp/blocked?hook=sql&algorithm=sql_userinput&...`。从 daemon API 查询记录下的 `sql_userinput` 阻断事件，或在浏览器打开 `http://localhost:7070` 查看：

```bash
curl -s "http://localhost:${OHMYRASP_DAEMON_CONSOLE_PORT:-7070}/api/events?limit=5"
```

如果请求返回 `200 rows=1`，说明卷里仍保留着之前运行或在控制台切换时写入的 `monitor` 模式。执行 `docker compose -f docker-compose.daemon.yml down -v` 重置卷即可。

在浏览器中打开 `http://localhost:7070`。daemon 控制台显示攻击日志、运行模式开关，以及触发次数最多的那些检测算法的开关。**Business latency impact** 面板显示单次 hook 调用耗时的分位数，样本来自实时流量（包括演示自带的健康检查）。

![一轮攻击和正常请求之后的 daemon 控制台](images/daemon-console.png)

### 方式 B：完整对比靶场

`java-agent/docker-compose.yml` 启动三组不同 Tomcat 版本的基线/受保护对比实例（基线无 Agent，受保护实例处于 `block` 模式）：

```bash
cd java-agent
docker compose up -d --build
```

| Tomcat 版本 | 基线（无保护） | 受保护（`block` 模式） |
|---|---|---|
| 9 | `http://localhost:18080/rasp/ui` | `http://localhost:18081/rasp/ui` |
| 10 | `http://localhost:18082/rasp/ui` | `http://localhost:18083/rasp/ui` |
| 11 | `http://localhost:18084/rasp/ui` | `http://localhost:18085/rasp/ui` |

`/rasp/ui` 提供覆盖 SQL 注入、命令注入、JNDI/Log4Shell、反序列化、XXE、文件读写、SSRF、Base64 AVX-512 尾部越界以及表达式注入（OGNL/SpEL/FreeMarker）的测试用例，对应 [DETECTION-COVERAGE.md](../java-agent/docs/DETECTION-COVERAGE.md) 中验收脚本断言的算法签名。

### 方式 C：自动化验收脚本

```bash
cd java-agent
bash acceptance/runtime/java25.sh
```

该脚本构建 Agent 和靶场 WAR 包（`playground` 与 `playgrounds/javax`），启动全部三组 Tomcat 基线/受保护容器，运行攻击套件，并验证受保护端口重定向到 `/rasp/blocked` 且输出预期 NDJSON 记录而基线端口不受阻断。

## 5. 本地开发环境搭建

安装控制台前端依赖（Node.js 版本需满足 `console/package.json` 的 `engines.node`）：

```bash
cd console
npm ci
```

下载 Go 模块依赖：

```bash
cd api
go mod download
```

若宿主机 Go 版本低于 `api/go.mod` 的要求，在执行 `go` 命令前加上 `GOTOOLCHAIN=auto`，Go 会自动下载所需工具链。

### 运行测试

后端（`api/`）：测试依赖 PostgreSQL、ClickHouse 与 Valkey，缺少这些服务时会失败。启动服务并运行 `go generate ./...` 与 `go test ./...` 的命令见 `CONTRIBUTING.md` 的 [Go control-plane API](../CONTRIBUTING.md#go-control-plane-api)。

控制台（`console/`）：

```bash
cd console
npm run build   # 运行 i18n:check、tsc -b 与 vite build
npm test        # 运行 i18n:check、lint、typecheck 与 test:e2e
```

Playwright 端到端测试需要 Chromium（首次运行执行 `npx playwright install chromium`）：

```bash
cd console
npx playwright install chromium
npm run test:e2e       # 针对 http://127.0.0.1:5273 的 Mock API 测试
npm run test:e2e:live  # 针对 http://127.0.0.1:18091 的实时 Compose 测试
```

`test:e2e:live` 从 `OHMYRASP_E2E_ADMIN_PASSWORD` / `OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD`（或根目录 `.env` 文件）读取管理员凭据。

Java agent（`java-agent/`，需要 `JAVA_HOME` 指向 JDK 25 且 Gradle 版本与“环境准备”一致）：

```bash
cd java-agent
export JAVA_HOME="$HOME/.local/jdks/openjdk-25/usr/lib/jvm/java-25-openjdk-amd64"
export PATH="$HOME/.local/bin:$JAVA_HOME/bin:$PATH"
gradle test
```

Rust 守护进程（`daemon/`，使用 `rust-toolchain.toml` 中固定的 Rust 工具链）：

```bash
cd daemon
cargo test
cargo clippy --all-targets
```

### 常见问题排查

- **PostgreSQL 或 ClickHouse 迁移在启动时失败**：检查 `.env` 中的密码是否包含 `/`。使用 `openssl rand -hex 18` 重新生成。
- **`migrate` 退出并提示 `the upgrade wrote nothing: refused`**：数据库没有任何改动。提示中列出了升级无法原样保留的内容及处理办法，见[升级会拒绝哪些情况](runbooks/upgrade-downgrade.md#what-an-upgrade-refuses)。
- **`gradle test` 报 `[JAVA_COMPILER]` 错误**：宿主机只有 JRE 而非完整 JDK。按“环境准备”步骤将 `JAVA_HOME` 指向 JDK 25 安装目录。
- **找不到 `gradle` 或版本不对**：Ubuntu 仓库自带的 `gradle` 过旧，无法构建本项目。按“环境准备”在 `$HOME/.local` 安装对应版本，或通过 Docker 使用 `java-agent/Dockerfile` 固定的 Gradle 镜像。
- **拉取新代码后 `npm ci` 失败**：确认当前 Node.js 满足 `console/package.json` 的 `engines.node` 范围，再在 `console/` 下重新运行 `npm ci`。
- **`oapi-codegen` 提示 OpenAPI 3.1 警告**：这是 `go generate ./...` 期间预期的上游警告，不影响生成的绑定代码或构建。
