# 系统架构

**语言：** [English](architecture.md) | 简体中文

![OhMyRASP 系统架构图](images/architecture.svg)

OhMyRASP 在 JVM 内部保护 Java 应用，同时将遥测上报、控制平面管理与数据分析从业务请求热路径中解耦出去。

## 核心组件

| 组件 | 路径 | 工具链 | 职责 |
|---|---|---|---|
| Java agent | `java-agent/` | 运行在 JDK 25 上的 Gradle（构建镜像固定在 `java-agent/Dockerfile`）、ASM（版本见各 `agents/*/build.gradle.kts`） | 通过 `-javaagent` 对 JDK sink 插桩、检查运行时上下文、阻断或记录攻击并输出 NDJSON 事件。 |
| 宿主机守护进程 | `daemon/` | Rust（工具链固定在 `daemon/rust-toolchain.toml`，edition 2024） | 跟踪 agent 的 NDJSON spool、写入 `control.json`、提供本地 `:7070` 控制台，并带离线缓冲地向控制平面上报事件。 |
| 控制平面 API | `api/` | Go（版本固定在 `api/go.mod`，构建镜像见 `api/Dockerfile`） | 提供 OpenAPI 3.1 REST API（`ohmyrasp-api`）、执行数据库迁移（`ohmyrasp-migrate`）、管理 RBAC/策略/审计日志，并暴露 `/metrics`。 |
| Web 控制台 | `console/` | React、TypeScript、Vite、Tailwind CSS（版本见 `console/package.json`） | 以应用为中心的运维界面，由 nginx 在 `:8080` 提供服务，并将 `/api/` 同源反向代理到 Go API。 |

### Java agent（`java-agent/`）

Agent 面向不同 JVM 字节码级别提供多条版本线，每条线路都将 OW2 ASM shade 到 `io.ohmyrasp.agent.shaded.asm` 下，确保引导类加载器注入绝不与业务应用自带的 ASM 版本冲突：

- `agents/java21`（`ohmyrasp-agent-java21.jar`）：面向 Java 21 和 25 的主线，包含 [DETECTION-COVERAGE.md](../java-agent/docs/DETECTION-COVERAGE.md)（自动生成）中列出的完整 ASM hook 模块、检测能力与验收脚本断言。
- `agents/java17`（`ohmyrasp-agent-java17.jar`）：面向 Java 17 和 Java 21 的回溯线。
- `agents/java11`（`ohmyrasp-agent-java11.jar`）：面向 Java 11 的回溯线。
- `agents/java8`（`ohmyrasp-agent-java8.jar`）：面向 Java 8 的回溯线。

检测结合了经由 [`InputCorrelation`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/InputCorrelation.java) 实现的污点推断、语法检查以及实时调用栈分析。`java-agent/shared/` 中兼容 Java 8（`--release 8`、零 `invokedynamic`）的共享规则让主线与回溯线在所有规则用例上保持零分歧。可选的声明式规则层（[`DeclarativeRuleEngine`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/DeclarativeRuleEngine.java)）支持热更新，且在未启用时零内存分配。热路径上的 hook 不发起跨主机网络调用；`JsonEventLogger` 将检测结果异步排队到后台写线程，在 shirudo 独立模式下则直接写到 `stderr`。详见 [Java Agent](agent.zh-CN.md) 与 [检测引擎](detection.zh-CN.md)。

### 宿主机守护进程（`daemon/`）

`ohmyrasp-daemon` 将宿主机侧的遥测采集、策略传输与本地可观测性从受保护的 JVM 中剥离出来：

- 通过轮询跟踪 agent 的 NDJSON spool（`tailer.rs`），规避不同平台文件监听的怪异行为，稳妥处理日志轮转、截断和跨块多字节字符。
- 维护有界内存事件环形缓冲区与延迟样本池（`store.rs`），支撑内置单页控制台（`console.rs` 和 `dashboard.html`，默认绑定 `127.0.0.1:7070`），并支持导出脱敏后的离线回归用例（`case_export.rs` 中的 `GET /api/events/export-cases`）。
- 持有并管理 `control.json`（`control.rs`、`declarative.rs`），下发运行模式（`off`、`monitor`、`block`）、单算法开关、热更新 `custom_rules` 以及云端分配的策略。
- 可选地通过 `CloudClient` 和 `Uploader`（`cloud.rs`、`uploader.rs`）向 `/api/v1` 注册实例、发送心跳、拉取策略并上报富化后的检测事件。

CLI 参数、配置项与 HTTP 路由见 [Host Daemon](../daemon/README.md)（英文）。

### 控制平面 API（`api/`）

Go 后端（`cmd/ohmyrasp-api`）基于 `net/http`、`chi`、结构化 `slog` JSON 日志以及由 `api/openapi.yaml` 自动生成的 `oapi-codegen` 严格服务端绑定（`internal/generated`）。核心职责包括：

- 身份认证、RBAC 权限校验、应用与环境清单、密钥轮换以及审计日志。
- 策略集全生命周期（草稿规则、校验、模拟、不可变版本发布、灰度放量、回滚），以及 Agent 注册、心跳与策略拉取。
- 安全事件（含软删除/恢复/彻底清理回收站）、依赖清单、基线风险项与运行时开销报告的摄入与筛选查询。
- 系统级与应用级设置、维护清理与告警规则评估。
- 后台工作协程（`AlertDeliveryWorker` 与 `EventProjectionWorker`）以及 `/metrics` 上的 Prometheus 指标暴露（可选用 `OHMYRASP_METRICS_TOKEN` 保护）。

接口详情与运行时配置见 [API Reference](api-reference.md)（英文）。

### Web 控制台（`console/`）

React 控制台通过全局应用与可选环境选择器限定所有视图范围（`src/lib/app-context.ts`）。所有面向用户的文案均以英文为键调用 `t()`（`zh` 和 `ja` 翻译由 `npm run i18n:check` 校验），样式使用深色/浅色 CSS 变量（`src/styles.css`）。详见 [Web 控制台](console.zh-CN.md)。

## 部署拓扑

| 拓扑 | 组件 | 控制与遥测路径 | 主要适用场景 |
|---|---|---|---|
| 完整控制平面 | Java agent + 宿主机守护进程 + `api` + `console` + PostgreSQL、ClickHouse、Valkey、Prometheus/Alertmanager/Grafana | Agent -> `events.jsonl` -> Daemon -> `/api/v1` -> PostgreSQL + ClickHouse；策略 -> Daemon -> `control.json` -> Agent | 需要集中策略下发、RBAC、审计日志与分析的多主机生产集群。 |
| 仅本地宿主机守护进程 | Java agent + 宿主机守护进程（`cloud.enabled = false`） | Agent -> `events.jsonl` -> Daemon `:7070` 控制台（令牌认证或 Unix socket）；运维人员 -> Daemon -> `control.json` -> Agent | 单机部署、离线隔离环境或本地延迟/攻击评估。 |
| 独立 / shirudo 无守护进程模式 | 通过 `deploy/shirudo/` 打包的 Shirudo upatch JAR（通用 `ohmyrasp.jar`，或供固定 Java 版本主机使用的单线路 JAR，资产清单见[发布手册](runbooks/release.md)） | 不启动控制文件轮询线程，且除非启动时将 `log` 覆盖为文件，否则也不启动日志写盘线程；内置 `META-INF/ohmyrasp-shirudo.properties`；JSON 检测事件输出到 `stderr` | 无需守护进程和控制平面的不可变、ML-DSA-87 签名、TPM2 度量 [shirudo](https://github.com/shirudo-dev/shirudo) 目标机。 |

在 shirudo 无守护进程拓扑下，`shirudoUpatchJar` 和 `verifyShirudoUpatchJar` 负责构建并校验打包为 `.bee` 归档的独立 JAR（`standalone=true`、`lock_config=true`、`mode=block`、`control=none`、`log=stderr`、`latency_sample=0`）。在 shirudo 目标机上，`shirudo` 使用封装的 `.bpf` 密钥环校验 ML-DSA-87 签名、扩展 TPM2 寄存器、将 JAR 封装到 `/run/shirudo-java/<name>.jar` 并写入 `/run/environment.d/shirudo.conf`。由于 Java agent 运行在用户态 JVM 内部而非内核边界，`root` 或启动 JVM 的用户仍可绕过 `JAVA_TOOL_OPTIONS` 或 `-javaagent`；内核级强制执行需要配合 BPF upatch。详见 [Shirudo Java Upatches](../deploy/shirudo/README.md)（英文）。

## Agent 与守护进程的本地文件契约

Agent 与宿主机守护进程协同运行时，仅通过宿主机本地的两个文件通信，两者之间没有 RPC 或 socket 依赖：

1. **事件 spool（`events.jsonl`，默认 `/tmp/ohmyrasp-events.jsonl`）**：
   - 由 `JsonEventLogger` 异步追加写入（NDJSON 格式）。
   - 每行字段及敏感请求头和参数的脱敏方式，见 [`java-agent/contracts/agent-daemon/events/`](../java-agent/contracts/agent-daemon/events/)（[`README.md`](../java-agent/contracts/agent-daemon/README.md#files)）中的示例文件；这些示例由 agent 测试生成，由 daemon 测试解析。回溯线写入的行比主线更精简：使用 `"event":"ohmyrasp-detection"` 和数字毫秒时间戳 `timestamp`（而不是 `kind` 和 ISO 字符串），并单独输出启动行。守护进程按 `kind` 分类，缺省时再按 `event` 及字段判断；只有检测事件会被记录、计数和上报，启动行只填充 `/api/stats` 的 `agent` 字段，其他类型计入忽略数。分类表见[契约夹具 README](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-reads-a-line)。
   - `telemetry` 行只喂给守护进程本地延迟分位数面板（`p50`/`p95`/`p99`/`max`/`avg`），绝不上报到控制平面。
   - `tailer.rs` 为交出的每一行记录读取到该行之后的位置（`dev`、`ino`、`offset`、已读行数，以及该行末尾字节的起点与哈希）；持有该行的 WAL 记录就是它的接收凭据，`<buffer.dir>/spool.cursor.json` 只是最新位置的缓存。启动时按 outbox 自身恢复保留记录的同一规则，从所有状态目录中最新的凭据处继续，且仅当 spool 仍包含该位置之前的那一行时才从该处继续；通过 inode 变化检测日志轮转（切换前排空旧文件描述符），并限制单次轮询读取量；首次启动无历史游标时默认从当前 EOF 开始读取，除非传入 `--from-start`。
2. **控制文件（`control.json`，默认 `/tmp/ohmyrasp-control.json`）**：
   - 由守护进程拥有并写入（`control.rs`），`AgentRuntime` 轮询读取，无需重启 JVM。
   - 文档是一个 JSON 对象，包含 `mode`、单算法开关（设为 `false` 禁用对应算法，缺省表示启用）、可选的热更新声明式规则数组 `custom_rules`（主线与回溯线均可评估）、可选的云端原始策略字符串 `policy`（守护进程撤回策略时省略该字段）、单调递增的 `revision` 与 `updated_at`。[`java-agent/contracts/agent-daemon/control/`](../java-agent/contracts/agent-daemon/control/)（[`README.md`](../java-agent/contracts/agent-daemon/README.md#files)）中的示例由守护进程的 `Controller` 生成并由 agent 生产轮询器解析；`control/rejected/` 存放 agent 必须忽略的非法文档。两条引擎通过共享的 [`ControlDocument`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlDocument.java) 和 [`ControlSnapshot`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlSnapshot.java) 读取 `mode`、`outside_request`、`algorithms`、`custom_rules` 和 `policy`，接受相同的模式拼写（含 `record`、`protect` 等别名，不区分大小写），并强制执行 [`control/limits.properties`](../java-agent/contracts/agent-daemon/control/limits.properties) 中的共享大小上限。遇到超限文档（如过大的云端策略或 `custom_rules`）时，守护进程拒绝写入，保留旧文档，记录实际大小与上限，并在 `/api/stats` 中上报 `control_status.write_refused`。启动时也会检查现有文件大小：若磁盘上存在被填充的超大文件而新文档未超限，则会替换之（`control_status.oversized_file_replaced`）；若新文档同样超限，则通过 `agents_apply_state` 为 `false` 标明 agent 当前未应用守护进程的内存状态。
   - 通过 `O_CREAT | O_EXCL | O_NOFOLLOW` 创建同目录随机临时文件并赋予目标权限（`/tmp` 下默认 `0600`，`/tmp` 外可配 `0640`），经 `fsync` 与 `rename` 原子替换，并保留一份上次有效的 `.bak` 回退副本。

修改任一格式时，请按[契约夹具 README](../java-agent/contracts/agent-daemon/README.md) 重新生成示例文件并审查 diff，另一侧的测试会自动指出还需要同步修改的地方。

当云端上行不可达或关闭时，`outbox.rs` 立即将检测结果持久化到权限 `0600` 的有界分段 WAL 文件（接收这些事件的部署的状态目录 `<buffer.dir>/deployments/<key>/`，或独立运行的守护进程的状态目录 `<buffer.dir>/standalone/` 下的 `outbox/seg-*.ndjson`），附带原子确认检查点（`outbox.ack.json`）以及用于永久被拒载荷的有界 `deadletter.ndjson`，同时由独立的 HTTP 上报协程异步批量排空，不阻塞 spool 读取。即使守护进程不存在，agent 仍会继续保护 JVM 并将事件写入本地日志。

## 存储边界

控制平面将持久化状态、分析数据与易失缓存拆分到三类后端存储（镜像固定在 `docker-compose.yml` 与 `deploy/docker-compose.ci-services.yml`；存储实现见 `api/internal/storage/`）：

| 存储 | 镜像 | 归属数据 | 持久性与故障行为 |
|---|---|---|---|
| **PostgreSQL** | `postgres` | 用户、哈希会话、应用与哈希密钥、环境、Agent、策略集与不可变发布版本、依赖清单、基线风险项、系统设置、告警规则/投递记录、审计日志与 `event_ingest_outbox`。 | 权威主库（`api/internal/storage/migrations/postgres/`）。 |
| **ClickHouse** | `clickhouse/clickhouse-server` | 安全事件与性能事件的投影（不含事件内容），按月从 PostgreSQL 重建；依赖观测记录以及规则开销汇总表（`api/internal/storage/migrations/clickhouse/`）。 | 事件只写入 PostgreSQL 的 `event_ingest_outbox`。ClickHouse 不可达期间，发生变化的月份保持待重建，恢复后由 `EventProjectionWorker` 重建（`ohmyrasp_event_projection_unprojected_months`）。 |
| **Valkey** | `valkey/valkey` | 用户会话缓存（`ohmyrasp:session:*`）、原子固定窗口限流计数器（`ohmyrasp:ratelimit:*`，默认每 `1m` `600` 次请求）以及分布式登录节流状态（`ohmyrasp:login-throttle:*`）。 | 仅作易失缓存（`api/internal/storage/valkey/cache.go`）。可由 PostgreSQL 和实时流量重建。Agent 策略文档从不缓存：每次拉取都在同一个快照内由 PostgreSQL 构建，因此策略、分配或设置的变更会体现在下一次拉取中。 |

## RBAC 与审计边界

访问控制（`api/internal/control/types.go`、`api/internal/httpapi/rbac.go`）严格区分人类运维人员与工作负载/Agent 调用方：

- **人类角色**：
  - `viewer`：对应用、Agent、策略、事件、统计分析、设置、告警规则/投递记录与审计日志拥有只读权限。
  - `security_engineer`：在 `viewer` 基础上增加应用管理（含密钥轮换）、Agent 管理、策略与规则评估、事件生命周期（含回收站）、系统设置和告警规则管理权限。
  - `admin`：在 `security_engineer` 基础上增加用户账号查询与管理权限（`users:read`、`users:manage`）。禁用用户会同时撤销 PostgreSQL 与 Valkey 中的会话。
- **机器凭据**：
  - Agent 与应用接口要求携带 `X-OhMyRasp-App-ID` 和 `X-OhMyRasp-App-Secret`。
  - 全集群指标抓取认证与按运维作用域过滤的指标遵循[应用权限契约](subsystems/control-plane.md#application-entitlements)。
- **审计追踪**：对用户、应用、密钥、环境、Agent、策略、设置、维护清理（需明确确认 `CLEAR_OPERATIONAL_DATA`）、告警规则以及事件回收站/摄入路径的变更操作都会记录持久化在 PostgreSQL 中的 `RecordAuditLog` 条目。

## 相关文档

- [快速上手](getting-started.zh-CN.md)：预构建 Release、Docker Compose 搭建与实机验证
- [Java Agent](agent.zh-CN.md)：Java agent 内部机制、hook 与 JDK 版本线
- [检测引擎](detection.zh-CN.md)：检测流水线、检测能力与误报测试方法
- [Host Daemon](../daemon/README.md)：Rust 守护进程 CLI、配置与本地控制台 API（英文）
- [Web 控制台](console.zh-CN.md)：React 前端架构、页面与验证方式
- [API Reference](api-reference.md)：Go 控制平面接口、迁移与存储模式（英文）
- [Shirudo Java Upatches](../deploy/shirudo/README.md)：无守护进程 `.bee` 打包与目标机安全边界（英文）
- 运维手册（英文）：[Backup and Restore](runbooks/backup-restore.md)、[Helm Production](runbooks/helm-production.md)、[Observability](runbooks/observability.md)、[Release](runbooks/release.md)、[Upgrade and Downgrade](runbooks/upgrade-downgrade.md)
- 覆盖账本（英文）：[Algorithm Coverage](development/algorithm-coverage.md)、[Vulhub Coverage](development/vulhub-coverage.md)
