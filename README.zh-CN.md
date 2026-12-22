# OhMyRASP

OhMyRASP 是运行在 Java 应用内部的安全软件。你只需在启动 JVM 的命令里加上一个 JAR 文件，不用改任何应用代码。在 `block` 模式下，当攻击试图执行系统命令、反序列化利用链类或篡改数据库查询时，OhMyRASP 会在调用执行前把它拦下。你也可以先开启 `monitor` 模式，只记录攻击而不拦截。

挡在应用前面的防火墙只能看到原始请求字节，只能猜测应用会拿它们做什么。OhMyRASP 运行在 JVM 内部，在执行的那一刻直接检查真实参数和调用栈，因此能拦住绕过边界防火墙的攻击。这类软件叫 RASP，全称是运行时应用自我保护。现在这种防护更加必要。AI 工具写代码的速度已经超过了团队审查的速度，[AI agent 也已经能根据公开的漏洞通告写出可用的攻击](https://arxiv.org/abs/2404.08144)。源码修复往往要几天甚至几周才能上线，这段时间里可以在运行中的 JVM 内用 OhMyRASP 拦住利用。

通用 JAR 可运行在 Java 8 以及从 Java 11 起的所有版本上。自动化探针会验证每一条活跃的 LTS 运行时。我们没有拿一套最低兼容的 Java 8 代码去应付所有 JVM，而是按 LTS 代际分别维护独立构建。得益于 AI 辅助维护，多条构建可以持续同步演进，让现代 JVM 直接发挥自身运行时的原生能力，而不必退回旧版兼容写法。我们用 [Vulhub 中的全部 Java 漏洞](docs/development/vulhub-coverage.md)以及独立运行时漏洞来验证规则，包括 [Java2Shell](docs/detection.zh-CN.md#base64-avx-512-尾部越界防护cve-2026-114938)、GhostBits、Spring4Shell、Log4Shell、Ghostcat 和 ZipSlip。OhMyRASP 以 Apache License 2.0 开源。

部署 OhMyRASP 之前，先读[边界与取舍](#边界与取舍)。

[![CI](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml/badge.svg)](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml)
[![Release](https://img.shields.io/github/v/release/xuing/oh-my-rasp?include_prereleases)](https://github.com/xuing/oh-my-rasp/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java agents](https://img.shields.io/badge/Java-8%20%7C%2011%20%7C%2017%20%7C%2021%2B-ED8B00?logo=openjdk&logoColor=white)](java-agent/)
[![Exploit scenarios](https://img.shields.io/badge/exploit_replay-Vulhub-success)](docs/development/vulhub-coverage.md)

**语言：** [English](README.md) | 简体中文

![OhMyRASP Web 控制台的“威胁”页](docs/images/console-threats.zh-CN.png)

Web 控制台列出 OhMyRASP 在演示应用中检测到的攻击。

## 从这里开始

按你的目标选一页。核心用户文档均提供中英文对照；运维手册与开发账本为英文。

- 想看 OhMyRASP 在 JDK 解码器内部拦下 Java2Shell 攻击，而且不用构建，跟着 [Java2Shell 教程](docs/tutorial-block-java2shell.zh-CN.md)做。
- 想运行带 daemon 控制台的演示应用，跟着[入门指南里的 daemon 演示](docs/getting-started.zh-CN.md#4-体验一次实时拦截)做。
- 想保护自己的应用，跟着[挂载 OhMyRASP 的步骤](docs/getting-started.zh-CN.md#3-保护一个-java-应用)做。
- 想运行控制平面，跟着[控制平面的搭建步骤](docs/getting-started.zh-CN.md#2-启动控制平面)做，或者看 [Helm 生产部署手册](docs/runbooks/helm-production.md)。
- 想通过 shirudo 部署，看 [`deploy/shirudo/README.md`](deploy/shirudo/README.md)。
- 想查某个配置项、规则或 API，从[文档索引](docs/README.zh-CN.md)找。

## agent 如何判断

OhMyRASP 以 Java agent 的方式挂到 JVM 上。agent 在利用必须调用的那个方法上拦住利用，这个方法叫 sink。`ProcessBuilder.start`、`InitialContext.lookup`、`Statement.execute` 和 `ObjectInputStream.resolveClass` 都是 sink。

放在应用前面的过滤器只能看到请求的字节，看不到应用拿这些字节做了什么。agent 运行在 JVM 内部，读到的是应用传给 sink 的参数。它根据下面几类证据判断这次调用。

- **Taint inference，即污点推断。** 参数里出现了请求输入，agent 由此推断攻击者控制了参数的一部分。`id`、`or` 这样的短输入只在作为完整单词出现时才算匹配，所以不会匹配到 `grid` 或 `order` 里面。URL 解码、Unicode 反转义、HTML 实体解码和 Base64 解码之后的输入也参与匹配。除了 MyBatis mapper 的 SQL，agent 不在应用内部跟踪数据。
- **Syntactic confinement，即语法约束。** 应用把输入拼进 SQL 文本时，输入只有落在一个字面量之内才安全。请求输入在引号之外贡献了 SQL 结构时，agent 标记这条语句。
- **调用栈。** sink 之上的栈帧说明这次调用是怎么来的。进程启动发生在 OGNL 或 SpEL 表达式引擎的栈帧之下时，agent 把它当作利用。Java 8、11 和 17 的构建对反序列化器的栈帧也这样处理。
- **参数本身。** 有些参数不需要请求也是利用。例如 agent 反序列化名单上的类、`ldap://host/name` 这样的远程 JNDI 名称、反弹 shell 命令。`block` 模式下，这类调用不在 HTTP 请求里也会被拦下。

agent 运行在 `block` 模式时，会拦下阻断规则命中的调用。只记录的规则记下检测结果，调用照常执行。`monitor` 模式对所有规则都这样处理。如果正常软件也会做同样的事，对应的规则就只记录，例如用已知的默认口令登录，或构建脚本在请求之外启动进程。判定为无害的事件叫“观察记录”，例如上传一个普通的 `.html` 文件。Web 控制台把观察记录和攻击分开列出。

[`docs/detection.zh-CN.md`](docs/detection.zh-CN.md) 说明每一项检查。[`java-agent/docs/DETECTION-COVERAGE.md`](java-agent/docs/DETECTION-COVERAGE.md) 列出每一条规则。

## 规则如何测试

仓库用真实利用来测试规则。[`java-agent/acceptance/vulhub/`](java-agent/acceptance/vulhub/) 下的每个脚本对两个 [Vulhub](https://github.com/vulhub/vulhub) 容器跑同一个利用。一个容器不挂 agent，利用必须在那里成功。在另一个容器里，agent 必须拦下利用。Confluence 和 Jira 的 setup-boundary 脚本是例外。CI 每晚运行 Java 8 及更高版本的全部脚本。已覆盖的 Vulhub 目标包括 GhostBits、Spring4Shell、Log4Shell、Ghostcat、ZipSlip、Tomcat Tribes、ActiveMQ Jolokia、DataEase 和 GeoServer RCE。独立探针和规则测试还验证了 [Java2Shell](docs/detection.zh-CN.md#base64-avx-512-尾部越界防护cve-2026-114938) 和 [Elasticsearch LZ4 传输漏洞](docs/detection.zh-CN.md#elasticsearch-lz4-传输块隔离cve-2026-82303)。[`docs/development/vulhub-coverage.md`](docs/development/vulhub-coverage.md) 列出已审计的 Vulhub 快照里的每个 Java 目标及其证据。

误报方面，[`java-agent/scripts/FpReport.java`](java-agent/scripts/FpReport.java) 把正常输入交给检测器。`benign-app-replay` 探针让普通流量经过一个挂着 agent 的 servlet 应用，agent 处于 `block` 模式。

## 实测数据

下面这张表由脚本根据仓库里的 hook、规则和测试脚本生成。

<!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) — do not edit between markers -->
| 维度 | 当前状态 | 依据 |
|---|---|---|
| 插桩调用点家族 | 37 个 ASM hook 模块（`agents/java21`）；回溯版（`agents/java8` / `agents/java11` / `agents/java17`）各 26 个 ASM transformer | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| 检测引擎 | 64 项检测能力，验收脚本中有 208 个算法签名断言（目录中全部规则 ID 均已接入 hook） | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| 漏洞回放矩阵 | 139 个场景，覆盖 53 个 [Vulhub](https://github.com/vulhub/vulhub) 组件根（追踪 130 个 CVE） | [vulhub-coverage.md](docs/development/vulhub-coverage.md) |
| 正常语料误报率 | 33 类共 416 条真实构造正常输入，`0 / 416` 误报 | [FALSE-POSITIVE-REPORT.md](java-agent/docs/FALSE-POSITIVE-REPORT.md) |
| 运行时支持 | JDK 8、11、17 各有独立构建，21 和 25 共用主 Agent；兼容 `javax.servlet` 与 `jakarta.servlet` | [docs/agent.zh-CN.md](docs/agent.zh-CN.md) |
<!-- END GENERATED metrics -->

## 架构

![OhMyRASP 系统架构图](docs/images/architecture.svg)

| 模块 | 技术栈 | 职责 |
|---|---|---|
| `java-agent/` | Java 8/11/17/21+, ASM（已 shade） | JVM 内置 hook、检测引擎、NDJSON spool、shirudo 独立包 |
| `daemon/` | Rust（edition 2024） | 跟踪 agent spool、上报事件、本地实时控制台、注入管理 |
| `api/` | Go, OpenAPI 3.1 | RBAC、应用与实例清单、策略下发/灰度/回滚、遥测摄入 |
| `console/` | React, Vite, TypeScript, Tailwind CSS | 概览仪表盘、威胁处置、策略编辑测试、延迟与基线视图（EN/中文/日本語） |
| `deploy/` | Helm, Compose, shirudo | Kubernetes Helm chart、可观测性资产、[shirudo Java upatch 包](deploy/shirudo/README.md) |

`ohmyrasp-agent-all.jar` 这一个文件按 LTS 代际打包了独立构建，并在 JVM 启动时自动选用最匹配的那一条。面向 Java 21 及更高版本的主构建直接使用 `StackWalker` 和 `ObjectInputFilter`，较早 LTS 的独立构建则贴合各自的字节码和类加载器规则。agent 里没有脚本引擎，也不连接其他主机。配合 `ohmyrasp-daemon` 运行时，agent 把事件追加到 `/tmp/ohmyrasp-events.jsonl` 这样的本地文件。`ohmyrasp-daemon` 是同一台主机上的 Rust 进程，它读取这个文件。daemon 可以在不重启 JVM 的情况下把模式设为 `off`、`monitor` 或 `block`。控制平面是一个由你自己部署的容器，里面的 Go API 同时提供 Web 控制台。它用 PostgreSQL 存数据，用 Valkey 做请求限流。把 daemon 接到控制平面之后，daemon 上报检测结果并拉取策略。用控制平面下发策略。Web 控制台显示每个已接入 JVM 的检测结果。[`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md) 说明各组件之间的数据流。

### 可选的语义决策模型

语义决策模型是一个可选的检测器，默认关闭。打开之后，agent 可以把一个案例发给外部模型服务，并按返回的结论处理。案例有两种。一种是内置规则没有命中的输入，另一种是内置规则已经命中的结果。默认情况下，只有本地预筛认为可疑的未命中输入才会被发送。请求由 `ohmyrasp-daemon` 发出，所以 JVM 不连接模型服务，也不持有模型服务的 API 密钥。检测器关闭时，它在每个 sink 上的开销是一次 volatile 字段读取。[docs/decision-model.zh-CN.md](docs/decision-model.zh-CN.md) 说明检测器如何工作、如何配置。

### Shirudo Java upatch 包

[shirudo](https://github.com/shirudo-dev/shirudo) 是基于 eBPF 的安全平台，采用拉取式、带签名的部署模型。Java upatch 是带签名的 shirudo 包，里面有一个 JAR。JVM 把这个 JAR 当作 Java agent 加载。OhMyRASP 在 [`deploy/shirudo/`](deploy/shirudo/README.md) 提供 Java upatch 包。

安装 `ohmyrasp` 这个包。运行在 Java 8，或者 Java 11 及更高版本上的 JVM 加载包内 JAR 之后，会启动与自身 Java 版本匹配的 agent 构建。其他 Java 版本上的 JVM 在无保护下启动，并向 `stderr` 写一行 JSON 说明原因。包内的 JAR 不需要 `ohmyrasp-daemon`。运行模式写在已签名的 JAR 里，默认是 `block`。`OHMYRASP_MODE` 和控制文件都改不了运行模式。默认情况下，JAR 不启动控制文件轮询线程，也不启动日志写盘线程。检测事件以 JSON 行输出到 JVM 的 `stderr`，除非启动时用日志覆盖项指定了文件。

预构建的 JAR 和打包制品在 [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases) 下载。[deploy/shirudo/README.md](deploy/shirudo/README.md) 说明哪些 JVM 会加载这个包。它还说明按 Java 版本拆分的包、签名、校验、`ohmyrasp` 包列出的漏洞公告，以及使用限制。

## 边界与取舍

启动器可在 Java 8 以及从 Java 11 起的任意版本上选择对应构建。自动化探针验证每一条活跃的 LTS 运行时。

- **污点推断不是污点追踪。** agent 拿请求输入去比对 sink 的参数。应用把输入变换过几步之后，就比对不上了。在另一个线程上执行、又没有带着 HTTP 请求的工作，没有请求输入可以比对。调用栈规则或 sink 规则仍然可能拦住这些情况。
- **agent 信任 JVM 进程。** `-javaagent` 运行在它所保护的 JVM 内部。`root` 或启动 JVM 的用户可以去掉 `-javaagent`，也可以覆盖环境变量。要防止这一点，把带 `lock_config=true` 的签名 shirudo JAR 和内核强制策略一起部署，例如 shirudo 的 BPF upatch。
- **软件处于预发布阶段。** OhMyRASP 是 1.0 之前的实验性软件。API、策略 schema 和打包格式在 1.0 之前都可能变化。

## 文档

[文档索引](docs/README.zh-CN.md)列出全部指南、参考页和运维手册。构建和测试 OhMyRASP，看 [CONTRIBUTING.md](CONTRIBUTING.md)。报告漏洞或检测绕过，看 [SECURITY.md](SECURITY.md)。[CHANGELOG.md](CHANGELOG.md) 列出每个版本的变更。

## 致谢

OhMyRASP 用 [ASM](https://asm.ow2.io/) 做字节码插桩。设计参考了 [OpenRASP](https://github.com/baidu/openrasp)。测试用的漏洞环境来自 [Vulhub](https://github.com/vulhub/vulhub)。`deploy/shirudo/` 下的包面向 [shirudo](https://github.com/shirudo-dev/shirudo)。

## 许可证

OhMyRASP 以 Apache License 2.0 授权，详见 [LICENSE](LICENSE)。
