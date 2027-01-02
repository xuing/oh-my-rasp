# OhMyRASP

**[官网](https://ohmyrasp.xuing.cn/zh/) · [在线演示](https://ohmyrasp-demo.xuing.cn/) · [快速上手](docs/getting-started.zh-CN.md) · [文档](docs/README.zh-CN.md) · [English](README.md)**

OhMyRASP 是运行在 Java 应用内部的安全软件。你只需在启动 JVM 的命令里加上一个 JAR 文件，不用改任何应用代码。在 `block` 模式下，当攻击试图执行系统命令、反序列化利用链类或篡改数据库查询时，OhMyRASP 会在调用执行前把它拦下。你也可以先开启 `monitor` 模式，只记录攻击而不拦截。

挡在应用前面的防火墙只能看到原始请求字节，只能猜测应用会拿它们做什么。OhMyRASP 运行在 JVM 内部，在执行的那一刻直接检查真实参数和调用栈，因此能拦住绕过边界防火墙的攻击。这类软件叫 RASP，全称是运行时应用自我保护。现在这种防护更加必要。AI 工具写代码的速度已经超过了团队审查的速度，[AI agent 也已经能根据公开的漏洞通告写出可用的攻击](https://arxiv.org/abs/2404.08144)。源码修复往往要几天甚至几周才能上线，这段时间里可以在运行中的 JVM 内用 OhMyRASP 拦住利用。

同一个 JAR 可以运行在 Java 8 及之后的所有版本上，每个版本上的规则都相同。agent 用 Java 21 编写，构建时把字节码降级到 Java 8。自动化探针在 JDK 8、11、17、21 和 25 上运行这个 JAR。我们用 [Vulhub 中的全部 Java 漏洞](docs/development/vulhub-coverage.md)、大约五十个真实产品的日常使用，以及独立的运行时漏洞来验证规则，包括 [Java2Shell](docs/detection.zh-CN.md#base64-avx-512-尾部越界防护cve-2026-114938)、GhostBits、Spring4Shell、Log4Shell 和 ZipSlip。OhMyRASP 以 Apache License 2.0 开源。

部署 OhMyRASP 之前，先读[边界与取舍](#边界与取舍)。

[![CI](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml/badge.svg)](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml)
[![Release](https://img.shields.io/github/v/release/xuing/oh-my-rasp?include_prereleases)](https://github.com/xuing/oh-my-rasp/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java agent](https://img.shields.io/badge/Java-8%2B-ED8B00?logo=openjdk&logoColor=white)](java-agent/)
[![Exploit scenarios](https://img.shields.io/badge/exploit_replay-Vulhub-success)](docs/development/vulhub-coverage.md)

[![OhMyRASP Web 控制台的“威胁”页](docs/images/console-threats.zh-CN.png)](https://ohmyrasp-demo.xuing.cn/)

Web 控制台列出 OhMyRASP 在演示应用中检测到的攻击。你可以到[在线演示](https://ohmyrasp-demo.xuing.cn/)里随便看看：只读，不用注册，数据是虚构的。

## 从这里开始

按你的目标选一页。核心用户文档均提供中英文对照；运维手册与开发账本为英文。

- 想看 OhMyRASP 在 JDK 解码器内部拦下 Java2Shell 攻击，而且不用构建，跟着 [Java2Shell 教程](docs/tutorial-block-java2shell.zh-CN.md)做。
- 想运行带 daemon 控制台的演示应用，跟着[入门指南里的 daemon 演示](docs/getting-started.zh-CN.md#4-体验一次实时拦截)做。
- 想保护自己的应用，跟着[挂载 OhMyRASP 的步骤](docs/getting-started.zh-CN.md#3-保护一个-java-应用)做。
- 想运行控制平面，跟着[控制平面的搭建步骤](docs/getting-started.zh-CN.md#2-启动控制平面)做，或者看 [Helm 生产部署手册](docs/runbooks/helm-production.md)。
- 想通过 shirudo 部署，看 [`deploy/shirudo/README.md`](deploy/shirudo/README.md)。
- 想查某个配置项、规则或 API，从[文档索引](docs/README.zh-CN.md)找。

## agent 如何判断

OhMyRASP 以 Java agent 的方式挂到 JVM 上，盯住攻击最终必须经过的那些调用：启动程序、向数据库发送语句、打开文件、加载类、执行表达式、从数据还原对象。每当这样的调用即将发生，agent 先问三个问题。

1. **每一部分是谁写的？** agent 把调用里的文字（例如命令或路径）和客户端发来的内容比对。程序解码过、截短过、从 JSON 里取出来的内容，它也认得。程序自己的代码和配置里的文字，算程序自己写的。
2. **这部分决定了什么？** 单纯的值什么也不决定，不管里面有什么符号，`O'Brien & Sons` 只是一个名字。如果这部分结束了它外面的引号、指定了要启动的程序，或者走出了规定的目录，它就决定了事情。
3. **写它的人有没有资格决定？** 程序可以决定一切。已登录的管理员可以在专门的控制台里输入整条语句。陌生人不可以。

所以 agent 不需要等别人公布漏洞，对每个产品也一视同仁。有少数已公布的攻击在任何调用上都不留痕迹，例如某个页面忘了检查登录，这些单独列在一张表里。

在 `block` 模式下，agent 在调用发生之前拦下它，程序会收到一个异常。如果这件事本来就有人会正常去做，agent 只写一条事件，例如管理员在一个专门用来跑脚本的产品里运行脚本。在 `monitor` 模式下它什么也不拦，只说明本来会拦什么。

[`docs/detection.zh-CN.md`](docs/detection.zh-CN.md) 从头讲解整个判断过程和每一条规则。[已知漏洞](java-agent/docs/VULNERABILITIES.md)逐类说明 Java 程序的漏洞由什么拦下，或者为什么拦不下。

## 规则如何测试

每个改动 agent 的 Pull Request 都会跑完下面全部内容，用时不到半小时。

- **真实的攻击必须被拦下。** [`java-agent/acceptance/vulhub/`](java-agent/acceptance/vulhub/) 下的每个脚本都对 [Vulhub](https://github.com/vulhub/vulhub) 的一个漏洞产品攻击两次：不挂 agent 时必须成功，挂上之后必须失败。[台账](docs/development/vulhub-coverage.md)描述了每个脚本。
- **正常的工作不能被拦。** Jenkins、Keycloak、GitBucket、Metabase 等产品挂着 agent 以 `block` 模式运行，管理员和用户照常工作；与此同时，一群陌生人在同一台服务器上输入各种普通文字，例如 `for update` 或 `localhost:8080`。任何一件事都不能被拦。许多开源应用选出来的测试，结果也必须和不挂 agent 时一样。
- **每个 Java 版本的回答都相同。** [规则用例](java-agent/docs/RULE-CASES.md)每个只做一次操作，要么是攻击，要么是看起来很像的正常操作，在每个受测 JDK 上都会运行。
- **没有哪条规则可以悄悄失效。** 真实程序做过的事都录了下来，几秒钟就能重新判断一遍。另一项检查会把判断逻辑一处一处地改坏，只要有一处没有测试发现，检查就失败。

一个脚本每天读取公开的漏洞库，列出和 Java 有关的全部已知漏洞，新的攻击类型会作为缺口显示出来。[回归如何运作](docs/development/regression.md)说明每一步能证明什么、不能证明什么。

## 实测数据

下面这张表由脚本根据仓库里的 hook、规则和测试脚本生成。

<!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) — do not edit between markers -->
| 维度 | 当前状态 | 依据 |
|---|---|---|
| 插桩位置 | 23 个 ASM hook 模块（`agents/java21`） | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| 检测规则 | 41 条，其中 27 条由规则用例验证：每条都有必须拦下的攻击和必须放行的相似操作 | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| 漏洞回放矩阵 | 140 个场景，覆盖 53 个 [Vulhub](https://github.com/vulhub/vulhub) 组件根（追踪 130 个 CVE） | [vulhub-coverage.md](docs/development/vulhub-coverage.md) |
| 必须放行的正常操作 | 每个受测 JDK 上运行 145 个规则用例，单元测试里再判断 35 个操作；拦下任何一个，测试就失败 | [RULE-CASES.md](java-agent/docs/RULE-CASES.md), [ordinary.txt](java-agent/core/src/test/resources/ordinary.txt) |
| 必须不受影响的真实产品 | 52 个，按人们日常的用法使用，同时有陌生人在同一台服务器上输入各种文字 | [regression.md](docs/development/regression.md) |
| 运行时支持 | JDK 8 及之后的所有版本共用一个 JAR，自动化探针在 JDK 8、11、17、21 和 25 上运行它；兼容 `javax.servlet` 与 `jakarta.servlet` | [docs/agent.zh-CN.md](docs/agent.zh-CN.md) |
<!-- END GENERATED metrics -->

## 架构

![OhMyRASP 系统架构图](docs/images/architecture.svg)

| 模块 | 技术栈 | 职责 |
|---|---|---|
| `java-agent/` | Java 21（降级为 Java 8 字节码）, ASM（已 shade） | JVM 内置 hook、检测引擎、NDJSON spool、shirudo 独立 JAR |
| `daemon/` | Rust（edition 2024） | 跟踪 agent spool、上报事件、本地实时控制台、注入管理 |
| `api/` | Go, OpenAPI 3.1 | RBAC、应用与实例清单、策略下发/灰度/回滚、遥测摄入 |
| `console/` | React, Vite, TypeScript, Tailwind CSS | 概览仪表盘、威胁处置、策略编辑测试、延迟与基线视图（EN/中文/日本語） |
| `deploy/` | Helm, Compose, shirudo | Kubernetes Helm chart、可观测性资产、[shirudo Java upatch 包](deploy/shirudo/README.md) |

`ohmyrasp-agent-all.jar` 这一个文件就是适用于所有 Java 版本的 agent。只有很薄的一层平台代码与 Java 版本有关：读取调用栈和检查反序列化的类，在 Java 8 上是一种做法，在 Java 9 及更高版本上是另一种做法。agent 里没有脚本引擎，也不连接其他主机。配合 `ohmyrasp-daemon` 运行时，agent 把事件追加到 `/tmp/ohmyrasp-events.jsonl` 这样的本地文件。`ohmyrasp-daemon` 是同一台主机上的 Rust 进程，它读取这个文件。daemon 可以在不重启 JVM 的情况下把模式设为 `off`、`monitor` 或 `block`。控制平面是一个由你自己部署的容器，里面的 Go API 同时提供 Web 控制台。它用 PostgreSQL 存数据，用 Valkey 做请求限流。把 daemon 接到控制平面之后，daemon 上报检测结果并拉取策略。用控制平面下发策略。Web 控制台显示每个已接入 JVM 的检测结果。[`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md) 说明各组件之间的数据流。

### 可选的语义决策模型

语义决策模型是一个可选的检测器，默认关闭。打开之后，agent 可以把一个案例发给外部模型服务，并按返回的结论处理。案例有两种。一种是内置规则没有命中的输入，另一种是内置规则已经命中的结果。默认情况下，只有本地预筛认为可疑的未命中输入才会被发送。请求由 `ohmyrasp-daemon` 发出，所以 JVM 不连接模型服务，也不持有模型服务的 API 密钥。检测器关闭时，它在每个 sink 上的开销是一次 volatile 字段读取。[docs/decision-model.zh-CN.md](docs/decision-model.zh-CN.md) 说明检测器如何工作、如何配置。

### Shirudo Java upatch 包

[shirudo](https://github.com/shirudo-dev/shirudo) 是基于 eBPF 的安全平台，采用拉取式、带签名的部署模型。Java upatch 是带签名的 shirudo 包，里面有一个 JAR。shirudo 自己的 Java agent 会在主机的 JVM 运行时装入它，也能再把它取出。OhMyRASP 在 [`deploy/shirudo/`](deploy/shirudo/README.md) 提供 Java upatch 包。

安装 `ohmyrasp` 这个包。运行在 Java 8 及更高版本上的每个 JVM 加载包内 JAR 之后，都会启动 agent。Java 7 或更早版本上的 JVM 在无保护下启动，并向 `stderr` 写一行 JSON 说明原因。包内的 JAR 不需要 `ohmyrasp-daemon`。运行模式写在已签名的 JAR 里，默认是 `block`。`OHMYRASP_MODE` 和控制文件都改不了运行模式。默认情况下，JAR 不启动控制文件轮询线程，也不启动日志写盘线程。检测事件以 JSON 行输出到 JVM 的 `stderr`，除非启动时用日志覆盖项指定了文件。

预构建的 JAR 和 upatch 打包制品在 [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases) 下载。[deploy/shirudo/README.md](deploy/shirudo/README.md) 说明怎样安装这个包，以及哪些 JVM 会装上它。它还说明签名、校验、`ohmyrasp` 包列出的漏洞公告，以及使用限制。

## 边界与取舍

agent 可在 Java 8 及之后的所有版本上启动。自动化探针在 JDK 8、11、17、21 和 25 上运行它。

- **agent 比对的是文字，不跟踪数据。** 它认得常见的编码方式，也会把客户端发来的内容记住十分钟，因为程序常常过一会儿才把事情做完。程序加密过的内容，或者一天之后才从数据库里取出来的内容，它没法再对应到某个客户端。如果某件严重的事（例如启动哪个程序）没有人能解释，它会记录下来。
- **刚启动时，它还要先了解程序自己会做什么。** 在它见过某条语句或命令之前，如果有人恰好输入了一模一样的词句，这次操作可能被拦下。[已知限制](docs/detection.zh-CN.md#已知限制)列出了这一条和其他限制。
- **agent 信任 JVM 进程。** `-javaagent` 运行在它所保护的 JVM 内部。`root` 或启动 JVM 的用户可以去掉 `-javaagent`，也可以覆盖环境变量。要防止这一点，把带 `lock_config=true` 的签名 shirudo JAR 和内核强制策略一起部署，例如 shirudo 的 BPF upatch。
- **软件处于预发布阶段。** OhMyRASP 是 1.0 之前的实验性软件。API、策略 schema 和打包格式在 1.0 之前都可能变化。

## 文档

[文档索引](docs/README.zh-CN.md)列出全部指南、参考页和运维手册。构建和测试 OhMyRASP，看 [CONTRIBUTING.md](CONTRIBUTING.md)。报告漏洞或检测绕过，看 [SECURITY.md](SECURITY.md)。[CHANGELOG.md](CHANGELOG.md) 列出每个版本的变更。

## 致谢

OhMyRASP 用 [ASM](https://asm.ow2.io/) 做字节码插桩。设计参考了 [OpenRASP](https://github.com/baidu/openrasp)。测试用的漏洞环境来自 [Vulhub](https://github.com/vulhub/vulhub)。`deploy/shirudo/` 下的包面向 [shirudo](https://github.com/shirudo-dev/shirudo)。

## 许可证

OhMyRASP 以 Apache License 2.0 授权，详见 [LICENSE](LICENSE)。
