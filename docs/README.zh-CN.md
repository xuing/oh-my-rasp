# 文档索引

**语言：** [English](README.md) | 简体中文

这里汇总了 OhMyRASP 的当前系统文档、运维手册、开发账本以及自动生成的覆盖率报告。按任务选择对应入口，需要核对实现细节时可顺着链接查看源码文件与符号。

## 从这里开始

| 文档 | 说明 |
|---|---|
| [不构建，拦截一次 GeoServer RCE](tutorial-block-geoserver-rce.zh-CN.md) | 将已发布的 agent JAR 挂载到存在漏洞的 GeoServer 容器的入门教程（[English](tutorial-block-geoserver-rce.md)）。 |
| [快速上手](getting-started.zh-CN.md) | 环境前置条件、本地 Docker Compose 搭建、工具链安装与首次登录（[English](getting-started.md)）。 |

## 子系统参考

| 子系统 | 参考文档 |
|---|---|
| 平台总览与数据流 | [系统架构](architecture.zh-CN.md) |
| 子系统契约（agent、控制平面、daemon、质量闭环，英文） | [Subsystem Contracts](subsystems/README.md) |
| 工程复盘与升级记录（英文） | [LESSONS.md](../LESSONS.md) |
| 运行时检测流水线与边界 | [检测引擎](detection.zh-CN.md) |
| 可选语义决策模型（默认关闭） | [语义决策模型](decision-model.zh-CN.md) |
| Java agent（`java-agent/`）、hook 与 JDK 版本线 | [Java Agent](agent.zh-CN.md) |
| React 控制平面前端（`console/`） | [Web 控制台](console.zh-CN.md) |
| Go 控制平面 REST API（`api/`，英文） | [API Reference](api-reference.md) |

## 运维手册

| 手册（英文） | 说明 |
|---|---|
| [Backup and Restore](runbooks/backup-restore.md) | PostgreSQL 与 ClickHouse 平台状态的备份与恢复。 |
| [Helm Production](runbooks/helm-production.md) | 使用 Helm chart 在 Kubernetes 上部署控制平面。 |
| [Observability](runbooks/observability.md) | Prometheus、Grafana、Alertmanager 与 `/metrics` 配置。 |
| [Release](runbooks/release.md) | 版本规范、GHCR 镜像、OCI Helm chart 与 GitHub Release 发布流程。 |
| [Shirudo Java Upatches](../deploy/shirudo/README.md) | 面向 shirudo 目标机的无守护进程、ML-DSA-87 签名 Java upatch 打包方案。 |
| [Upgrade and Downgrade](runbooks/upgrade-downgrade.md) | 运行中控制平面部署的升级与回滚。 |

## 开发账本

| 文档（英文） | 说明 |
|---|---|
| [Development Guide](development/README.md) | 账本与自动生成的 agent 覆盖率报告如何保持同步。 |
| [Algorithm Coverage](development/algorithm-coverage.md) | JDK 25 主线与回溯线的持久化检测器账本。 |
| [Vulhub Coverage](development/vulhub-coverage.md) | CVE 级基线利用与防护模式验收清单。 |

## 自动生成文档

不要手工编辑自动生成的文件，请从源码重新生成并用 `--check` 校验：

| 生成文件 | 生成脚本 |
|---|---|
| [DETECTION-COVERAGE.md](../java-agent/docs/DETECTION-COVERAGE.md) | `python3 java-agent/scripts/gen-detection-coverage.py` |
| [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md) | `python3 java-agent/scripts/gen-hook-targets.py` |
| [FALSE-POSITIVE-REPORT.md](../java-agent/docs/FALSE-POSITIVE-REPORT.md) | `bash java-agent/scripts/run-fp-report.sh` |
| [Shirudo 顶层 README](../deploy/shirudo/README.md) 与各线路 README（`ohmyrasp/README.md` 及 `ohmyrasp-{java8,java11,java17,java21,java25}/README.md`） | `python3 deploy/shirudo/gen-readmes.py` |

## 历史归档

| 文档（英文） | 说明 |
|---|---|
| [Internal Archive](internal/README.md) | 保留用于追溯的早期审计与规划文档（已冻结，不代表当前行为）。 |

## 维护文档原则

- **单一事实来源：** 每个易变事实（CLI 参数、版本号、端口、接口路径、hook 数量）只保留在一份归属文档里，其他页面链接过去，不重复抄写清单。
- **链接到符号而非行号：** 引用源码文件路径和具名类型或函数，避免常规编辑让链接失效。
- **在同一 PR 中更新：** 只要改动影响了已文档化的接口、参数、状态转换或运维契约，就在同一个 PR 中更新对应文档；双语配对文档由 `scripts/check-docs.py` 检查结构与命令同步。
- **重新生成派生文档：** 运行上述生成脚本并确认 `--check` 通过，不要手改自动生成的 Markdown。
- **保持 `docs/internal/` 冻结：** 当前运行时行为记录在 `docs/` 下，不要修改历史规划或审计文件。
