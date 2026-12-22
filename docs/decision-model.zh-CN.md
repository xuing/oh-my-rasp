# 语义决策模型

**语言：** [English](decision-model.md) | 简体中文

语义决策模型是一个可选的检测器，可请外部模型服务判断某次调用是否为攻击，默认关闭。它在整体检测流程中的位置见[检测流水线](detection.zh-CN.md#检测流水线)。

## 支持的 hook

每个带语义的 hook 家族都提供可选的 `*_semantic_decision` 检测器，包括 `command`、`deserialization`、`expression`、`fileupload`、`jndi`、`readfile`、`request`、`sql`、`ssrf`、`writefile` 和 `xxe`。纯二进制边界检查（如 `base64`）不纳入语义探测。

检测器关闭时，每个 hook 在触碰 `currentRequest()`、`ThreadLocal` 或 Servlet getter 之前，只执行一次 volatile 读取快路径，零内存分配、零网络调用。

## 代理架构与信任边界

Rust 宿主机守护进程 `ohmyrasp-daemon` 充当本地决策代理，将外网通信、TLS、上游模型协议以及 API 密钥彻底隔离在受保护的 JVM 之外。

- **上游模型服务。** 守护进程默认支持通过 TypeSafe AI System One（`https://api.typesafe.ai/v1/systemone`）调用 `jev`，同时支持 OpenAI Decisions API（`openai_decisions`，`https://api.openai.com/v1/decisions` 搭配 `gpt-6-luna`）、`generic_http` 以及 `openai_compatible`。
- **凭据与出站隔离。** `OHMYRASP_DECISION_MODEL_API_KEY` 严格保存在宿主机守护进程本地。守护进程绝不把它存入云端策略，不写入 `control.json`，也不在切换模型提供商或目标源时转发。守护进程还会分离本地基线配置与云端叠加配置、禁用上游 HTTP 重定向，并要求云端下发的上游地址解析到公网 `https://` 地址。
- **上游能看到什么。** 脱敏后的调用及其参数、调用栈、该调用所属的请求（不含请求体），以及同一请求中更早的调用。除下文一处例外，各条 Agent 线路发送的内容相同。
  - **请求头。** 最前面的十二个，其中的凭据已脱敏：外部输入可能正来自请求头。
  - **送交复核的规则命中**（`trigger_mode` 为 `adjudicate_findings` 或 `both`）。附上其事件所显示的详情。请求带有请求体时，详情会写出规则命中的那一项输入的名称，**这一项可能就是请求体中的字段**，并给出其值的前 256 个字符，除非规则本身隐去该值。请求体的其他字段一概不发送，调用的参数也只以类型和长度出现。名称像凭据的字段，其值显示为 `[redacted]`；名称是脱敏词表中的词（例如 `password`、`cmd`）的字段，其名称也显示为 `[redacted]`。
  - **离开请求线程的调用。** 若 HTTP 调用或目录列举在另一个线程上运行，JDK 8、11、17 的 Agent 既不发送其请求，也不发送这项输入；JDK 21、25 的 Agent 两者都会发送。
  - **不会得知请求来自谁。** 对端地址只随[观测请求](#请求链与非阻塞观测)发送给守护进程，由守护进程留在本机；守护进程还会去除代理重复写入该地址的请求头，例如 `X-Forwarded-For`。应用自己写进参数里的地址属于调用本身。
- **代理控制。** 向上游发起请求前，守护进程会校验 URI 白名单与排除列表、限制最大并发评估数，并维护共享 TTL 缓存、熔断器与 Prometheus 指标。
- **本地引导与认证。** 本地代理传输配置（`unix_socket`、回环 `endpoint` 或两者兼有）以及 32 字节本地认证密钥仅存放在限权的 `decision-broker.json` 引导文件中（权限 `0600` 或 `0640`）。守护进程每次启动都会重新生成密钥，且绝不写入 `control.json` 或 `control.json.bak`；`control.json` 只承载非涉密策略。在 Unix domain socket 上，守护进程还会通过内核 `SO_PEERCRED` 校验本地对端身份。
- **Agent 传输。** 主线与回溯线 Agent 都会在不跟随符号链接的前提下校验文件及祖先目录的属主与权限；遇到不可信的 `control.json` 会整份拒绝，守护进程重启后自动热重载轮换后的 `decision-broker.json`。Agent 使用非阻塞 `SocketChannel` I/O，绕过 JVM HTTP/SOCKS 代理与 DNS，全程受端到端 `timeout_ms` 截止时间约束。每次调用先通过 `POST /api/decision/challenge` 认证代理身份（一次性防重放），再将经过脱敏、请求体投影隔离且有长度上限的上下文用单次交换密钥的 `hmac-ctr-v2` Encrypt-then-MAC 加密后通过 `POST /api/decision/evaluate` 或 `POST /api/decision/observe` 发送，并校验响应认证。

## 请求链与非阻塞观测

在活跃的 HTTP Servlet 分发期间，Agent 按需挂载一个有界环形缓冲区 `request_chain`，记录前置合规 sink 活动。该缓冲区在分发退出时自动清理，并在嵌套分发之间严格隔离。单请求跨 sink 多样性评估预算既能让 `fileupload` 到 `readfile` 到 `command` 这类多阶段攻击链保留上下文，又不会被高频重复调用放大。预算会保留同请求先前的语义阻断记录供重试强制生效，并在耗尽时遵循 `fail_mode=closed`。

当 hook 无法阻断时（例如处于 `monitor` 模式、策略配置为仅 `log` 规则，或处于非阻断作用域），Agent 自动路由到 `POST /api/decision/observe`。本地接纳路径在覆盖准备与握手的 `<= 150 ms` 截止时间内等待校验通过的 `observation_id` 和 `202 Accepted`（确认进入守护进程的有界内存工作池），不在 JVM 内新增线程。守护进程使用独立的观测并发配额和隔离熔断器异步评分，确保同步阻断始终保留容量，并将 `action="log"` 的命中结果经由持久化 WAL outbox 落盘上报。Agent 会随观测请求附上请求对端的地址，因此这类命中与其他命中一样带有 `request.remote_addr`。

## 触发门控与概率阈值

评估受四项条件控制。

- `enabled_hooks`：按入口配置的 hook 白名单。为空时禁用全部 hook。
- URI 过滤：可选的白名单与排除列表。
- `require_suspicious`：本地快速可疑预筛，默认为 `true`。
- `trigger_mode`：`suspicious_miss`、`adjudicate_findings` 或 `both`。

校准概率阈值默认为 `block_threshold = 0.85` 和 `log_threshold = 0.50`，默认 `timeout_ms = 1500`、`fail_mode = open`（可选 `closed`）。在 `block` 模式下，`p >= 0.85` 会阻断调用。当 `0.50 <= p < 0.85` 时，Agent 输出一条附带 `decision_probability` 的 `log` 建议事件。低于 `0.50` 时静默放行。

## 配置方式

| 配置入口 | 配置说明 |
|---|---|
| Web 控制台 | **防护 -> 决策模型**（按应用或环境保存 `protection.decision_model`，支持按作用域重置回继承或宿主机默认配置；云端地址仅允许不含凭据、查询参数或片段的公网 `https://` URL；API 密钥保留在各宿主机守护进程本地） |
| 宿主机守护进程环境变量、TOML 或 CLI | `OHMYRASP_DECISION_MODEL_ENABLED=true`、`OHMYRASP_DECISION_MODEL_PROVIDER=jev`（或 `openai_decisions`、`generic_http`、`openai_compatible`）、`OHMYRASP_DECISION_MODEL_API_KEY=<key>`、`OHMYRASP_DECISION_MODEL_MODEL=jev-latest`（或 `gpt-6-luna`）、`OHMYRASP_DECISION_MODEL_UNIX_SOCKET=/run/ohmyrasp/decision-broker.sock`、`OHMYRASP_DECISION_MODEL_BOOTSTRAP_PATH=/run/ohmyrasp/decision-broker.json`、`OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85`、`OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50`、`OHMYRASP_DECISION_MODEL_HOOKS=sql,command,request`、`OHMYRASP_DECISION_MODEL_URI_ALLOWLIST=/api/*`、`OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST=/healthz`、在 `ohmyrasp-daemon.toml` 中配置 `[decision_model]`，或调用守护进程控制台 `POST /api/decision/config` |
| 独立 Java Agent | `OHMYRASP_DECISION_MODEL_ENABLED=true`、`OHMYRASP_DECISION_BROKER_BOOTSTRAP=/run/ohmyrasp/decision-broker.json`（或 `OHMYRASP_DECISION_BROKER_UNIX_SOCKET` / `OHMYRASP_DECISION_BROKER_ENDPOINT=http://127.0.0.1:19801/api/decision/evaluate` 搭配 `OHMYRASP_DECISION_BROKER_TOKEN=<token>`，可选 `OHMYRASP_DECISION_BROKER_UID=<uid>`，或对应的 `-Dohmyrasp.decision_broker.*` 与 `-Dohmyrasp.decision_model.*` JVM 系统属性；除非烘焙进 JAR，锁定配置的 Shirudo JAR 会忽略外部覆盖） |

启用 TypeSafe AI Jev 的守护进程启动示例（接入守护进程的 Java Agent 会通过 `control.json` 自动获取非涉密策略）：

```bash
OHMYRASP_DECISION_MODEL_ENABLED=true \
	OHMYRASP_DECISION_MODEL_PROVIDER=jev \
	OHMYRASP_DECISION_MODEL_MODEL=jev-latest \
	OHMYRASP_DECISION_MODEL_API_KEY=<typesafe-api-key> \
	OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD=0.85 \
	OHMYRASP_DECISION_MODEL_LOG_THRESHOLD=0.50 \
	OHMYRASP_DECISION_MODEL_HOOKS=sql,command,expression,jndi,ssrf \
	ohmyrasp-daemon --default-mode block
```
