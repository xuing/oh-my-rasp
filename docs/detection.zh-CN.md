# 检测引擎设计

**语言：** [English](detection.md) | 简体中文

OhMyRASP 直接在运行中的 JVM 内部拦截危险的 JDK 与框架操作，而不是在网络边界检查原始流量。本文说明检测流水线、核心检测技术、误报评估方法以及部署边界。

## 规则作用域

按决策所依赖的证据来划分规则归属。请求输入向 shell 程序注入控制语法这类行为跨应用通用；而依赖特定产品如何启动进程的行为则归属对应产品。即便 hook 挂在特定第三方库上，它仍然可以为标准运行时边界的通用规则提供证据。

新增共享决策代码时，跨产品谓词放在 [通用规则](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/general/)，特定实现谓词放在 [产品规则](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/)，hook 接线保留在各自运行时子系统内。当两条分支共用一个策略 ID 时，在对应目录中分别记录依据。规则作用域与阻断置信度相互独立，详见[规则作用域表](../java-agent/docs/DETECTION-COVERAGE.md#rule-scope)。

## 检测器布局

请求规则家族共用 [请求分类器](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/)。下列检测器负责选择脱敏后的请求快照，并维持请求检测链的首命中顺序。

每个 hook 调用拥有其决策权的检测器类（如下表），使决策紧贴它消费的证据。[DetectorEngine](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java) 仅保存 HTTP 请求检测链：`detectRequest` 按固定首命中顺序执行请求检测器（包括凭据与客户端序列化状态检查），`DetectorEngineDispatchTest` 锁定该顺序。分类完成后，由[策略评估器](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/policy/AgentPolicy.java)应用运维人员配置的规则选择与动作。

| 决策点证据 | 实现类 |
|---|---|
| HTTP 请求链（首命中生效） | [DetectorEngine](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java) |
| HTTP 配置与命名查找 | [RequestConfigurationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestConfigurationDetector.java) |
| 模板加载与含表达式的请求字段 | [RequestTemplateDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestTemplateDetector.java) 与 [RequestExpressionDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestExpressionDetector.java) |
| 请求数据中的 XML 实体与多态绑定 | [RequestPayloadDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestPayloadDetector.java) |
| 请求中的远程资源与文件系统目标 | [RequestResourceDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestResourceDetector.java) |
| JDBC 语句、连接选项或数据库异常 | [JdbcDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/JdbcDetector.java) |
| 由策略选中的请求内类 SQL 字段 | [SqlRequestIndicators](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/SqlRequestIndicators.java) |
| 本地读取、目录枚举、include、`@file` 参数与伪造 include 属性 | [FileAccessDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FileAccessDetector.java) |
| 上传文件名与 WebDAV 目标路径 | [FileUploadDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FileUploadDetector.java) |
| 宿主机写入目标、归档解压、重命名、链接、生成脚本与删除 | [HostFileMutationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/HostFileMutationDetector.java) |
| 进程参数、调用栈与动态加载器环境变量 | [ProcessDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/ProcessDetector.java) |
| 反序列化传输、解析类型与 XMLDecoder 对象图 | [DeserializationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DeserializationDetector.java) 与 [DeserializationTypes](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DeserializationTypes.java) |
| 通过类加载、JNDI、JAAS、Spring 配置或 JMX 操作选择的资源 | [RemoteResourceDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RemoteResourceDetector.java) |
| 出站 URL、HTTP 传输、XML 附件引用、DNS 域名或 XML 实体 system ID | [NetworkDestinationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/NetworkDestinationDetector.java) |
| 表达式、OGNL、Java 源码、eval、可调用名或原生库路径 | [CodeExecutionDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/CodeExecutionDetector.java) |
| 响应内容以及由请求输入反射出的标记语言 | [ResponseContentDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/ResponseContentDetector.java) |
| Base64 解码器输入边界 | [Base64DecodeDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/Base64DecodeDetector.java) |
| 请求中观测到的凭据或序列化客户端状态 | [CredentialDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/CredentialDetector.java) 与 [RequestCredentialRules](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/RequestCredentialRules.java) |

每个检测域管理自身的匹配常量与事件构造。请求规则在它报告的请求中隐去哪些内容，由 [SharedRequestEvaluator](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/SharedRequestEvaluator.java) 规定。多个检测域共用的辅助函数放在同包共享工具类（[DetectorStrings](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorStrings.java)、[FilePaths](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FilePaths.java)、[RequestDecoding](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestDecoding.java)、[RequestValues](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestValues.java)、[RequestJson](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestJson.java)），单元测试写在同目录的 `<Detector>Test` 中。只有检测器使用的请求解析代码也放在 `agents/java21` 中，与检测器相邻；`shared` 源码树存放不依赖具体 hook 的运行时观测与谓词。

## 检测流水线

每次检测决策都经过同一条流水线：

```
ASM hook at sink
  └─ ThreadLocal<RequestContext> parameter correlation
       └─ call-stack analysis
            └─ algorithm classification
                 └─ policy decision (off / monitor / block)
                      ├─ daemon mode: async NDJSON spool -> Rust daemon -> Go control plane
                      └─ standalone locked mode: structured JSON -> stderr
```

**阶段 1：在 sink 处植入 ASM hook。** `OhMyRaspTransformer` 与 `HookRegistry` 在类加载或重转换期间改写 JVM 字节码，在危险的 JDK 与框架调用点前插入检测逻辑。典型插桩点包括 `ProcessBuilder.start`、`Runtime.exec`、`InitialContext.lookup`、`ObjectInputStream` 的类检查、`FileInputStream`/`FileOutputStream`、`DriverManager.getConnection`、`ZipInputStream.getNextEntry`、`ScriptEngine.eval` 与 `Base64$Decoder.decode0`。`HookRegistry.defaults()` 注册全部 hook 模块。完整模块表见 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)。业务源码无需任何修改。

**阶段 2：`RequestContext` 参数关联。** 在 HTTP 请求入口（兼容 `javax.servlet` 与 `jakarta.servlet`）填充 `ThreadLocal<RequestContext>`；对表单或 multipart 请求体，入口状态先只含查询串参数，直到应用自身请求参数。到达 sink 时，检测器调用 `RequestContext.hasParameterIn(value)` 检查操作数是否包含请求参数或应用已读取的请求体内容（见[请求体](#请求体)），从而执行**污点推断（请求参数子串关联）**，而非字节码级数据流污点追踪。SQL 注入与 OS 命令注入需确认参数关联或命中结构特征后才会升级为 95 严重度。

**阶段 3：调用栈分析。** 到达 sink 时，hook 读取当前线程的调用栈帧，包括反射栈帧（Java 9 及更高版本使用 `StackWalker`，Java 8 使用 JDK 内部的栈访问接口）。`detectCommand` 检索表达式引擎栈帧（OGNL、MVEL、SpEL、Groovy、JEXL、Nashorn、Velocity 等）、可执行监听器栈帧（Solr `RunExecutableListener`）与配置启动器栈帧，据此区分 Struts2/OGNL、构建脚本或正常业务发起的 `ProcessBuilder.start`，并调整算法标签与置信度。

**阶段 4：算法分类与策略决策。** 检测器返回带置信度与建议动作的算法 ID（如 `jndi_disable_all`、`request_path_confusion`），`AgentRuntime` 应用当前模式（`off`、`monitor`、`block`）与单算法开关：

- **守护进程托管或本地控制模式：** `AgentRuntime` 轮询由 Rust 宿主机守护进程或运维人员更新的 JSON 控制文件（默认 `/tmp/ohmyrasp-control.json`），无需重启 JVM 即可应用模式、`outside_request`、单算法开关与云端策略。只有格式合规的文档（不超过 1 MiB、严格 UTF-8、单个 JSON 对象）才生效；文件删除时，由该文件安装的模式、开关与策略一起恢复为启动默认值，程序化安装的策略保持生效。独立模式绝不轮询控制文件，详见[操作模式](agent.zh-CN.md#操作模式)。
- **独立锁定模式（`META-INF/ohmyrasp-shirudo.properties`）：** Shirudo Java upatch JAR 内置 `standalone=true`、`lock_config=true`、`mode=block`（或 `--mode monitor` 构建的 `monitor`）与 `control=none`。这些键只从自身 JAR 读取，忽略 `/tmp/ohmyrasp-control.json` 与环境变量覆盖，且不启动控制轮询线程。`log`（在 `lock_config=true` 下忽略 `none`/`off`/`disabled` 等静默值）与 `latency_sample` 仍可覆盖。详见[操作模式](agent.zh-CN.md#操作模式)。

**阶段 5：事件上报。** 通过过滤的检测结果以结构化 JSON 输出：

- **守护进程托管模式：** `JsonEventLogger` 通过后台守护线程将事件异步写入本地 NDJSON spool（默认 `/tmp/ohmyrasp-events.jsonl`）。Rust 宿主机守护进程读取 spool 并上报到 Go 控制平面，使检测延迟与网络状态解耦。
- **独立锁定模式：** 烘焙的 `log=stderr` 与 `latency_sample=0` 直接将检测 JSON 写到 `stderr`，不启动日志写盘线程、不创建 spool 文件、也不输出周期性 `hook_latency` 遥测；若启动时将 `log` 覆盖为文件，则会启用写盘线程与 spool 文件。

在 `block` 模式下，除规则类别另有规定的情况外，无论线程是否处于 HTTP 请求内均执行阻断（见[请求之外](#请求之外)）。不阻断的命中记为 `log`；在 `monitor` 模式下，原本应阻断的结果记为 `monitor`。

**可选语义决策模型阶段。** 显式启用（默认关闭）后，语义类 hook 家族可将可疑未命中或静态检测复核交由 Rust 宿主机守护进程的本地代理评估（JDK 16+ 支持带内核 `SO_PEERCRED` 校验的 Unix domain socket，或绕过代理与 DNS 的非阻塞回环 TCP）。本地传输配置与轮换的 32 字节密钥仅存于限权 `decision-broker.json`（`0600`/`0640`），与不含密钥的 `control.json` 隔离；Agent 经由 `POST /api/decision/challenge` 与 `hmac-ctr-v2` 认证加密发送脱敏、请求体投影隔离的有界上下文（可选附带 `request_chain` 环形面包屑）。非阻断场景走 `POST /api/decision/observe`：调用 hook 在 `<= 150 ms` 本地接纳期限内等待代理校验回显并确认入队，随后由守护进程异步评分。上游模型、阈值与全部配置细节见[语义决策模型](decision-model.zh-CN.md)。

Servlet 入口处的阻断会在业务代码执行前中止分发（即便响应无法重定向也一样）；成功设置重定向后直接从入口返回以让容器发出 302。同一请求的泛型与类型化 `service` 重载若产出相同观测则共享一条事件；新的泛型分发（含同请求的嵌套分发）可各自上报。Agent 通过公开 Servlet API 读取请求元数据，以兼容容器包装器。扫描器类 `User-Agent` 需由策略显式选中 `request_scanner` 才触发（[Servlet admission check](../java-agent/probes/servlet-admission/ServletAdmissionCheck.java)）。

## Spring WebFlux 请求归因

Agent 在 Spring HTTP 处理器适配器上的 hook 会将 HTTP 方法、URI 路径、查询参数与选定请求头的快照附加到返回的 Reactor Publisher 上。当应用启用 Reactor 自动上下文传播并提供 Micrometer context-propagation SPI 时，Reactor 会在订阅者切换调度线程时自动恢复该快照。Agent 注册独立的私有访问器，不干扰应用自身的访问器和 hook 设置，使常规 sink 规则可以跨调度线程正确归因。

[实时 HTTP 探针](../java-agent/probes/reactive-context/check.py)针对 Spring WebFlux 6.2.19、Reactor Core 3.7.19、Reactor Netty HTTP 1.2.18 与 Micrometer context-propagation 1.1.4 验证了交错请求、空嵌套订阅、重试、取消、失活以及同工作线程上的无关任务。其他已登记适配器签名见 [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md)。流式请求体捕获以及独立 Netty、Vert.x、gRPC 传播不在本次集成范围内。

## 请求之外

Agent 对“请求之内”只有一种定义，对命中证据也只有一套分类，实现位于 [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java)。

**请求之内。** 满足以下任一条件即视为带有请求证据：当前线程正在服务 HTTP 请求；hook 将发起该操作的请求带到了执行线程上（请求提交的 HTTP 客户端调用、请求触发的目录遍历、请求关联的 XML 附件读取）；或 hook 本身持有 HTTP 请求（Spark/YARN 角色检查、DataEase 过滤器继续分发、Servlet 入口）。此类命中在 `block` 模式下无论运行在哪个线程都会阻断。

**请求之外**按证据性质分为四类：

- **固有利用（Intrinsic）：无论 `outside_request` 取值如何一律阻断。** 参数本身就是利用，正常后台任务不会产生，因此 `outside_request=log` 不会将其关闭。
- **上下文相关（Context-dependent）：遵循 `outside_request` 设置。** 敏感文件读取、向部署 Web 根目录或 `../` 后写脚本、从远程 URL 加载类或 Spring 配置、命名受保护宿主机文件的 XML 实体、访问云元数据地址等操作，队列消费者或后台任务可能受不可信数据驱动，因此默认阻断；设为 `log` 时改为只记录并放行。
- **仅请求内（Request-only）：请求之外无论设置如何一律只记录。** JDK 的 JMX RMI 连接器解析自身注册表（`jmx_connector_lookup`，见下表）；`ssrf_protocol`、`ssrf_obfuscate` 与 `ssrf_userinput`；云厂商自身凭据客户端对实例元数据地址的访问（见下）；构建工具的 Java 编译和通用脚本引擎的普通进程启动；无路径穿越的 WAR、JAR 或类写入（`deployment_artifact`）；唯一 Web 根目录段是名为 `webapp` 且无被服务请求的源码目录的写入（`source_webroot`）；以及除命名受保护宿主机文件之外的所有 XML 外部实体。请求之内均正常阻断。
- **仅告警（Alert-only）：请求内外都只记录，绝不凭自身阻断。** 证据值得保留，但合法使用过于常见。只有显式选择该发现且动作是 `block` 的策略规则仍能阻断；旧版与强制阻断开关不能。

**云凭据客户端。** 云 SDK 启动时会访问实例元数据地址获取凭据。当调用栈包含 [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java) 所列云厂商类（`CLOUD_METADATA_CLIENTS`，涵盖 AWS SDK 1.x/2.x、GCP Compute Engine、Azure Managed Identity/MSAL4J、阿里云 ECS RAM、腾讯云 CVM 与华为云元数据客户端，均在已发布 SDK JAR 上核对过）且无请求证据时，该访问改为只记录而不阻断；业务代码直接访问元数据地址仍会阻断。信任边界在于匹配依据为类名：业务应用若自带同名类，可在请求之外让自身的元数据访问降为只记录而不阻断；但只要存在请求证据，无论调用栈如何都会阻断。脱离 SDK 栈帧（如异步 HTTP 客户端事件循环）发起的访问不触发该豁免，仍遵循 `outside_request` 设置。

| 规则 | 证据 | 请求之外行为 | 原因 |
|---|---|---|---|
| `base64_avx512_tail_underflow` | 符合尾部越界形态的 Base64 输入 | block | 专门针对 JDK 解码器缺陷的输入形态，正常数据不会误触。 |
| `deserialization_*` | 解码器选中名单类、非 `Throwable` OpenWire 构造器、URL 形态 Fastjson 类资源，或 Hessian/XML-RPC/Spring HTTP Invoker 读取 | block | 流中出现名单利用链类本身即是攻击。 |
| `jndi_disable_all`、`jndi_jaas_config` | 查找名称为远程命名 URL（`ldap://`、`rmi://` 等） | block；由 JDK 自身 JMX RMI 连接器发起的 `rmi://` 查找（`jmx_connector_lookup`）仅记录 | URL 上下文会解析远程引用与工厂，是 JNDI 注入原语；通过 provider URL 和相对名称的常规目录查询不匹配。JMX 客户端的 `service:jmx:rmi:///jndi/rmi://...` URL 会让连接器解析其自身注册表，属于协议自身行为而非攻击者选择的名称：请求之内仍正常阻断。 |
| `command_common` | 典型利用原语的进程参数（反弹 shell、下载并管道给 shell、`cat /etc/passwd`） | block | 明确的攻击 shell 语法。 |
| `command_spring_remote_init` | Spring 将来自 HTTP XML 的初始化器分发到 `ProcessBuilder.start` | block | 具备清晰产品利用链特征的调用栈。 |
| 进程启动下的 `spel_runtime`、`el_runtime`、`ognl_runtime`、`jexl_runtime`、`template_runtime`、`xpath_runtime`、`script_runtime`（MVEL）（`expression_evaluation`） | 表达式引擎栈帧下启动进程（OGNL、SpEL、MVEL、JEXL、Unified EL、Velocity/FreeMarker、XPath） | block | 表达式注入触达进程 API，常在无 Servlet 上下文的过滤器或 WebFlux 中触发（如 CVE-2017-5638、CVE-2022-22963、CVE-2022-22947）。 |
| `command_config_injection`（`configuration_launcher`） | RocketMQ filter-server 启动程序中的 shell 运算符（CVE-2023-33246） | block | Broker 自身启动不带 shell 元字符。 |
| `ssrf_protocol`（`attachment_file_open`） | CXF XOP 附件引用打开宿主机文件 | block | 正常 MTOM 文档不指定本地文件。 |
| `request_jwt_verification_failure` | DataEase 拒绝凭据后仍继续分发请求 | block | Hook 持有请求本身，属于请求之内。 |
| `ssrf_aws` | 目标为云元数据地址 | 按设置；云凭据客户端则 log | 后台工作线程可能消费不可信目标；云 SDK 凭据客户端栈帧降为仅请求内。 |
| `xxe_protocol` | 通过协议拉取 XML 外部实体 | log（仅请求内）；命名受保护宿主机文件的实体（`protected_host_entity`）遵循设置且默认阻断 | 程序会在请求之外自行获取远程 schema 和 DTD；受保护宿主机文件实体是 Solr CVE-2017-12629 的载荷形态。 |
| `classloader_remote`（`url_class_definition`、`rmi_codebase_loader_selection`） | 从远程 URL 定义类或 RMI codebase 加载器 | 按设置 | 消息消费者可能取自不可信数据；主动加载远程插件的启动代码可设为 `log`。 |
| `spring_remote_config` | 从远程位置加载 Spring 配置 | 按设置 | 远程应用上下文是 ActiveMQ OpenWire（CVE-2023-46604）在无 HTTP 请求时的载荷。 |
| `ssrf_protocol`、`ssrf_obfuscate` | 危险协议（`ftp:`、`ldap:`、`jar:` 等）或 `java.net.URI` 无法解析的 URL | log（仅请求内） | 定时任务会有意访问这类 URL，类加载也会打开路径中带空格的文件和 JAR。 |
| `ssrf_userinput` | 请求输入选择内部目标；请求之外仅剩重定向或托管策略候选 | log（仅请求内） | 请求之外没有请求输入，只有目标地址。 |
| `readFile_unwanted` | 受保护宿主机文件：账户库、`/proc/self/environ` 与 `cmdline`、SSH 密钥（[`HostReadPath.isProtectedHostFile`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/HostReadPath.java)） | 按设置 | 资产盘点任务可能会读取 `/etc/passwd`。 |
| `writeFile_script` | 向 Web 根目录或 `../` 后写入脚本、归档或类（[`ScriptFileWrite`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ScriptFileWrite.java)） | 遵循设置；`deployment_artifact` 与 `source_webroot` 仅记录（仅请求内） | `../` 后或部署 Web 根目录中的脚本取决于操作由谁发起；无路径穿越的 WAR、JAR 或类，以及唯一 Web 根目录段是名为 `webapp` 的源码目录的文件，是请求之外普通的构建和测试写入。Tomcat 自身 WAR 解包与 JSP 编译已按不可伪造证据豁免（见[宿主机写入与归档条目](#宿主机写入与归档条目)）。 |
| `xml_decoder_webshell` | 写脚本文件的 XMLDecoder 对象图 | 按设置 | 取决于文档来源。 |
| `java_compile_runtime` | 触达运行时执行原语的 Java 源码 | log（仅请求内） | 构建与代码生成工具会在请求之外编译此类源码。 |
| `xml_decoder_runtime` | 调用运行时原语的 XMLDecoder 对象图（见 [XMLDecoder 对象图](#xmldecoder-object-graphs)） | 按设置 | 取决于文档来源。 |
| `jdbc_mysql_deserialization`、`jdbc_h2_init`、`jdbc_derby_code_loading`、`sql_h2_code_execution`、`sql_derby_code_execution` | 驱动选项触发代码执行或反序列化的 JDBC URL 或语句 | 按设置 | 连接池 URL 来自配置。 |
| `ssrf_common`、`dns_blacklist`、`command_dnslog` | 目标为已知回连探测域名 | 按设置 | 属于信誉名单而非利用本身。 |
| `command_error`、`command_config_listener` | 畸形 shell 语法或 Solr 可执行监听器启动进程 | 按设置 | 属于配置机制，取决于配置者。 |
| 进程启动下的 `script_runtime`、`javascript_runtime`（`script_evaluation`） | Groovy/JavaScript/`javax.script` 脚本启动进程 | log（仅请求内）；服务器替客户端执行的脚本（`script_service`：Elasticsearch，以及 HugeGraph 使用的 Gremlin 服务器）遵循设置且默认阻断 | 构建脚本会在请求之外启动 `git` 等普通进程；脚本服务本身即攻击面，且没有 Servlet 请求。 |
| `el_runtime`、`spel_runtime`、`ognl_*`、`jexl_runtime`、`script_runtime`、`javascript_runtime`、`template_runtime`、`xpath_runtime` | 触达运行时原语的表达式或脚本文本 | 按设置 | 配置脚本可能有意调用运行时 API。 |
| `archive_traversal`、`writeFile_generated_script`（`plot_stream_write`） | 逃逸根目录的归档条目；写入已打开 plot 文件的 plot 指令 | 按设置 | 恢复与报表任务可能有意执行。 |
| `xxe_file` | XML 解析器通过实体读取受保护宿主机文件 | 按设置 | 配置的本地实体可能指向此类文件。 |
| `sql_policy`、`sql_identifier_injection`（`mapper_substitution_at_jdbc`） | 注入 SQL 结构（截断字面量、恒真析取等）；引入 SQL 控制的 MyBatis 原始替换 | 按设置 | 报表和迁移脚本可能有意执行。 |
| `writeFile_reflect`、`writeFile_config_path` | 反射栈写 JSP 或运行时配置持久化写入不安全路径 | 按设置 | 代码生成器和配置存储会合法写盘。 |
| `directory_unwanted`、`directory_reflect`、`command_reflect` | 需策略显式选中的目录列举与反射进程调用规则 | 按设置 | 默认不开启，仅在策略选中时生效。 |
| `fileUpload_multipart_html` | 表单上传的 HTML 文件名 | 审计或告警 | 仅凭普通 HTML 文件名记录为 hook 事件。显式规则保留原检测，策略仍可拦截。 |
| `request_default_credential` | 管理路径上的已知默认凭据 | 仅告警 | 应用自身测试与运维登录会使用默认凭据；发现只记录，仅显式 `block` 策略可阻断。 |
| `jmx_file_write`、`jmx_remote_config` | JMX 操作写入或加载其指定的内容 | 无命中 | 仅在请求内检查：管理任务会有意执行这类操作。 |
| 其他请求规则（`request_*`、`*_userinput`、`fileUpload_*` 等） | 请求输入 | 无命中 | 没有请求输入时无从判定（除非 hook 携带了请求）。 |

**各行的其他条件。** 向 Derby 加载 JAR 的语句在任何位置都检查，声明 Java 例程的 Derby 语句仅在请求内检查；生成脚本的内容同样仅在请求内检查，但写入已打开 plot 文件的指令除外。进程类检查读取调用栈（谁启动了进程），源码类检查（表达式或脚本文本的 `*_runtime`、`java_compile_runtime`）在文本运行前读取文本。在请求之外，XMLDecoder 写入检查接受任意脚本扩展名，不限于 Web 根目录或 `../` 路径。运行时修复（Elasticsearch LZ4 边界隔离、JMX 异常显示修复）不属于检测命中，只看 `mode`。

**配置方式。** `outside_request` 取值为 `block`（默认）或 `log`（不区分大小写）。云端与宿主机均可配置，请求之外的上下文相关命中仅在双方都允许阻断时才阻断：

- 云端：在控制台“防护”页设置应用或环境的 `protection.hardening.outside_request`，通过策略 `config.hardening.outside_request` 下发并随策略撤回而失效；未配置的环境继承所属应用。
- 宿主机：由守护进程控制台或运维人员写入控制文件顶层 `outside_request`；缺省或 `null` 时回退到启动值（依次为 agent 参数、系统属性、环境变量、烘焙属性，详见[配置项](agent.zh-CN.md#配置项)）。

任一方设为 `log` 即只记录不阻断，但不会关停固有利用阻断，也不会覆盖请求内阻断；设为 `log` 后，即便是动作标为 `block` 的策略规则或旧版 `ohmyrasp.block` / `ohmyrasp.force_block` 开关也不会在请求之外阻断上下文相关命中。仅告警发现同样不响应这些开关；唯一例外是策略显式选择该发现并以 `block` 动作阻断。规则用例覆盖了请求内外与 `log` 设置（[RULE-CASES.md](../java-agent/docs/RULE-CASES.md)）。

### 上传文件名和后台操作

默认规则将只有一个 `.html` 或 `.htm` 扩展名的简单文件名记为审计事件。探针直接检查原始文件名。
有多重扩展名、路径分隔符或含义不明确的字符时，仍按原规则检查。仅凭名称无法判断文件内容。
如果调用方只判断有无文件名，或立即按两种路径分隔符取出最后一段，探针会核实实际用途，保留应用原来的返回值。
取出的文件名和另一次读取原始路径的操作仍会接受检查。
这也适用于 Servlet 在 `getParts()` 循环中判断文件名是否为空的操作。每次只核实当前调用。
保存文件名、再次读取或进入异常处理分支后，仍按原规则检查。

通过 `Files.copy` 在两个路径之间复制文件时，探针在复制前检查目标。
事件在原有钩子名称之外可以记录 `file_operation=Files.copy`。这只说明尝试了复制，无法证明复制成功或已获授权。
把同一个普通文件复制给自身、把文件复制到 ZIP 内部，都不计为写入宿主机文件。

在请求之外，默认规则能识别 JDK 自身查询本机 JMX 注册表、JGit 和 Gradle 查询特定 Git 元数据，以及 Maven 标准插件编译项目源码。
编译后的代码实际启动进程时仍会接受独立检查。写入类文件时，探针要核对 javac 的输出目录、类名和文件对象。
手工复制到同一位置仍会告警。解析本地 XML 时，只有解析器的文档、映射基址和实际目标能共同证明引用来自类路径内同一目录时，才认可这种目录映射。

Java 包名也可能包含 `html`。在请求之外使用默认规则时，如果系统加载的类加载器及其辅助类把归档条目对应到 JVM 启动时临时目录下的新缓存文件，探针会记录一条审计事件。
源归档和所在目录必须对进程只读，且该目录位于初始类路径上并实际加载过代码。审计记录只表明打开文件的操作，无法证明最终写入的字节或是否执行。
部署目录、链接、已存在的目标和后续独立复制仍按原规则检查。

默认规则下，如果操作只记录日志，且没有关联到请求，探针可以给特定事件加上 `background` 标记。
这包括写入部署文件或源码目录 `webapp`、编译 Java、引用本地 XML 定义文件、查询本机 JMX 注册表，以及部分读取 Git 元数据的命令。
[探针在执行操作的线程上判断](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/BackgroundObservation.java)。
后台任务也可能处理不可信数据。守护进程保留事件和原始置信度，把符合条件且置信度为 90 至 95 的事件按 `high` 上报。
这些事件不再触发仅针对 `critical` 的通知，拦截决定保持不变。

在请求之外使用默认规则时，XML 解析器可以识别应用自带的资源。
如果解析器将参数实体映射到系统类路径的 JAR，且目标是已验证的目录映射 DTD 在同一个 JAR、同一目录下的 `.mod` 或 `.ent` 模块，探针不会产生告警。
仅凭扩展名无法确认来源。网络资源和 JAR 外的文件不适用此例外。

对于项目内的相对 DTD 引用，探针在请求之外、默认规则下另行核实来源。JDK 解析器实际选择的文件必须与工作目录下的相对路径一致，
系统类加载器也必须从同一个 Maven 模块的输出目录加载过代码。探针逐字节比较源码和输出目录下的两份文件，每份最多读取 64 KiB。
有链接或证据不足时保留原检测。探针对稳定文件只缓存最近一次成功比较的信息，最多保留 30 秒，两个文件的标识、大小、修改时间和高精度 Unix 状态变更时间均未改变时才复用结果，不保留文件内容。

## 覆盖率数据

Hook 家族、检测能力、算法签名、验收场景数量与按 JDK 分布的矩阵均由 [`gen-detection-coverage.py`](../java-agent/scripts/gen-detection-coverage.py) 从源码与验收套件自动生成到 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)。Vulhub 组件根与 CVE 追踪位于 [`vulhub-coverage.md`](development/vulhub-coverage.md)。本页不重复抄写这些数字。

签名清单统计验收脚本中的字面算法 ID，[Vulhub 覆盖账本](development/vulhub-coverage.md)记录应用实测结果与历史边界。

## 检测技术详解

### Spark REST 提交鉴权

在 Spark REST 服务器 JVM 上设置 `-Dohmyrasp.spark.submitRole=submitter` 后，作业提交将要求请求主体具备容器映射的 `submitter` Servlet 角色。Agent 在 `handleSubmit` 处读取提交请求并调用 `isUserInRole`，返回 false 时发出 `required_submit_role_denied`（`block` 模式拦截，`monitor` 模式放行并记录）。未设置角色、空值、通配符或角色服务不可用时规则保持静默，事件不记录描述符、制品路径和调用者身份。[Spark submission servlet](https://github.com/apache/spark/blob/v2.3.1/core/src/main/scala/org/apache/spark/deploy/rest/RestSubmissionServer.scala)

### Hadoop YARN REST 提交鉴权

在 ResourceManager JVM 上设置 `-Dohmyrasp.yarn.submitRole=submitter` 后，在 `SubmitApplicationRequest` 准备完成后检查提交 HTTP 请求的 `isUserInRole`，未通过则发出 `required_submit_role_denied` 并在 `block` 模式下拦截于客户端服务之前。Hadoop 自身的队列 ACL 与调度策略照常保留，事件不记录命令与调用者名称。[ResourceManager REST service](https://github.com/apache/hadoop/blob/rel/release-2.8.1/hadoop-yarn-project/hadoop-yarn/hadoop-yarn-server/hadoop-yarn-server-resourcemanager/src/main/java/org/apache/hadoop/yarn/server/resourcemanager/webapp/RMWebServices.java)

### Java 归档上传鉴权

当应用代码或 multipart 框架读取上传的 JAR、WAR、EAR 或 class 文件名时，文件名 hook 可执行应用在 `WEB-INF/web.xml` 中声明的角色约束：

```xml
<context-param>
  <param-name>ohmyrasp.archiveUpload.POST/releases/import</param-name>
  <param-value>role:release-engineer</param-value>
</context-param>
```

键由 HTTP 方法与相对应用的 Servlet 路径及 path info 精确拼接组成。`isUserInRole` 返回 false 时产出 `required_role_denied`；取值为 `deny` 时声明禁止向该入口上传 Java 归档（依据 `archive_upload_denied`）；`monitor` 模式仅记录并放行，`block` 模式才可执行阻断。未声明时本地角色检查保持静默，但托管策略仍可显式选中 `fileUpload_java_archive`（依据 `deployment_context`）。对其他 Servlet Part 与 Spring MultipartFile 实现，检查会跟随当前请求实际返回的 part 交接点而不重复枚举集合。拒绝事件记录完整上下文参数键、一个零字节与去除首尾空白后的配置值拼接所得 UTF-8 字节的 SHA-256 摘要，不记录用户名或角色名。

### 请求参数子串关联

即便 Servlet 容器拒绝访问参数表（例如触发上传上限），Agent 仍可检查请求 URI、请求头和解码后的 URL 查询串（保留顺序与重复值，单独跳过畸形字段）。

请求入口将参数捕获到 `ThreadLocal<RequestContext>`，并在应用读取请求体时记录体内容（见[请求体](#请求体)）。检测器把 sink 关联统一委托给共享的 [`InputCorrelation`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/InputCorrelation.java)：

- **短词边界保护：** 2–3 位 `[A-Za-z0-9_]` 短参数（如 `id`、`or`、`in`、`en`、`10`）在 sink 操作数中必须两侧均为非词字符，彻底避免误碰 `grid`、`order`、`encode`、`1024`，同时精准匹配独立词（`sh -c id`、`WHERE id = 1`、`/tmp/id.sh`）。含分隔符的 token（`../`、`'--`）直接匹配。
- **有界多表示解码：** 当参数值包含转义或编码迹象时，同时检查原文与有界解码形式（最多两轮 URL 解码、JSON Unicode 反转义、常见 HTML 实体与严格可打印 ASCII Base64），普通纯文本不产生额外分配。
- **显著参数名与请求体文本：** 长度不少于 8 且含非字母数字分隔符的参数名、提取出的请求体键值，以及匹配操作数长度不少于 8 的原始请求体文本均参与关联。

仅使用内部常量调用 `ProcessBuilder` 的应用不会触发参数关联路径；调用栈分析层只在出现它认识的栈帧时触发（见[调用栈结构分析](#调用栈结构分析)）。

### 热更新声明式规则

Servlet 入口、应用读取表单参数和应用直接读取原始表单流时，均先执行内置请求检测链。内置规则实际阻断后即结束处理。若内置规则只记录或被策略忽略，独立配置的声明式请求规则仍可作出裁决。可选语义模型沿用原有的可疑未命中条件。

除内置检测器外，[`DeclarativeRuleEngine`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/DeclarativeRuleEngine.java)会在 [`ControlSnapshot`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlSnapshot.java) 内原子加载来自 `control.json`（`custom_rules`）和云端策略 JSON 的有界声明式规则。当某个 hook 没有关联声明式规则时，单次 volatile `hookMask` 位掩码判断即可零分配、无栈捕获短路返回。活跃规则支持对 `arg`、惰性 `stack`（`contains`/`prefix`）、`request.uri`、`request.method`、`request.query`、`request.header.<name>`、`request.param.<name>` 及 `request.correlated` 的合取谓词，安全默认 `action = "log"`，并遵循 `mode`、单算法开关、`outside_request` 与 shirudo `lock_config=true`。Go 控制平面在 [`api/internal/declarative/`](../api/internal/declarative/declarative.go) 中提供一致的校验与模拟。

程序化安装的策略提供相同谓词，ID 冲突时宿主机规则优先。应用读取请求体时会在预算内重新评估请求类声明式规则，自定义规则耗时汇总上报在 `declarative_rule` 下。

使用 `request.uri` 的 Servlet 规则默认读取应用包装器看到的路径。在声明式规则上设置 `"uriSource": "container"` 可选择 Tomcat 当前分派的容器路径。转发会取得自己的路径，匹配请求行参数时使用与该规则一致的 URI。缺少所选视图时，agent 记录该规则未能评估。活跃分派中更新策略后，agent 可在下一个检查点读取包装器。

对于内置请求分类，Jetty HTTP/1 路径读取器会核对初始 Servlet 请求与当前线程连接上的请求是否为同一实例。核对成功后直接取得传输层路径，避免额外调用应用定义的 URI getter。Jetty 12 的 EE10 和 EE11 进入嵌套 Servlet 映射时会屏蔽外层路径，正常返回或抛异常时恢复外层作用域。如果无法把传输层路径绑定到请求，内置分类可能在处理器执行前调用 Servlet 的 URI getter。业务手工调用 Servlet 时可以观察到这次额外读取。[Jetty 请求绑定实现](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/JettyRequestUri.java)

在 Undertow 中，内置规则可以直接读取容器原始请求的路径，避免额外调用应用包装器。只有当前上下文的原始请求、仍与该上下文绑定且尚未结束的 HTTP 交换、`REQUEST` 类型的初次分派三者都能确认时才使用它。转发、包含、错误和异步重新分派都不会沿用这条路径。显式配置为读取包装器的规则仍检查应用看到的路径。[Undertow 请求绑定实现](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/UndertowRequestUri.java)

在控制台中，规则的 JSON 用 `uriSource` 表示该选项。规则测试读取事件实际记录的 URI；事件没有记录所选路径时，测试会说明缺少证据。含容器路径规则的版本可以保存和测试，但不能分配，因为心跳只报告 daemon 的状态，不说明其中每个 JVM 支持什么。Java agent 的本地控制文件支持该选项。

### 请求体

Agent 仅在应用自身读取请求体时旁路记录读取返回值，绝不主动消费流，因此应用从未读取的请求体不会被检查。

**表单与 multipart 参数。** 对非 GET/HEAD 且 Content-Type 为表单或 multipart 的请求，Agent 在入口不调用任何参数或 part 访问器，因为 Servlet 规范会让首次访问消费并解析请求体；入口状态仅包含查询串参数。有两种例外，Agent 会在入口读取表单。一是容器已经为应用解析过的表单：过滤器在 Servlet 之前读过（如 Struts），或外层分派读过之后再转发给 JSP。二是 Agent 无法改写其请求类的容器，此时看不到应用何时读取：GlassFish、Payara 等 OSGi 容器，以及从其他接口间接继承 Servlet 接口的请求类；在这类容器上，自行读取表单原始请求体的应用会发现请求体已被消费。应用自身的 `getParameter`、`getParameterValues`、`getParameterMap` 或 `getParameterNames` 正常返回后，Agent 才采纳容器刚刚解析出的参数表，并重新运行输入发生变化的请求规则；阻断会抛进应用自己的参数调用。若应用改为直接读取请求体，表单键值仍按[字段提取](#请求体)所述从已记录字节中提取。multipart 文件与 part 观测继续走既有 multipart hook：入口本身不触发 multipart 解析。直接继承 HTTP 请求包装类的子类即使用自己的映射返回参数，也会触发上述检查。更深层的子类若重写访问器且不委托调用，则超出该范围。

**插桩范围。** 插桩直接父类为 `javax.servlet.ServletInputStream` 或 `jakarta.servlet.ServletInputStream` 的类所声明的读方法（`read`、`readLine`、`readAllBytes`、`readNBytes`、`read(ByteBuffer)`），覆盖 Tomcat `CoyoteInputStream`、Jetty `HttpInput`、Undertow `ServletInputStreamImpl`、Spring `ContentCachingInputStream`，以及 Tomcat 直接读字符缓冲的 `CoyoteReader`（[RequestBodyVisitor](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/RequestBodyVisitor.java)，验证过的容器版本见 [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md)）。不插桩 `skip`/`transferTo`/`available`/`mark`/`reset` 以及引导加载器和 OSGi 加载器的类。

**计数规则。** 每个请求仅绑定第一个返回数据的流或 reader；嵌套独立请求分发各自拥有独立记录器；外层包装器与底层流只记一次，Agent 自身检查过程中的内部读取不计入；改写不新增分支和栈图帧，保持异常表顺序与字节码验证通过。

**保留内容。** [RequestBody](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/RequestBody.java) 每请求最多保留前 8192 字节/字符，到达 `Content-Length`、EOF 或上限即停止记录。仅记录 JSON、`application/x-www-form-urlencoded`、`text/*`、XML、JavaScript、YAML、GraphQL 或无 `Content-Type` 的请求体；不记录 multipart、`application/octet-stream` 与带 `Content-Encoding` 的请求体。请求结束时以零覆盖缓冲区并释放引用，不留存任何体数据。

**字段提取。** [BodyValues](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/BodyValues.java) 非递归解析 JSON（最大嵌套 64 层）的全部键与字符串叶节点、表单解码键值或其他文本的去空白全文，总数上限 512 项、单项上限 4096 字符。

**决策时机。** Sink 规则对体值应用与请求参数相同的谓词；请求规则在体读取完成以及存在未决策新字节进入下一个 hook 前重新运行（完成前最多决策 16 个中间状态，全请求跨分发评估上限为 `RequestBody.MAX_EVALUATIONS`）。体上触发阻断后，该流的后续读取均会继续抛出同一阻断异常。

**事件携带内容。** 含请求体请求的检测事件按统一白名单构建（[BodyEvidence](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/BodyEvidence.java)），固定消息为 `Rule <id> matched a request that has a body; its operands are withheld`，仅保留规则常量明细、`input_field`（截断至 64 字符；请求规则在 `parameter` 中指明的字段，可以是参数、请求头或请求体成员）、脱敏后的匹配字段值 `input_value`（仅当操作数包含该值时才有，多数请求规则的明细不含该值，因此只给出字段名；先去除 URL 凭据再截断至 256 字符；当字段名包含凭据词如 `password`、`user[token]`、`api-key` 时，其值直接置为 `[redacted]`）以及 `operand` 类型与长度，绝不附带完整请求体原文或参数表。

探针在为事件查找对应的请求字段时，会排除文件 API 名称、`requestControlled` 标记和计算出的长度。例如，应用调用 `Files.copy` 时，探针不会仅凭方法名就把 `mode=copy` 记为目标路径的来源。这只影响事件记录。

**阻断对响应的影响。** 阻断以 Agent 自身的阻断异常形式从决策 hook 抛给应用；抛出之前，Agent 先尝试设置重定向到阻断页。客户端实际收到的状态由容器决定（`request-body.sh` 在单工作线程服务器上实测结果）：

| 容器 | 客户端收到的结果 | 连接行为 | 同线程后续请求 |
|---|---|---|---|
| Tomcat 9.0、10.1、11.0，以及 Tomcat 上的 Spring Boot 3.5 | 500：错误页覆盖尚未提交的重定向 | 出错后 Tomcat 关闭连接，无残留半包 | 正常请求体无告警通过，重复攻击继续被拦 |
| Spring Boot 3.5 下的 Jetty 12 | 302 重定向到阻断页 | 重定向后关闭 | 同上 |
| Spring Boot 3.5 下的 Undertow 2.3 | 302 重定向到阻断页 | 保持 | 同上 |

捕获阻断异常的应用或框架可自行响应，但无法再从已阻断的流继续读取请求体；后续 sink hook 仍会独立决策。

**请求线程开销。** 非请求线程或已读完/超限的读取仅增加一次 `ThreadLocal` 读取、一次分支和一次计数。`OhMyRaspHooksRequestBodyCostTest` 在极端病态 8 KB 逐字节读取夹具下实测耗时 4–47 ms/请求（单次分发 17 次评估：16 个中间状态加完整请求体；跨分发整请求评估上限为 `RequestBody.MAX_EVALUATIONS` 即 34 次），避免了无预算前缀评估时的秒级退化。常规开销与跨容器验收见 `java-agent/acceptance/runtime/request-body-cost.sh` 与 `request-body.sh`。

### 调用栈结构分析

框架漏洞利用在调用栈上具有稳定的表达式引擎或利用链结构特征。`detectCommand` 检查调用方栈帧是否包含：

- **表达式语言：** OGNL（Struts2）、MVEL（Druid、OFBiz、Unomi）、SpEL（Spring）、JEXL、Unified EL、Velocity 与 FreeMarker、XPath
- **脚本引擎：** Groovy、JavaScript（Nashorn、Rhino、GraalJS）以及经 `javax.script` 调用的其他引擎
- **可执行监听器：** Solr `RunExecutableListener`
- **配置启动器：** RocketMQ filter-server 进程启动
- **反射分发：** 经反射到达进程 API（仅在策略选中 `command_reflect` 时）

因此即使出现全新的 Struts2 绕过，只要经由 OGNL 求值触达进程 sink 就会在调用栈层被拦下；Spring SpEL 注入触达进程或文件 sink 时同理，无需依赖特定 HTTP 特征。

### Spring 进程初始化

Spring 规则观测 `UrlResource` 向 XML 读取器提供的 HTTP(S) 流，将初始化器配置与解析器分配给该资源的 Bean 定义关联起来（并跟随合并后的定义）。启动时仅当 Spring 反射调用同一 `ProcessBuilder` 的 `ProcessBuilder.start()` 并到达 JVM 进程交接点才触发；本地替换初始化器会清除原始归因。事件可能在 HTTP 请求之外发生（[Packaged Spring check](../java-agent/probes/spring-process/SpringProcessCheck.java)）。

### SQL 语法感知检测

`detectSql` 将参数关联与多方言 SQL 结构分析结合在分区规则集中：

- 共享 SQL 词法分析器在可执行 SQL 中定位请求值，尊重字面量与注释边界，并结合驱动证据处理 PostgreSQL dollar-quote 与 H2 嵌套块注释；在未识别连接池处遇到歧义时会延后到具体驱动复核。
- 预处理覆盖 `CallableStatement` 及返回键/结果集/可保持性选项；绑定参数作为数据传入模板，预处理命中记录提交动作，执行证据来自后续调用。
- 独立结构检查覆盖恒真析取、截断字面量与文件/定时操作；H2 分类器在同一声明中检查命令与源操作数，Derby 例程特征要求同一语句含可执行子句。
- **H2 代码执行：** `CREATE ALIAS` 与 `CREATE TRIGGER ... AS $$` 内联 Java 块（覆盖 CVE-2022-23221 及变体），以及 `detectJdbcUrl` 中的 H2 `INIT` URL 检查。
- **Derby 代码执行：** `SQLJ.INSTALL_JAR` 与 `LANGUAGE JAVA EXTERNAL NAME` 过程模式。
- **`detectSqlRegex`：** GeoServer OGC 过滤 CQL 注入（`strConcat`、Jiffle 脚本片段）。

在正常 SQL 语料上保持零误报（见[误报评估方法](#误报评估方法)）。

词法分析器精确遵循具体数据库方言细节：SQLite 裸标识符中的 `$` 与非 ASCII 字符归属同一标识符（[SQLite tokenizer](https://github.com/sqlite/sqlite/blob/version-3.47.1/src/tokenize.c) · [Packaged JDBC check](../java-agent/probes/sqlite-identifiers/SqliteIdentifierCheck.java)）、SQLite 命名绑定参数（[SQLite parameter grammar](https://www.sqlite.org/lang_expr.html#parameters)）与单行注释遇到裸 CR 的续行语义（[SQLite comment syntax](https://www.sqlite.org/lang_comment.html)）、SQLite 与 SQL Server 的方括号标识符以及 PostgreSQL 数组语义（[SQLite identifier tokens](https://www.sqlite.org/draft/tokenreq.html) · [SQL Server delimited identifiers](https://learn.microsoft.com/en-us/sql/t-sql/functions/quotename-transact-sql)），以及 MySQL/MariaDB 的 `#` 行注释与 `--` 后空白要求（[MariaDB comment syntax](https://mariadb.com/docs/server/reference/sql-statements/comment-syntax) · [MySQL lexer](https://github.com/mysql/mysql-server/blob/8.4/sql/sql_lex.cc)）。

### MyBatis 动态 SQL

Mapper hook 在 MyBatis 拼接 `${}` 原始属性替换时记录字符偏移，并沿着词法解析、占位符绑定、动态 SQL 组装、trim 节点、空白压缩以及 PageHelper SQL 构建复制全程传播这些偏移区间（参数对象保留在应用中）。到达 JDBC 时，Agent 检查最终 SQL 模板中标记区间是否引入了可执行语法，并以 `mapper_substitution_at_jdbc` 作为判定依据记录原因。同一 `BoundSql` 的未修改副本可继续在 JDBC 调用处检查，文本已被改写的 SQL 需各自来源证据，常规 JDBC 规则同步生效（[MyBatis mapper reference](https://mybatis.org/mybatis-3/sqlmap-xml.html#String_Substitution)）。请求体观测规则 `request_sql_sort_injection` 与 `request_sql_identifier_injection` 需由策略显式选中，默认 mapper 决策等待至 JDBC。

### 反序列化防护

多个 hook 模块与检测器覆盖 Java 反序列化攻击面：

- **`detectDeserialization`：** 在 JDK 使用 `ObjectInputStream` 解析出的每个类之前检查该类。在 Java 9 及更高版本上，Agent 在流的 `ObjectInputStream.filterCheck` 回调处判定，与应用自身过滤器并行评估；Java 8 只有较新的更新版本才带该过滤器，因此在流解析出类之后判定，被拒绝的类同样抛出 `InvalidClassException`。应用的全局与单流过滤器 API 保持可用（[JDK serial filter configuration](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/io/ObjectInputFilter.Config.html)）。
- 对序列化代理，先检查流所选代理类的每个接口，再检查代理类本身；原生反序列化下的 BeanShell 规则检查解释器与语法树继承关系，标量可正常读取（[Packaged resolution check](../java-agent/probes/stream-resolution/check.py)）。
- Commons Collections 3/4 采用上游不安全 functor 清单，普通等值谓词与常量转换器可正常读取（[Apache security changes](https://commons.apache.org/proper/commons-collections/release_3_2_2.html) · [Stream check](../java-agent/probes/stream-resolution/StreamResolutionCheck.java)）。
- 原生流读取 JMX `BadAttributeValueExpException` 时，在 `block` 模式下若 JDK 试图调用业务对象 `toString()` 填充显示字段，Agent 会替换为对象身份字符串（装箱原始类型保留原样）（[OpenJDK reader](https://github.com/openjdk/jdk/blob/master/src/java.management/share/classes/javax/management/BadAttributeValueExpException.java) · [JMX check](../java-agent/probes/jmx-dispatch/check.py)）。
- 流检查覆盖暴露 JDBC 数据源或 JNDI 引用/工厂的 c3p0 类型，普通凭据记录与连接测试器可正常往返（[Stream filter check](../java-agent/probes/serial-filter/check.py)）。
- Groovy 序列化策略覆盖名单内方法与接口闭包适配器，普通插值字符串与数值比较器可正常通过（[Shared type policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/serialization/StreamTypeNames.java)）。
- **`detectFastjsonClassResource`：** 在 `ParserConfig.checkAutoType` 调用 `ClassLoader` 前阻断 Fastjson 1.2.83 的 URL 形态类资源查找（覆盖后台线程与 HTTP 线程），允许本地 classpath 与 Spring Boot `jar:nested:`，阻断 `http://`、`https://`、`ftp://`、三者的 `jar:` 形式以及指向 `/proc` 或 `/dev` 文件描述符的 `jar:file:` 路径（[Resource policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/fastjson/FastjsonClassResource.java)）。
- **`detectPolymorphicType`：** 检查 JSON（Fastjson、Jackson）中的 `@type`、`javaClass`、`class` 键与 YAML `!!` 标签。
- **`detectHessianType`：** 检查 Caucho Hessian 与重定位 Hessian Lite 解码器即将分配的类，记录反射构造器、`Class.newInstance` 或 `Unsafe.allocateInstance`（[Type policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/hessian/HessianAllocationTypes.java) · [Local codec check](../java-agent/probes/hessian-allocation/HessianAllocationCheck.java)）。
- Spring HTTP Invoker 在默认类策略下允许普通 RPC 参数；策略可显式选中 `deserialization_http_invoker` 与 `deserialization_http_object_stream` 进行更严格管控（[Packaged RPC check](../java-agent/probes/http-invoker/HttpInvokerReadCheck.java)）。
- Apache XML-RPC 对序列化值解析器所选对象流应用 JDK 类策略，可通过显式选中 `deserialization_xmlrpc_serialized` 彻底禁用该扩展（[Packaged XML-RPC check](../java-agent/probes/http-invoker/XmlRpcReadCheck.java)）。
- **`detectProtocolClassInstantiation`：** 在反射调用前校验 OpenWire 异常编组器选中的构造器属于 `Throwable` 子类（含请求之外）（[Local contract check](../java-agent/probes/openwire-throwable/OpenWireThrowableCheck.java) · [Apache advisory](https://activemq.apache.org/news/cve-2023-46604)）。
- Agent 默认允许常规 RMI stub 注册，运维人员可显式选中 `deserialization_rmi_registry_bind` 记录或拒绝 RMI 传输层的代理与引用注册（[registry registration probe](../java-agent/probes/rmi-registration-policy/check.py)）。
- 同一 [RMI 探针](../java-agent/probes/rmi-registration-policy/check.py)也验证传输过滤器能在接收方执行前拒绝名单内的类描述符。
- **`detectSessionDeserialization`：** 覆盖序列化会话文件反序列化路径。

<a id="xmldecoder-object-graphs"></a>**XMLDecoder 对象图**（`xml_decoder_runtime` 与 `xml_decoder_webshell`）。Agent 在方法或构造器调用前观测 `java.beans.XMLDecoder` 文档的调用分支（`Expression.getValue()`、`Statement.execute()`、`MethodElementHandler`/`PropertyElementHandler` 的 `MethodUtil.invoke` 与 `NewElementHandler.getValueObject`）。按目标类型、方法名与参数分类：`ProcessBuilder.start`、`Runtime.exec*` 与 `Method.invoke` 判为运行时执行；在脚本路径上构造 `PrintWriter`/`FileWriter`/`FileOutputStream` 判为脚本写入。先校验目标类型和方法名再读取参数（最多 3 层、64 项），并通过 `DocumentHandler.handleException` hook 重新抛出阻断异常使文档立即中止。不观测 `<field>` 元素。[Rule cases](../java-agent/rules/cases/xml_decoder_runtime.toml)

Fastjson CVE-2017-18349 与 1.2.47 `@type` 绕过，以及 XStream CVE-2021-21351 与 CVE-2021-29505，均有在 Java 8 上运行的 Vulhub 验收脚本。两条 XMLDecoder 规则由 Tomcat 套件覆盖：WebLogic CVE-2017-10271 的 Vulhub 环境运行在 Java 6 上，Agent 不在该版本上运行。

### JMX 调用参数

Agent 检查 JDK 管理服务器转发给已解析 `DynamicMBean` 的字符串与字符串数组参数（不调用业务对象的显示方法或迭代器，保留原有查找异常）。远程配置检查识别完整 URI 表达式（包括作为属性值的 URI）；JMX 文件规则将最内层同步调用的参数文本与随后的可写宿主机文件打开（输出流、可写随机访问文件及 Unix NIO 通道）关联起来并在打开前阻断。

### 打包内的 XML 目录（Catalog）

当 XML 解析器将外部 DTD 标识符重映射到本地归档时，Agent 会核对解析器所选输入与归档来源（支持 URL 类加载器、系统加载器定义类的 code source，以及与根文档同归档的相对 DTD）。仅提供文档 reader 并设置 base URI 的应用不具备该归档来源证明。

### 六重路径混淆解码

`request_path_confusion` 同时对每个入站 URI 执行六种形式解码：

1. 原始形式（按接收原样）
2. 单次 URL 解码
3. 二次 URL 解码
4. 低字节 Unicode 归一化
5. 超长 UTF-8 解码（例如 `%c0%ae` -> `.`）
6. 宽松百分号解码

百分号解码保留合法 UTF-8 标量，控制字符检查在低字节投影之前执行，因此非 ASCII 报表路径可正常通过 Servlet 路由。

交叉比对全部六种表示即可发现路径语义不一致（如解码后才出现的目录穿越），无需按产品硬编码规则。已验证场景包括 Shiro 分号穿越（CVE-2010-3863、CVE-2020-1957）、Nexus 重复编码斜杠、GlassFish 超长 UTF-8（CVE-2010-1000028）、Openfire `%u002e%u002e`（CVE-2023-32315）、Spring 高位 Unicode 归一化、Flink 双重百分号编码与 Jetty `ConcatServlet` `%2e/WEB-INF` 穿越。

### 密码学默认密钥校验

- **JWT 默认 HMAC 密钥：** Agent 使用已知默认 HMAC 密钥（如 HugeGraph 公开默认密钥）对入站 Bearer JWT 执行真实 HMAC 验签，验签通过即以 95 严重度告警/阻断。该检查需要 Agent 认得的请求，而 HugeGraph 自带的 REST 服务器不提供这样的请求（[已知限制](#已知限制)）。
- **Apache Shiro 默认 `rememberMe` 密钥：** 使用已知默认 AES 密钥解密加密的 `rememberMe` Cookie，若解密结果以 Java 对象流魔数开头即触发检测（已在 CVE-2016-4437 Java 8 验收中验证）。

### RMI codebase 选择

即便注释包含远程 URL，RMI 也可能本地解析类或代理。Agent 在 `sun.rmi.server.LoaderHandler.lookupLoader` 检查解析后的 URL 数组，保留本地解析结果。对 `URLClassLoader`，类来源规则在字节码交给 JVM 定义前触发（覆盖目录连接与缓存 JAR，普通资源读取不受影响，[Packaged class-definition check](../java-agent/probes/rmi-codebase/ClassDefinitionCheck.java)）。打开 HTTP 支撑的 JAR 包装器仅当托管策略显式选中 `ssrf_protocol` 时触发协议策略，底层目标另由 HTTP 传输规则检查。

### JAAS 目录查找

在 JAAS 登录期间，当 JDK `JndiLoginModule` 自身的目录查找触达命名路由器时，Agent 将 URL 选择归因于它（仅构建或检查 JAAS 条目不触发，本地 context factory builder 接管时保持静默）。`block` 模式在 URL provider 收到请求前应用命名策略（[Packaged login and directory check](../java-agent/probes/jndi-route/JaasDirectoryCheck.java)）。

### Elasticsearch LZ4 传输块隔离（CVE-2026-82303）

在 `block` 模式下，Java Agent（含独立 Shirudo 包）会修复 `Lz4TransportDecompressor.decodeBlock` 中的旧数组解码调用：若输入位于更大缓冲区内，先仅拷贝声明长度的压缩块再交给解码器，并要求解码器精确消费声明长度后才发布输出页，否则以 I/O 异常中止读取。`monitor` 与 `off` 模式保留原始行为；该修复属于无须 HTTP 请求的运行时缓解，彻底修复仍需升级官方补丁（[Elastic security advisory](https://discuss.elastic.co/t/391840) · [Upstream transport fix](https://github.com/elastic/elasticsearch/pull/161345)）。

### Base64 AVX-512 尾部越界防护（CVE-2026-114938）

[`Base64HookModule`](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/asm/Base64HookModule.java)跨 JDK 8、11、17、21 和 25 对 `java.util.Base64$Decoder.decode0([BII[B)I` 插桩。在原生 x86-64 AVX-512 stub 发生尾部下溢越界写之前，`Base64DecodeDetector.isBase64TailUnderflowCandidate` 执行零分配算术检查（非 MIME、长度 `>= 65`、`1 <= (length & 63) <= 3`、`1 <= padding <= 2`、`padding <= remainder`、严格 Base64 字符集）。命中输入即使在 HTTP 请求之外也会被阻断，且仅记录长度、填充、余数与字符集元数据，绝不记录原始输入字节。

### JWT 拒绝与过滤器分发

DataEase 社区认证过滤器在捕获签名或算法拒绝异常后仍可能把请求放行给下游 Servlet 链。产品规则记录过滤器所选凭据及验签结果，并在分发调用处核对原始请求与链（重试成功会清除待决拒绝，事件不记录凭据值，[DataEase filter source](https://github.com/dataease/dataease/blob/v2.10.7/sdk/common/src/main/java/io/dataease/auth/filter/CommunityTokenFilter.java)）。

### 进程启动

在受支持的 OpenJDK 启动路径上，Agent 在 `ProcessImpl.start` 处检查已定型的参数数组，早于操作系统真正启动该阶段或打开重定向文件，避免重复读取应用可变列表，并逐级检查管道每个阶段。事件记录公开 API 与参数个数；直接反射调用归入需显式选中的 `command_reflect` 策略（[JDK process builder](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/ProcessBuilder.html)）。

对于常见进程指标，Agent 会区分直接工具参数与内联 shell 源码：识别非交互 `sh`/`dash`/`bash` 的 `noexec` 选项与简单 `-c` 单条命令中的引号、转义、注释及 `echo`/`printf` 字面输出；对 Windows `cmd` 和 PowerShell 识别内联命令操作数并排除字面量与注释（[cmd command modes](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd) · [PowerShell command modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh)）。Agent 还会检查直接网络工具的目标域名是否命中回连域名清单；生成脚本规则在无类型临时输出中判断请求输入是否位于代码位置。

### Plot 输出流

Agent 在文件打开成功后将 plot 文件名与输出流关联（跟随跨线程使用），在 JDK 原生写调用处检查字节数组切片与单字节写入，查找普通引号标签与注释之外的小写 plot 指令。遇到并发覆盖、追加打开或通道写入导致前文不确定时，从下一个行边界恢复匹配（[Gnuplot quoting](https://gnuplot.info/docs_6.1/loc4437.html)）。

### 宿主机文件读取

在受支持的 OpenJDK Unix 构建上，文件读取 hook 在操作系统打开文件前检查通道工厂所选路径与读标志（覆盖同步与异步文件通道，不误伤读属性、读软链目标或 ZIP 文件系统条目）。对请求选中的宿主机路径会解析符号链接并比对受保护文件规则（遵循 NIO 末尾链接策略，输入流与随机访问文件在路径打开处检查）。策略可显式选中 `readFile_userinput` 与 `readFile_outsideWebroot`；系统 hosts 文件仅在路径由请求提供时才算命中，因为类库自身也会读取它（[JDK file channel access modes](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/channels/FileChannel.html)）。CXF Aegis 包读取将本地引用与所建 Activation 数据源绑定并在实际打开文件时决策（[XOP package references](https://www.w3.org/TR/xop10/#xop_href)）。

### Windows 文件流

在可写 Windows 文件打开处，Agent 对显式命名的默认数据流应用基础文件常规策略；可通过显式选中 `writeFile_NTFS` 监控或阻断命名数据流写入（覆盖输出流、可写随机访问文件与 Windows NIO 分发器，[Windows file streams](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams)）。

### 宿主机写入与归档条目

宿主机文件与生成脚本写入检查按目标文件系统区分虚拟归档成员与宿主机路径。Agent 从 ZIP 输入流与 `ZipFile` 获取存储的成员名（不触发业务重写的 `getName()`），关闭读取器时清理待决观测；Unix 通道 hook 结合待决归档名在打开前检查可写标志与 Linux 目录描述符。

脚本写入规则（[`ScriptFileWrite`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ScriptFileWrite.java)）仅在 Tomcat 自身执行部署操作期间、且仅限该操作目标目录下放行 Tomcat 自身的部署写入：对 `ExpandWar.expand(Host, URL, String)` 与 Jasper `Compiler.compile(boolean, boolean)` 植入每线程作用域（[`ContainerDeploymentVisitor`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ContainerDeploymentVisitor.java)），由 [`ContainerDeployment`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ContainerDeployment.java) 校验非 Web 应用类加载器身份与容器类型，从而允许任意位置 `appBase` 的正常 WAR 解包与 JSP 编译，同时照常拦截同过程写向他处、返回后或子线程写入的脚本。

### 宿主机文件删除

启动 JVM 时可通过 `-Dohmyrasp.file.delete_root=/absolute/allowed/directory` 检查源自该根目录下的请求驱动文件删除（其他目录的任务保持原有行为；未配置根目录时相对路径含 `..` 单独不触发）。在 Linux 上，NIO 删除在底层移除操作处解析父目录（保留末尾符号链接，支持目录描述符相对删除），解析结果逃逸根目录时可阻断；前置路径归一化、描述符不可用、缺少请求数据，以及检查与原生删除之间的文件系统重命名不在本规则保障范围内。还可以用 `log` 动作显式监控 `deleteFile_userinput` 精确绝对路径。

### 宿主机目录列举

`File` hook 在名称返回给调用方或文件名过滤器前检查列举结果；受支持的 OpenJDK NIO 提供者在打开目录流返回应用前检查并关闭被拒流。默认规则要求同时具备请求选中的目录（或穿越根）与受保护宿主机目录。在 Unix 上，安全目录流通过属性视图比对目录身份；懒遍历保留发起请求并在实际枚举时决策。策略可显式覆盖普通路径、仅位置与反射分发（[JDK directory streams](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/file/SecureDirectoryStream.html)）。

### HTTP 传输证据

JDK `URLConnection` hook 在响应缓存选择之后、写出请求之前两次检查 HTTP/HTTPS 目标（覆盖复用连接；仅创建或配置连接对象不触发）；JDK `HttpClient` hook 跨异步执行与后续交换跟踪提交。真实传输事件记录阶段并省略出站查询串、用户信息与片段（[Java URL connection semantics](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/URL.html#openConnection())）。

默认请求关联规则利用 JDK 已解析的直连套接字地址或直连路由比对内部地址（IPv6 按字节比对并保留 zone ID，不发起额外 DNS 查询），同时覆盖受保护本地管理路径；另可显式选中 `ssrf_userinput` 覆盖更广泛目标。自动重定向在原 HTTP 操作内复核，HTTP/2 连接池在预留流前检查直连地址。内置 JDK FTP 处理器在尝试连接时检查（创建/配置安全），自定义 FTP 处理器在工厂执行前检查。

### SSRF 启发式检查

`detectUrl` 与 `detectXmlAttachmentReference` 检查：

- **云元数据端点**：采用 [NetworkHost](../java-agent/shared/src/main/java/io/ohmyrasp/agent/net/NetworkHost.java) 共享地址分类（固定 DNS 解析器地址视为普通目标）。
- **危险协议：** `ldap`、`rmi`、`file`、`jar`、`dict`、`gopher`、`sftp`、`tftp`
- **RFC-1918 内网地址段：** `10.x`、`172.16-31.x`、`192.168.x`
- **已知 DNS 回连域名：** `ceye.io`、`dnslog.cn`、`burpcollaborator.net` 等（共享策略见 [CallbackDomain.java](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/general/CallbackDomain.java)）
- **IP 混淆形式：** 回环与内网地址的十进制（`2130706433`）、十六进制（`0x7f000001`）与八进制（`0177.0.0.1`）编码

### 响应侧数据泄露检测

`response_dataLeak` 与 `xss_echo` 通过 `ResponseHookModule` 挂载到容器响应输出点（Tomcat `OutputBuffer`、Jetty `HttpOutput`、Undertow `ServletOutputStreamImpl`），并受 O(1) volatile 开关 `AgentRuntime.isResponseInspectionEnabled()` 保护：无活跃策略显式选中时立即返回、零缓冲、零分配。

显式启用 `response_dataLeak` 时，Agent 每请求最多缓存 64 KiB 文本输出（跳过二进制媒体类型），对 HTML、JSON 和 XML（含结构化子类型）检测以下格式：

- **中国居民身份证号：** 18 位格式加校验码验证
- **中国大陆手机号：** 对照运营商号段表校验
- **银行卡号：** Luhn 算法校验（不区分卡组织）

`xss_userinput` 需由策略显式选中。对于 `response_dataLeak` 与 `xss_echo`，事件与阻断异常会省略请求字段与命中原文，只保留标识符类别或反射依据。显式启用 `xss_echo` 时，会在响应 flush 时检查 HTML/XHTML 是否原样回显含标记语言的请求参数。

### 其他已接入的运行时 sink

- **文件重命名、链接与 WebDAV 变更（`rename_webshell`、`link_webshell`、`fileUpload_webdav`）：** `FileHookModule` 插桩 `File.renameTo`、`Files.move`、`Files.createLink` 与 `Files.createSymbolicLink`（处理反向 `(link, existing)` 参数顺序），HTTP 入口检查 WebDAV `MOVE`/`COPY` 的 `Destination` 头；重命名与链接规则仅在 HTTP 请求内或受保护脚本目标上激活。
- **Windows UNC 原生库加载（`loadLibrary_unc`）：** `NativeLibraryHookModule` 插桩 `Runtime.load0`，检查 Windows UNC 路径（`\\server\share`、`//server/share`、`\\?\UNC\server\share`）并排除本地设备命名空间（`\\.\...`、`\\?\C:\...`）。
- **OGNL、通用表达式与正则策略（`ognl_runtime`、`expression_runtime`、`eval_regex`、`sql_regex`、`sql_exception`）：** `ExpressionHookModule` 覆盖 AviatorScript、BeanShell、QLExpress 及 OGNL 运行时原语；`SqlHookModule` 插桩 `SQLException.<init>` 并关联线程最近 SQL。`eval_regex`、`sql_regex`、`sql_exception` 在策略加载时预编译，仅在显式选中时生效。
- **Servlet include（`include_protocol`、`include_userinput`）：** `IncludeHookModule` 插桩 Tomcat `ApplicationDispatcher`、Jetty `Dispatcher`（9.4 至 12 EE11）、Undertow `RequestDispatcherImpl` 与 JSTL `ImportSupport.setUrl`；外部协议及穿越 `/WEB-INF/`、`/META-INF/` 或受保护文件默认触发，普通本地视图名需显式策略。
- **Java Webshell 行为规则（`webshell_ld_preload`、`webshell_command`、`webshell_eval`、`webshell_file_put_contents`、`webshell_callable`）：** `ProcessHookModule` 检查被修改的 `ProcessImpl.start` 环境变量映射中的 `LD_PRELOAD`/`LD_AUDIT`/`GCONV_PATH`/`DYLD_INSERT_LIBRARIES`（豁免原样继承自 `System.getenv(...)` 的值）；`webshell_file_put_contents` 检查经 `Files.write`/`Files.writeString` 写入的请求控制服务端脚本；`webshell_command`、`webshell_eval` 与反射 `webshell_callable` 在已编译 JSP 栈（`org.apache.jsp.*`、`jsp_servlet.*`、`com.ibm._jsp.*`）下默认触发，在普通应用栈需显式策略选中。

### 运行时 Java 编译

`java_compile_runtime` 检查请求交给 Java 编译器的源码文本：覆盖 `JavacTool.getTask` 编译单元与 Janino（commons-compiler 2.7 及以上）的 `Cookable.cook(String fileName, String source)`。编译检查对应用提供的编译单元的影响见[读取应用对象的 hook](agent.zh-CN.md#读取应用对象的-hook)。对 Janino，仅 `Reader`/`InputStream`、数组形式或快速求值工厂以及 2.5 及更早的 `org.codehaus.janino.Cookable` 不会被检查。

### 日志写入前脱敏

写入 NDJSON spool 或 `stderr` 之前，检测器与 `JsonEventLogger` 会脱敏敏感字段：

- `JsonEventLogger` 遮蔽敏感 HTTP 请求头（`authorization`、`cookie`、`set-cookie`、`x-api-key`、`api-key`、`x-auth-token`、`access-token`、`refresh-token`、`id-token`）、敏感参数（`password`、`token`、`secret`、`apikey`、`credential` 及变体）与可执行源码参数（`script`、`source`、`command`、`cmd`、`payload`、`template`、`expression` 及变体）。
- Agent 在写出或上报前清除检测明细 URL 中的凭据（[`Redaction.redactedUrls`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/util/Redaction.java)）：包括 `@` 前的用户信息、Oracle `user/password@`，以及查询串、片段和 JDBC URL `;` 分隔属性中的凭据参数，保留其余 URL 作为证据（例如 `jdbc:h2:mem:r;PASSWORD=[redacted];INIT=RUNSCRIPT FROM 'http://...'`）；MySQL 规则（`jdbc_mysql_deserialization`）仅记录驱动、首个主机和触发选项。
- Multipart 上传文件名中的表达式载荷仅记录 `length=N` 与 `engine=X` 元数据。

## 真实漏洞验证

### JDK 与 Tomcat 兼容矩阵

Servlet hook 同时覆盖 `javax.servlet` 与 `jakarta.servlet`，因此同一个 Agent JAR 覆盖 Tomcat 8.5 到 11。ASM 重定位至 `io.ohmyrasp.agent.shaded.asm`，不与应用自带 ASM（如 Struts2 内的 ASM 3.3）冲突。`java-agent/acceptance/runtime/` 中的兼容性套件运行下列组合，命令见 [`agent.zh-CN.md`](agent.zh-CN.md#对比靶场与验收验证)。

| JDK | Tomcat 版本 |
|---|---|
| Java 17、21 与 25 | Tomcat 11、10.1、9 |
| Java 11 | Tomcat 10.1、9 |
| Java 8 | Tomcat 10.0、9、8.5 |

按 JDK 统计的验收场景数见自动生成的 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)。

### 代表性 CVE 实机验收

下表列出在真实 Docker 容器上端到端验证的代表性 Vulhub 场景（完整清单见 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) 与 [`vulhub-coverage.md`](development/vulhub-coverage.md)）：

| CVE / 公告 | 目标应用 | 实测 JDK |
|---|---|---|
| CVE-2021-44228（Log4Shell） | Solr JNDI 查找 | Java 8 |
| CVE-2017-18349、1.2.47 绕过 | Fastjson `@type` | Java 8 |
| CVE-2016-4437（Shiro 默认密钥） | Apache Shiro | Java 8 |
| CVE-2010-3863、CVE-2020-1957（路径穿越） | Apache Shiro | Java 8 |
| Struts2 OGNL 公告（S2-001 起） | Apache Struts2 | Java 8 / 17 |
| CVE-2022-22965（Spring4Shell） | Spring MVC / Tomcat | Java 8 |
| CVE-2022-22947 | Spring Cloud Gateway SpEL | Java 8 |
| CVE-2023-46604 | Apache ActiveMQ OpenWire | Java 11 |
| CVE-2021-21351、CVE-2021-29505 | XStream gadget | Java 8 |
| CVE-2020-14882/14883、CVE-2017-10271 | Oracle WebLogic | Java 8 / Java 6 legacy |
| CVE-2022-24816、CVE-2023-25157、CVE-2024-36401 | GeoServer | Java 17 |
| CVE-2024-56511、CVE-2025-32966、CVE-2025-49001 | DataEase | Java 21 |
| CVE-2019-3396、CVE-2021-26084、CVE-2022-26134、CVE-2023-22515、CVE-2023-22527 | Atlassian Confluence | boundary script（`unknown`） |

## 误报评估方法

对正常业务流量的精度通过多层门禁保障：

1. **对抗性正常语料库（[`FpReport.java`](../java-agent/scripts/FpReport.java)）：** 用真实易误碰的正常样本（SQL/ORM CTE 与窗口函数、CMS 富文本与安全文档、OS/DevOps 命令、出站 URL、文件读写删归档、框架启动与类加载、反序列化类、SpEL/OGNL/XPath 表达式、JNDI/DNS 查找、上传、JDBC URL、短参数碰撞、请求体与 Base64 解码）直接驱动检测器类；按类别统计见自动生成的 [`FALSE-POSITIVE-REPORT.md`](../java-agent/docs/FALSE-POSITIVE-REPORT.md)，强制不变量为零误报。
2. **真机 JVM 打包 Agent 回放（[`benign-app-replay`](../java-agent/probes/benign-app-replay/check.py)）：** 将打包后的 Agent JAR 以严格 `block` 模式挂载到真实的 `javax.servlet` + `jakarta.servlet` 回放应用中，执行 HTTP 请求、文件 I/O、Zip 解压、XML/XPath、出站 HTTP、`ObjectInputStream`、Base64 与正常子进程，在矩阵中的每个 JDK 上断言零误报、零应用错误且延迟开销有界。
3. **线上到离线反馈闭环：** 运维人员可从控制平面（`POST /api/v1/events/{event_id}/export-case`）或宿主机守护进程（`GET /api/events/export-cases`）导出回归用例。守护进程会对识别出的凭据脱敏；控制平面只保留检测器的输入，并保持原样以便重现判定，分享前请先检查。随后通过 [`scripts/import_feedback.py`](../scripts/import_feedback.py) fail-closed 导入，再通过 [`scripts/cve_loop.py`](../scripts/cve_loop.py) 执行四阶段红/蓝/验证工作流。

对于 `InitialContext.lookup` 与 `lookupLink`，Agent 检查 JDK 用于选择 URL 协议的命名组件（本地绑定含类 URL 显示名不会误报，已安装的 context factory builder 本地处理时跳过 URL 选择；在 `block` 模式下远程协议策略同样覆盖有意发起的 LDAP 目录查询）。

**边界说明：** 上述语料是手工构造正常样本上的回归精度检查，不能直接等同于生产环境误报率。生产流量可能包含该语料未覆盖的中间件包装、自定义编码或 ORM SQL。

旧版 `beforeFileRead(String)` 回调可能收到完整 URI，[file-read 探针](../java-agent/probes/file-read/check.py)将其关联 URI 决策与[普通文件系统用例](../java-agent/rules/cases/readFile_userinput_http.toml)分开校验。

## 已知限制

- **JVM 类路径优先于 Agent JAR：** JVM 将 `-javaagent` JAR 追加在应用类路径末尾并按类名加载入口类。若应用类路径中存在与 Agent 同名的类会先被加载，因此控制 JVM 类路径或参数的用户可替换或禁用 Agent，包括锁定的 `ohmyrasp.jar`：若类路径上有 `ohmyrasp-agent-all.jar`，则由它按自身配置启动。`lock_config` 防护的是 JVM 参数覆盖，而非类路径抢占。详见[选择要挂载的 JAR](agent.zh-CN.md#选择要挂载的-jar)。
- **不支持 Java 6 与 7：** Agent 面向 Java 8 及以上；在 Java 6 或 7 上会打印跳过行并在无保护下启动（[选择要挂载的 JAR](agent.zh-CN.md#选择要挂载的-jar)）。验收矩阵中的 `java6-legacy` 与 `java7-legacy` 仅记录历史利用基线，不代表 Agent 阻断。
- **Confluence 初始化边界：** Confluence 需要交互式许可证向导，无法无人值守启动容器，`acceptance/vulhub/confluence/setup-boundaries.sh` 仅探测预期初始化边界。
- **在 Servlet 之外处理的请求：** Agent 从 `HttpServlet.service` 或 WebFlux 的处理入口起才认得一个请求。在此之前运行的代码没有请求，例如 Filter 或 Struts 2 的 action；不用 Servlet 提供 HTTP 服务的应用也没有请求。依赖请求输入的规则在那里不会命中，[仅请求内](#请求之外)的命中只记录；依据参数或调用栈的规则照常判定。
- **Agent 拦不下的 Vulhub 攻击：** [Vulhub 账本](development/vulhub-coverage.md#not-blocked-yet)中有七个攻击会成功：
  - **Tomcat CVE-2020-1938（Ghostcat）：** `request_forged_include_attribute` 读取请求列出的属性。经 AJP 传来的属性不在 Tomcat 列出的名单里，只有按名称去取时才会返回。
  - **ActiveMQ CVE-2022-41678 的 Log4j2 载荷：** Log4j2 用 `RandomAccessFile` 写出 JSP，而 `writeFile_script` 检查输出流和 `Files` 的方法。同一 CVE 的 Java Flight Recorder 载荷经过 `Files`，会被阻断。
  - **Flink CVE-2020-17518：** Flink 用 `File.renameTo` 和 `../` 把上传文件移出原目录。移动只有在把图片、文本或归档文件变成服务端脚本时才算命中（`rename_webshell`）。
  - **Metabase CVE-2023-38646：** H2 从连接属性拿到 `INIT` 脚本，而 `jdbc_h2_init` 读取的是 JDBC URL。H2 随后编译触发器中的 JavaScript，而脚本引擎在 `eval` 处检查。Metabase 也不用 Servlet 提供 HTTP 服务，因此脚本启动的进程只会被记录。
  - **HugeGraph CVE-2024-43441：** REST 服务器不经过 Servlet 应答，因此 Agent 读不到用公开默认密钥签名的令牌。
  - **WebLogic CVE-2018-2894：** Web Service Test Page 由 Jersey 提供服务，Jersey 的 Servlet 不调用 `HttpServlet.service`，因此 Agent 不认得这个请求。Agent 也不检查 Jersey 读到的文件名，而 JSP 写入的目录不会被 `writeFile_script` 当作 Web 根目录。
  - **XXL-JOB 的 shell 任务：** 执行器用自己的 Netty 服务器应答，任务不在 Agent 认得的请求里。用 shell 运行一个脚本文件本身不算命中。
- **被 Agent 误拦的正常操作：** 在 block 模式下，下面每一种都可能让不挂 Agent 时正常的应用出错。有十个 Vulhub 脚本[因此失败](development/vulhub-coverage.md#harmless-findings)。
  - **放在 `/root/`、`/etc/` 或 `/proc/` 下的 JAR：** JVM 读取 JAR 时会打开它的 `file:` URL，而在请求期间，`ssrf_protocol` 会阻断指向这些目录的所有 `file:` URL。在 Java 8 上，处理请求时无法从这样的 JAR 加载任何类；在 Java 11、17 和 21 上，`URLClassLoader`（例如 Web 应用的类加载器）同样如此；在所有版本上，读取 JAR 内的资源也会被阻断。请把应用的 JAR 放到别的目录，例如 `/opt`。
  - **URL 中有未编码空格或其他 `java.net.URI` 不接受的字符的 JAR：** `ssrf_obfuscate` 会把这个本地 URL 当作格式错误的出站 URL。请求期间阻断，其他时候只记录。Liferay、Karaf 等 OSGi 容器会用这样的 URL 打开 bundle。请把 JAR 放在名称不含空格的目录中；如果 URL 由容器自己生成，请在控制文件中关闭这条规则，但 Agent 也就不再报告出站 URL 中经过混淆的主机地址。
  - **Liferay 中嵌套很深的 include：** 只有当容器的 dispatcher 出现在 Agent 读取的 48 个调用栈帧内时，`request_forged_include_attribute` 才放行 include。Liferay 自身的 include 嵌套更深，因此页面的一部分会被阻断。请在那里关闭这条规则：在[控制文件](agent.zh-CN.md#操作模式)中写入 `"algorithms": {"request_forged_include_attribute": false}`。
- **请求体覆盖缺口：** 详见[请求体](#请求体)。未覆盖情形包括：应用从未读取的请求体、起始位置超过 8192 字节的字段、multipart/二进制/未知类型/带 `Content-Encoding` 请求体、跨线程读取（如 `ReadListener` 或 `AsyncContext.start`）、非 Servlet 请求体（含 [Spring WebFlux 请求归因](#spring-webflux-请求归因)）、未读至 EOF 且后续无其他 hook 的分块体，以及第 16 个状态之后到读完之间的中间状态；Agent 在 `HttpServlet.service` 处进入请求，因此不记录 Filter 在 `chain.doFilter` 前直接读取的请求体，也看不到重写 `service` 且不调用父类方法的 Servlet。
- **请求体有意保留的限制：**
  - 请求体上的阻断不会直接终结请求，捕获异常且不再读流的应用代码可继续执行，由后续 sink hook 独立决策。
  - `synchronized` 读方法在决策、上报与设置重定向期间仍持有监视器锁。
  - 解码器与宽松 JSON 读取不保证与所有应用解析器完全一致。
  - `readLine` 统一以单个换行连接，不额外区分 `skip`/`transferTo`/`mark`/`reset`。
  - 扁平化的 JSON 键与叶节点与普通参数一样参与 sink 关联（仅 H2 控制台豁免区分请求参数）。
  - 带请求体的请求提交的 HTTP 交换在完成前会携带该请求的 URL。
  - 事件中引用的输入字段由 Agent 选取（操作数包含的最长输入值）。
  - `rule-cases` 的类加载守卫覆盖用例走到的解码与上报路径，其余首次使用依赖预加载清单。
  - `request-body.sh` 在单工作线程上校验状态与事件，不断言具体服务线程。
- **手工正常语料边界：** 零误报结果属于手工语料的回归检查，不可直接外推为生产误报率。
- **Vulhub 覆盖范围：** 验收广度覆盖 [`vulhub-coverage.md`](development/vulhub-coverage.md) 中的 Java/JVM 组件根，该范围外的中间件模式可能经过未插桩 sink。
- **区域 PII 范围：** `response_dataLeak` 仅覆盖中国身份证号、中国大陆手机号与 Luhn 有效银行卡号，美国 SSN、欧盟标识符等不在范围内。

## 覆盖率账本

Hook、检测器、算法签名与验收场景的详细表格维护在以下文档（英文）：

- [`java-agent/docs/DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)：自动生成的 hook 家族、检测能力、算法签名断言与验收矩阵
- [`java-agent/docs/FALSE-POSITIVE-REPORT.md`](../java-agent/docs/FALSE-POSITIVE-REPORT.md)：由 `FpReport.java` 生成的分类误报报告
- [`docs/development/algorithm-coverage.md`](development/algorithm-coverage.md)：算法级说明与场景备注
- [`docs/development/vulhub-coverage.md`](development/vulhub-coverage.md)：Vulhub CVE 追踪清单与边界分类
- [`deploy/shirudo/README.md`](../deploy/shirudo/README.md)：Shirudo Java upatch 独立打包与安全边界
