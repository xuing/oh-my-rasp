# OhMyRASP Java Agent

**语言：** [English](agent.md) | 简体中文

OhMyRASP 通过 `-javaagent` 与 ASM 字节码转换对运行中的 JVM（JDK 8、11、17、21 与 25）进行插桩，在进程内结合请求上下文和调用栈评估检测结果，同步执行阻断或放行决策，并将事件异步写入本地 NDJSON spool（独立锁定模式下则直接输出到 `stderr`）。

## 运行时线路与制品

下方每个 Gradle 子项目都会通过 ShadowJar 将 ASM（`asm` 与 `asm-commons`，版本见各 `agents/*/build.gradle.kts`）重定位到 `io.ohmyrasp.agent.shaded.asm` 下并打成自包含胖包，避免与业务应用自带的 ASM 副本（如 Spring CGLIB、Hibernate 或 Struts2）冲突。

| 线路 | 目标 JVM | 标准 Agent 任务与 JAR | Shirudo 独立版任务与 JAR |
|---|---|---|---|
| `agents/all`（通用） | 所有受支持 Java 版本；启动器自动选择匹配线路 | `:agents:all:agentAllJar`<br>`java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar` | `:agents:all:shirudoUpatchJar`<br>`java-agent/agents/all/build/libs/ohmyrasp.jar` |
| `agents/java21`（主线） | Java 21 与 25（`<= 65`） | `:agents:java21:agentJava21Jar`<br>`java-agent/agents/java21/build/libs/ohmyrasp-agent-java21.jar` | `:agents:java21:shirudoUpatchJar`<br>`java-agent/agents/java21/build/libs/ohmyrasp-java21.jar` |
| `agents/java17` | Java 17 与 21（`<= 61`） | `:agents:java17:agentJava17Jar`<br>`java-agent/agents/java17/build/libs/ohmyrasp-agent-java17.jar` | `:agents:java17:shirudoUpatchJar`<br>`java-agent/agents/java17/build/libs/ohmyrasp-java17.jar` |
| `agents/java11` | Java 11（`<= 55`） | `:agents:java11:agentJava11Jar`<br>`java-agent/agents/java11/build/libs/ohmyrasp-agent-java11.jar` | `:agents:java11:shirudoUpatchJar`<br>`java-agent/agents/java11/build/libs/ohmyrasp-java11.jar` |
| `agents/java8` | Java 8（`<= 52`） | `:agents:java8:agentJava8Jar`<br>`java-agent/agents/java8/build/libs/ohmyrasp-agent-java8.jar` | `:agents:java8:shirudoUpatchJar`<br>`java-agent/agents/java8/build/libs/ohmyrasp-java8.jar` |

所有线路均使用 `JavaLanguageVersion.of(25)` 编译，并分别将 `options.release` 设为 `21`（`agents/java21`，服务 JDK 21 和 25）、`17`、`11` 或 `8`。各线路共用的类与启动器位于 `:shared` 模块（`java-agent/shared/`），以 `--release 8` 编译一次，因此每个 JAR 里都携带相同的 Java 8 字节码。`agents/all` 本身不编译代码，只将四条线路与一份共享类、一份重定位 ASM 打包在一起。所有 Agent JAR 均不声明 `Boot-Class-Path`：每条线路的入口类会把自己所在的 JAR 追加到引导类搜索路径，从而使 OpenJDK 8 引导搜索在 1024 字节的 `JAVA_TOOL_OPTIONS` 限制下也能直接使用封装路径 `/run/shirudo-java/ohmyrasp-java8.jar`。每个线路 JAR 还包含由 [`gradle/preload-index.gradle.kts`](../java-agent/gradle/preload-index.gradle.kts) 生成的 `META-INF/ohmyrasp/preload/<module>.txt`，列出该模块类、`:shared` 类（主线只列自身可达的 `:shared` 类）以及所用的 ASM 类，线路会在安装任何 hook 之前预加载并初始化它们（通用 JAR 同时包含四份清单）。`verifyPreloadLists` 会拒绝缺少对应预加载清单的 JAR。

Gradle 与 JDK 25 构建镜像固定在 [`java-agent/Dockerfile`](../java-agent/Dockerfile) 中以保证构建可复现。按与 CI 相同的方式从 Dockerfile 解析镜像：

```bash
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' java-agent/Dockerfile)"

# 构建标准主线 Agent + 运行单元测试与检查
docker run --rm -v "$PWD/java-agent":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon clean check :agents:java21:agentJava21Jar

# 构建并校验全部 Shirudo 独立 upatch JAR
docker run --rm -v "$PWD/java-agent":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon \
  :agents:java8:verifyShirudoUpatchJar \
  :agents:java11:verifyShirudoUpatchJar \
  :agents:java17:verifyShirudoUpatchJar \
  :agents:java21:verifyShirudoUpatchJar \
  :agents:all:verifyAgentAllJars
```

`shirudoUpatchJar` 接受可选 Gradle 属性 `-PshirudoMode=block|monitor`（默认 `block`）与 `-PshirudoLockConfig=true|false`（默认 `true`）；通用 `:agents:all:shirudoUpatchJar` 还接受 `-PshirudoOutsideRequest=block|log`（默认 `block`），烘焙为 `outside_request`（见[请求之外](detection.zh-CN.md#请求之外)）。`verifyShirudoUpatchJar` 任务会校验 `< 16 MiB` 体积上限、`Premain-Class` 与 `OhMyRasp-Shirudo-Upatch: true` 清单头、烘焙的 `META-INF/ohmyrasp-shirudo.properties`、类文件主版本上限、不含 `module-info.class` 与 `META-INF/versions/`，以及 `ohmyrasp-java8.jar` 不含 `Boot-Class-Path`。回溯线路还提供 `verifyJava{8,11,17}AgentBytecode`。对于通用包，`verifyAgentAllJars` 按所属模块校验每个类的类文件版本（启动器、共享类与 ASM 必须可在 Java 8 上加载）、16 MiB 上限及 `ohmyrasp.jar` 内唯一的属性文件；`verifyAgentAllInputs` 会在不同模块存在同名但内容不同的类时失败。`check` 任务会执行以上全部校验。

### 选择要挂载的 JAR

在任何受支持的 Java 上，直接挂载通用 JAR `ohmyrasp-agent-all.jar`（Shirudo 独立部署则使用 [`deploy/shirudo/`](../deploy/shirudo/README.md) 中的 `ohmyrasp` 包，即 `ohmyrasp.jar`）。每种 Agent JAR 都带有自己专属的 `Premain-Class` / `Agent-Class` 入口类（由 `java-agent/shared/src/entryGenerator` 在构建期生成为 Java 5 字节码）：通用包为 `io.ohmyrasp.agent.launch.UniversalEntry`，按线路拆分的包为同包下的 `PrimaryEntry`、`Java17Entry`、`Java11Entry` 和 `Java8Entry`。因为 JVM 按类名加载 `Premain-Class`，各 JAR 使用独立入口类名可避免第二个 JAR 误跑第一个 JAR 的类。入口类将自身传给启动器，启动器打开该类所在的 JAR、读取 `java.specification.version`，并按以下顺序启动第一条存在于该 JAR 且版本范围覆盖当前 JVM 的线路：

| 线路 | 线路入口类 | 运行范围 |
|---|---|---|
| 主线（`agents/java21`） | `io.ohmyrasp.agent.OhMyRaspAgent` | Java 21 及更高 |
| `agents/java17` | `io.ohmyrasp.agent.java17.OhMyRaspJava17Agent` | Java 17 及更高 |
| `agents/java11` | `io.ohmyrasp.agent.java11.OhMyRaspJava11Agent` | Java 11 及更高 |
| `agents/java8` | `io.ohmyrasp.agent.java8.OhMyRaspJava8Agent` | 仅 Java 8 |

因此通用 JAR 在 Java 21 和 25 上启动主线，在 17 上启动 Java 17 线路，在 11 上启动 Java 11 线路，在 8 上启动 Java 8 线路。在中间或更高版本（如 18 或 26）上它会按上表选中对应线路而不额外提示；自动化探针覆盖 8、11、17、21 和 25。低于 Java 8 或 Java 9、10 上不会启动任何线路。按线路拆分的 JAR 仍可在其版本范围内启动自身线路，例如 Java 17 JAR 也可在 Java 21 和 25 上启动。

无论是 `premain` 还是后续的 `agentmain` 动态挂载，每个 JVM 只启动一条线路。启动器在 `io.ohmyrasp.agent.launch.AgentLauncher` 的静态字段中维护状态：未设置、`starting`，随后变为 `installed:<line>` 或 `failed:<line>`。同一个 JVM 可能多次定义该类（线路把 JAR 追加到引导搜索路径后，引导加载的入口会解析出自己的副本），因此启动器会在全局共享锁保护下通过 `Instrumentation.getAllLoadedClasses()` 读取所有已加载定义的状态。它还会把状态发布为系统属性 `ohmyrasp.agent.state`、把已启动线路发布为 `ohmyrasp.agent.line` 供运维和探针读取，但绝不回读这些系统属性，因此命令行传参无法伪造状态。

启动器绝不中止 JVM。遇到以下任一情况时，它只向标准错误输出一行 JSON，应用照常启动：

- **JAR 内没有匹配当前 Java 版本的线路**（例如把单线路 JAR 挂到了不支持的 JVM，或在 Java 9、10 上挂载任意 JAR）。状态保持未设置，后续匹配的 JAR 仍可启动。
  `{"event":"ohmyrasp-agent-skipped","reason":"unsupported-java","java_version":"25.0.1","lines":"java8","jar":"ohmyrasp-agent-java8.jar"}`
- **Java 6 或 7。** 入口类是类文件版本 49（Java 5）可正常加载，但启动器是 Java 8 字节码。入口类捕获错误并自行打印跳过日志（包含 Java 规范版本、自身类名与异常类），JVM 在无保护下启动。
  `{"event":"ohmyrasp-agent-skipped","reason":"unsupported-java","java_version":"1.6","entry":"io.ohmyrasp.agent.launch.Java8Entry","exception":"java.lang.UnsupportedClassVersionError"}`
- **已有线路正在启动或已启动**（例如 Shirudo 和命令行同时添加了我们的 JAR，或 `-javaagent` 之后又执行动态 attach），避免两条线路重复插桩同一个 JVM。
  `{"event":"ohmyrasp-agent-skipped","reason":"already-active","java_version":"25.0.1","state":"installed:primary"}`
- **线路启动过程中抛出异常**（包括 `LinkageError`）。此时防护处于未激活或不完整状态，后续任何 JAR 或 attach 均不再覆盖启动，并输出 `"reason":"earlier-start-failed"`。
  `{"event":"ohmyrasp-agent-start-failed","line":"java8","protection":"inactive or incomplete","java_version":"1.8.0_472","exception":"java.lang.NoClassDefFoundError","message":"..."}`

如果类路径上同时存在两个包含同一线路的 JAR，该线路的类及其读取的烘焙 `META-INF/ohmyrasp-shirudo.properties` 来自类路径上靠前的那个 JAR：线路入口类按名称经系统类加载器加载，两个属性读取器都通过该类的 code source 定位属性文件。需要由 `ohmyrasp.jar` 主导时请最先挂载它。应用类路径上的同名属性文件绝不会被读取。但是，应用类路径上若存在包含我们入口类或线路类的 JAR，会优先于追加在类路径末尾的 `-javaagent` JAR 被加载，因此控制 JVM 类路径或启动参数的人可以替换或禁用 Agent，包括锁定的 `ohmyrasp.jar`（见[已知限制](detection.zh-CN.md#已知限制)）。`java-agent/probes/` 下的 `launcher` 探针会在运行时矩阵的每个 JDK 上验证这些情形。

## 架构与模块布局

### 主线模块（`agents/java21`）

源码位于 `java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/`：

- **`OhMyRaspAgent`：** `premain` / `agentmain` 入口。将 Agent JAR 追加到引导类加载器搜索路径（`Instrumentation.appendToBootstrapClassLoaderSearch`），再在引导加载器（`ClassLoader == null`）上反射调用 `BootstrapAgent.start` 并传入该 JAR，使 `ProcessBuilder`、`Base64$Decoder` 等 JDK 类可直接解析 hook 类。调用前会检查注入代码所调用的类（`OhMyRaspHooks`、`HookActivation`、`DeserializationGuard` 等）通过自身加载器是否解析为引导定义；若 Agent JAR 同时位于应用类路径且应用在挂载前已使用其中某个类，启动会在任何初始化前直接失败并指出类名和加载器。启动失败会原样传回启动器，而不包装为反射异常。JVM 无法把已追加的 JAR 从引导搜索路径移除。
- **`BootstrapAgent`：** 每个 JVM 仅允许一次启动，首次调用获得启动权，其余并发或后续调用（含绕过启动器的直接调用）直接失败而不改动任何状态；在 JVM 退出阶段的 shutdown hook 中启动也会立即失败。启动过程读取 JAR 内的预加载清单并确认清单中每个类都在 JAR 内，随后依次启动 `AgentRuntime`、启动 `JsonEventLogger`（先注册 shutdown hook 再启动写线程）、以暂挂模式开启[未生效 hook 报告](#未生效的-hook)、初始化 hook 静态状态、加载并初始化清单上其余全部类（`Preload`）、运行 `Warmup`，最后才注册 `OhMyRaspTransformer` 并重转换已加载的目标类。没有任何 hook 会在请求线程上启动写线程、注册 shutdown hook 或首次加载我们的类。

  注入代码调用的每个入口（`OhMyRaspHooks`、`DeserializationGuard`）第一条指令就是读取一个 volatile 标志 `HookActivation`：关闭时立即返回与未插桩代码等价的结果。该标志仅在启动提交的最后一步（打印启动行之后）才打开，因此在启动过程中被转换的类在提交前不会触发任何行为。提交之后才会创建 hook-miss 报告的工作线程。

  提交前任何一步失败（清单缺失/为空/不可读、类加载或初始化失败、JVM 正在退出、注册 transformer 后出错）都会逐项回滚，且单步回滚失败不会跳过后续清理：标志保持关闭、清空 hook-miss 队列、移除 transformer、清空并停止事件写线程（不阻塞在满管道上）、移除 shutdown hook、停止控制文件轮询线程，最后在我们的线程全部退出后对本次重转换过的类再次重转换以还原字节码。此时启动器报告 `ohmyrasp-agent-start-failed`，不遗留活跃 hook、transformer 或后台线程。
- **`hook/Warmup`：** 在注册 transformer 之前，用内存常量输入对每条请求都会经过的入口跑一遍预热：Servlet 入口与退出、POST 请求体读取 hook 对、接收语句的 JDBC 入口以及反序列化过滤器包装器。这样 lambda 链接和 JDK 流类加载都会在启动阶段完成，而不是落在第一个请求线程上。预热运行在独立的短生命周期线程 `ohmyrasp-warmup` 上（不继承启动线程的 `ThreadLocal`），所有输出都导向空日志器（不产事件、不产遥测、不写 `stderr`）。超过 10 秒或线程被中断时立即终止；不读文件、不建 socket、不启进程；关闭检测时直接返回。
- **`asm/`（`HookRegistry`、`OhMyRaspTransformer`、`HookClassVisitor`、`SqlCallsiteClassVisitor`、`*HookModule`）：** `HookRegistry.defaults()` 注册全部 `HookModule` 实现（模块清单见自动生成的 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)）。`OhMyRaspTransformer` 跳过 Agent/ASM/反射内部类和非目标 JDK 类（`isJdkClass(name) && !registry.isDirectTarget(name)`），使用 `ClassReader.EXPAND_FRAMES` 展开栈帧、以 `COMPUTE_MAXS` 重写调用点，若无修改则返回 `null`。
- **`detect/`：** 每个规则家族对应一个检测器类，暴露供 hook 调用的 `detect*` 方法，涵盖特征分类、请求参数子串关联（`RequestContext.hasParameterIn`）、`StackWalker` 栈帧检查、六重路径混淆解码、SQL 语法分析与 CVE-2026-114938 Base64 尾部越界检查。`DetectorEngine` 按固定的首命中顺序运行 HTTP 请求检测链。各类证据对应的实现见[主线检测器布局](detection.zh-CN.md#主线检测器布局)与 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)。
- **`hook/`（`OhMyRaspHooks`、`DeserializationGuard`、`OhMyRaspBlockException`）：** 供插桩字节码调用的静态入口。管理 `ThreadLocal<RequestContext>`、评估 `AgentPolicy`、应用 `AgentRuntime` 的运行模式、`outside_request` 与单算法开关、记录检测事件，在活跃 Servlet 响应上重定向到 `/rasp/blocked`，并在阻断时抛出 `OhMyRaspBlockException`。一旦判定阻断，即便事件记录或重定向失败也会照常抛出阻断异常。
- **`runtime/`（`AgentRuntime`、`DetectionMode`、`ShirudoDefaults`、`AgentOwnIo`）：** 持有控制状态、控制文件轮询线程（`ohmyrasp-control-poller` 守护线程）以及烘焙 `META-INF/ohmyrasp-shirudo.properties` 加载器。控制状态包括当前 `DetectionMode`（`off`、`monitor`、`block`）、`outside_request`、单算法开关、修订号与已安装策略及其来源，作为不可变 `ControlState` 原子发布。`AgentOwnIo` 在当前线程上标记 Agent 自身的事件写入与控制文件读取，标记期间 hook 不上报也不阻断，避免日志或控制路径重入文件 hook（启动行和 `stderr` 错误信息除外；若应用替换了 `System.err` 并在其中做文件 I/O，则在标记线程上同样被忽略）。
- **`log/JsonEventLogger`：** 输出 NDJSON 检测事件与周期性 `hook_latency` 遥测（`latency_us`），同时脱敏敏感请求头、敏感参数与可执行源码参数。`request.query` 也会按 `&` 切分后对每一段做多轮解码检查并脱敏含敏感词的参数值（超过 8192 字符直接整段替换为脱敏标记）。文件目标使用有界 `ArrayBlockingQueue`（容量 `max(256, ohmyrasp.log.queue)`，默认 `8192`）配合后台写线程 `ohmyrasp-event-writer`。JVM 退出时 shutdown hook 最多等 500 ms 让 hook-miss 报告收尾并关闭，再关闭队列入队并最多等 2 秒让写线程排空，超出时间或退出后提交的事件计入丢弃计数，从而将阻塞输出对 JVM 退出的延迟限制在有界范围内。每批写入以单次追加写盘；`stdout` 日志目标仍被接受，但作为 `stderr` 的别名，Agent 从不写入标准输出；控制台输出持写锁执行。
- **`policy/`（`AgentPolicy`、`PolicyEvaluation`、`PolicyRule`、`SimpleJson`）：** 无外部 JSON 依赖地在本地评估下发的 JSON 策略规则。

### 回溯模块（`agents/java8`、`agents/java11`、`agents/java17`）

每条回溯线位于 `java-agent/agents/java{8,11,17}/src/main/java/io/ohmyrasp/agent/java{8,11,17}/`，仅依赖 ASM 与 `:shared`。三条线路的决策逻辑和运行时在 `:shared` 的 `io.ohmyrasp.agent.backport` 包中只维护一份（面向 Java 8 编译）：

- `OhMyRaspJava{8,11,17}Agent`：入口（`premain`/`agentmain`）与 transformer 注册。
- `Java{8,11,17}*Transformer`：覆盖 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) 中列出的算法签名。
- `Java{8,11,17}RaspHooks`：transformer 注入调用的目标类，每个公开方法都是一行转发到 `BackportHooks` 同名方法。
- `Java{8,11,17}RaspLine` 与 `Java{8,11,17}RaspBlockException`：线路描述符（`BackportLine`：规则前缀、属性名、环境变量名、线程名、日志前缀及阻断异常工厂）与阻断抛出的异常。
- `BackportHooks`（共享）：hook 与检测逻辑、每线程请求状态与事件序列化。
- `RaspRuntime`（共享）：仅使用 Java 8 API 对齐 `AgentRuntime` 与 `JsonEventLogger`，包含 `META-INF/ohmyrasp-shirudo.properties` 支持、异步文件 spool 与 `control.json` 轮询。

`BackportHooks` 与 `agents/java21` `detect/` 包之间的误报抑制一致性由 [`check-detector-parity.sh`](../java-agent/scripts/check-detector-parity.sh) 强制校验。

## 运行模式与配置

### 操作模式

1. **宿主机守护进程模式（默认）：** Agent 不发起跨主机网络连接，将 NDJSON 事件追加到 `/tmp/ohmyrasp-events.jsonl`，并每 `2000` ms（`control_poll_ms`，下限 `200` ms）轮询 `/tmp/ohmyrasp-control.json`，获取配套宿主机守护进程（[`../daemon/README.md`](../daemon/README.md)）写入的实时更新：
   ```json
   { "mode": "monitor", "outside_request": "block", "algorithms": { "sql_userinput": false }, "revision": 3 }
   ```
   这里的 `outside_request` 是宿主机本地设置；云端设置随策略里的 `config.hardening.outside_request` 传递，所有线路均会从 `"policy"` 成员读取它（回溯线只读策略里的这一个成员）。请求之外的上下文相关检测结果仅在双方均允许阻断时才阻断，任一方设为 `log` 即改为只记录（见[请求之外](detection.zh-CN.md#请求之外)）。策略携带的 `log` 会随策略撤回而失效。

   在 `agents/java21` 上，`control.json` 中的 `"policy"` 字符串字段会经 `AgentPolicy.parse` 解析并在内容变化时安装。若文档缺少 `policy`、为 null 或为空白，则会卸载由控制文件安装的策略（守护进程通过这种方式撤回策略），而程序化安装的策略保持不变。无法解析的策略文本不会产生任何更改，也不会被记为已应用。

   每条线路在每次轮询时都会读取控制文件，仅在内容与上次已应用内容不同时生效（不依赖文件修改时间）。只有格式合规的内容才会生效：不超过 1 MiB（与守护进程共享 [`limits.properties`](../java-agent/contracts/agent-daemon/control/limits.properties) 上限）、无 BOM 的严格 UTF-8、符合 RFC 8259 语法且嵌套深度不超过 64 的单个 JSON 对象；在 `agents/java21` 上还需通过 `SimpleJson` 64 位整数校验。`mode` 仅从顶层读取，半截写入或非法格式会被忽略且不更新已应用状态。
2. **独立模式（`standalone=true`）：** 在所有线路上关闭控制文件轮询，无论控制路径为何。未显式设置 `mode` 时，独立模式默认 `block`，`log` 默认 `stderr`，`latency_sample` 默认 `0`。
3. **Shirudo 无守护进程锁定模式（`META-INF/ohmyrasp-shirudo.properties`）：** 供 `shirudoUpatchJar` 产物（`ohmyrasp-{java8,java11,java17,java21}.jar` 及通用 `ohmyrasp.jar`）通过 `/run/shirudo-java/<name>.jar` 在目标机挂载使用。烘焙属性为：
   ```properties
   standalone=true
   lock_config=true
   mode=block
   control=none
   log=stderr
   latency_sample=0
   ```
   通用 `ohmyrasp.jar` 还会烘焙 `outside_request`（默认 `block`，除非构建时传 `-PshirudoOutsideRequest=log`）；按线路拆分的 JAR 不烘焙该项，默认即为 `block`。当 `lock_config=true` 时，`standalone`、`mode`、`outside_request` 和 `control` 只从烘焙的 `META-INF/ohmyrasp-shirudo.properties` 读取，`ohmyrasp.mode`/`OHMYRASP_MODE`、`ohmyrasp.outside_request`/`OHMYRASP_OUTSIDE_REQUEST`、`ohmyrasp.control`/`OHMYRASP_CONTROL` 和 `ohmyrasp.standalone`/`OHMYRASP_STANDALONE` 均被忽略，且外部不能设置 `lock_config`。该锁定无法对抗控制 JVM 类路径的调用方，见[已知限制](detection.zh-CN.md#已知限制)。`log` 与 `latency_sample` 仍可通过常规方式覆盖，但外部传入的静默日志值（`none`、`off`、`disabled`）在 `lock_config=true` 下会被忽略。

### 检测模式

| 模式 | `DetectionMode.parse` 接受的取值 | 行为 |
|---|---|---|
| `off` | `off`、`disabled`、`none` | 在 hook 入口直接短路返回，不执行检测、不记录也不阻断 |
| `monitor` | `monitor`、`record`、`observe`、`log` | 执行检测并记录事件（将 `block` 动作改写为 `monitor`），从不阻断 |
| `block` | `block`、`blocking`、`protect` | 执行检测、记录事件，在活跃 HTTP 响应上重定向到 `/rasp/blocked` 并抛出阻断异常 |
| *（未设置）* | *（未提供模式）* | 兼容旧模式：按策略或旧版阻断开关决定是否阻断（`standalone=true` 时默认 `block`） |

### 配置项

在 `agents/java21` 中，`AgentRuntime` 按以下优先级解析配置：`-javaagent` 参数（`key=value`，`.` 与 `-` 归一化为 `_`，`,` 或 `;` 分隔）-> Java 系统属性（`-D...`）-> 环境变量 -> `META-INF/ohmyrasp-shirudo.properties` -> 默认值。`JsonEventLogger` 按 agent 参数 `log` -> `-Dohmyrasp.log` -> `OHMYRASP_LOG` -> 烘焙默认值解析日志目标；`ohmyrasp.log.sync` 与 `ohmyrasp.log.queue` 读取系统属性或环境变量。每个来源单独解析，第一个有效值生效，非法取值会被跳过而不是遮蔽下一级配置。旧版开关 `ohmyrasp.block`/`OHMYRASP_BLOCK` 只要任一来源为 `true` 即开启。

| 配置项 | `-javaagent` 参数（`agents/java21`） | 系统属性 | 环境变量 | 默认值 |
|---|---|---|---|---|
| 检测模式 | `mode` | `ohmyrasp.mode` | `OHMYRASP_MODE` | 未设置（`standalone=true` 时为 `block`） |
| 请求之外行为：`block` 或 `log` | `outside_request` | `ohmyrasp.outside_request` | `OHMYRASP_OUTSIDE_REQUEST` | `block` |
| 独立模式 | `standalone` | `ohmyrasp.standalone` | `OHMYRASP_STANDALONE` | `false` |
| 控制文件路径 | `control` | `ohmyrasp.control` | `OHMYRASP_CONTROL` | `/tmp/ohmyrasp-control.json`（`standalone=true` 时不轮询） |
| 控制文件轮询间隔（ms） | `control_poll_ms` | `ohmyrasp.control.poll_ms` | `OHMYRASP_CONTROL_POLL_MS` | `2000`（下限 `200`） |
| 事件日志目标 | `log` | `ohmyrasp.log` | `OHMYRASP_LOG` | `/tmp/ohmyrasp-events.jsonl`（`standalone=true` 时为 `stderr`） |
| 向标准错误输出启动提示（仅主线 agent） | `banner` | `ohmyrasp.banner` | `OHMYRASP_BANNER` | `true`，禁用日志时不输出 |
| 同步写文件日志 | - | `ohmyrasp.log.sync` | `OHMYRASP_LOG_SYNC` | `false` |
| 异步日志队列容量 | - | `ohmyrasp.log.queue` | `OHMYRASP_LOG_QUEUE` | `8192`（下限 `256`） |
| 延迟遥测采样率（每 N 次采 1 次） | `latency_sample` | `ohmyrasp.latency_sample` | `OHMYRASP_LATENCY_SAMPLE` | `10`（`standalone=true` 或 `log.sync=true` 时为 `0`） |
| 旧版阻断开关 | - | `ohmyrasp.block` | `OHMYRASP_BLOCK` | `false` |
| 强制阻断开关 | - | `ohmyrasp.force_block` | `OHMYRASP_FORCE_BLOCK` | `false` |
| 调试 stderr 日志 | - | `ohmyrasp.debug` | - | `false` |
| 语义决策模型（可选） | `decision_model_enabled`、`decision_broker_endpoint`、`decision_broker_unix_socket`、`decision_broker_bootstrap`、`decision_broker_uid`、`decision_broker_token`、`decision_model_block_threshold`、`decision_model_log_threshold`、`decision_model_timeout_ms`、`decision_model_fail_mode`、`decision_model_trigger_mode`、`decision_model_require_suspicious`、`decision_model_hooks`、`decision_model_uri_allowlist`、`decision_model_uri_excludelist` | `ohmyrasp.decision_broker.*`（传输/引导）、`ohmyrasp.decision_model.*`（策略） | `OHMYRASP_DECISION_BROKER_*`（传输/引导）、`OHMYRASP_DECISION_MODEL_*`（策略；绝不直接读取守护进程上游地址） | 关闭（`false`）；强制本地回环/UDS + 令牌；存在可信守护进程 `control.json` / `decision-broker.json` 时自动接管；锁定 Shirudo JAR 忽略外部覆盖 |

如果应用把子进程的标准错误输出当作业务数据，可以设置 `-Dohmyrasp.banner=false`，并把事件写入文件。这个选项只关闭主线 agent 的启动成功提示。文件中仍会记录结构化的启动事件和检测事件。JDK 也可能输出提示。通过命令行直接传入 JVM 参数可以避免 `JAVA_TOOL_OPTIONS` 提示。如果 JVM 提示引导类加载器的类共享受限，可以用 [`-Xshare:off`](https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html) 关闭类数据共享，代价是启动可能变慢。

回溯模块（`agents/java8`、`agents/java11`、`agents/java17`）通过 `RaspRuntime` 读取系统属性、环境变量与 `META-INF/ohmyrasp-shirudo.properties`（不读取 `-javaagent` 参数），并额外支持线路专属覆盖项 `ohmyrasp.java{8,11,17}.log` 与 `ohmyrasp.java{8,11,17}.block` / `OHMYRASP_JAVA{8,11,17}_BLOCK`。在这些线路上：

- 某一来源中的无效值会被忽略并顺延到下一来源，因此畸形的 `-Dohmyrasp.mode` 不会遮蔽 `OHMYRASP_MODE=block`。这一规则适用于模式、`outside_request`、独立模式、延迟采样、控制路径、轮询间隔、`ohmyrasp.log.sync` 以及旧版阻断开关。
- 仅在 `standalone` 关闭且解析后的控制路径不是 `none`、`off` 或 `disabled` 时才启动控制文件轮询；独立模式绝不轮询；开启 `lock_config` 时仅轮询烘焙控制路径。
- 已入队的事件会写入它被接纳时的目标，即使后续目标切换也不影响排空中的历史事件。
- `META-INF/ohmyrasp-shirudo.properties` 仅从 Agent 自身 JAR 读取，忽略应用类路径上的同名资源；遇到格式错误行时，其前已解析的键值仍然生效，其余忽略。
- 未配置日志目标且未开启 `standalone` 时，事件默认输出到 `stderr`，而非 `/tmp/ohmyrasp-events.jsonl`。
- 启动前，入口线程会先将 JAR 追加到引导搜索路径，确认核心类由引导加载器定义、预加载并初始化预加载清单中的所有类，再安装线路并注册 transformer；任何失败都会完整回滚且不重试，提交前 `HookActivation` 保持关闭，避免重转换期间的半初始化调用。
- 启动过程具备原子性：先完成首次控制文件读取和 shutdown hook 注册，再按需启动控制轮询线程 `ohmyrasp-java{8,11,17}-control` 与文件写线程 `ohmyrasp-java{8,11,17}-writer`。JVM 退出时 shutdown hook 最多等 500 ms 关闭 hook-miss 报告、最多等 2 秒排空事件队列；文件写入一律使用 UTF-8，且单批一次写盘；记录事件失败绝不取消阻断。
- 在 `monitor` 模式下，同一线程连续命中相同值的同类型检测在一次请求内只记一条，在最外层请求进出时清空去重记忆（请求外的后台线程按 1 秒窗口抑制重复）；阻断事件始终记录。
- `RaspRuntime` 在当前线程标记自身事件写入和控制文件读取，语义与 `agents/java21` 的 `AgentOwnIo` 一致。[`own-writes`](../java-agent/probes/own-writes/check.py) 探针会在所有打包线路上通过在 Web 根目录放置 `.jsp` spool 来验证此行为。

[`Java8ShirudoStandaloneTest`](../java-agent/backport-tests/src/test/java/io/ohmyrasp/agent/backport/Java8ShirudoStandaloneTest.java)、[`Java8RuntimeControlTest`](../java-agent/backport-tests/src/test/java/io/ohmyrasp/agent/backport/Java8RuntimeControlTest.java) 与 [`Java8EventSpoolTest`](../java-agent/backport-tests/src/test/java/io/ohmyrasp/agent/backport/Java8EventSpoolTest.java) 在全部三条回溯线上固化了这些规则。

### Agent 启动开销

Agent 刻意把类加载开销前置到启动阶段，换取业务线程热路径的零首次类加载：启动时先加载并初始化预加载清单中的全部类、通过 `Warmup` 链接高频请求路径的 lambda 并加载相关 JDK 类，最后才注册 transformer。代价是 JVM 启动时间或 `agentmain` 挂载耗时随清单增长，但应用线程上的首次 hook 调用不再触发 Agent 类加载或请求路径调用点链接。[`rule-cases`](../java-agent/probes/rule-cases/check.py) 探针在任意线路上发现运行期加载 Agent 类或链接隐藏 lambda 类都会判失败（回溯线 JAR 本身零 `invokedynamic`）。

预加载不能以业务可见的方式提前初始化 JDK 类。例如 `NetworkHost` 用字节数组而非 `InetAddress` 常量保存云元数据地址，避免提前读取 `jdk.net.hosts.file` 和地址缓存安全属性。逐类比对表明除 JDK 自身施加的一项限制外无其他副作用：在 JDK 21 和 25 上读取任何环境变量（Agent 会读取 `OHMYRASP_*`）都会初始化 `java.lang.ProcessImpl` 并固定 `jdk.lang.Process.launchMechanism`，Java 8、11 和 17 无此行为。

实测数字记录在[决策日志](internal/2026-11-27-agent-one-package-decisions.tsv)中（依赖具体机器，此处不重复）。

动态挂载（`agentmain`）对运行中应用的影响：

- `agentmain` 在 JVM 的 `Attach Listener` 线程上运行，预加载、预热与重转换都在该线程完成，不占用业务线程。
- 业务线程仅在 JVM 对每个已加载目标类执行重转换的 safepoint 期间短暂暂停（逐类进行），这是业务线程可见的最长停顿。

### 读取应用对象的 hook

少数 hook 会通过反射向应用对象读取文本：Java 编译单元源码（`getCharContent(true)`）、表达式对象文本、XML 源的 system id，以及包装 Servlet 请求的 URI。这些调用在 hook 所在线程通过公共类型发起，会执行应用代码。在已支持的 javac 路径上，启用编译规则后，agent 随编译器遍历应用提供的输入并检查各个单元，一次性输入流可以正常完成编译。如果标准 JDK 文件包装器转发了源码读取，agent 会在 javac 消费源码前检查实际返回的文本。此时，未使用的任务不会触发源码读取。在 HTTP 请求内提交的任务，会在分派结束后保留请求来源。该路径上的拒绝可能在执行编译任务时以编译器异常抛出，其原因链包含 agent 的拦截异常。无法验证文件包装器，或主线 agent 需要保留请求体、凭据才能延后判定时，规则仍会在提交时读取源码，可能提前耗尽一次性 getter。其他编译器及未识别的 javac 实现沿用入口检查。

### 请求体捕获

所有线路仅记录应用自身读取调用从请求体返回的数据（Servlet 输入流及 Tomcat 的 reader），Agent 从不主动读流，因此应用未读的请求体不会被检查。每个请求最多追踪一个流、上限 8192 字节/字符、完成前最多决策 16 个中间状态；不记录二进制、multipart 或带 `Content-Encoding` 的请求体；不记录跨线程读取（如 `ReadListener` 或 `AsyncContext.start`）及非 Servlet 栈（如 Netty 或 WebFlux）。事件只记字段名而不携带原文，请求结束时清零缓存。详情见[请求体](detection.zh-CN.md#请求体)与[已知限制](detection.zh-CN.md#已知限制)。

### 请求来源地址

在 HTTP 请求内检测到的事件会以 `request.remote_addr` 携带该请求对端的地址。Agent 只在请求进入时读取一次：Servlet 请求读取 `getRemoteAddr()`，WebFlux 读取连接的远端地址（主线 Agent）。由请求发起、在其他线程上执行的操作，携带的是发起它的那个请求的地址。地址未知时不输出该字段。`response_dataLeak` 与 `xss_echo` 事件省略全部请求字段，也包括该字段。

Agent 不读取 `X-Forwarded-For`：客户端可以在其中填写任意值。位于反向代理之后时，对端就是代理本身，除非容器配置了受信任的代理并自行解析客户端地址。Tomcat 使用 [`RemoteIpValve`](https://tomcat.apache.org/tomcat-11.0-doc/config/valve.html#Remote_IP_Valve)，它必须先于应用执行；其他容器有对应的机制。

该地址属于个人数据。daemon 会随事件上传它，控制面将其保存在 PostgreSQL 中，直到事件被彻底清除。导出的回归用例与[决策模型](decision-model.zh-CN.md#代理架构与信任边界)的上游都不会得到该地址，代理在 `X-Forwarded-For` 等请求头中重复写入的也一并去除。

## 未生效的 hook

许多 hook 按类名、方法名与描述符定位第三方库。库升级一旦重命名方法或修改描述符，hook 就会静默失效，导致对应防护落空。离线阶段由 [`hook-targets` 探针](../java-agent/docs/HOOK-TARGETS.md)覆盖已登记的库版本；运行期每条线路也会对实际加载的库版本上报诊断（每个 JVM、每对 hook 单元与类最多一条）。

**Agent 的预期表。** 每个 Agent JAR 内置 `META-INF/ohmyrasp/hook-expectations/primary.txt` 与 `backport.txt`（源码见 [`java-agent/shared/src/main/resources/`](../java-agent/shared/src/main/resources/META-INF/ohmyrasp/hook-expectations/primary.txt)），由 `java-agent/scripts/gen-hook-targets.py` 根据探针记录生成。Agent 直接从自身 JAR 读取该表并校验行数与 SHA-256 完整性，校验不通过时只关闭诊断报告并向 stderr 打印一条状态提示，不影响正常防护。`verifyHookExpectationTables`（属于 `gradle check`）确保所有 JAR 携带与生成文件一致的预期表。预期内的版本差异在 [`hook-miss.toml`](../java-agent/probes/hook-targets/hook-miss.toml) 中登记说明，详见 [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md#at-run-time)。

**什么算未命中。** 预期表中的类被加载、对应单元计划对它插桩，但转换结束后，预期表中记录的任何一个方法都没有调用对应的 Agent 方法。

- *计划插桩*：主线按模块的 `expectedFor`（即 `matchesClass`，请求体模块按直接父类选择因此检查表中全部类），回溯线除按内容匹配的 JDBC 和 Multipart transformer 仅检查具名目标外，其余均检查表中全部类；无法看到 Agent 的类加载器（如引导加载器、OSGi 框架）会被有意跳过而不算未命中。
- *确认已调用对应 Agent 方法*：转换完成后对产物字节码只读检查一次，绝不干预转换返回值，统计直接调用及 EL/JEXL/OSGi 反射调用序列；类上已存在的 hook 也计为已命中。
- *多版本备选*：一个单元针对多版本或重载匹配多个方法时，命中其中之一即算生效；在 `hook-miss.toml` 中标为 `absent` 的早期版本缺方法不算未命中，但同库后续版本改签名仍会上报。
- *不检查的范围*：未在表中的类（业务类、JDK 类）以及仅针对 JDK 的 hook 家族（[`allowlist.toml`](../java-agent/probes/hook-targets/allowlist.toml)，由各 JDK 探针覆盖）。
- *语义边界*：只说明当前 transformer 未产出该 hook；无法感知后续其他 Agent 的修改或 JVM 最终拒绝定义该类。

`reason` 字段说明原因：`no_agent_call`（单元运行但未插入预期调用）、`not_transformed`（回溯 transformer 原样返回类）、`transform_failed`（transformer 抛异常，并在 `exception` 字段记录异常类名）。

**每对一条。** 同一 `(unit, class)` 无论来自哪个类加载器或重转换，每个 JVM 只报首次命中，通过 `code_source`、`code_source_path` 与 `implementation_version` 标明来源。

**日志格式。** 主线写 `"kind":"diagnostic"` 与 `"diagnostic":"hook_miss"`，回溯线写 `"event":"ohmyrasp-hook-miss"` 与数字时间戳，两者均不带 `algorithm`、`action` 或请求数据。来自[契约示例](../java-agent/contracts/agent-daemon/README.md)的合成类样例：

```json
{"timestamp":"2026-01-01T00:00:00Z","kind":"diagnostic","diagnostic":"hook_miss","unit":"SqlHookModule","class":"org.apache.ibatis.executor.statement.BaseStatementHandler","reason":"no_agent_call","looked_for":["prepare(Ljava/sql/Connection;Ljava/lang/Integer;)Ljava/sql/Statement;"],"found":["prepare(Ljava/sql/Connection;Ljava/time/Duration;)Ljava/sql/Statement;"],"code_source":"mybatis-9.9.9.jar","code_source_path":"/opt/app/lib/mybatis-9.9.9.jar","implementation_version":"9.9.9","message":"Hook SqlHookModule did not apply to org.apache.ibatis.executor.statement.BaseStatementHandler: none of the methods it looks for was instrumented, so its protection is off for this class. Report the library and its version (code_source, implementation_version)."}
```

| 字段 | 含义 |
|---|---|
| `unit` | Hook 模块或 transformer 类名（如 Java 8 线路上的 `Java8JdbcTransformer`）。 |
| `class` | 目标类的二进制全限定名。 |
| `looked_for` | 预期表中记录该单元在此类上插桩的方法名与描述符。 |
| `found` | 该类实际声明的同名方法列表；描述符变化会体现在这里，空列表表示方法被改名或删除。 |
| `looked_for_omitted`、`found_omitted` | 列表被截断时省略的条目数，仅在发生截断时出现。 |
| `code_source`、`code_source_path` | 类加载来源的文件名与路径（JAR、类目录或嵌套 `jar:` URL），已去除查询串、片段与凭据；无 code source 时省略。 |
| `implementation_version` | 当类来自体积不超过 256 MiB、清单不超过 64 KiB 的普通 JAR 时，读取清单中的 `Implementation-Version`。 |

每个列表最多 16 项、每段文本最多 512 字符（在码点边界截断以保证合法 UTF-8）。单个 JVM 最多输出 `HookMisses.LIMIT`（32）条未命中诊断行，随后输出一条带 `"limit":32` 的 `hook_miss_suppressed`（回溯线为 `"event":"ohmyrasp-hook-miss-suppressed"`）并停止继续上报。

**性能代价。** 不在表中的类仅做一次哈希表查找；在表中的类在首次未命中时复制少量有界字符串并唤醒后台守护线程 `ohmyrasp-hook-miss`，在类加载线程上零 I/O、不持有类或类加载器引用（防止钉住卸载的应用）。工作线程在启动提交后创建，负责读取清单（标记为 Agent 自有 I/O）并写出诊断行；JVM 退出时最多等 500 ms 收尾。

**输出位置。** 诊断与检测事件完全解耦：不占检测队列、不进检测批次、不抢检测写锁，也不发往检测使用的控制台流。文件目标以单次 UTF-8 追加写入 spool；控制台目标（`stderr`，或作为 `stderr` 别名的 `stdout`）与 `none` 会丢弃并计数。诊断不会镜像到控制台，且绝不向外抛异常。

**出现该行后的处理。** 这说明该应用里对应类的这一 hook 防护未开启。请附带日志行上报库名与版本（`code_source`、`implementation_version` 或 JAR 本身）。维护者可将该版本加入 [`libraries.toml`](../java-agent/probes/hook-targets/libraries.toml)，重新录制映射（`java-agent/scripts/check-agent.sh --line java25 hook-targets --update`，回溯线加 `--line java8,java11,java17`），修复 hook 或在 `hook-miss.toml` 中说明预期差异，再运行 `python3 java-agent/scripts/gen-hook-targets.py`。

**守护进程侧处理。** 守护进程将这些行作为 Agent 诊断读取：每出现新的未命中记一条 warning 日志，并汇总到 `/api/stats` 的 `hook_misses` 列表（按 unit、class 与来源信息去重，有界存储，满后新增行计入 `hook_misses_dropped`）；收到抑制行时置位 `hook_misses_suppressed`。诊断绝不会被当作攻击入库，也不会上报云端（见[守护进程解析规则](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-reads-a-line)）。由于诊断通常在应用启动加载类时写入，如需在 `/api/stats` 中看到它们，请先启动守护进程再启动应用，或以 `--from-start` 重放 spool。

## 对比靶场与验收验证

在 `java-agent/` 目录下，[`docker-compose.yml`](../java-agent/docker-compose.yml) 在 JDK 25 上启动三组基线/受保护 Tomcat 对比实例（Tomcat 10/11 使用 Jakarta 靶场 `playground`，Tomcat 9 使用 Javax 靶场 `playgrounds/javax`）：

- Tomcat 9：`http://localhost:18080/rasp/ui`（基线），`http://localhost:18081/rasp/ui`（受保护）
- Tomcat 10：`http://localhost:18082/rasp/ui`（基线），`http://localhost:18083/rasp/ui`（受保护）
- Tomcat 11：`http://localhost:18084/rasp/ui`（基线），`http://localhost:18085/rasp/ui`（受保护）

`/rasp/labs` 视图从 [`archived-java-ranges.json`](../java-agent/playgrounds/jakarta/src/main/resources/ohmyrasp/labs/archived-java-ranges.json) 加载归档 Java 靶场场景。受保护容器把事件写入 `logs/tomcat{9,10,11}-protected/events.jsonl`。[`docker-compose.daemon.yml`](../java-agent/docker-compose.daemon.yml) 将 Tomcat 11（`18090`）与宿主机守护进程控制台（`7070`）通过共享 spool/控制卷组合运行。

`java-agent/acceptance/` 中的端到端验证脚本：

```bash
# Tomcat 11 -> 10 -> 9 基线/受保护套件（JDK 25）
bash java-agent/acceptance/runtime/java25.sh

# 回溯线 Tomcat 兼容矩阵（基线 + 受保护）
bash java-agent/acceptance/runtime/java8.sh     # Tomcat 10.0, 9, 8.5
bash java-agent/acceptance/runtime/java11.sh    # Tomcat 10.1, 9
bash java-agent/acceptance/runtime/java17.sh    # Tomcat 11, 10.1, 9
bash java-agent/acceptance/runtime/java21.sh    # agents/java17 运行在 Temurin 21（Tomcat 11, 10, 9）

# Vulhub CVE 回放脚本（逐个 CVE 的独立脚本）
ls java-agent/acceptance/vulhub/*/*.sh

# 重新生成覆盖率与误报报告
python3 java-agent/scripts/gen-detection-coverage.py --check
bash java-agent/scripts/run-fp-report.sh
```
