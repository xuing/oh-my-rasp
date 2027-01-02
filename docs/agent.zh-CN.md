# OhMyRASP Java Agent

**语言：** [English](agent.md) | 简体中文

OhMyRASP 通过 `-javaagent` 与 ASM 字节码转换对运行中的 JVM（JDK 8、11、17、21 与 25）进行插桩，在进程内结合请求上下文和调用栈评估检测结果，同步执行阻断或放行决策，并将事件异步写入本地 NDJSON spool（独立锁定模式下则直接输出到 `stderr`）。

## 构建与制品

Agent 只有一个，可在 Java 8 及之后的所有版本上运行。源码由 `java-agent/core`、`java-agent/agents/java21`（均为 Java 21）和 `java-agent/shared`（Java 8）组成，Gradle 项目 `java-agent/agents/all` 把三者打包成可挂载的 JAR，有两种形式：

| JAR | Gradle 任务 | 用途 |
|---|---|---|
| `java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar` | `:agents:all:agentAllJar` | 任意应用，有无宿主机守护进程均可 |
| `java-agent/agents/all/build/libs/ohmyrasp.jar` | `:agents:all:shirudoUpatchJar` | 给 shirudo 的包：同一个 Agent，配置已烘焙在 JAR 内，另带一个由 shirudo 自己的 agent 安装的 shield |

构建依次分为三步：

1. **编译。** 全部代码都用 JDK 25 工具链编译：`core` 和 `agents/java21` 的 `options.release` 为 `21`，`shared` 为 `8`。`shared` 中只有 `shared/src/jdk9` 会调用更新的 JDK 类，它面向 Java 9 编译，也只在 Java 9 及更高版本上加载。
2. **降级。** `downgradeAgent` 用 [JvmDowngrader](https://github.com/unimined/JvmDowngrader) 把 `core` 和 `agents/java21` 的类转成 Java 8 字节码。随后 `lowerAgent` 把对 Java 8 所没有的库方法的调用，改为调用我们自己写的、行为相同的类（[`agents/all/src/standins`](../java-agent/agents/all/src/standins/java/io/ohmyrasp/agent/lowered)）；遇到没有写过的方法，构建失败。它还把每个 lambda 和方法引用改写成普通类，因此 JAR 中没有 `invokedynamic` 调用点。
3. **打包。** ShadowJar 加入 `shared` 的类与 ASM（`asm` 与 `asm-commons`），并把 ASM 重定位到 `io.ohmyrasp.agent.shaded.asm` 下，避免与业务应用自带的 ASM 副本（如 Spring CGLIB、Hibernate 或 Struts2）冲突。

两种 JAR 都带有 `META-INF/NOTICE`，其中有 ASM 的许可证，再分发时请保留（见 [`NOTICE`](../NOTICE)）。JvmDowngrader 采用 LGPL-2.1 许可，但只是构建工具：JAR 中没有它的任何类。

所有 Agent JAR 均不声明 `Boot-Class-Path`：Agent 会把启动它的那个 JAR 追加到引导类搜索路径，[shield](#作为-shirudo-的-shield) 追加的则是一份副本。每个 JAR 还包含由 [`gradle/preload-index.gradle.kts`](../java-agent/gradle/preload-index.gradle.kts) 生成的 `META-INF/ohmyrasp/preload/java21.txt`，列出 Agent 的类、替身类、它们可达的 `shared` 类，以及这些类用到的 ASM 类；Agent 会在安装任何 hook 之前加载清单中的类。

Gradle 与 JDK 25 构建镜像固定在 [`java-agent/Dockerfile`](../java-agent/Dockerfile) 中以保证构建可复现。按与 CI 相同的方式从 Dockerfile 解析镜像：

```bash
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' java-agent/Dockerfile)"

# 运行单元测试，构建并校验两种 JAR
docker run --rm -v "$PWD/java-agent":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon clean check

# 只构建 Agent JAR
docker run --rm -v "$PWD/java-agent":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar
```

`shirudoUpatchJar` 接受可选 Gradle 属性：`-PshirudoMode=block|monitor`（默认 `block`）、`-PshirudoOutsideRequest=block|log`（默认 `block`，烘焙为 `outside_request`，见[请求之外](detection.zh-CN.md#请求之外)）与 `-PshirudoLockConfig=true|false`（默认 `true`）。

`check` 会执行 `verifyAgentAllJars`，对两种 JAR 做以下校验：`Premain-Class` 与 `Agent-Class` 均为入口类；不含 `Boot-Class-Path`；除供 Java 9 及更高版本使用的平台类外，类文件版本都不超出 Java 8 可加载的范围；`io.ohmyrasp.agent` 之外没有任何类；没有 JvmDowngrader 的类；预加载清单中的类都在 JAR 内；带有生成的[预期表](#未生效的-hook)，以及声明文件。对 `ohmyrasp.jar` 还会校验 `< 16 MiB` 体积上限、`OhMyRasp-Shirudo-Upatch: true` 清单头、烘焙的 `META-INF/ohmyrasp-shirudo.properties`，以及 shirudo 对 shield 的要求：清单位于 JAR 最前面，并写有 `Shirudo-Agent-Version: 2` 和 `Shirudo-Shield-Class`。

### 选择要挂载的 JAR

在任何受支持的 Java 上都挂载 `ohmyrasp-agent-all.jar`。使用 shirudo 时，安装 [`deploy/shirudo/`](../deploy/shirudo/README.md) 中的 `ohmyrasp` 包，不需要自己挂载。包里的 `ohmyrasp.jar` 本身也是 Agent，没有 shirudo 的 JVM 可以直接挂载它。两者是同一个 Agent，可在 Java 8 及之后的所有版本上启动；自动化探针覆盖 8、11、17、21 和 25。

两种 JAR 的 `Premain-Class` 与 `Agent-Class` 都是入口类 `io.ohmyrasp.agent.launch.AgentEntry`。构建把它生成为 Java 5 字节码（`java-agent/shared/src/entryGenerator`），这样即使 JVM 旧到无法运行 Agent，也能加载入口类并说明 Agent 没有启动的原因。入口类调用启动器 `io.ohmyrasp.agent.launch.AgentLauncher`，由它启动 `io.ohmyrasp.agent.OhMyRaspAgent`。

无论是 `premain` 还是后续的 `agentmain` 动态挂载，每个 JVM 只启动一个 Agent。启动器在静态字段中维护状态：未设置、`starting`，随后变为 `installed`。同一个 JVM 可能多次定义启动器类（Agent 把自己的 JAR 追加到引导搜索路径后，再挂载的 JAR 的入口类会解析到那里的副本），因此启动器在启动 Agent 之前，会持有所有副本共用的一把锁，并通过 `Instrumentation.getAllLoadedClasses()` 读取每个已加载副本的状态。它把状态发布为系统属性 `ohmyrasp.agent.state`（`starting`、`installed` 或 `failed`；shirudo 把 Agent 取出后为 `removed`），供运维和探针读取，但从不回读该属性，因此在命令行上设置它不起任何作用。主机不必询问 JVM 也能看到这一点：Agent 正在运行的 JVM 有一个名为 `ohmyrasp-on` 的线程，模式为 off 时名为 `ohmyrasp-off`（[守护进程如何看到它](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-sees-that-the-agent-runs)，英文），[宿主机守护进程](../daemon/README.md#which-jvms-the-agent-protects)（英文）会列出所有 JVM，无论有没有它。

启动器绝不中止 JVM。遇到以下任一情况时，它只向标准错误输出一行 JSON，应用照常启动：

- **Java 7 或更早版本。** 入口类可以加载，但启动器是 Java 8 字节码。入口类捕获错误并自行打印跳过日志（包含 Java 规范版本、自身类名与异常类），JVM 在无保护下启动。
  `{"event":"ohmyrasp-agent-skipped","reason":"unsupported-java","java_version":"1.7","entry":"io.ohmyrasp.agent.launch.AgentEntry","exception":"java.lang.UnsupportedClassVersionError"}`
- **已有 Agent 启动或正在启动**，例如命令行写了两个我们的 JAR，或 `-javaagent` 之后又执行动态挂载。先启动的继续运行，后来的不做任何事。
  `{"event":"ohmyrasp-agent-skipped","reason":"already-active","java_version":"25.0.1","state":"installed"}`
- **Agent 启动过程中抛出异常**（包括 `LinkageError`）。启动过程会撤销已做的改动（见[下文](#agent-模块agentsjava21)的 `BootstrapAgent`），`ohmyrasp.agent.state` 为 `failed`，JVM 在无保护下运行。排在其后的 JAR（命令行上的或动态挂载的）仍可启动。
  `{"event":"ohmyrasp-agent-start-failed","protection":"inactive or incomplete","java_version":"1.8.0_472","exception":"java.lang.NoClassDefFoundError","message":"..."}`

同时挂载两种 JAR 时，排在前面的那个启动；只有它是 `ohmyrasp.jar` 时，烘焙的 `META-INF/ohmyrasp-shirudo.properties` 才生效：Agent 按类名经系统类加载器加载，且只从自身类所在的 JAR 读取该文件。需要由 `ohmyrasp.jar` 主导时请最先挂载它。应用类路径上的同名属性文件绝不会被读取。应用类路径上若有包含我们的类的 JAR，会优先于挂载的 Agent JAR（JVM 把后者追加在类路径末尾），因此能够设置 JVM 类路径或启动参数的人可以替换或禁用 Agent，包括锁定的 `ohmyrasp.jar`（见[已知限制](detection.zh-CN.md#已知限制)）。`java-agent/probes/` 下的 `launcher` 探针会在运行时矩阵的每个 JDK 上检查启动、跳过与启动失败这几种情形；对 Java 7 的情形，用一个版本高于当前 JDK 的启动器来模拟。

### 作为 shirudo 的 shield

shirudo 在一个 JVM 里只运行它自己的一个 Java agent，它的其他 Java 包都是 *shield*：由这个 agent 在程序运行时装入和取出的模块。`ohmyrasp.jar` 里的 `io.ohmyrasp.agent.shirudo.OhMyRaspShield` 就是我们的 shield（[源码](../java-agent/agents/all/src/shield/java/io/ohmyrasp/agent/shirudo/OhMyRaspShield.java)）。安装方法见 [`deploy/shirudo/`](../deploy/shirudo/README.md)（英文）。JVM 里会发生这些事：

- **装入。** JVM 的引导搜索路径只接受 JAR 文件。shield 把自己以外的全部内容写到 `java.io.tmpdir` 下的一个目录，只有运行 JVM 的用户能进入。JVM 打开这个文件后，shield 就把它删掉，之后谁也换不了它。接着 Agent 按 `-javaagent` 的方式启动。
- **取出。** 从第一刻起 hook 就不再做任何事。随后移除转换器，把改过的类恢复成原来的字节码，写完还在排队的发现，并结束线程。正在处理的请求会继续完成，但不再受检查。`ohmyrasp.agent.state` 变为 `removed`。
- **换成另一个版本。** 引导搜索路径上的类会一直留到 JVM 结束，JVM 也不接受同名的另一个类。所以 shield 会把类里的 `io.ohmyrasp` 改成由内容算出的名字，例如 `io.r1a2b3c4`。新版本的名字没有被占用，换回旧版本时旧的类还在。每个版本约占 5 MB 内存，直到 JVM 结束。
- **失败时。** `install()` 抛出异常，已做的改动会撤销。程序照常启动，shirudo 会得到原因，并且不把这个 JVM 算作已覆盖。Agent 要监视的 Java 自带类只要有一个改不了，也算失败，例如这个 Java 的类文件版本太新，Agent 读不了。因为在 shirudo 看来，一个 JVM 要么受保护，要么没有。用 `-javaagent` 自行挂载时，Agent 会继续监视其余的类。

`BootstrapAgent.start` 把唯一能结束这次启动的对象交给调用者。shield 会留着它，普通的 `-javaagent` 则直接丢弃。没有任何方法会交出它，所以程序里的代码无法靠调用找到的方法把 Agent 取出。

`shirudo-shield` 探针用 shirudo 真正的 agent 检查以上各项。

## 架构与模块布局

### Agent 模块（`agents/java21`）

源码位于 `java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/`：

- **`OhMyRaspAgent`：** `premain` / `agentmain` 入口。将 Agent JAR 追加到引导类加载器搜索路径（`Instrumentation.appendToBootstrapClassLoaderSearch`），再在引导加载器（`ClassLoader == null`）上反射调用 `BootstrapAgent.start` 并传入该 JAR，使 `ProcessBuilder`、`Base64$Decoder` 等 JDK 类可直接解析 hook 类。调用前会检查注入代码所调用的类（`OhMyRaspHooks`、`HookActivation`、`Platform` 等，见 `INJECTED_TARGETS`）通过自身加载器是否解析为引导定义；若 Agent JAR 同时位于应用类路径且应用在挂载前已使用其中某个类，启动会在任何初始化前直接失败并指出类名和加载器。启动失败会原样传回启动器，而不包装为反射异常。JVM 无法把已追加的 JAR 从引导搜索路径移除。
- **`BootstrapAgent`：** 同一时间只允许一次启动，首次调用获得启动权，在它结束之前，其余并发或后续调用（含绕过启动器的直接调用）直接失败而不改动任何状态；启动失败，或者调用者结束了这次启动，都会归还启动权，后续启动仍可成功；在 JVM 退出阶段的 shutdown hook 中启动也会立即失败。启动过程读取 JAR 内的预加载清单并确认清单中每个类都在 JAR 内，随后依次启动 `AgentRuntime`、启动 `JsonEventLogger`（先注册 shutdown hook 再启动写线程）、以暂挂模式开启[未生效 hook 报告](#未生效的-hook)、初始化 hook 静态状态、加载并初始化清单上其余全部类（`Preload`）、运行 `Warmup`，最后才注册 `OhMyRaspTransformer` 并重转换已加载的目标类，每次 16 个，因为每次重转换时程序都会停顿。改不了的类不受监视，标准错误里会有一行列出它们。没有任何 hook 会在请求线程上启动写线程、注册 shutdown hook 或首次加载我们的类。

  注入代码调用的每个入口（`OhMyRaspHooks`、`DeserializationGuard`）第一条指令就是读取一个 volatile 标志 `HookActivation`：关闭时立即返回与未插桩代码等价的结果。该标志仅在启动提交的最后一步（打印启动行之后）才打开，因此在启动过程中被转换的类在提交前不会触发任何行为。提交之后才会创建 hook-miss 报告的工作线程。

  提交前任何一步失败（清单缺失/为空/不可读、类加载或初始化失败、JVM 正在退出、注册 transformer 后出错）都会逐项回滚，且单步回滚失败不会跳过后续清理：标志保持关闭、清空 hook-miss 队列、移除 transformer、清空并停止事件写线程（不阻塞在满管道上）、移除 shutdown hook、停止控制文件轮询线程，最后在我们的线程全部退出后对本次重转换过的类再次重转换以还原字节码。此时启动器报告 `ohmyrasp-agent-start-failed`，不遗留活跃 hook、transformer 或后台线程。
- **`hook/Warmup`：** 在注册 transformer 之前，用内存里的常量输入把每条请求都会经过的入口跑一遍：进来两个请求，一个被问参数，另一个被读请求体，两个都执行查询，后一个还用一个页面来答复，再有一个对象流询问它的类。这样只有运行代码才会触发的工作（如加载 JDK 流类）都在启动阶段完成，而不是落在第一个请求线程上。预热运行在独立的短生命周期线程 `ohmyrasp-warmup` 上（不继承启动线程的 `ThreadLocal`），所有输出都导向空日志器（不产事件、不产遥测、不写 `stderr`）。超过 10 秒或线程被中断时立即终止；不读文件、不建 socket、不启进程；关闭检测时直接返回。
- **`asm/`（`HookRegistry`、`OhMyRaspTransformer`、`HookTable`、`*HookModule`）：** 决定 Agent 盯着哪些方法。大多数模块是一张表（`HookTable`）：一行写明类、方法、要调用 `OhMyRaspHooks` 的哪个方法、告诉它什么。类名里的星号用来找到换了包名的库副本。少数模块按类继承或实现了什么来选择，例如所有 Servlet 过滤器。`HookRegistry.defaults()` 列出全部模块（清单见自动生成的 [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md)）。`OhMyRaspTransformer` 只在表里写了某个 JDK 类时才去读它，从不改动 Agent 自己的类；没有模块添加调用时返回 `null`。
- **`observe/`：** 把程序马上要做的事描述出来，交给 [`core`](#核心模块core) 里的 `Judge` 判断。`Operations` 为每一种操作提供一个方法。其余的类负责弄清楚牵涉到谁：调用栈上的代码里写着的字符串（`CallStack`、`Constants`）、程序的配置（`Settings`）、客户端发来的内容（`Inputs`、`Written`）、到达套接字的消息（`Arrivals`）、正在被解释的内容（`Contents`）和登录状态（`Login`）。
- **`hook/`：** `OhMyRaspHooks` 是被添加的代码所调用的静态方法。每个方法先看 `HookActivation`，再用一行把调用交出去，大多交给 `observe/Operations`。`Findings` 把判断结果写成事件。`NamedRules` 和 `KnownBugs` 是针对单个产品的规则。`HookEmission` 应用策略、运行模式、`outside_request` 和开关，写出事件，在有 Servlet 响应时让服务器把客户端重定向到 `/rasp/blocked`，并抛出 `OhMyRaspBlockException`。一旦判定阻断，即便事件记录或重定向失败也会照常抛出异常。
- **`runtime/`（`AgentRuntime`、`DetectionMode`、`ShirudoDefaults`、`AgentOwnIo`）：** 持有控制状态、控制文件轮询线程（`ohmyrasp-control-poller` 守护线程）以及烘焙 `META-INF/ohmyrasp-shirudo.properties` 加载器。控制状态包括当前 `DetectionMode`（`off`、`monitor`、`block`）、`outside_request`、单算法开关、修订号与已安装策略及其来源，作为不可变 `ControlState` 原子发布。`AgentOwnIo` 在当前线程上标记 Agent 自身的事件写入与控制文件读取，标记期间 hook 不上报也不阻断，避免日志或控制路径重入文件 hook（启动行和 `stderr` 错误信息除外；若应用替换了 `System.err` 并在其中做文件 I/O，则在标记线程上同样被忽略）。[`own-writes`](../java-agent/probes/own-writes/check.py) 探针会在矩阵中的每个 JDK 上，把 `.jsp` spool 放在 Web 根目录下来验证此标记。
- **`log/JsonEventLogger`：** 输出 NDJSON 检测事件与周期性 `hook_latency` 遥测（`latency_us`），同时脱敏敏感请求头、敏感参数与可执行源码参数。`request.query` 也会按 `&` 切分后对每一段做多轮解码检查并脱敏含敏感词的参数值（超过 8192 字符直接整段替换为脱敏标记）。文件目标使用有界 `ArrayBlockingQueue`（容量 `max(256, ohmyrasp.log.queue)`，默认 `8192`）配合后台写线程 `ohmyrasp-event-writer`。JVM 退出时 shutdown hook 最多等 500 ms 让 hook-miss 报告收尾并关闭，再关闭队列入队并最多等 2 秒让写线程排空，超出时间或退出后提交的事件计入丢弃计数，从而将阻塞输出对 JVM 退出的延迟限制在有界范围内。每批写入以单次追加写盘；`stdout` 日志目标仍被接受，但作为 `stderr` 的别名，Agent 从不写入标准输出；控制台输出持写锁执行。
- **`policy/`（`AgentPolicy`、`PolicyEvaluation`、`PolicyRule`、`SimpleJson`）：** 无外部 JSON 依赖地在本地评估下发的 JSON 策略规则。

### 核心模块（`core`）

源码位于 `java-agent/core/src/main/java/io/ohmyrasp/agent/core/`。算法就在这里，除了 Java 本身不依赖任何东西。`Judge` 收到对一个操作的描述（`Observation`），给出判断（`Verdict`）。每一种操作是一个 record，写明它的哪一部分决定什么：`Start` 是启动程序，`Query` 是查询，`UseFile` 是文件，`Connect` 是地址，`Evaluate` 是表达式，等等。`Choice` 就是策略。解释见[Agent 怎么做判断](detection.zh-CN.md)。

### 共享模块（`shared`）

源码位于 `java-agent/shared/src/main/java/io/ohmyrasp/agent/`。该模块是不使用 lambda 的 Java 8 源码，编译结果原样打包。

- **`launch/`：** `AgentLauncher`（见[选择要挂载的 JAR](#选择要挂载的-jar)）。
- **`platform/`（`Platform`、`Jdk8Platform`，以及 `shared/src/jdk9` 中的 `Jdk9Platform`）：** Agent 因 JDK 而异的全部操作：读取调用栈、判断模块是否导出某个包、定位 JDK 自带编译器、创建不继承 `ThreadLocal` 的线程，以及检查 `ObjectInputStream` 中的类。Agent 启动时选定其中一种实现。在 Java 9 及更高版本上，Agent 用 `StackWalker` 遍历调用栈，并在流自身的过滤器检查中做出判定。Java 8 没有 `StackWalker`，也只有较新的更新版本才带该过滤器，因此在那里 Agent 通过 JDK 内部的栈访问接口读取栈帧，并在流解析出类之后做出判定。两种实现上的规则相同，被拒绝的类都以 JDK 自身过滤器所抛的 `InvalidClassException` 返回给应用。
- **`rules/`：** 生成的规则 ID（`RuleIds`）、[请求之外](detection.zh-CN.md#请求之外)哪些发现会阻断（`OutsideRequest`），以及 `rules/product/` 下针对单个产品的规则。
- **`asm/`、`file/`、`http/`、`jmx/`：** 部分 hook 模块插入的 visitor、JDK 文件系统能回答的问题、请求及其请求体的各个部分，以及 JMX 属性的显示。
- **`config/`、`decision/`、`redact/`、`semantic/`、`telemetry/`、`hookmiss/`：** 启动配置、控制文件与阻断判定、脱敏、可选的[决策模型](decision-model.zh-CN.md)、规则耗时统计，以及[未生效 hook 报告](#未生效的-hook)。

## 运行模式与配置

### 操作模式

1. **宿主机守护进程模式（默认）：** Agent 不发起跨主机网络连接，将 NDJSON 事件追加到 `/tmp/ohmyrasp-events.jsonl`，并每 `2000` ms（`control_poll_ms`，下限 `200` ms）轮询 `/tmp/ohmyrasp-control.json`，获取配套宿主机守护进程（[`../daemon/README.md`](../daemon/README.md)）写入的实时更新：
   ```json
   { "mode": "monitor", "outside_request": "block", "algorithms": { "query_grammar": false }, "revision": 3 }
   ```
   这里的 `outside_request` 是宿主机本地设置；云端设置随策略里的 `config.hardening.outside_request` 传递，Agent 从 `"policy"` 成员读取它。不属于任何请求的发现只有在双方都允许阻断时才阻断，任一方设为 `log` 即改为只记录（见[请求之外](detection.zh-CN.md#请求之外)）。策略携带的 `log` 会随策略撤回而失效。

   `control.json` 中的 `"policy"` 字符串字段会经 `AgentPolicy.parse` 解析并在内容变化时安装。若文档缺少 `policy`、为 null 或为空白，则会卸载由控制文件安装的策略（守护进程通过这种方式撤回策略），而程序化安装的策略保持不变。无法解析的策略文本不会产生任何更改，也不会被记为已应用。

   Agent 在每次轮询时都会读取控制文件，仅在内容与上次已应用内容不同时生效（不依赖文件修改时间）。只有格式合规的内容才会生效：不超过 1 MiB（与守护进程共享 [`limits.properties`](../java-agent/contracts/agent-daemon/control/limits.properties) 上限）、无 BOM 的严格 UTF-8、符合 RFC 8259 语法且嵌套深度不超过 64 的单个 JSON 对象；该对象还需通过 Agent 的 `SimpleJson` 解析，后者拒绝超出 64 位范围的整数。`mode` 仅从顶层读取，半截写入或非法格式会被忽略且不更新已应用状态。

   **Agent 不采用控制文件的情况。** 谁能写控制文件，谁就能关掉防护，所以只有在别人都写不了时 Agent 才采用它。它必须是普通文件，同组用户和其他用户都不能写。它上面的每一级目录也一样，而且必须属于 root 或运行 JVM 的用户，最后一级还可以属于文件的所有者。`/tmp` 是例外，它允许所有人写，此时文件必须属于 root 或运行 JVM 的用户。如果因为权限、读不了或格式不对而连续两次无法采用，Agent 会保持原有设置，并输出：

   ```text
   [OHMYRASP] The control file /opt/app/shared/control.json is not followed: directory /opt/app/shared can be written by every user. The agent keeps mode=monitor, so it blocks nothing.
   ```

   这一行写在应用的标准错误输出里，每种原因只写一次，恢复采用时会再写一行。问题持续期间，事件日志每分钟会有一条 `control_refused` 诊断。守护进程据此在自己的日志里告警，并上报 Agent 实际的模式，控制台会把这个实例的策略显示为**未生效**。
2. **独立模式（`standalone=true`）：** 关闭控制文件轮询，无论控制路径为何。未显式设置 `mode` 时，独立模式默认 `block`，`log` 默认 `stderr`，`latency_sample` 默认 `0`。
3. **Shirudo 无守护进程锁定模式（`META-INF/ohmyrasp-shirudo.properties`）：** 供 `shirudoUpatchJar` 构建的 `ohmyrasp.jar` 使用，作为 shield 安装和用 `-javaagent` 挂载时都一样。烘焙属性为：
   ```properties
   standalone=true
   lock_config=true
   mode=block
   outside_request=block
   control=none
   log=stderr
   latency_sample=0
   ```
   当 `lock_config=true` 时，`standalone`、`mode`、`outside_request` 和 `control` 只从烘焙的 `META-INF/ohmyrasp-shirudo.properties` 读取，`ohmyrasp.mode`/`OHMYRASP_MODE`、`ohmyrasp.outside_request`/`OHMYRASP_OUTSIDE_REQUEST`、`ohmyrasp.control`/`OHMYRASP_CONTROL` 和 `ohmyrasp.standalone`/`OHMYRASP_STANDALONE` 均被忽略，且外部不能设置 `lock_config`。该锁定无法对抗控制 JVM 类路径的调用方，见[已知限制](detection.zh-CN.md#已知限制)。`log` 与 `latency_sample` 仍可通过常规方式覆盖，但外部传入的静默日志值（`none`、`off`、`disabled`）在 `lock_config=true` 下会被忽略。

### 检测模式

| 模式 | `DetectionMode.parse` 接受的取值 | 行为 |
|---|---|---|
| `off` | `off`、`disabled`、`none` | 在 hook 入口直接短路返回，不执行检测、不记录也不阻断 |
| `monitor` | `monitor`、`record`、`observe`、`log` | 执行检测并记录事件（将 `block` 动作改写为 `monitor`），从不阻断 |
| `block` | `block`、`blocking`、`protect` | 执行检测、记录事件，在活跃 HTTP 响应上重定向到 `/rasp/blocked` 并抛出阻断异常 |
| *（未设置）* | *（未提供模式）* | 兼容旧模式：按策略或旧版阻断开关决定是否阻断（`standalone=true` 时默认 `block`） |

### 配置项

`AgentRuntime` 按以下优先级解析配置：`-javaagent` 参数（`key=value`，`.` 与 `-` 归一化为 `_`，`,` 或 `;` 分隔）-> Java 系统属性（`-D...`）-> 环境变量 -> `META-INF/ohmyrasp-shirudo.properties` -> 默认值。`JsonEventLogger` 按 agent 参数 `log` -> `-Dohmyrasp.log` -> `OHMYRASP_LOG` -> 烘焙默认值解析日志目标；`ohmyrasp.log.sync` 与 `ohmyrasp.log.queue` 读取系统属性或环境变量。每个来源单独解析，第一个有效值生效，非法取值会被跳过而不是遮蔽下一级配置。旧版开关 `ohmyrasp.block`/`OHMYRASP_BLOCK` 只要任一来源为 `true` 即开启。

| 配置项 | `-javaagent` 参数 | 系统属性 | 环境变量 | 默认值 |
|---|---|---|---|---|
| 检测模式 | `mode` | `ohmyrasp.mode` | `OHMYRASP_MODE` | 未设置（`standalone=true` 时为 `block`） |
| 请求之外行为：`block` 或 `log` | `outside_request` | `ohmyrasp.outside_request` | `OHMYRASP_OUTSIDE_REQUEST` | `block` |
| 独立模式 | `standalone` | `ohmyrasp.standalone` | `OHMYRASP_STANDALONE` | `false` |
| 控制文件路径 | `control` | `ohmyrasp.control` | `OHMYRASP_CONTROL` | `/tmp/ohmyrasp-control.json`（`standalone=true` 时不轮询） |
| 控制文件轮询间隔（ms） | `control_poll_ms` | `ohmyrasp.control.poll_ms` | `OHMYRASP_CONTROL_POLL_MS` | `2000`（下限 `200`） |
| 事件日志目标 | `log` | `ohmyrasp.log` | `OHMYRASP_LOG` | `/tmp/ohmyrasp-events.jsonl`（`standalone=true` 时为 `stderr`） |
| 向标准错误输出启动提示 | `banner` | `ohmyrasp.banner` | `OHMYRASP_BANNER` | `true`，禁用日志时不输出 |
| 同步写文件日志 | - | `ohmyrasp.log.sync` | `OHMYRASP_LOG_SYNC` | `false` |
| 异步日志队列容量 | - | `ohmyrasp.log.queue` | `OHMYRASP_LOG_QUEUE` | `8192`（下限 `256`） |
| 延迟遥测采样率（每 N 次采 1 次） | `latency_sample` | `ohmyrasp.latency_sample` | `OHMYRASP_LATENCY_SAMPLE` | `10`（`standalone=true` 或 `log.sync=true` 时为 `0`） |
| 旧版阻断开关 | - | `ohmyrasp.block` | `OHMYRASP_BLOCK` | `false` |
| 强制阻断开关 | - | `ohmyrasp.force_block` | `OHMYRASP_FORCE_BLOCK` | `false` |
| 调试 stderr 日志 | - | `ohmyrasp.debug` | - | `false` |
| 语义决策模型（可选） | `decision_model_enabled`、`decision_broker_endpoint`、`decision_broker_unix_socket`、`decision_broker_bootstrap`、`decision_broker_uid`、`decision_broker_token`、`decision_model_block_threshold`、`decision_model_log_threshold`、`decision_model_timeout_ms`、`decision_model_fail_mode`、`decision_model_trigger_mode`、`decision_model_require_suspicious`、`decision_model_hooks`、`decision_model_uri_allowlist`、`decision_model_uri_excludelist` | `ohmyrasp.decision_broker.*`（传输/引导）、`ohmyrasp.decision_model.*`（策略） | `OHMYRASP_DECISION_BROKER_*`（传输/引导）、`OHMYRASP_DECISION_MODEL_*`（策略；绝不直接读取守护进程上游地址） | 关闭（`false`）；强制本地回环/UDS + 令牌；存在可信守护进程 `control.json` / `decision-broker.json` 时自动接管；锁定 Shirudo JAR 忽略外部覆盖 |

如果应用把子进程的标准错误输出当作业务数据，可以设置 `-Dohmyrasp.banner=false`，并把事件写入文件。这个选项只关闭启动成功提示。文件中仍会记录结构化的启动事件和检测事件。JDK 也可能输出提示。通过命令行直接传入 JVM 参数可以避免 `JAVA_TOOL_OPTIONS` 提示。如果 JVM 提示引导类加载器的类共享受限，可以用 [`-Xshare:off`](https://docs.oracle.com/en/java/javase/21/docs/specs/man/java.html) 关闭类数据共享，代价是启动可能变慢。

### Agent 启动开销

Agent 刻意把类加载开销前置到启动阶段，避免 hook 在业务线程上承担这部分开销：启动时先加载并初始化 hook 可达的全部类（JAR 内的预加载清单），再把每条请求都会经过的 hook 预先运行一遍，使它们首次用到的 JDK 类完成加载（`Warmup`），最后才注册 transformer。代价是 JVM 启动时间与 `agentmain` 挂载耗时，前者随清单中类的数量增长。受约束的是业务线程上的时间，而不是启动时间：启动之后，hook 的首次调用不会加载任何 Agent 类。无论在哪个 JDK 上，[`rule-cases`](../java-agent/probes/rule-cases/check.py) 探针只要发现用例操作期间加载了 Agent 类或创建了 Agent 的 lambda 类，就判该用例失败。

预加载不能以业务可见的方式提前初始化 JDK 类。因此 Agent 按文本比较地址，不保留任何 `InetAddress` 常量：JDK 在构造首个 `InetAddress` 时读取 `jdk.net.hosts.file` 和地址缓存安全属性，应用此后再设置的值不起作用。仍有一处这样的初始化，来自 JDK 自身的限制：在 JDK 21 和 25 上，读取任何环境变量（Agent 会读取 `OHMYRASP_*`）都会初始化 `java.lang.ProcessImpl` 并固定 `jdk.lang.Process.launchMechanism`，因此在代码中而不是命令行上设置该属性的应用会得到默认机制。Java 8、11 和 17 无此行为。

动态挂载（`agentmain`）对运行中应用的影响：

- `agentmain` 在 JVM 的 `Attach Listener` 线程上运行，预加载、预热与重转换都在该线程完成，不占用业务线程。
- 业务线程仅在 JVM 对每个已加载目标类执行重转换的 safepoint 期间短暂暂停（逐类进行），这是业务线程可见的最长停顿。

### 一个请求的开销

Agent 在应用自己的线程上、操作发生之前做检查，所以代价是处理器时间。多花多少，取决于请求有多大，以及页面执行多少次查询、文件访问和连接，和页面自己算多久无关。下面两个程序除此之外几乎什么都不做，所以 Agent 占的比例已是最大（Java 21 上的 Tomcat 10.1，2 个处理器，32 个客户端，运行两分钟之后）：

| 程序 | 没装 Agent | 装了 Agent |
|---|---|---|
| 一个网页：两次内存数据库查询，一次对另一台服务器的请求 | 0.8 毫秒 | 1.0 毫秒 |
| 一个订单：1 KB 的 JSON，用六条语句入库 | 0.4 毫秒 | 0.7 毫秒 |

**刚启动后的一段时间会慢一些。** 不管装没装 Agent，JVM 起初运行的都是几乎没有优化过的代码。一个只有 2 个处理器的容器，启动后先空闲十几秒，再一下子接到全部客户端：前半分钟每个订单要 2 到 6 毫秒，没装 Agent 是 1 到 2 毫秒，约为三到四倍；约两分钟后降到表中的数字，没装时约半分钟。有 8 个处理器时，约二十秒就过去了。

**端口一打开就涌来的客户端等得最久。** 这时 JVM 既没有优化过程序，也没有优化过 Agent，而程序的每条语句对 Agent 来说都是第一次见。同样是 2 个处理器，服务器在头八秒答复了约 500 个订单（五次测量为 364 到 719 个）；如果先空闲十二秒，则答复约 890 个（780 到 995 个）。没装 Agent 时分别约为 1,900 和 2,500 个（各测一次）。所以，新实例启动后请先等十到十五秒再接流量，例如设置就绪探针的 `initialDelaySeconds`，并且逐台重启。

### 读取应用对象的 hook

少数 hook 会通过反射向应用的对象要文本：表达式对象里的表达式，请求的路径、请求头和参数，容器的 Web 目录。这些调用在 hook 所在线程通过公共类型发起，会执行应用代码。被编译的源码只由编译器读一次：Agent 看的是编译器读到的内容（`JavaCompiler.readSource`，以及 Janino 的 `Cookable.cook`），所以只能读一次的源码照样能编译。

### 请求体捕获

Agent 只留下应用自己从请求体里读到的内容，从不主动读取。事件只写起决定作用的请求体字段，不带请求体原文；请求结束时，留下的内容会被覆盖。保留多少、对不用 Servlet 的服务器怎么处理，见[请求体](detection.zh-CN.md#请求体)。

### 请求来源地址

属于某个请求的事件会以 `request.remote_addr` 携带该请求对端的地址。在 Servlet 容器里，Agent 只在请求进入时读取一次（`getRemoteAddr()`）；在别处，它是消息所在连接的另一端。由请求发起、在其他线程上执行的操作，携带的是发起它的那个请求的地址。地址未知时不输出该字段。`response_dataLeak` 事件省略全部请求字段，也包括该字段。

Agent 从不把 `X-Forwarded-For` 里的内容当作地址，因为客户端可以在其中填写任意值。它只用这类请求头回答一个问题：客户端会不会比对端更远；这关系到能不能连接内网。位于反向代理之后时，对端就是代理本身，除非容器配置了受信任的代理并自行解析客户端地址。Tomcat 使用 [`RemoteIpValve`](https://tomcat.apache.org/tomcat-11.0-doc/config/valve.html#Remote_IP_Valve)，它必须先于应用执行；其他容器有对应的机制。

该地址属于个人数据。daemon 会随事件上传它，控制面将其保存在 PostgreSQL 中，直到事件被彻底清除。导出的回归用例与[决策模型](decision-model.zh-CN.md#代理架构与信任边界)的上游都不会得到该地址，代理在 `X-Forwarded-For` 等请求头中重复写入的也一并去除。

## 未生效的 hook

许多 hook 按类名、方法名与描述符定位第三方库。库升级一旦重命名方法或修改描述符，hook 就会静默失效，导致对应防护落空。离线阶段由 [`hook-targets` 探针](../java-agent/docs/HOOK-TARGETS.md)覆盖已登记的库版本；运行期 Agent 也会对实际加载的库版本上报诊断（每个 JVM、每对 hook 单元与类最多一条）。

**Agent 的预期表。** 每个 Agent JAR 内置 `META-INF/ohmyrasp/hook-expectations/primary.txt`（[源码](../java-agent/shared/src/main/resources/META-INF/ohmyrasp/hook-expectations/primary.txt)），由 `java-agent/scripts/gen-hook-targets.py` 根据探针记录生成：对每个 hook 单元（即一个 `HookModule`），列出它在某个已登记版本上插桩的库类、其中被插桩的方法，以及每个方法所调用的 Agent 方法名。Agent 直接从自身 JAR 读取该表并校验行数与 SHA-256 完整性，校验不通过时只是不报告 hook 未命中，并向 stderr 打印一条状态提示（`hook-miss report unavailable (protection is not affected)` 及原因），不影响正常防护。构建任务 `verifyAgentAllJars`（属于 `gradle check`）确保包括 `ohmyrasp.jar` 在内的 Agent JAR 携带与生成文件一致的预期表。预期内的版本差异在 [`hook-miss.toml`](../java-agent/probes/hook-targets/hook-miss.toml) 中登记说明，详见 [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md#at-run-time)。

**什么算未命中。** 预期表中的类被加载、对应单元计划对它插桩，但转换结束后，预期表中记录的任何一个方法都没有调用对应的 Agent 方法。

- *计划插桩*：预期表为这个类写明了该单元。表里只有该单元在某个已登记版本上改动过的库类。类加载器看不到 Agent 的类不计入：hook 在那里无法链接，不算未命中。
- *确认已调用对应 Agent 方法*：转换完成后对产物字节码只读检查一次，绝不干预转换返回值，统计对 Agent 的直接调用；类上已存在的 hook 也计为已命中。
- *多版本备选*：一个单元针对多版本或重载匹配多个方法时，命中其中之一即算生效；在 `hook-miss.toml` 中标为 `absent` 的早期版本缺方法不算未命中，但同库后续版本改签名仍会上报。
- *不检查的范围*：未在表中的类（业务类、JDK 类）以及仅针对 JDK 的 hook 家族（[`allowlist.toml`](../java-agent/probes/hook-targets/allowlist.toml)，由各 JDK 探针覆盖）。
- *语义边界*：只说明当前 transformer 未产出该 hook；无法感知后续其他 Agent 的修改或 JVM 最终拒绝定义该类。

`reason` 字段说明原因：`no_agent_call`（单元运行但未插入预期调用）或 `transform_failed`（transformer 抛异常，例如其 ASM 无法读取该类文件版本；`exception` 字段记录异常类名，类按原样加载）。

**每对一条。** 同一 `(unit, class)` 无论来自哪个类加载器或重转换，每个 JVM 只报首次命中，通过 `code_source`、`code_source_path` 与 `implementation_version` 标明来源。

**日志格式。** Agent 写 `"kind":"diagnostic"` 与 `"diagnostic":"hook_miss"`，不带 `algorithm`、`action` 或请求数据。来自[契约示例](../java-agent/contracts/agent-daemon/README.md)的合成类样例：

```json
{"timestamp":"2026-01-01T00:00:00Z","kind":"diagnostic","diagnostic":"hook_miss","unit":"EvaluateHookModule","class":"org.apache.struts2.ognl.OgnlUtil","reason":"no_agent_call","looked_for":["getValue(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;"],"found":["getValue(Ljava/util/function/Supplier;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;"],"code_source":"struts2-core-9.9.9.jar","code_source_path":"/opt/app/lib/struts2-core-9.9.9.jar","implementation_version":"9.9.9","message":"Hook EvaluateHookModule did not apply to org.apache.struts2.ognl.OgnlUtil: none of the methods it looks for was instrumented, so its protection is off for this class. Report the library and its version (code_source, implementation_version)."}
```

| 字段 | 含义 |
|---|---|
| `unit` | Hook 模块的类名。 |
| `class` | 目标类的二进制全限定名。 |
| `looked_for` | 预期表中记录该单元在此类上插桩的方法名与描述符。 |
| `found` | 该类实际声明的同名方法列表；描述符变化会体现在这里，空列表表示方法被改名或删除。 |
| `looked_for_omitted`、`found_omitted` | 列表被截断时省略的条目数，仅在发生截断时出现。 |
| `code_source`、`code_source_path` | 类加载来源的文件名与路径（JAR、类目录或嵌套 `jar:` URL），已去除查询串、片段与凭据；无 code source 时省略。 |
| `implementation_version` | 当类来自体积不超过 256 MiB、清单不超过 64 KiB 的普通 JAR 时，读取清单中的 `Implementation-Version`。 |

每个列表最多 16 项、每段文本最多 512 字符（在码点边界截断以保证合法 UTF-8）。单个 JVM 最多输出 `HookMisses.LIMIT`（32）条未命中诊断行，随后输出一条带 `"limit":32` 的 `hook_miss_suppressed` 并停止继续上报。

**性能代价。** 不在表中的类仅做一次哈希表查找；在表中的类在首次未命中时复制少量有界字符串并唤醒后台守护线程 `ohmyrasp-on`（模式为 off 时名为 `ohmyrasp-off`），在类加载线程上零 I/O、不持有类或类加载器引用（防止钉住卸载的应用）。工作线程在启动提交后创建，负责读取清单（标记为 Agent 自有 I/O）并写出诊断行；JVM 退出时最多等 500 ms 收尾。

**输出位置。** 诊断与检测事件完全解耦：不占检测队列、不进检测批次、不抢检测写锁，也不发往检测使用的控制台流。文件目标以单次 UTF-8 追加写入 spool；控制台目标（`stderr`，或作为 `stderr` 别名的 `stdout`）与 `none` 会丢弃并计数。诊断不会镜像到控制台，且绝不向外抛异常。

**出现该行后的处理。** 这说明该应用里对应类的这一 hook 防护未开启。请附带日志行上报库名与版本（`code_source`、`implementation_version` 或 JAR 本身）。维护者可将该版本加入 [`libraries.toml`](../java-agent/probes/hook-targets/libraries.toml)，重新录制映射（`java-agent/scripts/check-agent.sh --line java25 hook-targets --update`），修复 hook 或在 `hook-miss.toml` 中说明预期差异，再运行 `python3 java-agent/scripts/gen-hook-targets.py`。

**守护进程侧处理。** 守护进程将这些行作为 Agent 诊断读取：每出现新的未命中记一条 warning 日志，并汇总到 `/api/stats` 的 `hook_misses` 列表（按 unit、class 与来源信息去重，有界存储，满后新增行计入 `hook_misses_dropped`）；收到抑制行时置位 `hook_misses_suppressed`。诊断绝不会被当作攻击入库，也不会上报云端（见[守护进程解析规则](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-reads-a-line)）。由于诊断通常在应用启动加载类时写入，如需在 `/api/stats` 中看到它们，请先启动守护进程再启动应用，或以 `--from-start` 重放 spool。

### Agent 自身出错时

hook 内部的故障绝不会影响应用：这次调用会照常继续，就像没有 Agent 一样，但也因此没有人检查它。Agent 会用同类的一行 `"diagnostic":"hook_failure"` 说明，自身代码中每个出错位置只写一次，单个 JVM 最多 32 行：

```json
{"timestamp":"2026-01-01T00:00:00Z","kind":"diagnostic","diagnostic":"hook_failure","hook":"UseFile","exception":"java.lang.IllegalStateException","at":"io.ohmyrasp.agent.observe.Keeping.at:88","message":"The agent failed inside this hook. The program went on, and the call was not checked. Report this line."}
```

行内不含异常消息，因为它可能引用客户端发来的内容。看到这样的行请上报，`exception` 与 `at` 就是定位所需的信息。守护进程把它计入 `/api/stats` 的 `diagnostics`。在本项目自己的测试里，出现一行就算失败。

有一种故障会交给应用。一份嵌套了几万层括号的文档可以用完读取它的线程的栈，而攻击所需的栈空间可能比它前面的检查更少。检查放不下时，应用会得到 `StackOverflowError`，与没有 Agent 时再往下调用几层的结果一样，这个操作不会发生。仍有一个缺口：JVM 恰好在这种时刻首次加载的库类不会带上 hook；这个库随后向 JDK 提出的操作照常检查。

## 对比靶场与验收验证

在 `java-agent/` 目录下，[`docker-compose.yml`](../java-agent/docker-compose.yml) 在 JDK 25 上启动三组 Tomcat 运行靶场，每组一个不带 Agent，一个带 Agent：

- Tomcat 9：`http://localhost:18080/rasp/ui`（基线），`http://localhost:18081/rasp/ui`（受保护）
- Tomcat 10：`http://localhost:18082/rasp/ui`（基线），`http://localhost:18083/rasp/ui`（受保护）
- Tomcat 11：`http://localhost:18084/rasp/ui`（基线），`http://localhost:18085/rasp/ui`（受保护）

靶场是一个 Servlet，每个地址都直接拿请求带来的内容做一件危险的事：打开文件、启动程序、发送查询。`/rasp/ui` 为每个地址列出一个攻击和一个正常请求，内容来自 [`cases.json`](../java-agent/playgrounds/javax/src/main/webapp/cases.json)。攻击文本不能写在 Servlet 的代码里，因为 Agent 会把程序里的文本当成程序自己的。源码在 `playgrounds/javax`，`playgrounds/jakarta` 把同一份源码编译给 Tomcat 10 及以后的版本。

Compose 使用文件名以 `-jdk25.war` 结尾的包。跨 JDK 测试从同一份源码构建兼容包，依赖版本见 [compatibility.gradle.kts](../java-agent/playgrounds/compatibility.gradle.kts)。在 `java-agent/` 下运行 `playgrounds/check.sh`，可以验证两种包的正常数据库查询、表达式求值和模板渲染。

受保护容器把事件写入 `logs/tomcat{9,10,11}-protected/events.jsonl`。[`docker-compose.daemon.yml`](../java-agent/docker-compose.daemon.yml) 将 Tomcat 11（`18090`）与宿主机守护进程控制台（`7070`）通过共享 spool/控制卷组合运行。

`java-agent/acceptance/` 中的端到端验证脚本：

```bash
# 在 Tomcat 8.5 到 11、Java 8、11、17、21 和 25 上运行靶场。cases.json 里的每个攻击在没有 Agent 时必须成功，
# 有 Agent 时必须被对应的规则拦下；每个正常请求得到的回答必须相同。
java-agent/acceptance/runtime/tomcat.sh         # 只运行指定的 Java 版本：tomcat.sh 8 25

# Vulhub CVE 回放脚本（逐个 CVE 的独立脚本）
ls java-agent/acceptance/vulhub/*/*.sh

# 检查覆盖率表是否最新
python3 java-agent/scripts/gen-detection-coverage.py --check
```
