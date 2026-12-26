# Agent 怎么做判断

**语言：** [English](detection.md) | 简体中文

Agent 运行在 JVM 里面，盯着程序做要紧事情的那一刻：启动另一个程序、查数据库、打开文件或连接、执行表达式、按数据创建对象、加载代码、把页面发给浏览器。这时它能看到马上要用的那段原文，而且还没有用出去。

这一页写给负责运行 Agent 的人：它是怎么得出结论的，事件里写的是什么意思，拦错了该怎么办。

## 四个问题

不管哪一种操作，用的都是同一套算法，只问四个问题。

下面用一个例子贯穿：某个页面用来检查一台机器通不通，执行的是 `sh -c "ping -c 1 " + host`。有人发来 `host=127.0.0.1; id`。

### 1. 这段文字的每一部分是谁写的？

Agent 把这段文字切开，给每一部分找到作者。

| 作者 | Agent 怎么知道 |
|---|---|
| 程序 | 这部分写在正在运行的代码里，或者写在程序的配置里：环境变量、系统属性、程序自己读进来的配置文件、Spring 的配置。 |
| 请求 | 这部分出现在客户端发来的内容里：参数、路径、请求头、Cookie、请求体、上传文件的文件名。程序解码过、改过大小写、从 JSON 或 XML 里取出来的，也算。如果请求指定了另一台服务器，那台服务器回的内容也算请求写的。 |
| 内容 | 发起操作的是正在被解释的东西：脚本、表达式、对象流、文档、压缩包。如果这份内容本来就是请求带来的，作者就是请求。 |
| 不知道 | 以上都不是。 |

例子里，`sh`、`-c` 和 `ping -c 1 ` 是程序写的，`127.0.0.1; id` 是请求写的。

如果一部分既可能是程序写的，也可能是别人写的，算程序的：没有别人，程序也会这么用。

### 2. 这部分决定了什么？

用户发来的大多是值：一个名字、一个数字、程序指定目录下的一个文件名。值什么也决定不了，里面有什么字符都一样。Agent 会按 shell、数据库或表达式引擎的读法去读这条命令、查询或表达式，看这部分有没有老老实实待在一个值里面。

`127.0.0.1` 只是填了一个值。`; id` 结束了原来的命令，又开始了第二条，于是请求决定了*命令的语法*。在 SQL 里，引号中间的 `Anna` 是值，`Anna' OR '1'='1` 就不是了。

Agent 不搜索危险词。一段含有 `Runtime.getRuntime().exec` 的文字，照样可以保存、搜索和显示。

### 3. 这件事轮得到这个作者决定吗？

整套策略就是下面这张表。每一行也是一条规则的名字，事件里看到的、控制台上能开关的，都是它。

| 规则 | 决定了什么 | 请求可以吗 | 内容可以吗 |
|---|---|---|---|
| `start_program` | 启动哪个程序 | 不可以 | 不可以 |
| `command_grammar` | 命令的语法，或者一个会执行代码的选项 | 不可以 | 不可以 |
| `run_script` | 要执行的整段脚本 | 不可以 | 不可以 |
| `load_code` | 从哪里加载代码 | 不可以 | 不可以 |
| `create_type` | 一个只对攻击有用的类型 | 不可以 | 不可以 |
| `write_runnable` | 一个会被这台服务器执行的文件，例如 JSP | 不可以 | 不可以 |
| `deploy` | 一个会被这台服务器运行的应用，例如 WAR | 不可以 | 不可以 |
| `write_elsewhere` | 在程序指定的目录之外改动文件 | 不可以 | 不可以 |
| `change_settings` | 框架自身的设置，例如它的类加载器 | 不可以 | 不可以 |
| `read_private` | 读操作系统的文件或存放机密的文件，例如 `/etc/passwd`、`WEB-INF/web.xml` | 不可以 | 不可以 |
| `read_elsewhere` | 在程序指定的目录之外读文件 | 不可以 | 可以 |
| `connect_inside` | 连接本机、连接云厂商的元数据地址，或者改用 HTTP 之外的协议 | 不可以 | 可以 |
| `connect_private` | 连接客户端自己到不了的内网 | 不可以 | 可以 |
| `write_code` | 一段代码做什么 | 不可以 | 可以 |
| `query_grammar` | 查询的语法 | 不可以 | 可以 |
| `mislead_check` | 让登录检查看错页面，例如 `/xxx/..;/admin/` | 不可以 | 可以 |
| `page_grammar` | 浏览器在本服务器发出的页面里执行什么，例如 `<script>` 或 `onclick` | 不可以 | 可以 |
| `known_attack` | 只有攻击者才会做的事 | 不可以 | 不可以 |

程序什么都可以决定。作者不明的部分也放行，因为没有证据就不怪罪任何人。如果是启动哪个程序这类要紧的事，又谁都解释不了，Agent 会记录下来，程序里的每个位置只记一次。内容可以做文档和脚本本来就做的事：读、查询、计算；但不能启动程序，也不能改动这台机器。

填进去的值不决定任何事，选择怎样比较（例如 `>=` 或 `is not null`）也不算。有些程序有自己的查询语言，再由程序写出真正的查询，例如 GeoServer 的 `CQL_FILTER`；这时 Agent 会在程序写的列名后面认出客户端写的比较条件，同样不算。

人们也会在文字里谈论数据库、命令和服务器，而程序这时可能正好用着同样的词句。Agent 靠三点把两者分开：

- **单独一个词什么也没有决定。** 查询里带着括号的一个词是这样，例如 `id)`；句子中间顺口提到的程序名或选项也是这样，例如“用 -jar 启动后等一会儿”。单独作为一个值发来的就算数，例如内容是 `-jar` 的表单字段；程序会整串传下去的列表也算数，例如 `a.txt -delete`。`select 1`、`count(*)` 这类什么也没有问的词句，任何时候都不算。
- **程序本来就会做的事，不需要谁来负责。** 没有外人决定过任何内容的语句、命令和连接，Agent 会记住。以后程序再做同样的事，即使某个人的文字里有其中一段，也不会被阻断。程序的配置里写明了地址和端口的服务器，也算程序本来就会去的地方，例如 OpenSearch 的 `reindex.remote.allowlist` 里的机器。Kubernetes 会用 `REDIS_PORT=tcp://10.96.0.7:6379` 这样的变量列出周围的每个服务，这些不算，因为没有人替程序选过它们。客户端如果连要问什么都写好了，例如 `http://10.96.0.7:9200/_cat`，仍然要由他负责。
- **一段文字里要有一处把话说全。** 有人在这里提到 `localhost`，在那里提到 `http://localhost:8081/health`，不等于他要求访问 `http://localhost:9200/_search`。

请求的路径会被读两次：先是登录检查，再是寻找页面的服务器。两边可能读出不同结果的路径，正常客户端不会写，所以 `mislead_check` 会拦下：

- `.` 或 `..` 这样的路径段（编码过的也算），以及控制字符
- 编码过的字母或数字，例如 `/%61dmin`
- 以两个点开头的名字，例如 `/..admin`
- 没有名字的参数，例如 `/admin;.js`；以及让路径看起来以公开文件结尾的参数，例如 `/admin;x.css`

如果你自己的工具或脚本请求这样的地址，请把路径改成不带这些写法的形式。

有两项检查不需要知道作者。

- **反射。** 代码要调用一个方法，自己身上就一定写着这个方法的名字。如果调用栈上没有任何代码写着即将执行的那个平台方法的名字，说明是某份数据选了它，Agent 就按“内容决定的”来处理。它从没听说过的引擎和利用链，也是这样拦下来的。
- **已知攻击。** 有几种写法只有攻击者会用：通过 `/dev/tcp` 把 shell 交给另一台机器、只是把自己重新拼起来的命令、`dnslog.cn` 之类的回连域名、会启动程序的图表、让数据库从别的机器取脚本来执行的地址、把 Confluence 的安装向导重新打开的那个参数。不管看起来是谁写的，`known_attack` 一律阻断。

### 4. 这是不是产品的正常用法？

有些产品要做的事，换个地方就是攻击：数据库控制台执行你输入的查询，任务平台运行你保存的脚本。所以在阻断之前，Agent 会再问一句：是不是产品放进来的人，在照它本来的用途使用它。遇到下面这些情况，它只**记录**，不阻断：

| 规则 | 什么时候只记录 |
|---|---|
| `query_grammar`、`write_code`、`run_script`、`deploy` | 已登录的用户发来**完整的**一条查询、一段脚本或一个应用。他留的空位（例如 `${day}`）由程序填好，也算完整。从一个值里跳出来的片段，不管是谁发的都阻断。 |
| `query_grammar`，以及用编程语言写的脚本 | Agent 看不出客户端有没有登录，而对方发来的是完整的一条。如果确知没有登录，就阻断。 |
| `query_grammar` | 查询写在已登录用户自己发来的模板里，例如预览一个 wiki 页面。 |
| `query_grammar` | 已登录的用户在目录服务（LDAP）里查找 `jo*`。换作别人，用 `*` 当名字就可能直接登录，所以会阻断。 |
| `write_runnable` | 已登录的用户在编辑页面，而且程序自己的代码里写着页面文件的后缀。 |
| `read_elsewhere`、`write_elsewhere` | Agent 看不出客户端有没有登录，而对方给出的是普通文件的**完整**路径。已登录的用户这样做直接放行、不记录，除非放进去的是会运行的代码。确知没有登录的会阻断。带 `../` 的路径，或者属于操作系统的位置，不管是谁都阻断。 |
| `read_private` | 已登录的用户用完整路径读取程序自己写下、留给自己用的文件。 |
| `connect_private` | 用户已登录。看不出是否已登录时，外部客户端可以只给出机器，例如 `geo-db` 或 `10.1.2.3`，也可以给出带机器名的完整地址，例如 `http://geo-db:18080/x`；带数字地址的完整地址，例如 `http://10.1.2.3/x`，会被阻断。明确没有登录的客户端只能给出机器的*名字*。同一内网里的客户端可以访问。 |
| `connect_inside` | 请求只说了连哪台服务器，到那里问什么由程序决定。如果请求还写了协议或路径，或者指向云厂商的元数据地址，就阻断；确知没有登录的客户端也阻断。同一台机器上的客户端可以给出本机另一个服务的完整地址，互相登记的服务就是这样做的；如果请求显示它是代理转来的，或者有这种可能，仍然阻断。 |
| `start_program`、`load_code`、`read_private`、`connect_inside` | 这个值是已登录的用户在更早的、已经答复过的请求里发来的。管理员先填好、程序后来才用的东西，就是配置。 |
| `page_grammar` | 请求是本站自己的页面发来的，用户看到的是自己刚输入的内容，例如编辑器的预览。[详见“发给浏览器的页面”](#发给浏览器的页面) |

脚本运行时做的每件事，仍然用这四个问题来判断。已登录用户的脚本可以启动程序，Agent 会记录下来。这只包括写在他那份脚本里的内容。如果是产品自己的脚本，启动哪个程序却由请求指定，就会阻断；请求里附上这份脚本的全文也没有用。

能带来一个应用的人，也就带来了里面的文件。服务器在压缩包旁边解开它时，其中的页面和 `WEB-INF` 里的文件直接放行，不记录。扩展也是一样：程序一旦运行了已登录用户发来的文件里的代码（这一步会记录），同一个请求带来的页面也就放行，例如 OpenMRS 的模块。

Agent 从 Servlet API（`getUserPrincipal`）、Spring Security（包括不用 Servlet 的 WebFlux）、Undertow、Apache Shiro 和 Sureness 得知用户是否登录，也认得这些产品自己的登录：OFBiz、Openfire、Keycloak、SonarQube、Solr、XXL-JOB、DolphinScheduler、XWiki、OpenMRS、GitBucket、RocketMQ Dashboard、DataEase、Neo4j，以及 WildFly、GlassFish 和 Payara 的管理端。如果你的产品用的是自己写的登录，又不在这个名单里，Agent 得到的是“不知道”，处理起来比“已登录”严格。

客户端如果拿得出程序配置里的密钥，也算已登录。XXL-JOB 这类调度中心就是这样向执行任务的机器证明自己的。这个密钥必须是机器生成的：至少 16 个字符，字母中间夹着数字。单词谁都可以逐个去试，所以 `default_token` 或 `my-shop-2024` 这样的令牌证明不了什么，执行任务的机器会拒绝用它发来的脚本。用 `openssl rand -hex 16` 就能生成一个合格的密钥。

**别的网站发来的表单，不算已登录用户的意愿。** 攻击者可以让自己的页面借已登录用户的浏览器向你的服务器提交表单，浏览器可能会自动带上登录状态。只要浏览器说明这个表单来自别的网站（`Sec-Fetch-Site: cross-site`），Agent 就把这个客户端当作没有登录。原本只记录的操作，例如交给控制台的一整段脚本，这时会被阻断。这一条只针对普通表单发得出来的 `POST`。JSON 请求和带 Bearer 令牌的请求不算，所以前端和服务器不在同一个地址的应用照常工作。通过链接打开的，仍然算作打开链接的人自己的意愿。

## 发给浏览器的页面

程序要显示用户输入的内容，就得把 `<` 写成 `&lt;`。如果忘了，一个链接就能带来一段脚本：谁打开链接，脚本就在谁的浏览器里、以谁的登录身份运行。这叫反射型跨站脚本（XSS）。`page_grammar` 会让页面在这个位置停住。客户端可以填写页面上显示的内容，不能写页面里执行的内容。

Agent 按浏览器的读法，在程序写页面的同时读这个页面。

- **看哪些请求。** 只算链接或表单带得来的内容，因为攻击者没法让别人的浏览器多发别的东西：路径、查询串、表单字段和上传文件的文件名。JSON 请求体、请求头和 Cookie 不算。答复表单的页面，Agent 都会读；其他页面，只有路径或查询串里带着浏览器可能执行的内容时才读。
- **看哪些响应。** HTML、XHTML 和 SVG，以及没有写类型、又以 `<` 开头的响应。浏览器会存成文件的页面不读。Agent 看得到 Tomcat、Jetty 和 Undertow 在处理该请求的线程上发出的页面。
- **什么会放行。** 页面当作文字显示的一切内容，所以搜索 `<script>` 也没问题。不会执行任何东西的标记，例如 `<b>` 或一个链接。程序脚本里的一个值，只要它没有跑出引号。如果程序没有给这个值加引号，不带参数的调用（例如 `init()`）也会放行，因为很多页面自己就有这样的调用，也有人会搜索它。
- **你自己网站的编辑器。** 写页面的人总要先看一眼效果。如果请求是本站的页面发来的，Agent 只记录。浏览器用 `Sec-Fetch-Site` 说明这一点，但前提是你的网站用了 HTTPS。没有 HTTPS 时，Agent 拿 `Origin` 或 `Referer` 里的主机名和请求访问的主机名比对。如果前面的代理改写了主机名，请让它用 `X-Forwarded-Host` 传递原来的主机名，否则编辑器的预览可能会被阻断。

## 请求之外

程序也会自己干活：启动、跑任务、读队列。这时有三件事要知道。

**别人要求做的事仍然找得到来源。** 很多服务器会把请求交给别的线程，也有很多根本不用 Servlet。Agent 会保留最近到达本进程套接字的消息，最长十分钟，占用的内存有上限。当某个线程启动程序、打开连接、查数据库、加载代码或使用不寻常的文件时，Agent 拿这个操作和这些消息比对。如果是其中一条消息决定的，这个发现就算在那个请求头上，带着它的来源地址和登录状态。程序在没人要求之前就做过的事，或者替有权要求的人做过的事，是它自己的习惯，之后有客户端提到同样的内容，也不会怪到客户端头上。

**内容照常判断。** 从队列里来的对象流，同样不能启动程序。

**找不到请求时拦不拦，由你决定。** `outside_request` 默认是 `block`。设为 `log` 后，不属于任何请求的发现只记录、放行。代码在 [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java)。

| 不属于任何请求的发现 | `outside_request=block` | `outside_request=log` |
|---|---|---|
| `known_attack`、`create_type`、`base64_avx512_tail_underflow`、`request_jwt_verification_failure` | 阻断 | 阻断 |
| 其他全部 | 阻断 | 记录 |

属于某个请求的发现不受这个设置影响，该拦就拦。`request_default_credential` 自己从不阻断，有没有请求都一样。

这个设置有两方可以改，两方都允许时才会阻断。一方是云端：下发策略里的 `config.hardening.outside_request`（控制台的“防护”页面）。另一方是主机：控制文件顶层的 `outside_request`，或者 JVM 启动时的 [Agent 参数、系统属性或环境变量](agent.zh-CN.md#配置项)。策略规则写了 `block`，也不能推翻 `log`。

## 怎么看事件

下面是一个请求在请求头 `X-File` 里索要 `/etc/passwd` 时产生的事件，取自[契约示例](../java-agent/contracts/agent-daemon/README.md)，省略了时间戳和请求的大部分内容：

```json
{"kind": "detection", "hook": "readfile", "algorithm": "read_private", "action": "block",
 "message": "The request (header x-file) decided a file that belongs to the operating system or keeps secrets, with \"/etc/passwd\" in \"/etc/passwd\".",
 "request": {"method": "GET", "uri": "/app/files", "remote_addr": "203.0.113.7"},
 "details": {"decision_basis": "request", "parameter": "x-file", "path": "/etc/passwd", "decided": "/etc/passwd"}}
```

- **`message`**：一句话讲完全部理由，即谁、决定了什么、用的是哪段文字、在哪个操作里。
- **`algorithm`**：规则名，说明决定了什么。
- **`decision_basis`**：是谁决定的，见下表。
- **`parameter`**：这段文字是哪个字段带来的，可以是参数、Cookie 或请求头的名字，也可以是 `path`、`query`、`body`。
- **`decided`**：起决定作用的那一部分。完整的操作写在旁边，字段名是 `command`、`query`、`path`、`className`、`property`、`expression`、`host`、`url` 或 `page`。如果是页面，事件里只留这一部分前后的内容，每边最多 200 个字符。
- **`action`**：`block` 表示操作已被拦下；`monitor` 表示在 block 模式下会拦；`log` 表示放行了，原因是产品的正常用法、某个设置或某条策略。

| `decision_basis` | 谁决定的 |
|---|---|
| `request` | 起决定作用的部分是客户端写的。 |
| `script`、`expression`、`objects`、`document`、`archive` | 这一类内容发起了操作。 |
| `reflection` | 没有代码写着这个方法的名字，也不知道是哪份内容选的。 |
| `known_attack` | 作者不明。这段文字不管谁写都是攻击。 |
| `unexplained` | 作者不明，程序的代码和配置里也都没有提到它。这种情况只记录，程序里的每个位置只记一次，值得看一眼。如果客户端发来的内容超出了 Agent 能保留的量，就会阻断，因为答案可能藏在没保留的那部分里。 |
| `policy_regex` | 命中了你自己写的正则。 |

如果请求带请求体，事件里显示得更少，因为请求体里什么都可能有。这时 `message` 是 `Rule <id> matched a request that has a body; its operands are withheld`，details 只保留 `decision_basis`、起决定作用的那一个字段（`input_field` 和 `input_value`），以及操作的长度（`operand`，例如 `command, 23 chars`）。名字像 `password` 的字段不显示值。

事件写出之前，Agent 会去掉凭据类请求头和参数的值，以及 URL 里的用户名和密码。

**要解释一条告警**，依次问三件事。`decided` 这段内容，应该由你的用户来决定吗？如果不应该，程序就有漏洞，`parameter` 和 `uri` 指出了位置。如果应该，那么这个用户登录了吗，Agent 知道他登录了吗？如果这段文字是程序自己拼出来的，说明 Agent 认错了作者，请把事件一起报给我们。

## 怎么放行

从窄到宽：

1. **在策略里加一条规则。** 在控制台为某个地址、某个值或某个应用加一条动作为 `ignore` 或 `log` 的规则。
2. **不属于任何请求的发现。** 把 `outside_request` 设为 `log`。
3. **一条规则。** 在“防护”页面关掉，或者写进[控制文件](agent.zh-CN.md#操作模式)：`"algorithms": {"connect_inside": false}`。
4. **全部。** `monitor` 模式只记录，什么都不拦。

旧的规则名仍然有效，[注册表](../java-agent/rules/registry.json)列出了每条规则取代了哪些旧名字。新规则比旧规则宽，所以旧的 `ignore` 或旧的开关现在会作用于整条新规则：`"sql_userinput": false` 会关掉整个 `query_grammar`。升级后请重新检查一遍原有的例外。

## 针对单个产品的规则

有些漏洞用四个问题判断不出来，因为程序做的正是它被写成要做的事。它们各有一条自己的规则。

| 规则 | 找什么 |
|---|---|
| `request_default_jwt_secret` | 别人用源码里公开的密钥签出来的令牌，涉及 HugeGraph（CVE-2024-43441）、Dubbo Admin 和 Nacos。Nacos 的多台服务器可能共用密钥，所以只记录。 |
| `request_jwt_verification_failure` | DataEase 拒绝了请求的令牌，却继续处理这个请求（CVE-2025-49001）。 |
| `request_internal_identity` | 客户端自称 `Nacos-Server`，访问用户和配置页面（CVE-2021-29441）。 |
| `request_remote_job_submission` | 没有你指定的 Servlet 角色，却向 Spark 的 REST 服务器或 Hadoop YARN 提交任务。 |
| `request_default_credential` | 用产品出厂自带的密码登录。只记录。 |

提交任务这一条，需要你在 Spark REST 服务器或 ResourceManager 的 JVM 上指定角色：`-Dohmyrasp.spark.submitRole=submitter` 或 `-Dohmyrasp.yarn.submitRole=submitter`。Agent 会问 Servlet 容器这个客户端有没有该角色。没设这个属性、写了通配符，或者容器答不上来，这条规则就不出声。

## 可选规则

下面这些只有在策略点名后才工作。

- **`request_scanner`**：在 `User-Agent` 里找扫描器的名字。
- **`response_dataLeak`**：在 Tomcat、Jetty 和 Undertow 上读取 HTML、JSON 或 XML 响应的前 64 KiB，查找中国居民身份证号（18 位且校验码正确）、中国大陆手机号和银行卡号（Luhn 校验正确）。事件里只写类别。
- **`sql_regex` 和 `eval_regex`**：在查询和被执行的代码里找你自己写的正则。
- **声明式规则**：用你写的条件去比对操作、调用栈和请求。它们通过控制文件（`custom_rules`）或策略下发，默认只记录，不用重启。
- **`*_semantic_decision`**：规则放行的内容，再请[决策模型](decision-model.zh-CN.md)判断一次。

凡是 Agent 自己放行的操作，都会再问一遍你的规则，包括它只做了记录的那些。

## 请求体

Agent 自己从不读取请求体，只留下程序读到的内容。所以程序拿到的请求体原封不动；没有人读的请求体，Agent 也不看。

- 文本请求体（表单、JSON、XML、纯文本）保留前 400 万个字符，二进制的保留前 64 KiB。多部分上传会完整保留每个字段，每个文件保留前 16 KiB。
- 压缩过的请求体，以及请求体里压缩过的或 Base64 编码的文字，都会解开，每段最多 1 MiB。
- 程序解密出来的内容，只要密文是客户端发来的，就算在请求头上。
- 表单和 JSON 还会拆成一个个名字和值。
- 程序来取参数时，Agent 才检查参数。
- 请求结束后，留下的字节会被覆盖掉。

对于不用 Servlet 的服务器和别的线程，Agent 用的是到达套接字的字节，见[上文](#请求之外)。它看到的是 Java 解密之后的内容。如果加解密由本地库完成，例如 Netty 用 OpenSSL，Agent 就只能看到 Servlet 容器交出来的内容。

## 阻断之后会怎样

Agent 从被拦下的那个调用里抛出异常，所以操作不会发生。在 Servlet 请求里，它会先让服务器把客户端重定向到 `/rasp/blocked`。客户端最终看到什么取决于服务器和程序：重定向、错误页，或者程序处理异常后的任何结果。如果程序接住异常继续往下走，后面的每个操作还会重新判断。如果被拒绝的是请求本身，程序就再也读不到这个请求的任何内容。

被拒绝的页面，会在将要执行的那段内容之前中断。如果页面还没有离开服务器，Tomcat 返回状态码为 500 的错误页，Jetty 和 Undertow 返回重定向。如果前面的部分已经到了浏览器，连接会在页面中途关闭。

## 运行时修复

有两个缺陷出在代码本身，怪不到任何请求头上，由 Agent 直接处理。

### Elasticsearch LZ4 传输块隔离（CVE-2026-82303）

在 block 模式下，Agent 会在每个 Elasticsearch 节点上改变 `Lz4TransportDecompressor.decodeBlock` 调用解码器的方式。如果输入放在一个更大的缓冲区里，只把声明的那一块拷出来解码，而且解码器必须恰好用完这么多字节，否则这次读取以 I/O 错误结束。`monitor` 和 `off` 模式下什么都不变。拷贝会多花一些内存和时间。彻底的修复是升级到厂商的修复版本。[Elastic 安全公告](https://discuss.elastic.co/t/391840) · [上游修复](https://github.com/elastic/elasticsearch/pull/161345)

### Base64 AVX-512 尾部越界防护（CVE-2026-114938）

在支持 AVX-512 的 x86-64 处理器上，某些输入会让 `java.util.Base64` 写到缓冲区之外。Agent 在每次解码之前检查输入，`base64_avx512_tail_underflow` 阻断符合以下形态的输入：长度至少 65 字节，比 64 的倍数多 1 到 3 字节，有 1 或 2 个填充字符，全部是合法字符，并且用的不是 MIME 解码器。有没有请求都会阻断。事件里只写长度，绝不写输入内容。检查点在 [`KnownBugHookModule`](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/asm/KnownBugHookModule.java)。

## 已知限制

- **看不懂程序的登录时，指向普通文件的完整路径会放行。** 这时 `file=/srv/shop/conf/app.properties` 能被读到，Agent 只做记录。Agent 会拦 `../`、属于操作系统的位置、密钥、应用藏在 `WEB-INF` 里的内容，以及往这种路径写代码。很多程序本来就把完整路径传来传去，单凭一个完整路径说明不了什么。
- **只有程序自己才懂的值会放行。** 例如别人的订单号，或者一个价格。从平台的任何操作上都看不出它不对。
- **页面里只拦请求自己带来的脚本。** 早先保存、后来才显示的内容会放行，因为请求里没有任何东西说明是谁写的，而且邮件、Wiki 和编辑器本来就要保存标记。页面自己的脚本在浏览器里拼出来的内容根本不经过服务器。另外，Agent 看不到基于 Netty 的服务器（Vert.x 和大多数 WebFlux 程序）发出的页面，也看不到程序自己压缩的或者从别的线程写出的页面。[详情](../java-agent/docs/VULNERABILITIES.md#script)
- **没有 HTTPS，浏览器不会说明表单来自哪个网站。** 这时 Agent 会把表单当作已登录用户自己的意愿。
- **Agent 跟不上的文字没有作者。** 如果程序用一个个字符或者自己的对照表重新拼出一段文字，Agent 不会怪到请求头上。反射检查和 `known_attack` 仍然有效。
- **同一台机器上的代理要说明它在替谁请求。** 有 `X-Forwarded-For`，Agent 才知道客户端来自外部；没有的话，经过这种代理来的客户端看起来会比实际更近。
- **一个请求，Agent 只保留前四兆字节。** 客户端发得更多时，剩下的内容 Agent 不知道。这时，凡是没有人能解释、而且不管谁写的都危险的操作（例如启动程序、执行一整段脚本），一律阻断。没有人能解释的 SQL 语句不会因此阻断，因为程序自己随时会带来这样的语句。请在服务器上限制请求的大小。
- **刚启动时，一段文字可能让程序第一次做的某件事被阻断。** Agent 要先见过一条语句、一条命令或一个连接，才知道程序本来就会这样做。如果在这之前有人发来一段带 `where 1=1` 或 `localhost` 的文字，而程序从映射文件或数据表里取出的内容正好有同样的词句，Agent 就会阻断这次操作。等程序为别人或者自己做过一次，它就恢复正常。写在程序代码里的词句和配置里的地址不会引起这种情况。
- **Jenkins 的旧构建节点会向控制器要文件。** 如果节点用的是 2024 年 8 月之前的版本，插件需要某个库时，节点会按路径到控制器上取这个 JAR。这和 CVE-2024-43044 是同一个操作，所以 `read_private` 会阻断。请给节点换上新的 `agent.jar`；Jenkins 自己也不再支持这些旧节点了。
- **JVM 的类路径排在 Agent JAR 前面。** JVM 把 `-javaagent` 的 JAR 加在应用类路径的末尾，再按名字加载入口类。能控制 JVM 类路径或启动参数的人，可以替换或停用 Agent，锁定的 JAR 也一样。见[选择要挂载的 JAR](agent.zh-CN.md#选择要挂载的-jar)。
- **绕开 Java 自身方法的操作看不到。** 原生库、外部函数接口和 `sun.misc.Unsafe` 会直接访问操作系统。Agent 认识三个这样启动程序的库：NuProcess、jnr-posix 和 pty4j。经 Unix 域套接字和 SCTP 建立的连接，Agent 不做判断。
- **不支持 Java 6 和 7。** Agent 打印一行提示，JVM 在没有防护的情况下继续运行。
- **目前还拦不下的真实攻击**列在[已知漏洞](../java-agent/docs/VULNERABILITIES.md#what-should-be-stopped-and-is-not)里，每一条都写着对应的请求。同一页还写明，对每一类漏洞，Agent 做不到什么。脚本搭不起环境的攻击，列在 Vulhub 账本的[搭建边界](development/vulhub-coverage.md#setup-boundaries)里。

## 这些是怎么验证的

- [`VULNERABILITIES.md`](../java-agent/docs/VULNERABILITIES.md) 从 Java 程序的全部已知漏洞出发。对每一类，它写明靠什么拦下，并给出一个攻击和一个与之相似的正常操作，两者都由测试执行。对每一个已被用于真实攻击的漏洞，它写明 Agent 会怎么做。
- [`RULE-CASES.md`](../java-agent/docs/RULE-CASES.md) 为每条规则列出攻击和与之相似的正常操作。有一个探针用打包好的 Agent，在真实的 JVM 里逐个执行。
- [Vulhub 账本](development/vulhub-coverage.md)列出真实的应用，每个都攻击两次：一次不挂 Agent，一次挂上。
- [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) 统计 hook 和脚本，[`HOOK-TARGETS.md`](../java-agent/docs/HOOK-TARGETS.md) 列出 Agent 在每个库里盯着哪些类和方法。
- [`acceptance/benign`](../java-agent/acceptance/benign/replay.sh) 和 [`benign-app-replay`](../java-agent/probes/benign-app-replay/check.py) 探针让普通流量经过 block 模式下的应用，什么都不许拦。

算法是一个没有依赖的独立模块：[`java-agent/core`](../java-agent/core/)。建议从 [`Judge`](../java-agent/core/src/main/java/io/ohmyrasp/agent/core/Judge.java) 和 [`Choice`](../java-agent/core/src/main/java/io/ohmyrasp/agent/core/Choice.java) 读起。
