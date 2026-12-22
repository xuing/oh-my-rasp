# Detection Engineering

**Languages:** English | [简体中文](detection.zh-CN.md)

OhMyRASP intercepts dangerous JDK operations inside the running JVM rather than inspecting traffic at a network boundary. This document describes the five-stage detection pipeline, active detection techniques, false-positive evaluation, and deployment limits.

## Rule scope

Classify the decision by the evidence it needs. Request input contributing control syntax to a shell program can be recognized in different applications. A decision that depends on how a particular product launches that process belongs with that product. A library-specific hook can still provide evidence for a general decision at a standard runtime boundary.

For new shared decision code, place cross-product predicates in [general rules](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/general/) and implementation-specific predicates under [product rules](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/). Keep hook wiring with the runtime subsystem. When two branches share a policy ID, record each basis in the appropriate catalog. Scope and blocking confidence are independent. See the [rule scope tables](../java-agent/docs/DETECTION-COVERAGE.md#rule-scope).

## Primary-agent detector layout

The request families implemented on both engines share the [request classifiers](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/). The primary adapters choose the redacted request to attach and preserve the first-match order of the primary chain.

Each hook calls the detector class that owns its decision, listed below. Put the decision beside the evidence it consumes. [DetectorEngine](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java) holds only the HTTP request chain: `detectRequest` runs the request detectors in a first-match order, including credential and serialized client-state checks, and `DetectorEngineDispatchTest` pins that order. The [policy evaluator](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/policy/AgentPolicy.java) applies operator selection and actions after classification.

| Evidence at the decision point | Implementation |
|---|---|
| HTTP request chain (first match wins) | [DetectorEngine](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java) |
| HTTP configuration and naming lookups | [RequestConfigurationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestConfigurationDetector.java) |
| Template loading and expression-bearing request fields | [RequestTemplateDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestTemplateDetector.java) and [RequestExpressionDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestExpressionDetector.java) |
| XML entities and polymorphic binding in request data | [RequestPayloadDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestPayloadDetector.java) |
| Remote sources and filesystem targets in a request | [RequestResourceDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestResourceDetector.java) |
| JDBC statement, connection options, or database error | [JdbcDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/JdbcDetector.java) |
| SQL-like fields in a request, selected by policy | [SqlRequestIndicators](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/SqlRequestIndicators.java) |
| Local reads, directory listings, includes, `@file` arguments and forged include attributes | [FileAccessDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FileAccessDetector.java) |
| Upload file names and WebDAV destinations | [FileUploadDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FileUploadDetector.java) |
| Host write targets, archive extraction, renames, links, generated content and deletion | [HostFileMutationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/HostFileMutationDetector.java) |
| Process arguments, caller stack and dynamic-loader environment | [ProcessDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/ProcessDetector.java) |
| Deserialization transport, resolved type and XMLDecoder object graph | [DeserializationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DeserializationDetector.java) and [DeserializationTypes](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DeserializationTypes.java) |
| Resource selected through class loading, JNDI, JAAS, Spring configuration or a JMX operation | [RemoteResourceDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RemoteResourceDetector.java) |
| Outbound URL, HTTP transport, XML attachment reference, DNS name or XML entity system ID | [NetworkDestinationDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/NetworkDestinationDetector.java) |
| Expression, OGNL, Java source, eval, callable name or native library path | [CodeExecutionDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/CodeExecutionDetector.java) |
| Response content, and markup reflected from request input | [ResponseContentDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/ResponseContentDetector.java) |
| Base64 decoder input bounds | [Base64DecodeDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/Base64DecodeDetector.java) |
| Credentials or serialized state observed in a request | [CredentialDetector](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/CredentialDetector.java) and [RequestCredentialRules](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/RequestCredentialRules.java) |

Each domain owns its matching constants and event construction. What a request rule withholds of the request it reports on is in [SharedRequestEvaluator](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/request/SharedRequestEvaluator.java) for every agent line. A helper that several domains need lives in a shared utility of the package ([DetectorStrings](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorStrings.java), [FilePaths](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/FilePaths.java), [RequestDecoding](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestDecoding.java), [RequestValues](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestValues.java), [RequestJson](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/detect/RequestJson.java)), not in another domain. Each detector's unit tests are in `<Detector>Test` beside it. Shared request parsing stays in the primary agent. The Java 8-compatible shared source tree provides runtime observations and portable predicates to all agent tracks. The general and product catalogs describe rule applicability independently of these Java boundaries.

## Detection pipeline

Every detection decision passes through the same pipeline:

```
ASM hook at sink
  └─ ThreadLocal<RequestContext> parameter correlation
       └─ StackWalker call-stack analysis
            └─ algorithm classification
                 └─ policy decision (off / monitor / block)
                      ├─ daemon mode: async NDJSON spool -> Rust daemon -> Go control plane
                      └─ standalone locked mode: structured JSON -> stderr
```

**Stage 1: ASM hook at sink.** `OhMyRaspTransformer` and `HookRegistry` rewrite JVM bytecode at class-load or retransform time to insert advice immediately before dangerous JDK and framework call sites. Representative hook points include `ProcessBuilder.start`, `Runtime.exec`, `InitialContext.lookup`, `ObjectInputStream.resolveClass`, `FileInputStream`/`FileOutputStream`, `DriverManager.getConnection`, `ZipEntry.getName`, `ScriptEngine.eval`, and `Base64$Decoder.decode0`. In `agents/java21`, `HookRegistry.defaults()` registers the hook modules; the `agents/java8`, `agents/java11`, and `agents/java17` backport tracks each register their own ASM transformers, which call one shared copy of the backport decisions (`BackportHooks` in the `:shared` module's `io.ohmyrasp.agent.backport` package). See [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) for the complete module table. Application source code is never modified.

**Stage 2: RequestContext parameter correlation.** A `ThreadLocal<RequestContext>` is populated at HTTP request entry across both `javax.servlet` and `jakarta.servlet` namespaces; for a form or multipart body, that first state holds the query string alone until the application itself asks for parameters. At sink invocation, detectors call `RequestContext.hasParameterIn(value)` to check whether the sink argument contains a substring from a request parameter value, or from a value of the request body the application has read so far ([request bodies](#request-bodies)), before raising a request-correlated finding. This is **request-parameter substring correlation**, not bytecode dataflow taint tracking. SQL injection and OS command injection require confirmed parameter correlation (or a structural signature) before escalating to severity 95.

**Stage 3: StackWalker call-stack analysis.** `OhMyRaspHooks` captures a live `StackWalker` trace (`RETAIN_CLASS_REFERENCE`, `SHOW_REFLECT_FRAMES`) at sink invocation. `detectCommand` inspects the trace for expression-engine frames (OGNL, MVEL, SpEL, Groovy, JEXL, Nashorn, Velocity, Jiffle, XStream), executable-listener frames (Solr `RunExecutableListener`), config-launcher frames, and reflective deserialization stacks. The presence of these frames changes both the algorithm label and the confidence score, classifying `ProcessBuilder.start` differently depending on whether it originates from Struts2/OGNL, an XStream unmarshaller, or ordinary application code.

**Stage 4: Algorithm classification and policy decision.** The detector returns a named algorithm signature (such as `java8_jndi_remote_lookup` or `java17_request_path_confusion`) with a confidence score and recommended action. `AgentRuntime` applies the active mode (`off`, `monitor`, or `block`) and per-algorithm switches:

- **Daemon-managed or local-control mode:** `AgentRuntime` polls a JSON control file (default `/tmp/ohmyrasp-control.json`) updated by the Rust host daemon or operator, applying mode, `outside_request`, per-algorithm switches, and distributed policies without a JVM restart. Only well-formed content changes anything: at most 1 MiB, strict UTF-8, and exactly one JSON object, from whose top level `mode` and `outside_request` are read. Mode, switches and a policy the file installed hold while the file exists and return to their start-up values together when it is removed; a file that stops carrying a policy drops the one it installed, and a programmatically installed policy stays. Standalone mode polls no control file on any line. [Operating modes](agent.md#operating-modes)
- **Standalone locked mode (`META-INF/ohmyrasp-shirudo.properties`):** Shirudo Java upatch JARs bake in `standalone=true`, `lock_config=true`, `mode=block` (or `monitor` when built with `--mode monitor`), and `control=none`. Standalone, mode and control come only from that baked resource: the JAR ignores `/tmp/ohmyrasp-control.json` and runtime overrides of those keys, and starts zero control-poller threads. A locked JAR whose resource names no control path polls no control file; one that is not standalone and bakes a control path, the default one included, polls it. Every agent line reads the resource only from its own JAR; a same-named one on the application class path is ignored. `log` (except silencing values `none`, `off`, and `disabled`, which are ignored from external sources under `lock_config=true`) and `latency_sample` stay overridable. [Operating modes](agent.md#operating-modes)

**Stage 5: Reporting.** Accepted findings are emitted as structured JSON:

- **Daemon-managed mode:** `JsonEventLogger` queues findings asynchronously on a background daemon writer thread to a local NDJSON spool file (default `/tmp/ohmyrasp-events.jsonl`). The backport lines have no such default: with no log setting they write to `stderr`, and their writer thread exists only when the log target at agent start is a file. The Rust host daemon tails the spool and forwards events to the Go control plane, keeping detection latency independent of network reachability.
- **Standalone locked mode:** the baked `log=stderr` and `latency_sample=0` write detection JSON lines directly to `stderr` with zero file-writer threads, no spool file, and no periodic `hook_latency` telemetry lines. A log override that names a file at start-up brings back the writer thread and the spool file.

Every line blocks a finding in block mode whether or not the thread serves an HTTP request, except where its class says otherwise: see [Outside an HTTP request](#outside-an-http-request). A finding that does not block in block mode is recorded as `log`. In monitor mode, the primary agent records a would-be block as `monitor`.

**Optional semantic decision model stage.** When explicitly enabled (default OFF), semantic hook families (`command`, `deserialization`, `expression`, `fileupload`, `jndi`, `readfile`, `request`, `sql`, `ssrf`, `writefile`, `xxe`) can delegate suspicious misses or static finding adjudications to the Rust host daemon's evaluate-only local broker (Unix domain socket with kernel `SO_PEERCRED` verification on JDK 16+, or non-blocking loopback TCP bypassing HTTP/SOCKS proxies and DNS). Local transport and the rotated 32-byte broker token live exclusively in restricted `decision-broker.json` (`0600`/`0640`), separate from secret-free `control.json` policy. Before transmitting any redacted, body-projected `schema_version=1` context (optionally carrying bounded per-request `request_chain` breadcrumbs of prior eligible sink activity, gated by a per-request sink-diversity budget that replays prior semantic blocks on retries and honors `fail_mode=closed` on exhaustion), the Java agent verifies ancestor/owner/mode trust, honors operator `ignore`/`log` policy rules, and completes a guarded authenticated single-connection handshake (`POST /api/decision/challenge` -> `POST /api/decision/evaluate` for blocking-eligible hooks, or non-blocking `POST /api/decision/observe` verifying echoed `observation_id` and `202 Accepted` under a short `<= 150ms` local admission deadline covering preparation and handshake when the hook cannot block, with single-use replay rejection and per-exchange `hmac-ctr-v2` Encrypt-then-MAC confidentiality) under an end-to-end monotonic deadline; the daemon talks to the configured upstream provider (`jev` via TypeSafe AI System One by default, `openai_decisions` via OpenAI Decisions API `/v1/decisions` with `gpt-6-luna`, `generic_http`, or `openai_compatible`), keeps upstream API credentials strictly host-daemon-local, disables upstream redirects, enforces public `https://` IP validation on cloud-configured endpoints, re-checks URI exclude/allowlists before upstream submission, enforces a dedicated race-free observe permit cap ahead of synchronous blocking without letting observe failures open the sync circuit breaker, publishes completed async observations (`action="log"`, `latency_us=0`, background `scoring_latency_ms`) off-executor through its durable WAL outbox, caches recent results, and enforces a circuit breaker. Calibrated probability gates default to `block_threshold=0.85` (block in block mode) and `log_threshold=0.50` (advisory `log` even in block mode), with `timeout_ms=1500` and `fail_mode=open`. See [Decision model](decision-model.md) and [Host Daemon](../daemon/README.md).

On the primary agent a block decision at servlet entry stops dispatch before application code runs, including when the response cannot redirect. A successful redirect returns directly from the servlet entry point so the container can deliver the 302 response. Identical request observations from the generic and typed service overloads share one event. Each new generic dispatch can report its own observation, including nested dispatches on the same request. All Java agent tracks read servlet admission metadata through the public servlet API so that container-owned wrappers can supply the URI, parameters, headers and include attributes. Scanner-like User-Agent metadata requires a policy selecting `request_scanner`. [Servlet admission check](../java-agent/probes/servlet-admission/ServletAdmissionCheck.java)

## Spring WebFlux request attribution

On the primary agent, the Spring HTTP handler adapter attaches a snapshot of the HTTP method, URI path, query parameters and selected headers to the returned Reactor publisher. Reactor restores it around subscriber work when the application has enabled automatic context propagation and provides the Micrometer context-propagation SPI. The agent registers a private accessor for its snapshot and leaves application-owned accessors and hook settings in place. The regular sink rules can then attribute operations across scheduler switches.

The [real HTTP probe](../java-agent/probes/reactive-context/check.py) exercises Spring WebFlux 6.2.19, Reactor Core 3.7.19, Reactor Netty HTTP 1.2.18 and Micrometer context-propagation 1.1.4. It checks two interleaved requests, an empty nested subscription, retry, cancellation, deactivation, and unrelated work on the same workers. Other recorded adapter signatures are listed in the [hook-target report](../java-agent/docs/HOOK-TARGETS.md). Streaming body capture and standalone Netty, Vert.x and gRPC propagation remain outside this integration.

## Outside an HTTP request

Every agent line decides with one definition of "inside a request" and one classification of what a finding shows; the code is [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java), and this table is what it implements.

**Inside a request.** A finding is inside a request when it carries request evidence: the thread serves an HTTP request; or the hook carries the request that started the operation onto the thread doing it (an HTTP client exchange submitted during a request, a directory walk a request selected, an XML attachment read for a request); or the hook holds the HTTP request itself (the Spark and YARN submission role checks, the DataEase filter continuation, servlet entry). Such a finding blocks in block mode on whatever thread it runs. The primary agent has always decided this way; the backport lines decided by the current thread alone, and now carry the same evidence.

**Outside a request** a finding falls into one of these classes, by what shows the attack:

- **Intrinsic: blocks whatever `outside_request` says.** The argument is the exploit itself. No legitimate job produces it, so `outside_request=log` does not turn it off.
- **Context-dependent: follows `outside_request`.** A sensitive operation whose meaning depends on who asked: a protected file read, a script written into a deployment web root or behind `../`, a class or Spring configuration loaded from a remote URL, an XML entity naming a protected host file, a connection to the cloud metadata address. A queue consumer or a worker can take any of these from untrusted data, so it blocks by default, as the backport lines always blocked it; `log` records it and lets it run.
- **Request-only: logs outside a request whatever `outside_request` says.** The JDK's JMX RMI connector resolving its own registry (`jmx_connector_lookup`, below); The primary agent's `ssrf_protocol`, `ssrf_obfuscate` and `ssrf_userinput`; a connection to the cloud metadata address made by a cloud provider's own credential or metadata client (below); build-tool Java compilations and ordinary process launches of general-purpose script engines; a WAR, JAR or class write without traversal (`deployment_artifact`); a write whose only web-root segment is a source directory named `webapp` (`source_webroot`) that no observed request is served from; and XML external entities except one naming a protected host file. Inside a request they block.
- **Alert-only: recorded and never blocks on its own, inside or outside a request.** The evidence is worth keeping, but legitimate use is too common for the finding alone to stop an operation. On the primary agent an explicit policy rule selecting the finding with action `block` is the operator's opt-in and still blocks; legacy and force block flags do not.

**Cloud credential clients.** A cloud SDK reads the instance metadata address at start-up to get credentials. When the thread's stack holds a frame of one of the provider classes [`OutsideRequest`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/OutsideRequest.java) lists (`CLOUD_METADATA_CLIENTS`: the AWS SDK for Java 1.x and 2.x instance-profile, container and IMDS clients, Google's Compute Engine credentials and metadata config, Azure's managed-identity credentials and their MSAL4J sources, Alibaba Cloud's ECS RAM role providers, Tencent Cloud's CVM role credential and Huawei Cloud's metadata providers, each checked in a released SDK JAR), and the finding has no request evidence, it is logged, not blocked. The same connection made by application code blocks. The trust boundary: the class is recognised by its name, so an application that ships a class with one of those names can make its own metadata access outside a request log instead of block. It cannot do so for a finding with request evidence, which blocks whatever the stack holds. A client that reaches the address from a thread without the provider's frames (an asynchronous HTTP client's event loop) is not recognised and follows the setting.

| Rule (primary) | Family (backports) | Evidence | Outside a request | Why |
|---|---|---|---|---|
| `base64_avx512_tail_underflow` | `base64_avx512_tail_underflow` | Base64 input of the tail-underflow shape | block | The shape targets a JDK decoder defect; no data has it by accident. |
| `deserialization_*` | `deserialization_gadget_class`, `deserialization_hessian_type`, `deserialization_protocol_class`, `deserialization_fastjson_resource_url` | A decoder selects a listed type, a non-`Throwable` OpenWire constructor, a URL-shaped Fastjson class resource; Hessian, XML-RPC and Spring HTTP Invoker reads | block | A listed gadget type in a stream is the exploit, whoever sent the stream. |
| `jndi_disable_all`, `jndi_jaas_config` | `jndi_remote_lookup`, `jaas_jndi_remote_provider` | The lookup name is a remote naming URL (`ldap://`, `rmi://`, ...) | block; an `rmi://` lookup made by the JDK's own JMX RMI connector (`jmx_connector_lookup`) logs | The URL context resolves the remote reference and its factory: the JNDI-injection primitive. A configured directory read through a provider URL and a relative name does not match. A JMX client's `service:jmx:rmi:///jndi/rmi://...` URL makes the connector resolve its own registry, the protocol's plumbing rather than an attacker-chosen name: inside a request it still blocks. |
| `command_common` | `command_execution_exploit_primitive` (`command_arguments`) | Process arguments of an exploit primitive: a reverse shell, a download piped to a shell, `cat /etc/passwd` | block | Shell syntax of an exploit primitive. |
| `command_spring_remote_init` | `command_execution_exploit_primitive` (`remote_bean_init_dispatch`) | Spring dispatched an initializer from HTTP-backed XML to `ProcessBuilder.start` | block | A product exploit chain the engine recognises by its own frames. |
| (none) | `command_execution_exploit_primitive` (`object_deserialization`, `xml_deserialization`) | A process started under a deserializer | block | The gadget chain ran. |
| `spel_runtime`, `el_runtime`, `ognl_runtime`, `jexl_runtime`, `template_runtime`, `xpath_runtime`, `script_runtime` (MVEL) of a process launch (`expression_evaluation`) | `command_execution_exploit_primitive` (`expression_evaluation`) | A process started under an expression language: OGNL, SpEL, MVEL, JEXL, Unified EL, Velocity or FreeMarker, XPath, Jiffle | block | Expression injection reaching the process API. It often runs where no servlet request is tracked, in a Struts filter or under WebFlux, as CVE-2017-5638, CVE-2022-22963 and CVE-2022-22947 do. |
| `command_config_injection` | `command_execution_shell_meta` (`configuration_launcher`) | Shell operators in the program RocketMQ's filter-server manager launches (CVE-2023-33246) | block | The broker's own filter-server start has none; both engines now require them. |
| `ssrf_protocol` (`attachment_file_open`) | `file_sensitive_read` (`attachment_file_open`) | A CXF XOP attachment reference opened a host file | block | No MTOM document names a file. |
| `request_jwt_verification_failure` | `request_jwt_verification_failure` | DataEase continued a request after rejecting its credential | block | The hook holds the request: it is inside one too. |
| `ssrf_aws` | `ssrf_cloud_metadata` | The destination is the cloud metadata address | setting; log when a cloud credential client makes it | A worker can take the destination from untrusted data. A cloud provider's own credential or metadata client on the stack makes it request-only (see Cloud credential clients). |
| `xxe_protocol` | `xxe_external_entity_protocol` | An XML external entity fetched over a protocol | log (request-only); an entity naming a protected host file (`protected_host_entity`) follows the setting and blocks by default | Programs fetch remote schemas and DTDs themselves outside requests. A protected-host-file entity is the Solr CVE-2017-12629 payload shape. |
| `classloader_remote` (`url_class_definition`, `rmi_codebase_loader_selection`) | `classloader_remote_codebase` | A class defined from a remote URL, or RMI's codebase loader | setting | A message consumer can take the codebase from untrusted data. Start-up code that loads configured remote plugin classes needs `log`. |
| `spring_remote_config` | (none) | Spring configuration loaded from a remote location | setting | A remote application context is the ActiveMQ OpenWire chain's payload (CVE-2023-46604), outside any HTTP request. |
| `ssrf_protocol`, `ssrf_obfuscate` | (none) | A protocol (`ftp:`, `ldap:`, `jar:`, ...), or a URL `java.net.URI` cannot parse | log (request-only) | Primary-only and logged outside a request before this setting. Scheduled jobs fetch such URLs on purpose; class loading opens file and JAR locations with a space in them. |
| `ssrf_userinput` | (none) | Request input selecting an internal destination; outside a request only a redirect or a managed policy's destination-only candidate | log (request-only) | Primary-only; outside a request it has no request input, only the destination. |
| `readFile_unwanted` | `file_sensitive_read` | A protected host file: account databases, `/proc/self/environ` and `cmdline`, SSH keys ([`HostReadPath.isProtectedHostFile`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/HostReadPath.java)) | setting | An inventory job reads `/etc/passwd`. |
| `writeFile_script` | `file_script_write` | A script, archive or class written into a web root or behind `../` ([`ScriptFileWrite`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ScriptFileWrite.java)) | setting; `deployment_artifact` and `source_webroot` log (request-only) | A script behind `../` or in a deployment web root depends on who asked. A WAR, JAR or class without traversal, and a file whose only web-root segment is a source directory named `webapp`, are ordinary build and test writes outside requests. Tomcat's own WAR unpack and JSP compile are recognised on evidence an application cannot fake: see [Host writes and archive entries](#host-writes-and-archive-entries). |
| `xml_decoder_webshell` | `xml_decoder_script_file_write` | An XMLDecoder object graph writing a script file | setting | Depends on who supplied the document. |
| `java_compile_runtime` | `java_compile_runtime_execution` | Java source that reaches a runtime execution primitive | log (request-only) | Build tools and code-generation tools compile such source outside requests. |
| `xml_decoder_runtime` | `xml_decoder_runtime_execution` | An XMLDecoder object graph that invokes a runtime primitive ([what the XMLDecoder rules observe](#xmldecoder-object-graphs)) | setting | Depends on who supplied the document. |
| `jdbc_mysql_deserialization`, `jdbc_h2_init`, `sql_h2_code_execution`, `sql_derby_code_execution` | `jdbc_mysql_deserialization`, `jdbc_h2_code_execution`, `jdbc_derby_code_loading` | A JDBC URL or statement whose options make the driver run code or deserialize | setting | A connection pool's URL is configuration. |
| `ssrf_common`, `dns_blacklist`, `command_dnslog` | (none) | A callback-collection domain as a destination | setting | A reputation list, not the exploit itself. |
| `command_error`, `command_config_listener` | `command_execution_exploit_primitive` (`configured_listener`) | Malformed shell syntax; Solr's executable listener launching a process | setting | A configured mechanism; who configured it decides. |
| `script_runtime`, `javascript_runtime` of a process launch (`script_evaluation`) | `command_execution_exploit_primitive` (`script_evaluation`) | A process started by a Groovy, JavaScript or `javax.script` script | log (request-only); a script that a server runs for its clients (`script_service`: Elasticsearch, and the Gremlin server HugeGraph uses) follows the setting and blocks by default | Build scripts start ordinary processes such as `git` outside requests; a script service is itself an attack surface with no servlet request. |
| (none) | `command_execution_exploit_primitive` (`database_stack`), `command_execution_shell_meta` (`scheduled_script`) | A process started by a database Java routine or as an XXL-JOB executor's shell job | setting | Stored routines and job executors start processes on purpose; but the H2 console and the XXL-JOB executor serve no servlet request, so an attack through them has no request evidence either. |
| `el_runtime`, `spel_runtime`, `ognl_*`, `jexl_runtime`, `script_runtime`, `javascript_runtime`, `template_runtime`, `xpath_runtime` | `el_runtime_execution`, `jexl_runtime_execution`, `script_engine_runtime_execution` | Expression or script text that reaches a runtime primitive | setting | Configured scripts call runtime APIs on purpose. |
| `archive_traversal`, `jmx_file_write`, `jmx_remote_config`, `writeFile_generated_script` | `archive_entry_traversal_write`, `jmx_script_file_write`, `jmx_remote_config_source`, `file_generated_plot_script_command` | An archive entry leaving its root; a JMX operation writing or loading what it names; a generated script | setting | Restore and management jobs do these on purpose. |
| `xxe_file` | `file_sensitive_read` (the parser's own file open) | An XML parser reading a protected host file through an entity | setting | A configured local entity can name such a file; the backports decide the parser's open as a file read. |
| `sql_policy` | `sql_statement_injection`, `sql_identifier_injection` (`mapper_substitution_at_jdbc`) | SQL structure of an injection (a truncated literal, a constant disjunction, the sink policy's features); a raw MyBatis substitution that introduced SQL control | setting | Reports and migrations run such statements on purpose; who wrote the statement decides. |
| `writeFile_reflect`, `writeFile_config_path` | (none) | A JSP written from a reflective stack; runtime configuration persistence writing an unsafe path | setting | Primary-only. Code generators and configuration stores write files on purpose. |
| `directory_unwanted`, `directory_reflect`, `command_reflect` | (none) | Rules a policy selects explicitly: a directory listed by location or through dynamic dispatch, the process API reached by reflection | setting | Primary-only, and only when the policy selects them. |
| `fileUpload_multipart_html` | `fileUpload_multipart_html` | A multipart upload names an HTML document | audit or alert | A simple HTML name alone produces a hook event. Explicit rules retain the detection and a primary policy can still block. |
| `request_default_credential` | `request_default_credential` | A known default credential on a management path | alert-only | Applications' own tests and operators log in with default credentials; the finding is recorded and only an explicit primary policy block stops it. |
| Other request rules (`request_*`, `*_userinput`, `fileUpload_*`, ...) | Request families | Request input | no finding | Nothing to decide without a request, unless a hook carried one. |

**Where the engines reach a row differently.** A row names what each engine decides when it finds something; it does not mean both find the same things. On the primary, Derby's SQL code-loading statements (`sql_derby_code_execution`), the JMX rules and `writeFile_generated_script` are checked only inside a request, so outside one only the backports report them. Jiffle reaching the process API is recognised on the backports only, and the two engines' expression-engine lists differ (the primary's also names Velocity, FreeMarker, XPath, Unified EL and JavaScript engines; the backports' names Jiffle). The process checks read the stack (who started the process); the source checks (`*_runtime` of expression or script text, `java_compile_runtime`) read the text before it runs. Both XMLDecoder writer checks accept any script extension outside a request, not only a web root or a `../` path.

A runtime repair (the Elasticsearch LZ4 bounds check, the JMX attribute display) is not a finding and follows the mode alone on every line.

**The setting.** `outside_request` is `block` (the default) or `log`, read in any letter case with characters up to U+0020 around the word ignored, by both agent engines, the daemon and the control-plane API alike. Two parties set it, and a context-dependent finding outside a request blocks only when both allow it, as a hardening finding blocks only when both the top-level `mode` and the policy's `hardening.mode` allow it:

- the cloud: the `outside_request` member of the application's or environment's `protection.hardening` setting (the console's Protection page). It reaches the host inside the assigned policy, as `config.hardening.outside_request`, and every agent line reads it there; it leaves with the policy. An environment whose setting does not carry it inherits the application's.
- the host: the control document's top-level `outside_request`, which the host daemon's console sets and clears (`null`), or an operator writes. Absent or null, an agent uses its start-up value: the system property, the environment variable or the baked properties, and on Java 21 and 25 the agent argument before them (the Java 8, 11 and 17 lines read no agent argument, also when started from the universal JAR), resolved as `mode` is ([Configuration keys](agent.md#configuration-keys)). A value nobody accepts changes nothing on the agents, as an unrecognised `mode` does.

Either one set to `log` makes the agents log; the daemon's console shows what the agents apply and which party decides it. The cloud console shows the setting it sends, not what each host applies. Across versions: a daemon from before this setting passes the policy through unchanged, so agents that read the setting still apply the cloud's value behind it, and only the host's own setting needs this daemon; an agent from before this setting ignores both and keeps its own scope (the primary agent then logs outside a request, the backport agents block).

`log` is an operator's choice to stop blocking the findings that depend on context. It does not stop the intrinsic ones, and the request-only ones log outside a request whatever it says. A policy rule whose action is `block` does not override it either: a context-dependent finding outside a request logs under `log` whatever the rule's action, and so do the legacy `ohmyrasp.block` and `ohmyrasp.force_block` flags. Alert-only findings never block on those flags either; the one exception is a primary policy rule that selects the finding itself with action `block`. Which primary findings can block at all is still decided by the policy's rule selection, as it was before this setting: a loaded policy with no matching rule and default hardening suppresses an unmatched primary finding, while the backport lines decide by mode alone.

The rule cases record both settings: each affected family has an attack outside a request and one inside, and the intrinsic families a case under `log` ([rule cases](../java-agent/docs/RULE-CASES.md)). The `http-transport` and `file-read` probes run the carried paths (an exchange submitted inside a request and run on a worker, a walk created inside a request and consumed on another thread) with `outside_request=log`, where they still block.

### Upload names and background activity

Under default rules a single `.html` or `.htm` extension on a plain name is an observation.
The agent checks the raw name before normalization. Extra extensions, path separators and
ambiguous characters keep the usual checks. This observation says nothing about the contents.
When the caller only tests whether a name is present or immediately extracts the final component
using both separators, the agent can verify that use without changing the application's return
value. It still checks the final component and any independent read of the original name.
This includes the null check in a servlet's `getParts()` loop. The check applies to that
one getter invocation. Storing the name, reading it again, or entering an exception handler
does not carry that permission forward.

For a path-to-path `Files.copy`, both agent families inspect the destination before copying.
The event can carry `file_operation=Files.copy` alongside the existing hook label. This records
an attempted copy and gives no assurance that it succeeded or was authorized. A self-copy of
the same regular file and copies into a ZIP filesystem do not count as host writes.

Outside a request, default rules recognize the JDK's own local JMX registry lookup, specific
Git metadata queries by JGit and Gradle, and standard Maven compilation of project sources.
An actual process launch by the compiled code is checked independently. For class writes,
javac must confirm the output root, binary name and file object. A manual copy to the same
path still raises a finding. The agent also recognizes local schema catalog references when
the resolver's base and the parser's document and destination prove the same classpath sibling.

A module can contain a Java package named `html`. Outside a request under default rules,
the agent records a hook observation when a system-loaded class loader and its helper open
the corresponding class in a new private cache location under the JVM's startup temporary
directory. The source archive and its directory must be read-only to the process. The directory
must be on the original class path and supply loaded code. The observation describes the
open operation. It makes no claim about the bytes eventually written or their execution.
Deployment directories, links, existing destinations and subsequent copies retain detection.

When the loader reads a temporary JAR beside its package tree, the agent keeps the alert.
The details include the archive member and `file_operation=JarFile.getInputStream` to explain
why the file was opened. The temporary copy has no verified startup origin. This metadata
does not authorize a write or change the configured action.

For other logged findings with no request evidence, the agent can mark specific operations as
`background` under default rules. These include deployment artifacts, writes under a source
`webapp` directory, Java compilation, local schema references, loopback JMX registry lookups
and a few Git metadata queries. The [agent checks](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/BackgroundObservation.java)
run before the event leaves the originating thread. A worker can still process untrusted data.
The daemon keeps the event and confidence, and reports eligible scores from 90 through 95 as
`high`. This changes which events trigger critical-only notifications. It never changes a block.

The XML parser can also identify a catalog module bundled with the application. Outside a
request under default rules, a resolver-mapped `.mod` or `.ent` parameter entity in the same
directory as its verified catalog DTD in the same system classpath JAR raises no finding.
An extension alone is insufficient. A network resource or loose file cannot qualify for this exception.

For relative project DTDs the agent checks a separate case outside requests under default rules.
The JDK parser must select the exact working-directory resource. The system loader must have loaded
code from the same module's Maven output directory. The agent compares the source and output copies
byte for byte, up to 64 KiB each. It skips links and keeps the original detection on missing evidence.
For stable files it can reuse one comparison for up to 30 seconds while both identities, sizes, modification times and
high-resolution Unix change times remain unchanged. It retains no file contents.

## Coverage numbers

Hook-family, detector-capability, asserted-signature, and acceptance-scenario counts, the per-JDK scenario distribution, and the tested vulnerability matrix are generated from the agent source and acceptance suite by [`gen-detection-coverage.py`](../java-agent/scripts/gen-detection-coverage.py) into [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md). Vulhub component roots and CVE tracking live in [`vulhub-coverage.md`](development/vulhub-coverage.md). This page does not restate those numbers.

The signature inventory counts literal algorithm IDs in the acceptance scripts. The [Vulhub coverage ledger](development/vulhub-coverage.md) records application outcomes and the boundaries of historical evidence.

## Detection techniques

### Spark REST submission authorization

Set `-Dohmyrasp.spark.submitRole=submitter` on the Spark REST server JVM to
require the deployment's `submitter` servlet role for job creation. Use a role
mapped by that deployment's servlet container. At the call to `handleSubmit`,
the agent checks the actual creation message and calls `isUserInRole` on the
submitting request. A false decision emits `required_submit_role_denied`.
Block mode stops the handoff. Monitor mode records the denial and allows the
handler to proceed. Local and remote artifacts use the same authorization check.

An unset or blank role, servlet wildcards, and an unavailable role service
leave this rule silent. On an unprotected cluster the operator must declare the
required role to enforce this boundary. Events omit the submitted descriptor,
artifact location and caller identity. In the primary agent, a descriptor-only
artifact finding from the synthetic policy API requires explicit selection.
[Spark submission servlet](https://github.com/apache/spark/blob/v2.3.1/core/src/main/scala/org/apache/spark/deploy/rest/RestSubmissionServer.scala)

### Hadoop YARN REST submission authorization

Set `-Dohmyrasp.yarn.submitRole=submitter` on the ResourceManager JVM to require
a deployment-mapped servlet role for REST application submission. Hadoop first
checks the caller and converts the application context. Once the internal
`SubmitApplicationRequest` has been prepared, the agent checks `isUserInRole`
on the submitting HTTP request. A false result records `required_submit_role_denied`.
Block mode stops the request before the client service receives it. Monitor mode
logs the denial and allows Hadoop to continue its own admission checks.

This setting uses the servlet container’s role mapping. Hadoop retains its own
queue ACLs and scheduler decisions. An unset, blank or wildcard role, or an
unavailable role lookup, leaves this rule silent. The event omits commands and
caller names. In the primary agent the synthetic YARN command-descriptor finding
requires an explicit policy selection. [ResourceManager REST service](https://github.com/apache/hadoop/blob/rel/release-2.8.1/hadoop-yarn-project/hadoop-yarn/hadoop-yarn-server/hadoop-yarn-server-resourcemanager/src/main/java/org/apache/hadoop/yarn/server/resourcemanager/webapp/RMWebServices.java)

### Java archive upload authorization

The filename hook can enforce an application-declared role when application code or
its multipart framework reads the submitted name of a JAR, WAR, EAR or class file.
Declare the operation in the web application's `WEB-INF/web.xml`. For example, a
deployment endpoint can require the servlet role assigned to release engineers.

```xml
<context-param>
  <param-name>ohmyrasp.archiveUpload.POST/releases/import</param-name>
  <param-value>role:release-engineer</param-value>
</context-param>
```

The key uses the HTTP method followed by the servlet path and path info, relative
to the current application. Matching is exact. The agent calls the current
request's `isUserInRole` at the filename hook. A false result produces
`required_role_denied`. Use the role that the deployment actually defines for
that operation. The value `deny` declares a freeze on Java archive uploads to
the operation. Its decision basis is `archive_upload_denied`. Monitor mode
records either finding. Block mode can enforce it.

Without a declaration, the local role check stays quiet. Includes and unavailable
role information supply no role denial. On the primary agent a distributed rule
can still explicitly select `fileUpload_java_archive` by algorithm name or an
equality condition to observe or prohibit archive submissions on deployment
surfaces. Its decision basis is `deployment_context`. A filename or route gives
no evidence of a failed authorization check. Applications using an object-level
ACL or a custom uploader still need their own operation-level access checks.

For additional Servlet Part and Spring MultipartFile implementations the archive
check follows a part returned by the current request. Single-item lookup, indexing
a returned list, and consuming a returned collection's iterator are observed at
their actual handoffs. The agent does not enumerate the collection or ask the part
for its filename again. A matching method name on an unrelated object does not
establish an upload. A later request needs its own part lookup. Custom bulk access
through unobserved helpers, streams or maps can lack this evidence.

A declared-policy denial records the SHA-256 of the exact context parameter key,
a zero byte and the trimmed configured value, encoded in UTF-8. An observed
request lookup is identified in the event when available. The digest lets an
operator compare a retained deployment declaration without recording principal
or role names. A historical filename event alone cannot reconstruct authorization.

### Request-parameter substring correlation

If a servlet container rejects parameter-map access, the agents can still inspect the request URI, headers and decoded URL query values. For example, an upload limit can make form fields unavailable while a header policy still applies. The query fallback accepts ASCII hexadecimal escapes and valid UTF-8. Malformed fields are skipped individually. Valid fields retain their order and repeated values. The application retains its own upload error handling.

Request parameter values are captured into `ThreadLocal<RequestContext>` at HTTP entry (and into `RequestSnapshot` on the backport lines), and the request body as the application reads it ([request bodies](#request-bodies)). Both engines delegate sink correlation to the shared Java-8-compatible [`InputCorrelation`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/InputCorrelation.java):

- **Short-token boundary guard:** Short alphanumeric tokens (2–3 `[A-Za-z0-9_]` characters such as `id`, `or`, `in`, `en`, or `10`) require non-word boundaries on both sides in the sink operand so they never collide spuriously inside unrelated identifiers (`grid`, `order`, `encode`, `1024`), while still matching standalone tokens (`sh -c id`, `WHERE id = 1`, `/tmp/id.sh`). Delimiter-bearing tokens (`../`, `'--`) continue matching directly.
- **Bounded multi-representation decoding:** When a parameter value carries escape or encoding markers, `InputCorrelation` checks raw text plus bounded decoded representations (percent-decoding up to two passes, JSON Unicode escapes, common HTML entities, and strict printable-ASCII Base64) so application-decoded obfuscated inputs stay correlated to the request without allocating on plain values.
- **Significant parameter names and body text:** Parameter names of at least 8 characters with non-alphanumeric delimiters, extracted body names and values, and raw body text matching a sink operand of at least 8 characters all participate in correlation.

Applications that call `ProcessBuilder` with purely internal arguments do not trigger the parameter-correlated path. The call-stack analysis layer fires only if an expression-engine or gadget-chain frame is present.

### Hot-updatable declarative rules

At servlet entry, on parameter adoption, and when the application reads a raw form, the built-in request chain runs first. A built-in block ends processing. A logged or suppressed finding still allows an independent configured request rule to act. The optional semantic model retains its suspicious-miss gate.

In addition to built-in detectors, [`DeclarativeRuleEngine`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/DeclarativeRuleEngine.java) (plain Java 8, zero `invokedynamic`) loads bounded declarative rules atomically inside [`ControlSnapshot`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlSnapshot.java) from `control.json` (`custom_rules`) and cloud policy JSON (`rules` with `type: "declarative"` or declarative predicates). When no declarative rules target a hook, a single volatile `hookMask` bitmask check short-circuits with zero allocations and no stack capture. Active rules support conjunction predicates over `arg`, lazy `stack` (`contains`/`prefix`), `request.uri`, `request.method`, `request.query`, `request.header.<name>`, `request.param.<name>`, and `request.correlated`, default safely to `action = "log"`, and respect `mode`, per-rule `algorithms` switches, `outside_request`, and shirudo `lock_config=true`. The Go control plane validates and simulates the same predicates in [`api/internal/declarative/`](../api/internal/declarative/declarative.go).

A programmatically installed policy supplies the same predicates. Host rules take precedence for duplicate IDs. When a servlet reads its body, request rules re-evaluate the captured text and extracted parameters within the request's evaluation budget. Repeated observations share a receipt for that rule and control generation. Custom rule timings are reported together under `declarative_rule`.

Servlet rules that use `request.uri` default to the application wrapper's view. Set `"uriSource": "container"` on a declarative rule to use the route captured at the Tomcat dispatch. A forward gets its own route. Request-line argument predicates use the same URI as the rule. When the selected view is unavailable, the agent records an unevaluated rule. On an active dispatch it can observe the wrapper at the next policy check after an update.

For built-in request classification, the Jetty HTTP/1 reader binds an initial servlet request to the request on the thread's active connection. This supplies the transport's path without an extra call to an application-defined URI getter. In Jetty 12 EE10 and EE11, nested servlet mappings mask the outer route until the mapping returns, including when it throws. When a transport path cannot be bound to the request, built-in classification can call the servlet's URI getter before the handler runs. A manually invoked servlet can therefore observe an extra getter call. [Jetty request binding](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/JettyRequestUri.java)

On Undertow, built-in classification can read the original servlet URI without calling an application wrapper. The request must be the current context’s original request, its exchange must still be live and bound to that context, and the dispatch type must be `REQUEST`. Forward, include, error and asynchronous redispatches do not reuse that path. Explicit wrapper rules still inspect the application view. [Undertow request binding](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/UndertowRequestUri.java)

In the console, a rule carries the selector as `uriSource` in the rules' JSON. A rule test reads the URI the event recorded and says so when the event recorded none for the selected route. A version with a container rule can be saved and tested but not assigned: the heartbeat reports the state of a daemon, not what each of its JVMs supports. The Java agent accepts the selector in its local control file.

### Request bodies

Every agent line sees a request body as the application reads it, and only then: the agent records what the application's own read calls return and never reads the stream or the reader itself, so what the application reads is unchanged. A body the application never reads is never inspected.

**Form and multipart parameters.** At entry the agent calls no parameter or part accessor of a request other than GET or HEAD whose content type is form-encoded or multipart, because the Servlet specification makes that first access consume and parse the body. The entry state has the query string alone. There are two exceptions, where the agent reads the form at entry. One is a form the container has already parsed for the application: a filter read it before the servlet, as Struts does, or an outer dispatch did before it forwarded to a JSP. The other is a container whose request class the agent cannot rewrite, so that it would not see the application ask: OSGi containers such as GlassFish and Payara, and classes that take the servlet interface from another one. An application there that reads the raw body of a form finds it consumed. When the application itself returns from `getParameter`, `getParameterValues`, `getParameterMap` or `getParameterNames`, the agent adopts the parameter map the container has just parsed and runs the request rules whose inputs changed; a block is thrown into the application's own parameter call. When the application reads the body itself instead, the form values come from the recorded bytes as [what is extracted](#request-bodies) describes. Multipart file and part observations remain the existing multipart hooks: entry itself does not parse multipart on either engine. The parameter accessors of a direct HTTP request wrapper subclass are covered even when they answer from a private map. A deeper subclass that overrides an accessor without delegating is outside this coverage.

**What is hooked.** The read methods (`read`, `readLine`, `readAllBytes`, `readNBytes`, `read(ByteBuffer)`) that a class declares when its direct superclass is `javax.servlet.ServletInputStream` or `jakarta.servlet.ServletInputStream`: the containers' own streams (Tomcat `CoyoteInputStream`, Jetty `HttpInput`, Undertow `ServletInputStreamImpl`) and wrappers that re-serve one (Spring's `ContentCachingInputStream`). And Tomcat's `CoyoteReader`, the reader Tomcat's `getReader()` returns, which reads characters from Tomcat's buffer and not through its stream; Jetty's and Undertow's `getReader()` read through the stream, which the stream hook sees. [RequestBodyVisitor](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/RequestBodyVisitor.java) holds the match, used by the primary's `RequestBodyHookModule` and each backport's `Java<N>RequestBodyTransformer`; the container versions it was checked against are in [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md). A class whose superclass is another stream class (a subclass of a container's stream) is seen only through the methods that class declares; `skip`, `transferTo`, `available`, `mark` and `reset` are not hooked, and classes of the bootstrap loader and of Felix, Equinox and Knopflerfish loaders are left alone.

**Which reads count.** One stream or reader per request: the first whose read returns data inside the request. A read that throws, returns nothing or returns end of stream before that claims nothing and ends nothing, so an unrelated read that comes first does not take the request's body. A read of any other object on the thread after that (a mock stream, a stream that replays cached bytes) records nothing. A dispatch of a distinct request inside another one (its request object is neither the outer request nor reached from it through `ServletRequestWrapper.getRequest()`, as a forward or include wrapper is) gets a recorder of its own until it leaves, and the outer request's recorder is current again afterwards, so one request's body is never decided under another's dispatch. Only the outermost read records, so a wrapper and the stream it wraps count once, and a read inside the agent's own inspection records nothing. The rewritten read returns or throws exactly what the original does, and the rewrite adds no branch and no stack map frame inside the original method, whose exception table keeps its order: the entry and each return call the hooks straight-line, and one handler, last in the exception table, releases the recorder and rethrows the same throwable object, so a class the JVM verified before is verified after (the `hook-targets` probe verifies every rewritten library class on each JDK). A read that throws (a client abort) releases the recorder, so a retried read is recorded, and an inner read that throws inside an outer one does not release the outer read's claim. The hooks catch every throwable of the agent's own and throw only the line's block exception into the application; a handler of the read method's own that covers the point where the read returns can catch that block (javac ends a try range before the return it protects, so this needs bytecode javac does not write), and then the next read of that stream throws it again.

**What is kept.** [RequestBody](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/RequestBody.java) keeps the first `MAX_UNITS` bytes (the stream) or characters (Tomcat's reader) of a request, 8192, the same on every line; past the cap nothing more is recorded and the state is marked truncated. Recording also stops when the body is complete (the bytes reach `Content-Length`, a read returns end of stream, or the cap is reached), so a wrapper that re-serves a body it already read whole is not recorded twice. A `read(ByteBuffer)` is recorded from where the buffer's position stood when the read began: Tomcat 9, 10.1 and 11 put the bytes there, restore the position and set the limit after them, and a read that advances the position instead puts them in the same place. A line from `readLine` is recorded without its terminator, and one newline goes between it and what follows (a `CRLF` counts as one byte towards `Content-Length`, so such a body completes at end of stream). Bytes become text with the request's character encoding, else UTF-8, and with ISO-8859-1 when they are malformed, without a leading byte-order mark; they are decoded from the first byte each time, so a character split between two reads decodes whole. A body is recorded only when its content type names JSON, `application/x-www-form-urlencoded`, `text/*`, XML, JavaScript, YAML or GraphQL, or when it names none; multipart, `application/octet-stream`, any other type and a body with a `Content-Encoding` are not recorded. Nothing of a body outlives its request in the agent: when the request ends (normally, by an exception, or when the thread starts its next request without the last one having ended), the recorded bytes and characters are overwritten with zeros, a buffer larger than 1 KiB is dropped, and the snapshot, the stream and the request are let go; on the primary, a request context that an operation carried onto another thread drops the body state when its dispatch ends, and an event keeps none.

**What is extracted.** [BodyValues](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/BodyValues.java): from JSON (or a body with no content type that starts with `{` or `[`), every key and every string leaf, unescaped, each leaf under its nearest member key; from a form body, its decoded names and values; from other text, the trimmed text as one value. At most 512 names and values in all, each cut to 4096 characters, a value repeated under the same name kept once, and JSON containers nested at most 64 deep, read without recursion.

**When a rule decides.** The rules that match a sink argument against request input match the body's values with the same predicates as parameter values. The request rules run again on each new body state, on the parameters with the body's names and values added and on the body's alone (the body-only rules read the body text as before; on the primary `xss_userinput` too is decided on both): in the read that completes the body (end of stream is a state of its own, so a prefix decided earlier is decided again whole), and, when bytes arrived that no decision of this dispatch has seen, before the next decision another hook makes in the request (on the primary, every hook that reads the request context; on the backports, every hook that consults request input). A state counts as decided once its evaluation completed or blocked; one whose evaluation failed is decided again at the next hook. Every finding of the request rules on a state is reported once per request, dispatch and policy, except the one finding the servlet entry reported for the request without its body (the chain's first, when the policy and the switches let it be reported): a finding that the entry did not report, because an earlier one came first or the policy ignored it, is reported. A state decided inside an included or forwarded dispatch is decided again for the dispatch it returns to. A block is thrown from the hook that decides, which can be the application's own read call; after a block on the body, every later read of the stream the body was recorded from throws the same block (not a read of another stream, and not the agent's own reads while it inspects a dispatch). At most 16 states before the body completes get a decision of their own; past that the last one stands until the body completes, whose final state is decided. A request's body states cause at most `RequestBody.MAX_EVALUATIONS` evaluations (twice the 16-state budget, plus two) of the request rules over all its dispatches; past that no state of the request is decided again.

**What an event carries.** A detection on a request with a body is built from an allow-list, the same on both engines ([BodyEvidence](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/BodyEvidence.java)), and not by taking body text out of what a rule wrote. A request has a body here when the agent recorded one, when the container parsed a form or multipart body into its parameters (a request other than GET or HEAD, of a form or multipart content type, with parameters the query string does not hold), or when the event is of an operation carried from such a request to another thread (an HTTP exchange it submitted, a directory walk). Such an event shows the rule id, category, action and hook as the rule set them; the message `Rule <id> matched a request that has a body; its operands are withheld`; the details that are a rule's own constants (`decision_basis`, `policy_basis`, `process_operation`, `argument_count`, `multipart_source`, `archive_policy_sha256`, `kind`); for a finding that names the input it decided on (a request rule's `parameter`: a parameter, a header or a member of the body) or whose operand contains an input's value (a sink rule that correlates request input), `input_field`, the name of that one field (for JSON the member's own key, not its path) cut to 64 characters, and, when an operand contains it, `input_value`, its value cut to 256 characters (most request rules withhold the value from their details, so their events name the field alone); both without the credentials of a URL in them (removed before the cut), and the value as the marker `[redacted]` alone when the field's name holds a credential's name as a word (`password`, `user[token]`, `api-key`: the names the URL redaction reads in a URL's parameters); and every other detail only as `operand`, the hook's kind and the length of the longest (`command, 23 chars`). Its request shows the method, the URI, the query as the rule left it (redacted) and the headers, and no parameters. The field is matched against the operands as the application built them, credentials included, so a field that is itself a URL with a token is still found; only what is shown is redacted. The request's own URI, query and headers are shown as on any request: a credential in a `Referer` URL is not removed. So the canary body `{"username":"a","password":"hunter2-Secret","cmd":"127.0.0.1; id"}` and the command `sh -c echo 127.0.0.1; id` give `input_field` `cmd`, `input_value` `127.0.0.1; id` and `operand` `command, 23 chars`, and nothing of `username`, `password` or their values. Why: a rule's message and details hold operands built from request input (a command line, an SQL statement, a URL with its credentials, a class name), and taking body text out of them by string matching misses the body text a sink transformed (case-changed, percent-decoded, cut, concatenated, one or two characters long) and can break a rule's own wording; the matched field's value is shown because the attacker supplied it and it is what an operator needs to see. Which field is shown for a sink rule is chosen by the agent, not by the rule: the input whose value the operand contains, the longest first, which is the payload in the usual case but can be another field whose value the operand also contains. The primary's block exception and block page carry the same message and details; a backport's block message is a fixed sentence per hook; a hook failure on such a request (an exception a sink threw, which can quote its operand) reaches debug output by its exception class alone. A request without a body reports as before: the request with its redacted query and parameters, and the rule's message and details. The `rule-cases` probe fails a case with a body whose events carry any key or value of the body outside the matched field, as is, case-changed, percent-encoded or decoded, or JSON-escaped or unescaped, or any three-character piece of a value longer than four characters.

When the primary agent identifies a request field for an event, it excludes the file API name, the `requestControlled` flag and calculated lengths from the comparison. For example, `mode=copy` alone cannot link a field to a destination just because the application called `Files.copy`. This affects reporting only.

**What a block does to the response.** The block is the line's own exception, thrown into the application from the hook that decides; the agent does not answer the request itself. The primary agent first sets a redirect to its block page on the response, then throws; a backport throws. What the client then gets is the container's doing, as `request-body.sh` checks it with a block thrown from the application's own read, on a server with one worker thread:

| Container | Primary | Backports | The connection | After it, on the same thread |
|---|---|---|---|---|
| Tomcat 9.0, 10.1 and 11.0, and Spring Boot 3.5 on Tomcat | 500: Tomcat's (or Spring's) error page replaces the redirect, which was not committed | 500 | Tomcat closes it after the error; no partial response is left on it | a benign body passes with no event; the same attack is blocked again |
| Jetty 12 under Spring Boot 3.5 | 302 to the block page | 500 | closed after the primary's redirect, kept after a backport's 500 | the same |
| Undertow 2.3 under Spring Boot 3.5 | 302 to the block page | 500 | kept | the same |

An application or framework that catches the block can answer what it likes (Spring MVC lets an exception resolver handle it); it cannot read more of the body from the stream it was recorded from, since every later read of that stream throws the block again. Code that runs after it catches the block and reads no more is not stopped: the sink hooks decide on their own.

**Cost on the application's thread.** A read on a thread that serves no request, or after the body completed or reached the cap, costs one thread-local read, a branch and a counter. A thread that serves a request gets one recorder object, reused for its later requests (a distinct request dispatched inside another gets one more while it lasts); its buffer grows to the cap from the first body byte. The work a body causes is bounded by the cap, the 16-state budget and the per-request cap on rule evaluations (`RequestBody.MAX_EVALUATIONS`, twice the state budget plus two, over all the request's dispatches). `OhMyRaspHooksRequestBodyCostTest` reads bodies of the cap's size built to be expensive (64 levels and more of nesting, one 8 KB string, a thousand duplicate keys, a thousand keys, escapes, text built against the request rules' regular expressions) one byte at a time with a deciding hook after every byte, counts the evaluations the recorder allowed, and fails past the cap or past one second. What it measured, as a measurement of that fixture and not a bound: 4 to 47 ms per request on the primary (the most for a body of repeated `${T(`), with 17 evaluations each (one dispatch: the 16 states and the complete body), warmed JIT, on a 32-core machine that other builds shared; a request that dispatches the same body several times can cause up to twice that many evaluations. Deciding every prefix, as before the state budget, took from 0.9 s (the nesting) to 9.1 s (a thousand keys) on the same machine. Not in that figure: writing the events of the findings (console or synchronous file reporting runs on the request thread), and work the rules do that grows with an operand rather than with the body. `java-agent/acceptance/runtime/request-body-cost.sh` measures the ordinary case on Tomcat; `java-agent/acceptance/runtime/request-body.sh` checks attacks and benign twins in a JSON body on Tomcat 9, 10.1 and 11, and on Spring Boot with `@RequestBody` on Tomcat, Jetty and Undertow.

### Call-stack structural analysis

Expression-engine and RCE-gadget-chain stacks appear consistently across framework exploits. `detectCommand` inspects `StackWalker` frames for:

- **Expression engines:** OGNL (Struts2), MVEL (Druid, OFBiz, Unomi), SpEL (Spring), Groovy, JEXL, Nashorn, Velocity, Jiffle (GeoServer), XStream
- **Executable listeners:** Solr `RunExecutableListener`
- **Config launchers:** RocketMQ filter-server process launches
- **Deep reflective stacks:** gadget-chain indicators from deserialization (`ObjectInputStream`, Axis2, AMF)

A novel Struts2 bypass that passes through OGNL evaluation is caught at the process sink without requiring an OGNL-specific HTTP signature. The same applies to Spring SpEL injections reaching a process or file sink.

### Spring process initialization

The Spring rule observes the HTTP(S) stream that `UrlResource` supplies to the XML reader. It associates the initializer setting with the definition that the parser assigns to that resource and follows the setting into a merged definition. At startup, the guard requires Spring to reflectively dispatch `ProcessBuilder.start()` on the same builder that reaches the JVM process handoff. Replacing the initializer locally clears the original attribution. A URL in definition metadata alone does not establish this origin.

An ordinary Bean can launch a local helper during startup. The process still passes through the regular command policies. Deployments that intentionally use HTTP-backed XML to select the process launcher itself as an initializer are subject to this rule. The event records a launch attempt and can occur outside an HTTP request. [Packaged Spring check](../java-agent/probes/spring-process/SpringProcessCheck.java)

### SQL syntax-aware detection

`detectSql` combines parameter correlation with structural SQL analysis across partitioned rule sets:

- The shared SQL lexer correlates a request value with its location in executable SQL. Literals and ordinary comments keep their boundaries. PostgreSQL dollar-quote tags and H2 block-comment nesting are interpreted using driver evidence. At an unidentified pool or proxy, ambiguous text can be rechecked at the concrete driver.
- Template preparation includes callable statements and JDBC options for generated keys, result-set behavior and holdability. Binding a value supplies data to the prepared template. The primary call-site hook preserves the option arguments and inspects the receiver and SQL template. A preparation finding records a submission to the driver. Evidence of execution requires a later observation.
- Independent structural checks cover a constant disjunction, a truncated literal and configured file or timing operations. The primary H2 classifier checks the command and its source operand in one declaration. Derby routine signatures require executable clauses in the same statement.
- **H2 code execution:** `CREATE ALIAS` and `CREATE TRIGGER` with `AS $$` Java inline blocks (covering CVE-2022-23221 and variants), plus H2 `INIT` URL checks in `detectJdbcUrl`.
- **Derby code execution:** `SQLJ.INSTALL_JAR` and `LANGUAGE JAVA EXTERNAL NAME` procedure patterns.
- **`detectSqlRegex`:** GeoServer OGC filter CQL injection (`strConcat`, Jiffle script fragments).

Zero false positives on the benign SQL corpus (see [False-positive methodology](#false-positive-methodology)).

A dollar sign or a non-ASCII character inside a bare SQLite identifier belongs to that name. Function policies check the whole identifier. [SQLite tokenizer](https://github.com/sqlite/sqlite/blob/version-3.47.1/src/tokenize.c)

For generic SQL findings on the Java 8, 11 and 17 agents, monitor-mode deduplication lasts for a JDBC call. Nested overloads on the same receiver can share a receipt. A later call or a different receiver gets its own decision, even for identical SQL. [Packaged JDBC check](../java-agent/probes/sqlite-identifiers/SqliteIdentifierCheck.java)

SQLite named bind parameters are data tokens, including names with namespace segments and parenthesized suffixes. The concrete driver check resumes after the parameter. [SQLite parameter grammar](https://www.sqlite.org/lang_expr.html#parameters)

SQLite line comments extend through a bare carriage return and end at a line feed or the end of the statement. The agent uses the concrete driver grammar at JDBC handoff. For an unknown driver it defers signatures in text whose interpretation depends on the comment terminator. [SQLite comment syntax](https://www.sqlite.org/lang_comment.html)

At JDBC handoff, the lexer recognizes square-bracket identifiers for SQLite and SQL Server. SQLite ends the name at the first closing bracket. SQL Server permits a doubled closing bracket inside the name. The concrete PostgreSQL driver retains array-expression semantics. When a pool has no driver identity, bracket-dependent findings can be deferred to the driver. [SQLite identifier tokens](https://www.sqlite.org/draft/tokenreq.html) · [SQL Server delimited identifiers](https://learn.microsoft.com/en-us/sql/t-sql/functions/quotename-transact-sql)

For MySQL-family JDBC statements the lexer treats a hash outside quotes as a line comment and recognizes the whitespace or control character required after a double dash. A lone carriage return remains in the comment until the line feed. A request tag that also occurs in a report annotation supplies no independent evidence of SQL control. At a mapper handoff the agent can use the recorded substitution offsets to check whether a supplied marker consumed a fixed delimiter. [MariaDB comment syntax](https://mariadb.com/docs/server/reference/sql-statements/comment-syntax) · [MySQL lexer](https://github.com/mysql/mysql-server/blob/8.4/sql/sql_lex.cc)

### MyBatis dynamic SQL

The mapper hook observes raw property substitutions as MyBatis appends them. It
propagates their character offsets through token parsing, bound placeholders,
dynamic SQL assembly, trim nodes, whitespace compaction and observed PageHelper
SQL builder copies. The parameter
object stays in the application. At JDBC, the agent checks whether the final
template contains executable syntax introduced by a marked range. Findings
record the reason and the decision basis `mapper_substitution_at_jdbc`.

An unchanged copy returned by the same `BoundSql` can be checked during its
statement handler's JDBC call. A replacement SQL string with different text
needs its own source evidence. JDBC's general SQL checks still apply.
Computed OGNL expressions, custom language drivers and arbitrary third-party
rewrites can lack origin information. Raw substitution identifies a source of
SQL text; application authorization is a separate question. [MyBatis mapper reference](https://mybatis.org/mybatis-3/sqlmap-xml.html#String_Substitution)

The request-body observations `request_sql_sort_injection` and
`request_sql_identifier_injection` require an explicit policy selecting them and
evaluate fields read from the HTTP request body once the application consumes it.
The default mapper decision waits for JDBC.

### Deserialization defenses

Multiple hook modules and detectors cover Java deserialization surfaces:

- **`detectDeserialization`:** checks the resolved class at the primary JDK stream’s `ObjectInputStream.filterCheck` callback. The agent evaluates its class policy alongside the filter selected by the application’s factory. The JDK handles rejection, application callbacks and stream metadata at the same check. Array descriptors and lengths remain available to the application filter. The agent applies the listed-type rule when the JDK checks an object element. Applications retain their global and per-stream registration APIs. [JDK serial filter configuration](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/io/ObjectInputFilter.Config.html)
- The backports observe the class returned by the stream’s virtual resolver before the JDK consumes it. Proxy resolution checks the interfaces of the selected proxy class and records a separate hook label. For native Java serialization the BeanShell rule checks interpreter types and syntax-tree ancestry on the resolved type. A serialized scalar can be read normally. [Packaged resolution check](../java-agent/probes/stream-resolution/check.py)
- Commons Collections 3 and 4 use the upstream unsafe functor list for native object streams. Equality predicates, constant transformers and chains composed of ordinary steps can be read normally. The stream checks the resolved types of the components and their nested values. [Apache security changes](https://commons.apache.org/proper/commons-collections/release_3_2_2.html) · [Stream check](../java-agent/probes/stream-resolution/StreamResolutionCheck.java)
- Native streams can restore JMX attribute exceptions with normal string or null values. In block mode, if the JDK reader would call application `toString()` to populate the exception’s display field, the agent supplies an identity string at that call. Boxed primitive values retain their display. Monitor and off modes retain the original receiver. The repair addresses the native reader only. [OpenJDK reader](https://github.com/openjdk/jdk/blob/master/src/java.management/share/classes/javax/management/BadAttributeValueExpException.java) · [JMX check](../java-agent/probes/jmx-dispatch/check.py)
- The primary JDK stream filter checks resolved c3p0 types that expose JDBC data sources or JNDI references and factories. Plain credential records and connection testers can round-trip, subject to any application filter. Intentional deserialization of a listed data source can still be blocked. Parsers that supply only a type name continue to use the name policy. [Stream filter check](../java-agent/probes/serial-filter/check.py)
- The Groovy serialization type policy covers the listed method and interface closure adapters. Ordinary interpolated strings and numeric sort comparators can round-trip through the JDK stream filter. [Shared type policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/serialization/StreamTypeNames.java)
- **`detectFastjsonClassResource`:** blocks URL-shaped class-resource lookups in Fastjson 1.2.83 immediately before `ParserConfig.checkAutoType` invokes the `ClassLoader`. Block mode enforces this decision on background threads as well as HTTP request threads. Local classpath resource names are allowed. The blocked forms are `http://`, `https://`, `ftp://`, the `jar:` form of each, and a `jar:file:` path to a `/proc` or `/dev` file descriptor. Every other name passes, including a Spring Boot `jar:nested:` resource. [Resource policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/fastjson/FastjsonClassResource.java)
- **`detectPolymorphicType`:** inspects `@type`, `javaClass`, and `class` JSON keys (Fastjson, Jackson) and YAML `!!` tags.
- **`detectHessianType`** checks the class a built-in Caucho Hessian or relocated Hessian Lite decoder is about to allocate. Events identify the selected class and whether the decoder used a reflective constructor, `Class.newInstance` or `Unsafe.allocateInstance`. Factory lookups, application-selected type substitutions and empty arrays can complete without allocating the advertised element type. The guard enforces the listed allocation policy even for intentional uses of those types. Custom decoders with independent allocation code are outside this hook. [Type policy](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/product/hessian/HessianAllocationTypes.java) · [Local codec check](../java-agent/probes/hessian-allocation/HessianAllocationCheck.java)
- Spring HTTP Invoker can restore ordinary RPC arguments under the default class policy. On the primary track, explicitly selecting `deserialization_http_invoker` governs the exporter's object read. Explicitly selecting `deserialization_http_object_stream` governs object reads on a stream constructed directly over a servlet input stream during request processing. Local cache streams can be read on the same request thread. The JDK's resolved-type checks apply independently to nested arguments. [Packaged RPC check](../java-agent/probes/http-invoker/HttpInvokerReadCheck.java)
- Apache XML-RPC applies the JDK class policy to the object stream selected by its serialized-value parser. This includes worker threads without an HTTP request. Normal values can be read under the default policy. To forbid the extension altogether on the primary agent, select `deserialization_xmlrpc_serialized` explicitly in a managed policy. It takes effect at `ObjectInputStream.readObject`, after the JDK accepts the stream header. [Packaged XML-RPC check](../java-agent/probes/http-invoker/XmlRpcReadCheck.java)
- **`detectProtocolClassInstantiation`** checks that the constructor selected by the OpenWire exception marshaller belongs to a `Throwable` subtype. The guard runs before reflective invocation, including outside HTTP requests. Legitimate application exceptions keep their message. If the library rejects a type first, its rejection is preserved. OpenWire can convert a rejected operation to a fallback exception; the relevant outcome is whether the constructor ran. [Local contract check](../java-agent/probes/openwire-throwable/OpenWireThrowableCheck.java) · [Apache advisory](https://activemq.apache.org/news/cve-2023-46604)
- A primary agent permits ordinary RMI stub registration by default. An operator can select `deserialization_rmi_registry_bind` to log or deny proxy and reference registrations dispatched by the RMI transport. The [registry registration probe](../java-agent/probes/rmi-registration-policy/check.py) checks the event and whether the registry actually contains the report service.
- The same [RMI probe](../java-agent/probes/rmi-registration-policy/check.py) passes a fixed Java class literal to a loopback report-schema service. It checks that the transport filter can reject a listed class descriptor before the receiver runs and that monitoring allows delivery. This measures a type-policy decision on metadata.
- **`detectSessionDeserialization`:** covers serialized session-file deserialization paths.

<a id="xmldecoder-object-graphs"></a>**XMLDecoder object graphs** (`xml_decoder_runtime` and `xml_decoder_webshell`; on the backports `xml_decoder_runtime_execution` and `xml_decoder_script_file_write`). Every agent line observes each element of a `java.beans.XMLDecoder` document that calls a method or a constructor, before the call: the call-producing branches of `<object>` and `<void>` at `java.beans.Expression.getValue()` (their `field` and `idref` branches make no call), and `Statement.execute()` too; `<method>` and `<property>` at the decoder's own `MethodUtil.invoke` call in `com.sun.beans.decoder.MethodElementHandler` and `PropertyElementHandler`; `<new>` at the entry of `NewElementHandler.getValueObject`. Each is classified the same way: the target type (the class for a static call or a constructor), the method name (`new` for a constructor) and the arguments. `ProcessBuilder.start`, `Runtime.exec*` and `Method.invoke` are runtime execution; a `PrintWriter`, `FileWriter` or `FileOutputStream` built on a script path is a script write. The target type and the method name decide first whether either rule can match; only then are the arguments read (at most 3 levels deep and 64 elements), so an ordinary bean's arguments never see a call from the agent, and nothing is read while detection is off. The decoder catches what an element throws, and the agent's hook on `DocumentHandler.handleException` rethrows its block, so the document stops there. `<field>` is not observed. It reads or assigns an accessible public field (an instance's or a static one), so a document can change state through it, and an access to a static field initializes the declaring class and runs its static initializer; the two XMLDecoder rules classify neither. (The JDK refuses `Method.invoke` reached through `<method>`, `<property>` or a statement itself: `MethodUtil` does not invoke it. The rule decides before that refusal.) [Rule cases](../java-agent/rules/cases/xml_decoder_runtime.toml)

Fastjson CVE-2017-18349 and the 1.2.47 `@type` bypass, XStream CVE-2021-21351 and CVE-2021-29505, and WebLogic XMLDecoder CVE-2017-10271 all have verified Java 8 acceptance runs.

### JMX invocation arguments

The agent inspects the arguments forwarded by the JDK management server to a resolved `DynamicMBean`. Lookup failures retain their JMX exceptions. The argument check uses supplied strings and string arrays. Calling application display methods or iterating application objects during dispatch could consume them before the managed operation runs.

The remote configuration check considers complete URI expressions, including a URI supplied as a property value. This dispatch event describes the configuration argument.

The JMX file rule correlates text supplied to the innermost synchronous invocation with the path at a writable host-file open. The path must match an argument or a complete quoted value within it. The operation name can be arbitrary. The agent observes output-stream and writable random-access opens, plus supported Unix NIO channel opens. A blocking decision precedes the open. A monitoring event records an attempt. Changes of thread, rewrites of the supplied filename, and directory-descriptor-relative opens without an absolute operand can lose the correlation. Other file policies may act earlier in the call.

### Packaged XML catalogs

When a parser remaps an external DTD identifier to a local archive, the agent checks the parser's selected input and the archive's origin. It can establish the origin from a URL class loader or from the code source of a class actually defined by the built-in system loader. The check also recognizes a relative DTD in the same archive as a root document opened by the parser. Applications that supply a document reader and set a base URI do not establish that archive origin.

### Multi-form path-confusion decoding

`request_path_confusion` decodes every incoming URI in six forms simultaneously:

1. Raw (as received)
2. URL-decoded (one pass)
3. Double-decoded (two passes)
4. Low-byte Unicode normalization
5. Overlong UTF-8 decoding (for example, `%c0%ae` -> `.`)
6. Lenient percent-decode

Percent decoding preserves valid UTF-8 scalars. The control-character check uses the decoded text before low-byte projection, so a non-ASCII report name can pass through ordinary servlet routing.

Comparing all six representations catches path-semantic mismatches (such as traversal sequences appearing only after decoding) without product-specific path signatures. Verified scenarios include Shiro semicolon traversal (CVE-2010-3863, CVE-2020-1957), Nexus repeated encoded-slash, GlassFish overlong UTF-8 (CVE-2010-1000028), Openfire `%u002e%u002e` encoding (CVE-2023-32315), Spring high-Unicode normalization, Flink double-percent encoding, and Jetty `ConcatServlet` `%2e/WEB-INF` traversal.

### Cryptographic default-secret verification

- **JWT default HMAC secrets:** The primary agent tests incoming Bearer JWTs against known default HMAC secrets (such as HugeGraph's published default). A valid HMAC under a default secret fires at severity 95.
- **Apache Shiro default rememberMe key:** encrypted `rememberMe` cookies are decrypted under Shiro's default AES key; if decryption yields a Java object-stream magic header, the detector fires (verified in the CVE-2016-4437 Java 8 acceptance run).

### RMI codebase selection

RMI may resolve a class or proxy locally even when its annotation contains a remote URL. On runtimes with a codebase-loader branch, the agent checks the parsed URL array when the JDK enters `sun.rmi.server.LoaderHandler.lookupLoader`. Local resolutions retain their original result or exception. Custom RMI providers have their own resolution logic.

For `URLClassLoader`, the class-origin rule runs immediately before the JVM receives class bytes for definition. For a directory resource it uses the JDK connection that supplied the stream. For an archive it checks the selected archive origin, including when the JAR is already cached. Ordinary resource reads, classpath registration and parent-loader hits can complete without a class-origin event. Bytes may already have been fetched when a definition is blocked. Applications that intentionally define classes from a covered remote source are subject to this policy. [Packaged class-definition check](../java-agent/probes/rmi-codebase/ClassDefinitionCheck.java)

Opening an HTTP-backed JAR wrapper is a protocol policy decision on the primary agent only when a managed policy explicitly selects `ssrf_protocol`. The HTTP transport separately checks the backing destination, including when a request supplied the URL of a member inside that archive.

### JAAS directory lookups

During JAAS login the agent attributes URL selection to the JDK's `JndiLoginModule` when its own directory lookup reaches the naming router. Applications can construct or inspect JAAS entries, including entries for remote directories, without activating the policy. If a context factory builder handles the lookup locally, the JAAS rule stays silent. Block mode applies the configured naming policy before the URL provider receives the lookup. [Packaged login and directory check](../java-agent/probes/jndi-route/JaasDirectoryCheck.java)

### Elasticsearch LZ4 transport block isolation (CVE-2026-82303)

In block mode the Java agents, including the standalone Shirudo packages, repair
the legacy array decoder call in `Lz4TransportDecompressor.decodeBlock` on each
instrumented node. If the input resides in a larger buffer, the guard copies
only the declared compressed block before invoking Elasticsearch's selected decoder.
An exact standalone block can be used in place. The decoder must report consuming
exactly the declared length before Elasticsearch can publish output pages. An invalid
extent or consumption mismatch fails the transport read with an I/O error.

Monitor and off modes keep the original decoder behavior. Deploy the agent in
block mode on each affected JVM for this mitigation. The upstream fixed
ByteBuffer call site is outside the rewrite. This is a transport repair that
works without an HTTP request. The copy adds allocation and bandwidth cost for
shared buffers. Upgrading to a vendor-fixed release provides the permanent fix.
[Elastic security advisory](https://discuss.elastic.co/t/391840) · [Upstream transport fix](https://github.com/elastic/elasticsearch/pull/161345)

### Base64 AVX-512 tail-underflow guard (CVE-2026-114938)

[`Base64HookModule`](../java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/asm/Base64HookModule.java) (and `Java{8,11,17}Base64Transformer` across the backport agents) instruments `java.util.Base64$Decoder.decode0([BII[B)I` across JDK 8, 11, 17, 21, and 25. Before the native x86-64 AVX-512 stub can underflow the tail buffer and write past the destination array, `Base64DecodeDetector.isBase64TailUnderflowCandidate` performs a zero-allocation check for non-MIME inputs of length `>= 65` with `1 <= (length & 63) <= 3`, `1 <= padding <= 2` (`padding <= remainder`), and valid Base64 alphabet bytes (`+`/`/` for standard, `-`/`_` for URL-safe). Matching inputs are blocked (even outside an HTTP request context) and logged using length, padding, remainder, and alphabet metadata only; raw input bytes are never recorded.

### JWT rejection and filter dispatch

The DataEase community authentication filter can catch a signature or algorithm
rejection and still pass its request to the downstream servlet chain. The product
rule records the credential selected by the filter and the result of verifying
that string or its decoded object. It checks the original request and chain at
the dispatch call. A successful retry with that credential clears the pending
rejection. Each invocation owns its state and the event omits credential values.
[DataEase filter source](https://github.com/dataease/dataease/blob/v2.10.7/sdk/common/src/main/java/io/dataease/auth/filter/CommunityTokenFilter.java)

### Process launches

On the supported OpenJDK launch path the agent checks the argument array at
`ProcessImpl.start`. At this point the process builder has taken its snapshot.
The policy check runs before the platform starts that stage or opens its redirect
files. It does not read the application's mutable command list a second time.
Each pipeline stage is checked separately; earlier stages may already have started.
JDKs without the recognized handoff retain the public-API hooks.

Process events at the handoff identify the public API and argument count. Display
text alone does not recover the argument vector, and a recorded decision reason
does not recover a call stack. The primary agent treats direct reflective dispatch
alone as an explicitly selected `command_reflect` policy. An ordinary report job
invoked by a reflective framework has its own caller at the process API.
[JDK process builder](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/ProcessBuilder.html)

For common process indicators the agent distinguishes direct tool operands from
inline shell source. A fixed POSIX shell program can take report text in a
positional parameter. The command indicator check reads the program argument and
keeps those later arguments out of its source scan. For noninteractive `sh`, `dash`
and `bash` invocations with a confirmed `noexec` option, syntax checking does
not activate the inline-execution rules. For a single literal command
in a plain `sh -c`, `dash -c` or `bash -c` invocation, the common indicator rule
recognizes quoted words, escapes and comments. It treats literal `echo` operands
and string-format `printf` operands as output. For supported readers with literal
absolute file operands it compares complete path arguments. Compound programs,
expansions and other command modes continue through the source indicator check.

For cmd and PowerShell, the agent first identifies an inline command operand.
A native program can receive punctuation in an ordinary argument. PowerShell
script-file arguments and the positional arguments after a `-CommandWithArgs`
program can carry the same text. For supported inline invocations, request
matching uses separator positions in the program and excludes literal and
comment text. An event describes the launch arguments observed by the JDK.
[cmd command modes](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd) · [PowerShell command modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh)

For a direct network tool launch, the primary agent checks recognized destination
operands against its callback-domain policy. The event carries the normalized host.
This evidence describes the requested destination at process start. Network delivery
and the purpose of the transfer require separate evidence.

For untyped temporary output the generated-script rule checks whether request input
supplies an operation in code position or its complete operand. Quoted report fields
and comments are ordinary data. The JDK write hooks use the encoded handoff and the
lines consumed by the writer. A denied streamed line can follow earlier lines already
written to the file. Counting the denied write does not establish execution of a script.

### Plot output streams

The Java backports associate a plot filename with the actual output stream after its file open succeeds. Byte-array slices and single-byte writes are checked at the JDK's native write call. This association follows the stream when another thread uses it. Each successful write can supply bounded context for the next write. A rejected write contributes no bytes. An I/O exception invalidates the prefix because a partial write may have occurred.

The content rule looks for lowercase plot directives outside ordinary quoted labels and comments. Overlapping writes, a stream opened for append, or access through a channel or file descriptor can make the preceding line uncertain. The detector resumes matching at an observed line boundary in those cases. This check does not cover arbitrary channel writers or establish that a plot interpreter ran. [Gnuplot quoting](https://gnuplot.info/docs_6.1/loc4437.html)

### Host file reads

On supported OpenJDK Unix builds, the file-read hook checks the path and the read-access
flag selected by the channel factory before the operating-system open. This includes
synchronous and asynchronous file channels. Reading attributes, reading a symbolic
link's target string and reading an entry inside a ZIP filesystem do not open the
corresponding host path for content. Ordinary NIO content operations retain a fallback
until the native hook has run. Relative opens through a directory descriptor carry
no absolute path at this hook and need separate evidence.

For a request-selected host path, the open hook can resolve symbolic links and check
the observed destination against the protected-file rules. The check runs on the
path being opened. NIO's final-link policy is respected, and creating a new file
cannot consume pre-existing content. Input streams and random-access files are checked
at their validated path open. Link resolution is a point-in-time observation and does
not track every hard link or subsequent filesystem mutation.

On the primary agent an exact `readFile_userinput` rule can select ordinary reads
by supplied absolute path. An application's use of a supplied path to select an
ordinary report produces no default finding solely because of its filename extension.
The primary agent can apply an explicit `readFile_outsideWebroot` policy to otherwise
uncorrelated reads under system directories. The request-controlled and sensitive-file
checks continue independently. Backport agents correlate reads of the system hosts file
with the captured request path. They use the same check for libraries and application
code. When removing a parent component could change a protected target, the
location check compares file identity at the operation. A later replacement of
the file falls outside that observation. [JDK file channel access modes](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/channels/FileChannel.html)

For CXF Aegis package reads, a local reference is associated with the specific Javax
or Jakarta Activation data source constructed for that reference. The local-file
decision is made when that data source actually opens the matching host file. A MIME
part selected by content ID can be backed by an ordinary file. On the primary agent
a deferred read retains the originating request for policy evaluation. [XOP package references](https://www.w3.org/TR/xop10/#xop_href)

### Windows file streams

At a writable Windows file open, the primary agent applies the ordinary file policy to the base file of an explicitly named default data stream. Named data streams can contain legitimate metadata. An explicit `writeFile_NTFS` selector can monitor or block attempts to open a named data stream for writing. Its event records the requested stream name and base path. Select action `log` to observe normal usage. The hooks cover the JDK output stream, writable random-access file and Windows NIO dispatcher. An upload filename alone does not establish the destination filesystem. [Windows file streams](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams)

### Host writes and archive entries

Host-file and generated-script write checks use the destination filesystem. A virtual archive member can have the same spelling as a host path. Writing that member consumes the pending archive name and does not apply host-file policy to its contents. A provider can still perform independently observable host operations.

On the primary agent, a ZIP input stream supplies the stored member name. A `ZipFile` lookup supplies a name only when the JDK returns an input stream. Collecting that metadata leaves application overrides of `getName()` alone. Closing the reader expires its pending observation, including when an outer servlet dispatch is suspended. The backports observe returned entry-name strings and have less information about the reader.

With a pending archive name, the Unix channel hook checks the JDK's validated write flag and the host operand before opening the file. For a relative open against a directory descriptor on Linux it resolves the directory held by that descriptor. When the directory cannot be identified the agent skips that correlation. The evidence records the opening attempt, not a completed extraction. It does not recover names rewritten by an application or passed between threads.

The script-write rule of every line ([`ScriptFileWrite`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ScriptFileWrite.java)) leaves Tomcat's own deployment writes alone only while Tomcat performs the operation, and only under the directory that operation writes, as the container's own objects report it. Every line rewrites two Tomcat methods to enter a per-thread scope on entry and leave it on every way out ([`ContainerDeploymentVisitor`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ContainerDeploymentVisitor.java)): `ExpandWar.expand(Host, URL, String)`, which unpacks a WAR into `new File(host.getAppBaseFile(), pathname)`, and Jasper's `Compiler.compile(boolean, boolean)`, which writes a JSP's generated source and classes into `JspCompilationContext.getOutputDir()`. On entry, [`ContainerDeployment`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/file/ContainerDeployment.java) records that docBase, or that output directory, only when the call is the container's: the rewritten class is defined by a class loader that is not a web application's (`WebappClassLoaderBase`) and has none among its parents, the method's caller is defined by the same loader (Tomcat's `ContextConfig`, `JspCompilationContext` or `JspC`), and the `Host` or `JspCompilationContext` it reads is that loader's type. A write is then exempt when its path, with `.` and `..` resolved, is under the innermost scope's directory on the same thread: any file for an unpack, a `.class` or `.java` file for a compile. So a Host whose `appBase` lies outside `catalina.base` (for example `/srv/webapps`) unpacks its WARs without a finding, while a script written elsewhere during the same unpack, in another docBase of the Host, after the operation returns, or on a thread it starts, is decided by the rule (outside a request, by `outside_request`). Neither `catalina.base` nor a class name on the stack is evidence, and an application that calls the observer or the Tomcat method itself gets no directory. Archive-entry traversal is decided independently of this exemption. The class files and JARs a deployment puts under `WEB-INF/classes` or `WEB-INF/lib` stay exempt by path, read after `..` is resolved, so `WEB-INF/classes/../../shell.class` is not one of them. [Tomcat exemption tests](../java-agent/shared/src/test/java/io/ohmyrasp/agent/file/ScriptFileWriteTomcatTest.java)

### Host file deletion

An operator can confine request-selected file deletion to a directory by passing `-Dohmyrasp.file.delete_root=/absolute/allowed/directory` at JVM startup. Choose the enclosing directory within which requests may move between subdirectories. The rule checks operations originating under this root. Jobs using independent directories keep their existing behavior. Without a configured root, relative names containing parent segments alone produce no delete finding.

On Linux, NIO deletion is checked at the provider's remove operation. The agent correlates the request path with the actual operand and resolves the entry's parent, preserving a final symbolic link. For a relative deletion against an open directory it uses the directory descriptor. An in-root sibling is allowed. A request-selected entry whose parent resolves outside the configured root can be blocked, including through an intermediate symbolic link. Advance normalization, an unavailable descriptor or missing request data can prevent correlation. A filesystem rename between the check and the native removal is outside this check's guarantees.

On the primary agent an exact absolute path in a request can also be monitored with an explicit `deleteFile_userinput` rule using action `log`. Legitimate cleanup can contain the same path. A `delete_on_exit_registration` event describes the scheduling operation. Whether the file was removed depends on JVM shutdown.

### Host directory listings

The `File` hook checks a successful listing before names reach the caller or its
filename filter. On supported OpenJDK providers the NIO hook checks the opened
directory stream before it reaches the application. A denied stream is closed.
The default rule requires both a request-selected directory (or traversal root)
and an observed protected host directory. ZIP entries remain in the archive namespace.

On Unix, a secure stream's directory identity can be compared with the current
protected directories through its attribute view, including for operations relative
to an open directory descriptor. A non-secure listing uses the selected pathname
and has a time interval between enumeration and path inspection. A lazy tree walk
retains its originating request; the decision applies when a directory is actually
enumerated. Parent entries already returned by an earlier step can remain visible.
The primary agent supports explicit policies for ordinary requested paths, location
alone, and reflective dispatch. [JDK directory streams](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/file/SecureDirectoryStream.html)

### HTTP transport evidence

The JDK URLConnection hooks check the selected HTTP or HTTPS target after response-cache
selection and again before writing a request. This covers requests on a reused connection.
Creating or configuring a connection object leaves the HTTP rules quiet. The JDK HttpClient
hooks follow the submission through asynchronous work and subsequent exchanges. Actual
transport events record the phase and omit the outbound query string, user-info and fragment.
Managed policy evaluation still sees the comparison inputs. [Java URL connection semantics](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/URL.html#openConnection())

The default request-correlated rule checks a supplied destination against an internal
address. It can use a direct socket address already resolved by the JDK or the selected
direct route for an HTTP client connection. IPv6 destination comparisons use the address
bytes and preserve the zone identifier, which can name a local network interface. The agent performs no extra DNS lookup.
A supplied administrative path can also select a protected local route. A fixed local
self-check and a supplied hostname with no internal route evidence stay quiet under
this rule. The primary agent supports an explicitly selected `ssrf_userinput` policy
for those broader destinations. The separate cloud metadata and callback rules still apply.

Automatic changes of destination are checked in the originating HTTP operation.
An explicit proxy's address belongs to the proxy. Custom transports, proxy-side DNS
and third-party HTTP stacks can require additional evidence. The JDK HTTP/2 pool
check uses the selected connection's direct address before reserving a stream. A block records a denied
attempt at the indicated phase. The remote application's outcome needs separate evidence.

The built-in JDK FTP handler is checked when a new connection attempts to connect.
Creating its connection object and configuring it are safe during startup or request handling.
Custom FTP handlers are checked before their factory runs because that method can perform I/O.

### SSRF heuristics

`detectUrl` and `detectXmlAttachmentReference` check:

- **Cloud metadata endpoints** use the shared address classification in [NetworkHost](../java-agent/shared/src/main/java/io/ohmyrasp/agent/net/NetworkHost.java). A fixed DNS resolver address is handled as an ordinary destination.
- **Dangerous protocols:** `ldap`, `rmi`, `file`, `jar`, `dict`, `gopher`, `sftp`, `tftp`
- **Internal RFC-1918 address space:** `10.x`, `172.16-31.x`, `192.168.x`
- **Known DNS callback domains:** `ceye.io`, `dnslog.cn`, `burpcollaborator.net`, and other well-known out-of-band callback domains (see the shared domain policy in [CallbackDomain.java](../java-agent/shared/src/main/java/io/ohmyrasp/agent/rules/general/CallbackDomain.java))
- **IP obfuscation forms:** decimal (`2130706433`), hex (`0x7f000001`), and octal (`0177.0.0.1`) encodings of loopback and RFC-1918 addresses

### Response-side data-leak detection

`response_dataLeak` and `xss_echo` are wired to container response-output sinks via `ResponseHookModule` (Tomcat `OutputBuffer`, Jetty `HttpOutput`, and Undertow `ServletOutputStreamImpl`) and gated behind an O(1) volatile check (`AgentRuntime.isResponseInspectionEnabled()`): when no active policy explicitly selects `response_dataLeak` or `xss_echo`, the injected response hooks return immediately without buffering or allocating.

When an explicit `response_dataLeak` policy is active, the primary agent accumulates up to 64 KiB of text output per request (skipping binary media types), checks the declared media type, and inspects HTML, JSON, and XML (including structured JSON and XML subtypes) for these identifier formats:

- **Chinese national ID cards:** 18-digit format with checksum verification
- **Mobile phone numbers:** validated against Chinese carrier prefix tables
- **Payment card numbers:** Luhn-validated (card brand not distinguished)

On the primary agent, `xss_userinput` requires a policy explicitly selecting the algorithm. A log action observes matching request parameters, and a block action denies their submission in block mode. An application can accept markup as documentation or store it as ordinary text.

Policy matching uses the request context. For `response_dataLeak` and `xss_echo`, the primary agent then omits request fields and matched values from logged events and block exceptions. The event retains the identifier category or reflection basis.

When an explicit `xss_echo` policy is active, the response hook checks HTML and XHTML responses on flush for a markup-bearing request parameter echoed verbatim in the response body. Application-owned scripts alone produce no finding. A match establishes text overlap; determining browser execution requires the rendering context.

### Additional wired runtime sinks

- **File renames, links, and WebDAV mutations (`rename_webshell`, `link_webshell`, `fileUpload_webdav`):** `FileHookModule` instruments `File.renameTo`, `Files.move`, `Files.createLink`, and `Files.createSymbolicLink` (handling inverted `(link, existing)` argument order), and HTTP admission inspects WebDAV `MOVE`/`COPY` `Destination` headers. Rename and link rules activate only inside an HTTP request or on protected script destinations.
- **Windows UNC native library loads (`loadLibrary_unc`):** `NativeLibraryHookModule` instruments `Runtime.load0`, checking Windows UNC paths (`\\server\share`, `//server/share`, `\\?\UNC\server\share`) while excluding local Windows device namespaces (`\\.\...`, `\\?\C:\...`).
- **OGNL, generic expressions, and regex policies (`ognl_runtime`, `expression_runtime`, `eval_regex`, `sql_regex`, `sql_exception`):** `ExpressionHookModule` covers generic expression evaluators (AviatorScript, BeanShell, QLExpress) alongside OGNL runtime primitives (`ognl_runtime`); `SqlHookModule` hooks `SQLException.<init>` with thread-local last-SQL correlation (`sql_exception`). Operator-configured `eval_regex`, `sql_regex`, and `sql_exception` policies are precompiled on policy load and remain silent unless explicitly selected.
- **Servlet includes (`include_protocol`, `include_userinput`):** `IncludeHookModule` instruments Tomcat `ApplicationDispatcher`, Jetty `Dispatcher` (9.4 through 12 EE11), Undertow `RequestDispatcherImpl`, and JSTL `ImportSupport.setUrl`. External protocols and traversal / `/WEB-INF/` / `/META-INF/` / protected-file targets fire by default; plain local view names require an explicit `include_userinput` policy.
- **Java webshell behavioral rules (`webshell_ld_preload`, `webshell_command`, `webshell_eval`, `webshell_file_put_contents`, `webshell_callable`):** `ProcessHookModule` inspects modified `ProcessImpl.start` environment maps for `LD_PRELOAD`, `LD_AUDIT`, `GCONV_PATH`, and `DYLD_INSERT_LIBRARIES` while exempting values inherited unchanged from `System.getenv(...)`; `webshell_file_put_contents` fires on request-controlled server-side script payloads written via `Files.write`/`Files.writeString`; `webshell_command`, `webshell_eval`, and reflective `webshell_callable` dispatch fire by default from compiled JSP stacks (`org.apache.jsp.*`, `jsp_servlet.*`, `com.ibm._jsp.*`) and require explicit policy selection on ordinary application stacks.

### Runtime Java compilation

`java_compile_runtime` inspects the source text a request hands to the Java compiler: `JavacTool.getTask` units (a string held in a `javax.tools.SimpleJavaFileObject`, public or not, or a file object from the standard file manager) and the text handed to Janino's `cook` (commons-compiler 2.7 and later, which `SimpleCompiler`, `ClassBodyEvaluator`, `ScriptEvaluator` and `ExpressionEvaluator` share). A runtime-execution primitive in the source of a request-time compilation is a finding. For the effect of these checks on compilation units supplied by the application, see [Hooks that read application objects](agent.md#hooks-that-read-application-objects).

For Janino the one hooked method is `Cookable.cook(String fileName, String source)`, the method `cook(String source)` calls, so a source given as text is inspected once, from the source argument and never from the file name. Known limit: source that exists only as a `Reader` or an `InputStream` is not inspected, because reading it would consume the stream the application is about to compile. That covers `cook(Reader)`, `cook(String fileName, Reader)`, `cook(InputStream)` and its variants, `cookFile`, and the evaluators' array forms (`cook(String[])` and the like), whose text never reaches `cook(String, String)`. The String-taking fast-evaluator factories (`ScriptEvaluator.createFastScriptEvaluator`, `ExpressionEvaluator.createFastExpressionEvaluator` and the like) turn their source into a reader or scanner on a path of their own, so their source is not inspected either. On a dynamic attach every line retransforms an already-loaded `Cookable`. The hook names `org.codehaus.commons.compiler.Cookable`, so Janino 2.5 and earlier, whose base class was `org.codehaus.janino.Cookable`, is not inspected.

### Payload redaction before logging

Before writing events to the NDJSON spool or `stderr`, detectors and `JsonEventLogger` redact sensitive fields:

- `JsonEventLogger` masks sensitive HTTP headers (`authorization`, `cookie`, `set-cookie`, `x-api-key`, `api-key`, `x-auth-token`, `access-token`, `refresh-token`, `id-token`), sensitive parameters (`password`, `token`, `secret`, `apikey`, `credential`, and variants), and executable-source parameters (`script`, `source`, `command`, `cmd`, `payload`, `template`, `expression`, and variants).
- Every agent line removes the credentials of a URL in a detection's details before the event is written or uploaded ([`Redaction.redactedUrls`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/util/Redaction.java)): the user information before `@`, Oracle's `user/password@`, and the value of each parameter whose name is a credential (`password`, `pwd`, `token`, `secret`, `api-key` and variants, after percent-decoding) in the query, the fragment and a JDBC URL's `;`-separated driver properties. The rest of the URL stays as evidence: `jdbc:h2:mem:r;PASSWORD=[redacted];INIT=RUNSCRIPT FROM 'http://...'`. The MySQL rule (`jdbc_mysql_deserialization`) records the driver, the first host and the options that trigger it instead of the URL.
- Expression payloads in multipart upload filenames record `length=N` and `engine=X` metadata only.

## Validated against real exploits

### JDK and Tomcat compatibility matrix

Each JDK track produces a self-contained agent JAR with ASM relocated to `io.ohmyrasp.agent.shaded.asm` so it does not collide with application-bundled ASM (for example, Struts2 bundling ASM 3.3). The servlet hooks instrument both `javax.servlet` and `jakarta.servlet` namespaces, so one binary covers Tomcat 9 through 11 without recompilation. See [`agent.md`](agent.md) for artifact paths and build commands.

| Agent track | Target JDK | Tomcat versions |
|---|---|---|
| `agents/java21` (primary) | Java 21 and 25 (`--release 21`) | Tomcat 11, 10, 9 |
| `agents/java17` | Java 17 (and 21) | Tomcat 11, 10.1, 9 |
| `agents/java11` | Java 11 | Tomcat 10.1, 9 |
| `agents/java8` | Java 8 | Tomcat 10.0, 9, 8.5 |

Per-JDK acceptance scenario counts are in the generated matrix in [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md).

`agents/java21` compiles with `--release 21` and serves both Java 21 LTS and Java 25 LTS runtimes. Production deployments on Java 17 LTS should use `agents/java17` (or the universal `ohmyrasp-agent-all.jar`).

### Notable CVE acceptance runs

The table below highlights representative Vulhub scenarios verified end-to-end against real Docker containers (see [`DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md) and [`vulhub-coverage.md`](development/vulhub-coverage.md) for the complete scenario list):

| CVE / Advisory | Application | JDK tested |
|---|---|---|
| CVE-2021-44228 (Log4Shell) | Solr JNDI lookup | Java 8 |
| CVE-2017-18349, 1.2.47 bypass | Fastjson `@type` | Java 8 |
| CVE-2016-4437 (Shiro default key) | Apache Shiro | Java 8 |
| CVE-2010-3863, CVE-2020-1957 (path traversal) | Apache Shiro | Java 8 |
| Struts2 OGNL advisories (S2-001 and later) | Apache Struts2 | Java 8 / 17 |
| CVE-2022-22965 (Spring4Shell) | Spring MVC / Tomcat | Java 8 |
| CVE-2022-22947 | Spring Cloud Gateway SpEL | Java 8 |
| CVE-2020-1938 (Ghostcat) | Tomcat AJP | Java 8 |
| CVE-2023-46604 | Apache ActiveMQ OpenWire | Java 11 |
| CVE-2021-21351, CVE-2021-29505 | XStream gadget | Java 8 |
| CVE-2020-14882/14883, CVE-2017-10271 | Oracle WebLogic | Java 8 / Java 6 legacy |
| CVE-2022-24816, CVE-2023-25157, CVE-2024-36401 | GeoServer | Java 17 |
| CVE-2024-56511, CVE-2025-32966, CVE-2025-49001 | DataEase | Java 21 |
| CVE-2019-3396, CVE-2021-26084, CVE-2022-26134, CVE-2023-22515, CVE-2023-22527 | Atlassian Confluence | boundary script (`unknown`) |

## False-positive methodology

Precision against benign workloads is gated at two tiers:

1. **Adversarial-benign detector corpus ([`FpReport.java`](../java-agent/scripts/FpReport.java)):** Evaluates realistic tricky inputs across SQL/ORM CTEs & window functions, CMS rich text & security documentation, OS/DevOps commands, outbound URLs, file reads/writes/deletes/archives, framework startup & classloading, deserialization classes, SpEL/OGNL/XPath expressions, JNDI/DNS lookups, uploads, JDBC URLs, short-parameter collision cases, request bodies, and Base64 decoding against the live detector classes. Per-category counts and results live in the generated [`FALSE-POSITIVE-REPORT.md`](../java-agent/docs/FALSE-POSITIVE-REPORT.md); the enforced invariant is zero false positives.
2. **Real-JVM packaged-agent replay ([`benign-app-replay`](../java-agent/probes/benign-app-replay/check.py)):** Attaches each packaged agent JAR (per-line and universal) in strict `block` mode to a real `javax.servlet` + `jakarta.servlet` replay harness executing HTTP requests, File I/O, Zip extraction, XML/XPath, outbound HTTP, `ObjectInputStream`, Base64, and benign subprocesses, asserting zero false positives, zero application errors, and bounded latency overhead across every JDK line.
3. **Online-to-offline feedback loop:** Operators can export regression cases from the control plane (`POST /api/v1/events/{event_id}/export-case`) or host daemon (`GET /api/events/export-cases`). The daemon redacts the credentials it recognizes. The control plane keeps only the detector inputs, unchanged so that they reproduce the decision: review them before sharing. Then ingest them fail-closed through [`scripts/import_feedback.py`](../scripts/import_feedback.py), and run the four-stage Red/Blue/Verifier workflow via [`scripts/cve_loop.py`](../scripts/cve_loop.py).

For `InitialContext.lookup` and `lookupLink`, the agent checks the name component that the JDK uses to select a URL scheme. A local binding can have a URL-like display name without triggering the rule. When an installed context factory builder handles the name directly, the JDK skips URL selection. Calls directly into the JDK URL context are checked where the provider requests its root context. The event records which of these two operations occurred. In block mode the remote-scheme policy also applies to intentional LDAP directory lookups. A routing event alone cannot establish a network connection or an unauthorized lookup.



**Framing:** This is a detector-precision regression check on hand-curated benign inputs, not a production false-positive rate measurement. Production traffic introduces context that this corpus does not model, such as framework middleware wrappers, custom parameter encoding, and ORM-generated SQL.

The legacy primary `beforeFileRead(String)` callback can receive an intact URI. The [file-read probe](../java-agent/probes/file-read/check.py) checks its correlated URI decisions separately from the [ordinary filesystem case](../java-agent/rules/cases/readFile_userinput_http.toml), where a protocol-shaped directory name is local.

## Known limitations

- **Build toolchain:** All tracks compile with `JavaLanguageVersion.of(25)` using `--release` targets (`21`, `17`, `11`, `8`). For Java 21 and Java 25 deployments use `agents/java21` (or `ohmyrasp-agent-all.jar`); for Java 17 use `agents/java17`.
- **The JVM's class path comes before the agent JAR:** the JVM appends a `-javaagent` JAR to the end of the application class path and loads its entry class by name. A JAR on the class path that holds a class named like one of the agent's entry or line classes is found first, so whoever controls the JVM's class path or options can replace or disable the agent. That includes a locked `ohmyrasp.jar`: the general universal JAR on the class path started in monitor mode in its place. `lock_config` protects the baked settings from JVM options, not from the class path. See [which JAR to attach](agent.md#which-jar-to-attach).
- **Java 6 and 7 JVMs are outside agent support:** The agent lines target Java 8 (`<= 52`) or newer. On Java 6 or 7 an agent JAR prints a skip line and the JVM runs unprotected ([which JAR to attach](agent.md#which-jar-to-attach)). The `java6-legacy` and `java7-legacy` entries in the acceptance matrix document exploit baselines on those runtimes; they do not demonstrate agent blocking.
- **Confluence setup boundary:** Confluence requires an interactive license-setup step that prevents unattended container startup. `acceptance/vulhub/confluence/setup-boundaries.sh` probes expected setup boundaries rather than completing full agent-injection and block assertions.
- **Request bodies:** what is seen is described in [request bodies](#request-bodies). Missed, each with the input: a body the application never reads (rule case `json-patch-path-expression-never-read`); a field that starts past the first 8192 bytes (`request-shell-syntax-past-the-body-cap`); a multipart, binary, unknown-type or content-encoded body (`benign-large-binary-upload` holds gadget text in an `application/octet-stream` body); a body read on another thread than the one that entered the servlet, as a `ReadListener` or an `AsyncContext.start` worker does, since the request is identified by its thread (a later `ASYNC` dispatch, and an `ERROR` dispatch after the request unwound, start a new recording with a new cap); non-servlet request bodies, including those of the [WebFlux metadata integration](#spring-webflux-request-attribution); a chunked body read neither to end of stream nor followed by another hook's decision, whose request rules are then never decided; the states between the 16th and the complete body, which are not decided on their own. The engines differ on a body that a servlet filter reads and acts on before the servlet runs (a filter calling `getInputStream()` before `chain.doFilter`): the primary agent enters a request at `HttpServlet.service` and does not record it, and so misses a servlet that overrides `service` without calling it; the backports enter at Tomcat's `StandardWrapperValve` and record it on Tomcat, but not on Jetty or Undertow. A filter that reads the body and hands the servlet a stream over the cached bytes is seen on the primary through that stream. A stream that supports `mark` and `reset` and is re-read after a `reset` records the re-read bytes again; a `skip` or `transferTo` that a stream implements without its `read` methods is not recorded, and one built on `read` records what it skipped. Decoding and extraction follow no application's parser: an unknown charset is read as UTF-8, a malformed body as ISO-8859-1 from its first byte, and JSON is read leniently (unknown escapes, raw control characters, lone surrogates), every path flattened to its nearest key and duplicate keys all kept, so a rule can match a field the application ignores or rejects; a body's member names count as parameter names (the bean-property rule reads them). Checked containers: Tomcat 9, 10.1 and 11, and Jetty 12 and Undertow 2.3 under Spring Boot; GlassFish's web container names its reader `org.apache.catalina.connector.CoyoteReader` and is hooked by that name, but neither it nor WebSphere Liberty, WebLogic, Resin or plain Grizzly was run. A synchronous read of an HTTP/2 request goes through the same hooks; no test runs one.
- **Request bodies, known limits.** Each is a gap left on purpose in this release:
  - A block decided on the body does not end the request: the read that completes the body has consumed its input (and may have filled the caller's buffer) when the block is thrown, an application that catches the block can go on in code that reads no more, and the sink hooks decide on their own without consulting it. A request-level denial needs an enforcement point the container owns (its parser or its dispatch).
  - A `synchronized` read keeps its monitor while the body it completed is decided, reported and, on the primary, while the redirect to the block page is set.
  - Decoding: Tomcat's reader path keeps a leading byte-order mark; an unknown charset falls back to UTF-8 and malformed bytes to ISO-8859-1; the decoder is not flushed at the end of a cut body; the content-type heuristics and the lenient JSON reading follow no application's parser.
  - `readLine` is recorded with one newline between lines whatever the body's terminators were; `skip`, `transferTo` and a re-read after `mark`/`reset` are recorded as their `read` calls make them, without marking gaps or replays.
  - Flattened JSON keys and leaves take part in sink correlation as parameters do; no rule but the H2 console exemption (request parameters only) tells input sources apart.
  - An HTTP exchange a request with a body submitted carries the request's URLs, the body's included, until the exchange completes.
  - Which input an event names for a sink rule is the agent's choice (the longest input value its operand contains), not the rule's.
  - The class-load guard of the `rule-cases` probe covers the decoder and reporting paths its cases reach, and the primary's warm-up one body read; other first uses on a request thread are covered only by the preload lists.
  - `request-body.sh` checks statuses, events and the follow-up requests on one worker thread; it does not assert which worker served a request.
- **Curated false-positive corpus:** The zero-false-positive result measures regression precision on curated inputs and must not be extrapolated directly to production FP rates.
- **Vulhub scope:** Acceptance breadth covers the Java/JVM Vulhub roots listed in [`vulhub-coverage.md`](development/vulhub-coverage.md). Middleware patterns outside that corpus may exercise uninstrumented sinks.
- **Regional PII scope:** On the primary agent, servlet response inspection calls `detectResponseDataLeak` for Chinese national IDs, Chinese mobile prefixes, and Luhn-valid payment cards when the active policy selects `response_dataLeak`. The [servlet admission probe](../java-agent/probes/servlet-admission/check.py) checks the emitted decision. US SSNs, EU identifiers, and other regional formats are out of scope.

## Coverage ledgers

Detailed tables of hooks, detectors, algorithm signatures, and acceptance scenarios are maintained in:

- [`java-agent/docs/DETECTION-COVERAGE.md`](../java-agent/docs/DETECTION-COVERAGE.md): generated hook families, detector capabilities, asserted algorithm signatures, and acceptance matrix
- [`java-agent/docs/FALSE-POSITIVE-REPORT.md`](../java-agent/docs/FALSE-POSITIVE-REPORT.md): generated per-category false-positive report from `FpReport.java`
- [`docs/development/algorithm-coverage.md`](development/algorithm-coverage.md): algorithm-level narrative and per-scenario notes
- [`docs/development/vulhub-coverage.md`](development/vulhub-coverage.md): Vulhub CVE tracking checklist with boundary classifications
- [`deploy/shirudo/README.md`](../deploy/shirudo/README.md): standalone Shirudo Java upatch packaging and security boundary
