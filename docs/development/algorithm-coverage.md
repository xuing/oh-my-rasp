# Algorithm Coverage

This PoC migrates the JavaScript detector behavior into Java-native detector
methods in the detector classes of `agents/java21`. Runtime API hooks call these methods directly where
there is a concrete Java API to instrument. Semantic hook methods exist for
policy families whose original hook point is language- or framework-specific,
so the playground can still verify policy execution and JSONL log collection.

For the per-component Vulhub progress tracker, update
[`vulhub-coverage.md`](vulhub-coverage.md) in the
same patch as any new Java-compatible Vulhub replay.

## Hooks and application evidence

The agent carries every hook on every JDK from 8 on. Each item names what a
hook family observes and what its rules decide. The nested items name, for each
rule, the Vulhub scripts that expect it to stop the exploit first. The
[Vulhub ledger](vulhub-coverage.md#application-acceptances) describes every
script and the other rules that it accepts.
[HOOK-TARGETS.md](../../java-agent/docs/HOOK-TARGETS.md) lists the hooked
classes and methods.

- **Requests.** A request opens at `HttpServlet.service` of `javax.servlet` and
  `jakarta.servlet`, or at
  [Spring WebFlux's handler adapter](../detection.md#spring-webflux-request-attribution).
  The request rules read the URI, the headers, the cookies and the query there,
  and the parameters and the body when the application reads them
  ([request bodies](../detection.md#request-bodies)).
  - `request_internal_resource`: `acceptance/vulhub/jetty/28164-java8.sh`,
    `acceptance/vulhub/jetty/28169-java8.sh` and
    `acceptance/vulhub/jetty/34429-java8.sh`.
  - `request_path_confusion`: `acceptance/vulhub/dataease/56511-java21.sh`,
    `acceptance/vulhub/openfire/java17.sh`, `acceptance/vulhub/shiro/java8.sh`,
    `acceptance/vulhub/spring/boot-jetty-java17.sh` and
    `acceptance/vulhub/spring/security-22978-java8.sh`.
  - `request_forged_include_attribute`: required but
    [not blocked yet](vulhub-coverage.md#not-blocked-yet) in
    `acceptance/vulhub/tomcat/1938-java8.sh`.
  - `request_internal_forward`: `acceptance/vulhub/teamcity/27198-java17.sh`.
  - `request_internal_identity`: `acceptance/vulhub/nacos/29441-java8.sh`.
  - `request_empty_credential_bypass`: `acceptance/vulhub/ofbiz/49070-java8.sh`
    and `acceptance/vulhub/ofbiz/51467-java8.sh`.
  - `request_default_jwt_secret`: required but
    [not blocked yet](vulhub-coverage.md#not-blocked-yet) in
    `acceptance/vulhub/hugegraph/43441-java11.sh`.
  - `request_expression_parameter`: `acceptance/vulhub/geoserver/java17.sh`,
    `acceptance/vulhub/spring/security-oauth-java8.sh`,
    `acceptance/vulhub/struts2/s2001-java8.sh`,
    `acceptance/vulhub/struts2/s2007-java8.sh`,
    `acceptance/vulhub/struts2/s2059-java8.sh` and
    `acceptance/vulhub/struts2/s2061-java8.sh`.
  - `request_expression_parameter_name`:
    `acceptance/vulhub/spring/data-commons-java8.sh`.
  - `request_expression_header`: `acceptance/vulhub/spring/function-java8.sh`.
  - `request_json_patch_expression`:
    `acceptance/vulhub/spring/data-rest-java8.sh`.
  - `request_message_selector_expression`:
    `acceptance/vulhub/spring/messaging-java8.sh`.
  - `request_java_bean_pollution`: `acceptance/vulhub/spring/java11.sh`.
  - `request_dynamic_script_config`: `acceptance/vulhub/aj-report/java8.sh`,
    `acceptance/vulhub/apache-druid/java8.sh`,
    `acceptance/vulhub/h2database/23221-java8.sh`,
    `acceptance/vulhub/jenkins/1000861-java8.sh` and
    `acceptance/vulhub/weblogic/14883-java8.sh`.
  - `request_template_parameter`: `acceptance/vulhub/jimureport/java17.sh`.
  - `request_template_source`: `acceptance/vulhub/coldfusion/26360-java11.sh`
    and `acceptance/vulhub/ofbiz/45507-java8.sh`.
  - `request_jndi_lookup`: `acceptance/vulhub/h2database/42392-java8.sh`.
  - `request_typed_parameter_deserialization`:
    `acceptance/vulhub/liferay-portal/7961-java8.sh`.
  - `request_typed_payload_deserialization`:
    `acceptance/vulhub/coldfusion/29300-java11.sh` and
    `acceptance/vulhub/fastjson/java8.sh`.
  - `request_xml_polymorphic_gadget`:
    `acceptance/vulhub/xstream/21351-java8.sh` and
    `acceptance/vulhub/xstream/29505-java8.sh`.
  - `request_server_side_script_put`:
    `acceptance/vulhub/tomcat/12615-java8.sh`.
  - `request_remote_import_script_write`:
    `acceptance/vulhub/ofbiz/45195-java8.sh`.
  - `request_ogc_filter_sql_injection`:
    `acceptance/vulhub/geoserver/25157-java17.sh`.
  - `request_debug_process_launch`:
    `acceptance/vulhub/teamcity/42793-java17.sh`.
- **Job submission.** Spark's `SubmitRequestServlet` and YARN's
  `RMWebServices`, where they hand the job on.
  - `request_remote_job_submission`: `acceptance/vulhub/hadoop/yarn-java8.sh`
    and `acceptance/vulhub/spark/java8.sh`.
- **Credential rejection.** DataEase's `CommunityTokenFilter`, where it passes
  a request on after its token was rejected.
  - `request_jwt_verification_failure`:
    `acceptance/vulhub/dataease/32966-java21.sh` and
    `acceptance/vulhub/dataease/49001-java21.sh`.
- **Expressions and scripts.** The text is checked where its engine evaluates
  or compiles it: SpEL, OGNL and Struts' `OgnlUtil`, Velocity, Commons JEXL,
  Java EL, XPath, MVEL, Groovy, JSR-223 engines at `eval`, Rhino, Jiffle,
  Aviator, BeanShell and QLExpress. A process that one of them starts is
  reported under the engine's rule too, because its frames are on the stack.
  Ordinary arithmetic and data conversion pass.
  - `ognl_blacklist`: `acceptance/vulhub/struts2/s2005-java8.sh`,
    `acceptance/vulhub/struts2/s2008-java8.sh`,
    `acceptance/vulhub/struts2/s2009-java8.sh`,
    `acceptance/vulhub/struts2/s2012-java8.sh`,
    `acceptance/vulhub/struts2/s2013-java8.sh`,
    `acceptance/vulhub/struts2/s2015-java8.sh`,
    `acceptance/vulhub/struts2/s2016-java8.sh`,
    `acceptance/vulhub/struts2/s2032-java8.sh`,
    `acceptance/vulhub/struts2/s2045-java8.sh`,
    `acceptance/vulhub/struts2/s2046-java8.sh`,
    `acceptance/vulhub/struts2/s2048-java8.sh`,
    `acceptance/vulhub/struts2/s2053-java8.sh` and
    `acceptance/vulhub/struts2/s2057-java8.sh`.
  - `spel_runtime`: `acceptance/vulhub/spring/gateway-java8.sh`.
  - `el_runtime`: `acceptance/vulhub/nexus/10199-java8.sh` and
    `acceptance/vulhub/nexus/10204-java8.sh`.
  - `jexl_runtime`: `acceptance/vulhub/nexus/7238-java8.sh`.
  - `template_runtime`: `acceptance/vulhub/solr/velocity-java8.sh`.
  - `jiffle_runtime`: `acceptance/vulhub/geoserver/24816-java17.sh`.
  - `javascript_runtime`: `acceptance/vulhub/solr/dataimport-java8.sh`.
    Required but [not blocked yet](vulhub-coverage.md#not-blocked-yet):
    `acceptance/vulhub/metabase/38646-java11.sh`.
  - `script_runtime`: `acceptance/vulhub/elasticsearch/1427-java8.sh`,
    `acceptance/vulhub/elasticsearch/3120-java8.sh`,
    `acceptance/vulhub/hugegraph/java11.sh`,
    `acceptance/vulhub/ofbiz/38856-java8.sh` and
    `acceptance/vulhub/unomi/java8.sh`.
- **Java source compilation.** `JavacTool.getTask` and Janino's
  `Cookable.cook`. `java_compile_runtime` reports source that starts a process
  or evaluates a script
  ([runtime Java compilation](../detection.md#runtime-java-compilation)).
- **Process starts.** `Runtime.exec` and `ProcessBuilder.start`, where the JDK
  hands the command to `ProcessImpl.start`. An expression language on the stack
  decides first, under its own rule. Then come Solr's `RunExecutableListener`
  and RocketMQ's filter-server launcher, and then the command itself: shell
  syntax that the request supplied (`command_userinput`), commands such as
  `cat /etc/passwd` or a download piped to a shell (`command_common`), callback
  domains (`command_dnslog`) and an unclosed quote (`command_error`). Other
  commands pass. See [process launches](../detection.md#process-launches) and
  [Spring process initialization](../detection.md#spring-process-initialization).
  - `command_config_listener`: `acceptance/vulhub/solr/runexec-java8.sh`.
  - `command_config_injection`: `acceptance/vulhub/rocketmq/java8.sh`.
  - `command_userinput`: required but
    [not blocked yet](vulhub-coverage.md#not-blocked-yet) in
    `acceptance/vulhub/xxl-job/java8.sh`.
- **Naming lookups.** `InitialContext`, the JDK's URL contexts and
  `JndiLoginModule`. Remote LDAP, RMI, IIOP, CORBA, DNS and NIS names are
  findings; `java:comp/env` names pass. A directory that a JAAS login selects
  has its own rule
  ([JAAS directory lookups](../detection.md#jaas-directory-lookups)).
  - `jndi_disable_all`: `acceptance/vulhub/log4j/solr-java8.sh` and
    `acceptance/vulhub/weblogic/21839-java8.sh`.
  - `jndi_jaas_config`: `acceptance/vulhub/apache-druid/25194-java8.sh`.
- **Object streams.** Each class that an `ObjectInputStream` resolves is
  checked before the JDK uses it
  ([deserialization defenses](../detection.md#deserialization-defenses)). Known
  gadget classes are findings: under the rule of a transport, such as RMI,
  Tomcat's cluster receiver or a logging socket, when it is among the innermost
  stack frames, and otherwise under one of two general rules,
  `deserialization_gadget` and `deserialization_blacklist`. The scripts for
  those transports accept both. Tomcat's session store is checked where it
  loads a session (`FileStore.load`, `PersistentManagerBase.swapIn`). Strings
  and ordinary application types pass.
  - `deserialization_blacklist`: `acceptance/vulhub/dubbo/java8.sh`,
    `acceptance/vulhub/java/rmi-registry-bypass-java8.sh`,
    `acceptance/vulhub/java/rmi-registry-direct-java8.sh`,
    `acceptance/vulhub/jenkins/1000353-java8.sh`,
    `acceptance/vulhub/log4j/5645-java8.sh` and
    `acceptance/vulhub/tomcat/34486-java8.sh`.
  - `deserialization_gadget`: `acceptance/vulhub/coldfusion/3066-java8.sh`,
    `acceptance/vulhub/jmeter/1297-java8.sh`,
    `acceptance/vulhub/ofbiz/9496-java8.sh` and
    `acceptance/vulhub/shiro/4437-java8.sh`.
  - `deserialization_rmi_transport`: `acceptance/vulhub/neo4j/34371-java8.sh`.
  - `deserialization_webflow_state`:
    `acceptance/vulhub/apereo-cas/415-java8.sh`.
  - `deserialization_session_file`: `acceptance/vulhub/tomcat/24813-java8.sh`.
- **Types that a document names.** Fastjson, Jackson, XStream and SnakeYAML,
  where they turn a name into a class; Hessian, where it allocates the object;
  ActiveMQ's OpenWire, where it calls the constructor of its exception slot.
  - `deserialization_polymorphic_type`: `acceptance/vulhub/hertzbeat/java11.sh`
    and `acceptance/vulhub/struts2/s2052-java8.sh`.
  - `deserialization_fastjson_resource_url`:
    `acceptance/vulhub/fastjson/1283-java8.sh`.
  - `deserialization_protocol_class`:
    `acceptance/vulhub/activemq/46604-java11.sh`.
- **Files.** `FileInputStream`, `FileOutputStream`, `RandomAccessFile`,
  `java.nio.file.Files`, the Unix channel open below it, `File.renameTo`,
  deletion and directory listings, and args4j's expansion of `@file` arguments.
  Reads of `/etc/passwd`, `/proc/self/environ` and SSH keys are findings, and
  so are scripts and executables written into a web root or through a
  traversal. Temporary files and Tomcat's own deployment writes pass. See
  [host file reads](../detection.md#host-file-reads) and
  [host writes](../detection.md#host-writes-and-archive-entries).
  - `readFile_unwanted`: `acceptance/vulhub/elasticsearch/3337-java8.sh`,
    `acceptance/vulhub/elasticsearch/5531-java8.sh`,
    `acceptance/vulhub/flink/17519-java8.sh`,
    `acceptance/vulhub/glassfish/1000028-java8.sh`,
    `acceptance/vulhub/metabase/41277-java11.sh`,
    `acceptance/vulhub/nexus/4956-java8.sh` and
    `acceptance/vulhub/solr/remotestreaming-java8.sh`.
  - `readFile_argument_expansion`: `acceptance/vulhub/jenkins/23897-java17.sh`.
  - `writeFile_script`: `acceptance/vulhub/elasticsearch/110216-java8.sh` and
    `acceptance/vulhub/kkfileview/java8.sh`. Required but
    [not blocked yet](vulhub-coverage.md#not-blocked-yet):
    `acceptance/vulhub/activemq/java11.sh`,
    `acceptance/vulhub/flink/java8.sh` and
    `acceptance/vulhub/weblogic/2894-java8.sh`.
  - `writeFile_config_path`: `acceptance/vulhub/rocketmq/37582-java8.sh`.
  - `writeFile_generated_script`: `acceptance/vulhub/opentsdb/java8.sh`.
- **Archives.** `ZipInputStream.getNextEntry` and `ZipFile.getInputStream` give
  the name of the entry, and `archive_traversal` compares it with the file that
  the same thread writes next.
- **Uploads.** The file name of a multipart part, where the application asks a
  servlet `Part`, Commons FileUpload or Spring for it, and the `Destination` of
  a WebDAV `MOVE` or `COPY`.
  - `fileUpload_multipart_script`:
    `acceptance/vulhub/struts2/upload-java17.sh`.
  - `fileUpload_java_archive`: `acceptance/vulhub/metersphere/plugin-java8.sh`.
- **SQL and JDBC.** `DriverManager.getConnection` for the URL, and the
  statement at the JDBC drivers and connection pools. H2 `INIT` scripts, Derby
  class path loading and MySQL `autoDeserialize` in a URL are findings;
  ordinary URLs pass. MyBatis substitutions are followed to the statement
  ([MyBatis dynamic SQL](../detection.md#mybatis-dynamic-sql)).
  - `jdbc_mysql_deserialization`: `acceptance/vulhub/linkis/44645-java8.sh`.
  - `sql_h2_code_execution`: `acceptance/vulhub/h2database/10054-java8.sh`.
  - `sql_derby_code_execution`: `acceptance/vulhub/nacos/java8.sh`.
  - `sql_identifier_injection`: `acceptance/vulhub/metersphere/45788-java8.sh`.
  - `sql_userinput`: `acceptance/vulhub/skywalking/java8.sh`.
- **Outbound connections.** The JDK's HTTP, HTTPS and FTP transports,
  `URL.openConnection`, name resolution and XML attachment references
  ([HTTP transport evidence](../detection.md#http-transport-evidence)). Cloud
  metadata, internal destinations that the request selected and local file URLs
  are findings.
  - `ssrf_userinput`: `acceptance/vulhub/geoserver/40822-java17.sh`.
  - `ssrf_protocol`: `acceptance/vulhub/apache-cxf/java8.sh`.
- **Class loading.** The origin of a class that `URLClassLoader` defines, and
  the JDK's RMI codebase loader
  ([RMI codebase selection](../detection.md#rmi-codebase-selection)).
  - `classloader_remote`: `acceptance/vulhub/java/rmi-codebase-java8.sh`.
- **JMX.** The call that the JDK's MBean server makes to a `DynamicMBean`. An
  operation that names a remote broker, Spring or XML configuration is
  `jmx_remote_config`; a file that the operation writes under a name from its
  arguments is `jmx_file_write`
  ([JMX invocation arguments](../detection.md#jmx-invocation-arguments)).
  - `jmx_remote_config`: `acceptance/vulhub/activemq/java17.sh`.
- **XML entities.** The JDK's parser and Apache Xerces, at the moment the
  entity manager opens a URL. A document that the application supplies as a
  reader or stream is not a URL the parser opened. A DTD packaged with the
  application passes
  ([packaged XML catalogs](../detection.md#packaged-xml-catalogs)), and so does
  the MyBatis mapper DTD that AJ-Report reads at start-up.
  - `xxe_protocol`: `acceptance/vulhub/solr/xxe-java8.sh`.
- **XMLDecoder.** Each element of a `java.beans.XMLDecoder` document that calls
  a method or a constructor
  ([XMLDecoder object graphs](../detection.md#xmldecoder-object-graphs)):
  `xml_decoder_runtime` for a process start, `xml_decoder_webshell` for a
  script writer. The Tomcat suites cover both; the Vulhub environment, WebLogic
  CVE-2017-10271, runs on Java 6.
- **Tomcat suites.** `acceptance/runtime/java<N>.sh` runs a playground on every
  Tomcat line of its JDK, without the agent and with it. It requires that each
  attack work without the agent, that a named rule block it with the agent, and
  that ordinary traffic stay quiet. The playground is `playgrounds/java8`,
  `playgrounds/java11` or `playgrounds/java17` for `javax.servlet`, with a
  `-jakarta` twin for `jakarta.servlet`. The JDK 21 suite uses the Java 17
  pair, and the JDK 25 suite `playgrounds/javax` and `playgrounds/jakarta`. The
  [Vulhub ledger](vulhub-coverage.md#java-runtimes) lists the Tomcat lines per
  JDK.

## Accepted Algorithms

`acceptance/runtime/java25.sh` requires a block event in the protected log of
every Tomcat line it runs for each rule in its `required_algorithms` array.
The list is generated in
[DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md#rules-the-jdk-25-runtime-suite-requires),
followed by the rules that a packaged-agent probe checks instead. The
[rule scope tables](../../java-agent/docs/DETECTION-COVERAGE.md#rule-scope) say
what each rule covers, including the rules that fire only under an explicit
policy.

How some of these rules decide:

- `request_scanner` applies at servlet admission, including when the container
  rejects [form parsing](../detection.md#request-parameter-substring-correlation).
- `xss_userinput`, `response_dataLeak` and `xss_echo`:
  [response-side data-leak detection](../detection.md#response-side-data-leak-detection).
  `response_dataLeak` and `xss_echo` are wired via `ResponseHookModule` (Tomcat, Jetty, Undertow) behind an O(1) explicit-policy gate.
- `command_reflect`: [process launches](../detection.md#process-launches).
- `deleteFile_userinput`: [host file deletion](../detection.md#host-file-deletion).
- `directory_userinput`: [host directory listings](../detection.md#host-directory-listings).

## Hook Architecture Notes

- Synchronous servlet dispatches suspend the caller's request evidence,
  response binding and pending archive member. Servlet exit restores the caller
  on normal return and on propagated application exceptions.
- The ASM transformer delegates hook selection to `HookRegistry`. Each runtime
  family has its own small `HookModule`, such as process, file, network, JNDI,
  expression engines, polymorphic deserialization, SQL, servlet, and XXE. This keeps hook-point expansion
  modular as more middleware and dynamically deployed policies are added.
- The agent JAR carries its ASM relocated under `io.ohmyrasp.agent.shaded.asm`,
  because it appends itself to the bootstrap search path. This keeps
  bootstrap-visible hook classes available without shadowing
  application-provided ASM versions; the Struts2 S2-057 Vulhub acceptance
  covers a real Struts convention plugin startup path that carries ASM 3.3 in
  `WEB-INF/lib`.
- `request_path_confusion` covers request URIs whose raw, decoded, double
  decoded, low-byte Unicode-decoded, overlong UTF-8-decoded, or lenient
  percent-decoded path forms introduce parent-directory segments, control
  characters on sensitive paths, or canonicalization-only changes such as `.`
  segments and duplicate slashes that collapse onto a sensitive control path.
  This targets routing/authentication bypass classes such as Shiro
  CVE-2020-1957 `..;`, Shiro CVE-2010-3863 `/./admin` and `//admin`
  canonicalization bypasses, Nexus CVE-2024-4956 repeated encoded-slash
  traversal to `/etc/passwd`, Spring MVC CVE-2018-1271-style path normalization
  where empty encoded segments collapse into a traversal, whitelist-prefix
  traversal, encoded traversal, GlassFish overlong UTF-8 traversal such as
  `%c0%ae` to `.`, Openfire CVE-2008-6508 setup traversal using `../` segments,
  Openfire CVE-2023-32315 setup traversal using `%u002e%u002e` segments,
  Openfire/Jetty lenient hex decoding such as `%2>` to `.`, Spring Security
  RegexRequestMatcher newline confusion on sensitive control paths,
  Spring/Jetty CVE-2025-41242 ghost-bits traversal where high-bit Unicode
  characters low-byte-collapse into `.%u002e`, DataEase CVE-2024-56511
  whitelist-prefix traversal such as `/geo/../dataease/de2api/datasource/types`
  (real acceptance on OpenJDK 21:
  `acceptance/vulhub/dataease/56511-java21.sh`), Flink CVE-2020-17519
  double-encoded `/jobmanager/logs/..%252f...%252fetc%252fpasswd` traversal
  shape (Flink's Netty server is not a servlet container, so there
  `readFile_unwanted` stops the read), Elasticsearch CVE-2015-3337 plugin
  traversal such as `/_plugin/head/../../etc/passwd`, Elasticsearch
  CVE-2015-5531 snapshot traversal such as
  `/_snapshot/test/backdata%2f..%2fetc%2fpasswd`, and Jetty/Spring path
  decoding inconsistencies without depending on product-specific endpoint
  names. The acceptance suite includes Vulhub-shaped Spring Security
  CVE-2022-22978 RegexRequestMatcher bypass requests for both `%0a` and `%0d`
  control-character forms, Spring CVE-2025-41242 raw ghost-bits traversal using
  `阮严灵丰丰甲来` path segments, plus Openfire CVE-2008-6508 and CVE-2023-32315 setup
  traversal requests for `../`, `%u002e%u002e`, and `%2>` bypass forms. On real
  applications, `acceptance/vulhub/shiro/java8.sh` replays CVE-2010-3863
  `/./admin` and CVE-2020-1957 `/xxx/..;/admin/`, and
  `acceptance/vulhub/spring/security-22978-java8.sh` replays the `%0a` and
  `%0d` bypasses of CVE-2022-22978 against Spring Security 5.6.3. GlassFish
  CVE-2017-1000028 and WebLogic CVE-2020-14883 meet another rule first. In
  `acceptance/vulhub/glassfish/1000028-java8.sh` the baseline discloses
  `/etc/passwd`, and with the agent `readFile_unwanted` stops the read. In
  `acceptance/vulhub/weblogic/14883-java8.sh` the baseline WebLogic 12.2.1.3
  accepts the `/console/css/%252e%252e%252fconsole.portal` auth-bypass path
  with a `ShellSession` handle and creates
  `/tmp/ohmyrasp-weblogic-14883-success`. With the agent,
  `request_dynamic_script_config` stops the request on its handle before the
  MVEL ShellSession command executes, and this rule, on the encoded path, is
  the second line.
- `request_internal_resource` covers requests where a protected Java web
  application resource directory such as `WEB-INF` or `META-INF` only appears
  after percent, double-percent, Unicode, or lenient decoding. This targets
  Jetty ConcatServlet and ambiguous protected-resource disclosure shapes,
  including CVE-2021-28164 `%2e/WEB-INF/web.xml`, CVE-2021-28169
  `static?/%2557EB-INF/web.xml`, and CVE-2021-34429 `%u002e`, `.%00`, and
  `..%00` variants, while ignoring ordinary direct `/WEB-INF/...` requests that
  a normal container will reject by itself.
  `acceptance/vulhub/jetty/28164-java8.sh`,
  `acceptance/vulhub/jetty/28169-java8.sh` and
  `acceptance/vulhub/jetty/34429-java8.sh` replay the three on real Jetty,
  where `request_path_confusion` is the second line.
- `request_forged_include_attribute` covers top-level servlet requests that
  carry `javax.servlet.include.*` or `jakarta.servlet.include.*` attributes for
  protected web resources, server-side scripts, or traversal-shaped targets.
  This targets Tomcat AJP/Ghostcat-style arbitrary file read/include behavior
  tracked as CVE-2020-1938/CNVD-2020-10487, while suppressing normal
  `RequestDispatcher.include` stacks used by legitimate application rendering.
  Liferay nests its includes deeper than the 48 frames that the agent reads, so
  the rule [blocks them by mistake](vulhub-coverage.md#harmless-findings).
  The playground hands the detector the attributes of the Vulhub-shaped Tomcat
  CVE-2020-1938 request to `/asdf`, with
  `javax.servlet.include.path_info=WEB-INF/web.xml`.
  `acceptance/vulhub/tomcat/1938-java8.sh` sends the real AJP message to Tomcat
  9.0.30 on OpenJDK 8u242 and requires this rule, but the attack is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet): the rule reads the
  attributes that the request lists, and Tomcat does not list the ones that
  arrive over AJP.
- `request_internal_identity` covers requests that present an internal service
  identity header or user agent on sensitive auth, user-management, admin, or
  ops paths. This targets Nacos-style `User-Agent: Nacos-Server` authentication
  bypasses, including Vulhub Nacos CVE-2021-29441 list-user and create-user
  requests to `/nacos/v1/auth/users`, while allowing the same internal identity
  on non-control service discovery paths. The real Java 8 Vulhub acceptance
  `acceptance/vulhub/nacos/29441-java8.sh` proves the baseline list/create
  requests succeed and protected mode blocks both before user creation
  completes.
- `request_java_bean_pollution` covers Java bean/data-binding parameter names
  that traverse into `class`, `module`, or `classLoader` metadata and then reach
  dangerous mutable runtime targets such as Tomcat AccessLogValve
  `resources.context.parent.pipeline.first.*` fields. This targets Vulhub
  Spring Framework CVE-2022-22965 `GET /` Spring4Shell requests that write a JSP
  through Tomcat logging, while ignoring ordinary `className`, `module`, or
  `classLoaderName` fields and redacting matched binder values from logs.
- `request_default_jwt_secret` verifies HMAC bearer JWT signatures against
  known hardcoded or default application secrets and logs the key identifier
  without storing the token. This covers HugeGraph-style JWT authentication
  bypasses caused by a default `auth.token_secret` while ignoring malformed
  tokens and tokens whose signatures do not validate with a known weak secret.
  The playground and acceptance suite include the Vulhub-shaped HugeGraph
  CVE-2024-43441 `GET /graphs` request with a default-secret bearer token.
  `acceptance/vulhub/hugegraph/43441-java11.sh` requires this rule on real
  HugeGraph 1.3.0, but the attack is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet): HugeGraph serves
  Jersey on Grizzly without a servlet, so no request opens.
- `request_jwt_verification_failure` covers
  [DataEase filter dispatch after credential rejection](../detection.md#jwt-rejection-and-filter-dispatch).
  The packaged probe uses a receiver that always denies access and records
  whether it received the request. `acceptance/vulhub/dataease/49001-java21.sh`
  requires the event of that dispatch, `rejected_token_dispatch`, from the real
  filter.
- `request_default_crypto_cookie` decrypts only plausible encrypted
  `rememberMe` cookies with known default AES keys and reports a match when the
  plaintext starts with Java serialization stream magic. This covers
  Shiro-style default-key remember-me deserialization chains, including the
  Vulhub Shiro CVE-2016-4437 `GET /` request with a forged `rememberMe` cookie,
  while logging only the cookie name, key identifier, and cipher family rather
  than the cookie value or decrypted bytes. On real Shiro this rule is the
  second line: the filter reads the cookie before a servlet opens the request,
  so `deserialization_gadget` stops the payload first
  (`acceptance/vulhub/shiro/4437-java8.sh`).
- `request_serialized_client_state` covers client-side state parameters such as
  JSF/Mojarra `javax.faces.ViewState` or equivalent `viewState` fields when a
  bounded Base64 decode, optionally followed by gzip decompression, starts with
  Java serialization stream magic. This targets unencrypted JSF ViewState
  deserialization before the framework decodes and deserializes the state while
  logging only parameter name, encoding, value length, and decoded payload
  length rather than the state value or object bytes. The playground and
  acceptance suite include the Vulhub-shaped Mojarra `POST /index.xhtml`
  `javax.faces.ViewState` flow.
  `acceptance/vulhub/mojarra/viewstate-java7-legacy.sh` records the real Vulhub
  Mojarra boundary: baseline Java 7u21/Mojarra 2.1.28 accepts a ysoserial
  `Jdk7u21` ViewState payload and creates
  `/tmp/ohmyrasp-mojarra-viewstate-success`. The agent does not run on that
  Java 7: it prints its `unsupported-java` skip line and the JVM starts
  unprotected.
- `request_default_credential` covers HTTP Basic or form login attempts that
  use known default Java management credentials on admin, manager, console,
  Jolokia/API, OAuth, CAS, or other control paths. This targets Tomcat Manager,
  ActiveMQ, WebLogic, Jenkins lab, and Spring OAuth-style default credential
  footholds while ignoring the same username/password strings outside control
  paths and logging only username, credential identifier, mechanism, and source
  field rather than the password. The playground and acceptance suite include
  the Vulhub-shaped Tomcat7+/Tomcat8 `GET /manager/html` Basic-auth request
  with `tomcat` / `tomcat` and WebLogic weak-password
  `POST /console/j_security_check` form login with `weblogic` / `Oracle@123`.
  `acceptance/vulhub/tomcat/tomcat8-manager-java7-legacy.sh` records the real
  Vulhub Tomcat8 Manager boundary: baseline OpenJDK 7u121/Tomcat 8.0.43 accepts
  `tomcat` / `tomcat`, deploys a WAR through `/manager/text/deploy`, and runs a
  JSP marker. The agent does not run on that Java 7: it prints its
  `unsupported-java` skip line and the JVM starts unprotected.
- `request_empty_credential_bypass` covers control/admin endpoint requests that
  submit empty username and password parameters together with an account-state
  bypass flag such as `requirePasswordChange`. This targets OFBiz-style
  pre-auth bypass chains that expose XMLRPC deserialization or Groovy execution
  endpoints while ignoring ordinary blank login submissions outside control
  paths. Both real OFBiz acceptances on Java 8 require this rule:
  `acceptance/vulhub/ofbiz/49070-java8.sh` for CVE-2023-49070, with
  `deserialization_gadget` on the XML-RPC value as the second line, and
  `acceptance/vulhub/ofbiz/51467-java8.sh` for CVE-2023-51467 on 18.12.10, with
  `script_runtime` on the Groovy program.
- `request_setup_state_reset` covers request parameter binding attempts that
  force application setup-completion state back to false through
  setup/bootstrap/status property chains. This targets Confluence
  CVE-2023-22515-style requests such as
  `bootstrapStatusProvider.applicationConfig.setupComplete=false` while
  ignoring ordinary nested `setupComplete` fields outside setup context and
  logging only parameter name, reset value, method, and URI. The scripted
  Confluence setup-boundary probe confirms `vulhub/confluence:8.5.1` can run
  the agent, but the uninitialized environment keeps the setup-state reset and
  administrator creation flow behind the manual setup/license sequence, so it
  is tracked as a setup boundary rather than a protected acceptance.
- `request_server_side_script_put` covers HTTP `PUT` requests whose decoded
  path targets a server-side script extension, including trailing slash or
  semicolon bypass forms. This targets writable DefaultServlet/WebDAV upload
  paths such as Tomcat CVE-2017-12615 `PUT /1.jsp/` while ignoring read-only
  requests and ordinary static asset uploads. The playground and acceptance
  suite include a direct Vulhub-shaped `PUT /1.jsp/` probe.
  `acceptance/vulhub/tomcat/12615-java8.sh` requires this rule on real Tomcat
  8.5.19, with `writeFile_script` on the JSP as the second line.
- `request_upload_filename_override` covers mutating multipart upload requests
  where framework filename-binding parameters such as `fileFileName` or
  `top.fileFileName` provide traversal, absolute, encoded traversal, or NUL
  shaped paths that can override a safely-normalized upload part filename. This
  targets Struts2 S2-066/CVE-2023-50164 and S2-067/CVE-2024-53677 upload
  basename bypasses while ignoring ordinary
  filename metadata in non-multipart requests and logging only parameter name,
  target type, and value length rather than the attacker-selected path. The
  playground and acceptance suite include Vulhub-shaped S2-066/CVE-2023-50164
  and S2-067/CVE-2024-53677 `POST /index.action` multipart uploads with
  `fileFileName=../shell.jsp` and `top.fileFileName=../shell.jsp` override
  fields.
- `request_scheduler_shell_job` covers request-time scheduler or executor job
  dispatch payloads that select a shell/script job type and provide a non-empty
  command source field. It targets XXL-JOB-style unauthorized executor `/run`
  chains where low-signal commands may be executed later, while requiring
  scheduler path or metadata signals and logging only field names, type, and
  source length rather than the command source. The playground and acceptance
  suite include the Vulhub-shaped XXL-JOB unauthenticated executor JSON
  submission to `/run` with `glueType=GLUE_SHELL` and a `glueSource` command.
  The real executor is [not blocked yet](vulhub-coverage.md#not-blocked-yet):
  it answers on its own Netty server, so no request opens, and it writes the
  request body into a generated shell script, so the command it starts is only
  a shell with a script file (`acceptance/vulhub/xxl-job/java8.sh`).
- `request_debug_process_launch` covers mutating requests to debug/process
  control endpoints that provide an executable or command parameter such as
  `exePath`. This targets TeamCity CVE-2023-42793-style debug process launch
  chains before the request reaches the later process-spawn hook, while logging
  only the parameter name and command length. The playground and acceptance
  suite include a Vulhub-shaped TeamCity CVE-2023-42793 replay for
  `POST /app/rest/debug/processes?exePath=id`; real Java 17 evidence is
  `acceptance/vulhub/teamcity/42793-java17.sh`, where baseline launches the
  debug process and protected mode blocks before execution.
- `request_dynamic_script_config` covers request-time control-plane payloads
  that submit dynamic route, data import, search, or script configuration with
  runtime execution primitives. This targets Spring Cloud Gateway
  CVE-2022-22947 actuator route SpEL injection, Solr CVE-2019-0193
  DataImportHandler `dataConfig` scripts, Elasticsearch CVE-2014-3120 MVEL
  `_search` script fields, Elasticsearch CVE-2015-1427 Groovy `_search` script
  fields with sibling `lang=groovy`, Jenkins/Groovy script validation,
  AJ-Report validation-rule JavaScript, Apache Druid CVE-2021-25646 sampler
  JavaScript bodies, Apache Unomi context/personalization JSON MVEL or OGNL
  conditions, HugeGraph Gremlin-Groovy JSON submissions that use reflective
  process execution, OFBiz ProgramExport Groovy submissions including
  unicode-escaped `execute()` calls, Metabase H2 setup-validation `init`
  scripts, H2 Console CVE-2022-23221 JDBC URLs carrying executable `INIT`
  triggers, WebLogic CVE-2020-14882/14883-style console `handle` parameters
  that instantiate MVEL shell sessions or remote Spring XML application
  contexts, and DataEase datasource-validation requests carrying base64-encoded
  H2 JDBC `INIT` configurations while requiring a config/search/data-import,
  sampler, verification, script-validation, Gremlin, setup-validation, H2
  console login, admin console, datasource-validation, or context endpoint or a
  config-shaped field name and logging only field name, inferred engine, and
  source length. The playground and acceptance suite include Vulhub-shaped
  `/actuator/gateway/routes/hacktest` JSON route posts for Spring Cloud Gateway
  CVE-2022-22947. The playground and acceptance suite also include Apache Druid
  CVE-2021-25646 `/druid/indexer/v1/sampler` JavaScript parser requests, Apache
  HugeGraph CVE-2024-27348 `/gremlin` Gremlin-Groovy submissions that
  reflectively launch `ProcessBuilder`, Apache Unomi CVE-2020-13942
  `/context.json` MVEL requests, Jenkins CVE-2018-1000861
  `/securityRealm/.../checkScript` Groovy validation requests, OFBiz
  CVE-2023-51467 `/webtools/control/ProgramExport/` Groovy posts, OFBiz
  CVE-2024-38856 `/webtools/control/main/ProgramExport` multipart Groovy posts,
  Metabase CVE-2023-38646 `/api/setup/validate` JSON posts with H2 trigger
  `init` scripts, DataEase CVE-2025-32966 `/de2api/datasource/validate` JSON
  posts with base64 H2 datasource configuration, WebLogic
  CVE-2020-14882/CVE-2020-14883 `/console/css/%252e%252e%252fconsole.portal`
  `handle=ShellSession(...)` requests, WebLogic CVE-2019-2725-style
  `handle=FileSystemXmlApplicationContext(...)` requests, AJ-Report
  CNVD-2024-15077 `/dataSetParam/verification;swagger-ui/` JSON posts with a
  `validationRules` JavaScript body field, and `/h2-console/login.do` JDBC URL
  form posts for H2 CVE-2022-23221. This rule stops five real applications
  first: AJ-Report (`acceptance/vulhub/aj-report/java8.sh`), Apache Druid
  (`acceptance/vulhub/apache-druid/java8.sh`), H2 Console CVE-2022-23221
  (`acceptance/vulhub/h2database/23221-java8.sh`), Jenkins
  (`acceptance/vulhub/jenkins/1000861-java8.sh`) and WebLogic CVE-2020-14883
  (`acceptance/vulhub/weblogic/14883-java8.sh`). On the others the rule of the
  script's engine comes first: `spel_runtime` for the route of Spring Cloud
  Gateway (`acceptance/vulhub/spring/gateway-java8.sh`), `javascript_runtime`
  for Solr's `dataConfig` (`acceptance/vulhub/solr/dataimport-java8.sh`), and
  `script_runtime` for the two Elasticsearch `script_fields` queries
  (`acceptance/vulhub/elasticsearch/1427-java8.sh` and
  `acceptance/vulhub/elasticsearch/3120-java8.sh`), HugeGraph
  (`acceptance/vulhub/hugegraph/java11.sh`), OFBiz CVE-2024-38856
  (`acceptance/vulhub/ofbiz/38856-java8.sh`) and Apache Unomi
  (`acceptance/vulhub/unomi/java8.sh`). Metabase CVE-2023-38646 is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet): H2 gets `INIT` as a
  connection property and compiles its JavaScript without `eval`, and Metabase
  serves without a servlet, so no request opens
  (`acceptance/vulhub/metabase/38646-java11.sh`).
- `request_message_selector_expression` reads the request body as the
  application reads it ([request bodies](../detection.md#request-bodies)). It
  covers STOMP/SockJS-style message frames where a message `selector:` header
  contains a runtime expression primitive instead of an ordinary selector
  predicate. This targets Spring Messaging CVE-2018-1270 selector SpEL
  injection while requiring message-frame context with a destination and
  logging only inferred engine and selector length. The playground and
  acceptance suite include the Vulhub-shaped SockJS downgrade POST to
  `/gs-guide-websocket/123/abc/xhr_send` with a STOMP `SUBSCRIBE` frame for
  `/topic/greetings`. `acceptance/vulhub/spring/messaging-java8.sh` replays the
  full SockJS `htmlfile` session and `xhr_send` flow against Spring Messaging
  5.0.4 and requires this rule, with `spel_runtime` as the second line.
- `request_expression_header` covers request headers that are explicitly shaped
  as expression or script routing controls and whose values contain runtime
  execution primitives. It also covers parser-sensitive headers such as
  `Content-Type` or `Content-Disposition` when the value itself is a clearly
  dangerous OGNL expression. This targets Spring Cloud Function CVE-2022-22963
  `spring.cloud.function.routing-expression` SpEL injection and Struts2
  multipart parser OGNL injection before the expressions are evaluated, while
  logging only header name, inferred engine, and expression length. The
  playground and acceptance suite include Vulhub-shaped `/functionRouter` POSTs
  with the routing-expression header.
  `acceptance/vulhub/spring/function-java8.sh` requires this rule on Spring
  Cloud Function 3.2.2, with `spel_runtime` as the second line. Struts2
  evaluates OGNL in its filter, before a servlet opens the request, so
  `ognl_blacklist` stops the `Content-Type` payload of S2-045/CVE-2017-5638
  first (`acceptance/vulhub/struts2/s2045-java8.sh`), and the multipart
  filename payload of S2-046 (`acceptance/vulhub/struts2/s2046-java8.sh`).
- `request_jndi_lookup` covers request parameters or headers that carry
  Log4j-style `${jndi:...}` lookup payloads resolving to remote naming
  protocols such as LDAP, RMI, or DNS. It also covers request-time JNDI
  driver/provider configuration, such as H2 Console CVE-2021-42392
  `driver=javax.naming.InitialContext&url=ldap://...`, when a remote naming URL
  is paired with a JNDI driver class. This targets lookup injection before
  vulnerable logging, interpolation, or console connection code reaches JNDI,
  while logging only source, field name, protocol, and value length. The
  playground and acceptance suite include the Vulhub-shaped Log4j
  CVE-2021-44228 `/solr/admin/cores?action=${jndi:ldap://...}` request and the
  `/h2-console/login.do` JNDI driver form post.
  `acceptance/vulhub/h2database/42392-java8.sh` requires this rule on real H2
  2.0.204, with `jndi_disable_all` as the second line. Solr 8.11.0 answers in
  its dispatch filter, before a servlet opens the request, so
  `jndi_disable_all` stops the lookup there
  (`acceptance/vulhub/log4j/solr-java8.sh`).
- `request_expression_parameter` covers request parameters and bounded JSON
  body string fields or string arrays whose values contain expression-language
  syntax such as OGNL `%{...}`, OGNL static method calls, SpEL `#{...}`, or
  Nexus-style escaped EL markers together with Java runtime/process execution
  primitives. For JSON control-plane bodies, it also infers sibling engine
  markers such as Nexus ExtDirect `previewAssets` filters carrying
  `property=expression`, `type=jexl`, and a runtime `value`, covering
  CVE-2019-7238. It also covers OGNL expressions that delegate evaluation to
  another request parameter when that delegated value contains a dangerous
  expression or template execution primitive. It decodes Java-style Unicode
  escapes before classification, covering WebWork/Confluence CVE-2021-26084
  `queryString` payloads that wrap `ScriptEngineManager.eval(...)` in
  `\u0027`-escaped expression text. This targets Struts2 OGNL, Spring Security
  OAuth CVE-2016-4977 whitelabel `response_type` SpEL, Nexus `previewAssets`
  JEXL plus `roles` and `memberNames` JSON EL injection used by CVE-2018-16621,
  CVE-2020-10204, and CVE-2020-10199, Confluence template/Velocity OGNL
  `findValue` delegation, including CVE-2023-22527, GeoServer CVE-2022-41852
  and CVE-2024-36401 OGC `valueReference`/`propertyName` XPath runtime
  expressions for both query-parameter and XML-body WFS forms, and similar
  expression injection before the framework evaluator runs, while ignoring
  benign expressions that do not contain runtime execution primitives and
  logging only field name, inferred engine, and expression length. The
  playground and acceptance suite include Vulhub-shaped
  `/oauth/authorize?response_type=...` requests for Spring Security OAuth
  CVE-2016-4977, Confluence `/pages/doenterpagevariables.action` and
  `/template/aui/text-inline.vm` requests for CVE-2021-26084 and
  CVE-2023-22527, and Struts2 form/query payloads for S2-001, S2-007, S2-008,
  S2-009, S2-012, S2-013, S2-014, S2-048, S2-053, S2-059/CVE-2019-0230, and
  S2-061/CVE-2020-17530, including the S2-061
  `freemarker.template.utility.Execute` OGNL sandbox-bypass primitive.
  `acceptance/vulhub/spring/security-oauth-java8.sh` requires this rule for the
  same `/oauth/authorize` `response_type` SpEL flow, with `spel_runtime` as the
  second line. The scripted Confluence setup-boundary probe confirms that the
  7.4.10 and 8.5.3 images can run the agent, but the uninitialized environments
  redirect the CVE-2021-26084 and CVE-2023-22527 requests to setup before OGNL
  evaluation, so they are tracked as setup boundaries rather than protected
  acceptances. In Struts2 S2-001, S2-007, S2-059 and S2-061 the expression is
  evaluated while the JSP renders. The JSP is a servlet, so a request is open
  and this rule stops it, with `ognl_blacklist` as the second line
  (`acceptance/vulhub/struts2/s2001-java8.sh`,
  `acceptance/vulhub/struts2/s2007-java8.sh`,
  `acceptance/vulhub/struts2/s2059-java8.sh` and
  `acceptance/vulhub/struts2/s2061-java8.sh`). S2-008, S2-009, S2-012, S2-048
  and S2-053 evaluate it in Struts' filter, before a servlet opens the request,
  so `ognl_blacklist` comes first and this rule second
  (`acceptance/vulhub/struts2/s2008-java8.sh`,
  `acceptance/vulhub/struts2/s2009-java8.sh`,
  `acceptance/vulhub/struts2/s2012-java8.sh`,
  `acceptance/vulhub/struts2/s2048-java8.sh` and
  `acceptance/vulhub/struts2/s2053-java8.sh`).
  `acceptance/vulhub/struts2/s2013-java8.sh` covers S2-013 and S2-014 and
  requires `ognl_blacklist`. The
  [Vulhub ledger](vulhub-coverage.md#application-acceptances) describes each
  request.
- `request_json_patch_expression` reads the request body as the application
  reads it. It covers `application/json-patch+json` PATCH request bodies whose
  JSON Patch `path` field carries a runtime expression payload. This targets
  Spring Data REST CVE-2017-8046 JSON Patch SpEL injection before the patch
  path is evaluated, while logging only inferred engine, body length, and
  expression length rather than the raw body. The playground and acceptance
  suite include Vulhub-shaped `PATCH /customers/1` requests with
  `application/json-patch+json` bodies.
  `acceptance/vulhub/spring/data-rest-java8.sh` requires this rule on Spring
  Data REST 2.6.6, with `spel_runtime` as the second line.
- `request_expression_parameter_name` covers request parameter names that embed
  expression-language syntax with runtime execution primitives, such as Spring
  Data Commons CVE-2018-1273 property-path SpEL payloads in `username[...]` and
  Spring WebFlow CVE-2017-4971 binding-field expressions shaped like
  `_(...).start()`. It also covers Struts2 OGNL-evaluated parameter names such
  as S2-003 escaped-hash bypasses, S2-005 expression evaluation, S2-016
  `redirect:`/`action:` prefixes, and S2-032/CVE-2016-3081 dynamic-method
  invocation `method:` prefixes. It redacts the dangerous key in both query
  strings and parameter maps while preserving only a safe field prefix,
  inferred engine, and expression length. The playground and acceptance suite
  include Vulhub-shaped `/hotels/booking` and `/users?page=&size=5` Spring
  binding payloads. `acceptance/vulhub/spring/data-commons-java8.sh` requires
  this rule for the `/users?page=&size=5` binder flow, with `spel_runtime` as
  the second line. The real Spring WebFlow Vulhub probe verifies the hotel
  booking confirm-state baseline RCE on OpenJDK 7u121, where the agent does not
  run: it prints its `unsupported-java` skip line and the JVM starts
  unprotected. The playground also includes `/example/HelloWorld.action` and
  `/index.action` parameter-name payloads for S2-003, S2-005, S2-016, and
  S2-032/CVE-2016-3081. Struts2 evaluates parameter names in its filter, before
  a servlet opens the request, so `ognl_blacklist` comes first and this rule
  second in `acceptance/vulhub/struts2/s2005-java8.sh` (the `\u0023`-escaped
  `/example/HelloWorld.action` chain),
  `acceptance/vulhub/struts2/s2016-java8.sh` (the redirect prefix
  `/index.action?redirect:${...}`) and
  `acceptance/vulhub/struts2/s2032-java8.sh` (dynamic method invocation,
  `/index.action?method:...`).
- `request_expression_path` covers request URI paths that decode to
  expression-language payloads with runtime execution primitives. This targets
  Confluence and Struts2 namespace/path OGNL injection before the framework
  evaluates the path expression, while redacting the logged URI and recording
  only inferred engine, method, and expression length. The playground and
  acceptance suite include the Vulhub-shaped Confluence CVE-2022-26134
  URL-encoded OGNL path under `/`, tested through both the policy fixture and a
  direct `--path-as-is` request, the Struts2 S2-015 action-name OGNL path, and
  the Struts2 S2-057/CVE-2018-11776 namespace path under
  `/struts2-showcase/.../actionChain1.action`. Struts2 evaluates the path in
  its filter, before a servlet opens the request, so `ognl_blacklist` comes
  first and this rule second in `acceptance/vulhub/struts2/s2015-java8.sh` and
  `acceptance/vulhub/struts2/s2057-java8.sh`. The scripted Confluence
  setup-boundary probe confirms the current CVE-2022-26134 image redirects the
  direct encoded path payload to setup with no `X-Cmd-Response`.
- `request_xxe_payload` covers request parameters whose values contain XML
  doctypes with external entity declarations using unsafe protocols such as
  `file:`, `jar:`, HTTP, FTP, LDAP, or RMI. This targets Solr CVE-2017-12629
  XML parser query XXE payloads before XML resolution while ignoring
  internal-only doctypes and logging only parameter name, scheme, and XML
  length. On real Solr `xxe_protocol` stops the entity when the parser opens it
  (`acceptance/vulhub/solr/xxe-java8.sh`).
- `request_typed_parameter_deserialization` covers request parameter names that
  declare a Java binding type, such as `+field:fully.qualified.Class=value`,
  when that type is a known dangerous polymorphic construction or
  deserialization gadget. This targets Liferay JSONWS-style typed parameter
  binding to C3P0, TemplatesImpl, Spring XML contexts, and related classes
  while ignoring ordinary DTO class names and logging only field name, class,
  and value length. The playground and acceptance suite include the
  Vulhub-shaped `/api/jsonws/invoke` POST used by Liferay Portal CVE-2020-7961.
  `acceptance/vulhub/liferay-portal/7961-java8.sh` requires this rule on real
  Liferay, with `classloader_remote` on the attacker's class as the second
  line.
- `request_typed_payload_deserialization` covers submitted XML, JSON, or YAML
  payloads that declare a dangerous Java binding type and pair it with a
  deserialization trigger such as a remote JNDI provider URL, serialized object
  marker, or executable H2 JDBC `INIT` URL. This targets ColdFusion
  WDDX/XML-style typed object binding such as CVE-2023-29300 `JdbcRowSetImpl`
  plus `dataSourceName=ldap://...`, and Apache HertzBeat CVE-2024-42323
  SnakeYAML imports where `!!org.h2.jdbc.JdbcConnection` opens an H2 URL
  containing an executable `INIT` payload, while ignoring safe DTO types and
  dangerous class names that are not paired with an execution or
  deserialization trigger. The playground and acceptance suite include the
  Vulhub-shaped ColdFusion CVE-2023-29300
  `/CFIDE/adminapi/accessmanager.cfc?method=foo&_cfclient=true`
  `argumentCollection` WDDX POST and the `/api/monitors/import` YAML import
  body. Real ColdFusion 2018.0.15 reaches a host LDAP listener in the baseline,
  and with the agent this rule stops the same WDDX POST before the outbound
  connection (`acceptance/vulhub/coldfusion/29300-java11.sh`).
  `acceptance/vulhub/fastjson/java8.sh` requires it too, with
  `deserialization_polymorphic_type` and `jndi_disable_all` as the later lines.
- `request_xml_polymorphic_gadget` reads the request body as the application
  reads it. It covers XML request bodies that declare dangerous Java
  polymorphic gadget types through XML class attributes, class elements, or
  fully qualified Java tag names before an XML object mapper unmarshals them.
  This targets Struts2 S2-052-style REST/XStream payloads whose object graph
  reaches classes such as `java.lang.ProcessBuilder`, XStream
  CVE-2021-21351-style `JdbcRowSetImpl` JNDI chains, and XStream
  CVE-2021-29505-style `RegistryImpl_Stub` RMI callback chains, while ignoring
  ordinary XML class metadata for safe Java collection/DTO types and logging
  only class name, source, and body length. The playground and acceptance suite
  include the Vulhub-shaped Struts2 S2-052 `POST /orders/3/edit` REST XML body,
  XStream CVE-2021-21351 `JdbcRowSetImpl` LDAP/JNDI XML body, and XStream
  CVE-2021-29505 `RegistryImpl_Stub` RMI XML body. Both real XStream
  acceptances, `acceptance/vulhub/xstream/21351-java8.sh` and
  `acceptance/vulhub/xstream/29505-java8.sh`, require this rule, with
  `deserialization_polymorphic_type` as the second line. Struts' REST plugin
  reads the body in Struts' filter, before a servlet opens the request, so
  `deserialization_polymorphic_type` comes first and this rule second in
  `acceptance/vulhub/struts2/s2052-java8.sh`.
- `request_template_parameter` covers request parameters and bounded JSON body
  string fields that are explicitly shaped as template bodies or custom
  template sources, plus message-like fields on template-rendered
  contact/support surfaces when the value also has Velocity/FreeMarker syntax.
  Values must contain Java runtime or template command execution primitives.
  This targets Solr Velocity CVE-2019-17558 `v.template.custom` payloads, Jira
  contact administrator Velocity/i18n reflection payloads, and JimuReport-style
  FreeMarker `Execute` payloads embedded in report/query JSON before the
  template engine evaluates them, while logging only parameter or field name,
  inferred engine, and source length. The playground and acceptance suite
  include the Vulhub-shaped `/secure/ContactAdministrators.jspa` form POST for
  Jira CVE-2019-11581 and `/jmreport/queryFieldBySql` JSON `sql` POST for
  JimuReport CVE-2023-4450. The real Jira 8.1.0 Vulhub environment is also
  tracked by `acceptance/vulhub/jira/11581-setup-boundary-java8.sh`: it
  confirms the Java 8u212 runtime and shows that the uninitialized image
  redirects the Contact Administrators GET/POST payload flow to setup before
  the vulnerable form can be exercised.
  `acceptance/vulhub/jimureport/java17.sh` requires this rule on real
  JimuReport, with `template_runtime` as the second line. Solr answers in its
  dispatch filter, before a servlet opens the request, so `template_runtime`
  stops the template of CVE-2019-17558 on Solr 8.2.0
  (`acceptance/vulhub/solr/velocity-java8.sh`).
- `request_template_loader_enable` covers mutating configuration requests that
  enable request-parameter-backed template resource loading, such as
  `params.resource.loader.enabled=true`, when the same request carries a
  template engine signal like VelocityResponseWriter or `name=velocity`. This
  targets the Solr Velocity CVE-2019-17558 Config API enablement step before a
  later request can supply a malicious `v.template.custom` body, while ignoring
  ordinary template payloads, non-mutating requests, and engine-less config
  JSON.
- `request_template_source` covers request parameters or bounded JSON body
  string fields that select a server-side template source path or URL in a
  macro, preview, render, template, decorator, screen, control, view, admin, or
  resource-loading context when the selected source is a remote URL, local URL,
  protected web resource, traversal path, or sensitive local file. This targets
  Confluence CVE-2019-3396 macro-preview `_template` path traversal,
  OFBiz-style `statsDecoratorLocation=http://.../payload.xml` remote
  screen/decorator loading, ColdFusion CVE-2023-26360-style metadata
  `classname` source selection such as
  `_variables._metadata.classname=../../proc/self/environ`, and ColdFusion
  CVE-2010-2861-style `locale=../../etc/passwd%00en` resource traversal before
  the server reads or evaluates the selected source. The playground and
  acceptance suite include the Vulhub-shaped OFBiz CVE-2024-45507
  `/webtools/control/forgotPassword/StatsSinceStart` remote-decorator request,
  plus ColdFusion
  `/cf_scripts/scripts/ajax/ckeditor/plugins/filemanager/iedit.cfc` and
  `/CFIDE/administrator/enter.cfm` requests. Both real acceptances require this
  rule: `acceptance/vulhub/ofbiz/45507-java8.sh` before the remote
  Widget-Screen XML is fetched or the marker command is evaluated, and
  `acceptance/vulhub/coldfusion/26360-java11.sh` before `/proc/self/environ` is
  returned, with `readFile_userinput` and `readFile_unwanted` as the later
  lines. The scripted ColdFusion CVE-2010-2861 Vulhub probe proves the
  README-shaped `locale=.../etc/passwd%00en` baseline disclosure, but the image
  runs Java 6u04, where the agent only prints its `unsupported-java` skip line
  and the JVM starts unprotected, so it is tracked as a legacy runtime boundary
  rather than a protected acceptance. The scripted Confluence CVE-2019-3396
  Java 8 Vulhub setup-boundary probe confirms that the image can run the agent,
  but the uninitialized environment keeps the macro-preview `_template` request
  behind the setup/license flow and returns `503 Setup in progress`, so that
  target is tracked as a Vulhub setup boundary rather than a protected
  acceptance. It logs only source location, field name, target type, and value
  length.
- `request_remote_content_stream` covers request-time control-plane payloads
  that enable remote/content streaming or pass content-stream URL parameters to
  local file, JAR, dangerous SSRF, or internal HTTP targets. This targets Solr
  RemoteStreaming JSON configuration
  `requestDispatcher.requestParsers.enableRemoteStreaming=true` and
  `stream.url=file:///...` read or SSRF chains while logging only mode,
  parameter, scheme, and source length. On four real applications
  `readFile_unwanted` stops the read of `/etc/passwd`: Solr RemoteStreaming
  (`acceptance/vulhub/solr/remotestreaming-java8.sh`), Elasticsearch plugin
  resources, CVE-2015-3337 (`acceptance/vulhub/elasticsearch/3337-java8.sh`),
  Elasticsearch snapshot repositories, CVE-2015-5531
  (`acceptance/vulhub/elasticsearch/5531-java8.sh`), and Nexus Repository
  3.68.0, whose CVE-2024-4956 serves the file from an unauthenticated path with
  encoded slashes (`acceptance/vulhub/nexus/4956-java8.sh`).
- `request_remote_import_script_write` covers request-time import or data-file
  workflows that combine remote source URLs with a server-side script save
  target and an import/control context or explicit URL-source flag. This
  targets OFBiz-style remote CSV/XML import chains that write a JSP webshell
  while logging only source/target parameter names, target type, and source
  count. The playground and acceptance suite include the Vulhub-shaped OFBiz
  CVE-2024-32113, CVE-2024-36104, and CVE-2024-45195
  `/webtools/control/forgotPassword/viewdatafile` remote CSV/XML import request
  that saves into an accounting JSP path.
  `acceptance/vulhub/ofbiz/45195-java8.sh` requires this rule for
  CVE-2024-45195, with `writeFile_script` on the JSP as the second line.
- `request_repository_webroot_write` covers mutating backup, repository, or
  snapshot control-plane requests that configure server-side persistence under
  a web deployment directory while the repository/snapshot selector carries a
  server-side script extension. This targets Elasticsearch-style snapshot
  repository webshell writes, including WooYun-2015-110216-style
  `/_snapshot/yz.jsp` requests with
  `settings.location=/usr/local/tomcat/webapps/wwwroot/`, while ignoring
  ordinary snapshot repositories under application data directories and logging
  only field name, target type, location class, and value length. Real
  Elasticsearch has its own HTTP server, so there `writeFile_script` stops the
  JSP when the snapshot writes it
  (`acceptance/vulhub/elasticsearch/110216-java8.sh`).
- `request_plot_command_injection` covers graphing or plotting control
  requests where bounded plot parameters such as `yrange`, `y2range`, or `key`
  carry interpreter command directives like `system(...)`. This targets
  OpenTSDB CVE-2020-35476 `yrange=[0:system(...)]` and CVE-2023-25826
  `key=;system ...` Gnuplot injection before the generated plot script is
  written, while requiring graph/query endpoint context and multiple plot
  markers.
- `request_sql_sort_injection` and `request_sql_identifier_injection` are JSON
  metadata observations for report and GraphQL fields. They report only under a
  policy that selects them. The
  [mapper and JDBC rules](../detection.md#mybatis-dynamic-sql) examine actual
  SQL. The [Vulhub ledger](vulhub-coverage.md#application-acceptances)
  describes the SkyWalking and MeterSphere acceptances, where `sql_userinput`
  and `sql_identifier_injection` stop the statement.
- `request_ogc_filter_sql_injection` covers OGC/WFS/WMS/WPS filter parameters
  such as `CQL_FILTER`, `ECQL_FILTER`, or `FILTER` when they carry SQL-only
  control primitives like nested `SELECT`, `CAST(SELECT ...)`, comments, or
  time-delay functions. This targets GeoServer CVE-2023-25157/CVE-2023-25158
  OGC filter SQL injection before the filter is translated into datastore SQL,
  while requiring OGC request context and logging only parameter name and value
  length. Real Java 17 Vulhub evidence is provided by
  `acceptance/vulhub/geoserver/25157-java17.sh`.
- `request_remote_job_submission` checks
  [Spark REST submission authorization](../detection.md#spark-rest-submission-authorization)
  and
  [YARN REST submission authorization](../detection.md#hadoop-yarn-rest-submission-authorization).
  The agent also has a separate descriptor-level scheduler command branch,
  which reports an artifact descriptor only under an explicit policy. The role
  check is exercised by the
  [packaged servlet probe](../../java-agent/probes/spark-submit/check.py), and
  on real Spark and YARN by `acceptance/vulhub/spark/java8.sh` and
  `acceptance/vulhub/hadoop/yarn-java8.sh`.
- `request_internal_forward` covers request-controlled internal forwarding or
  view selection parameters that point to sensitive control paths using servlet
  path-parameter JSP suffix confusion, such as TeamCity-style
  `jsp=/app/rest/users;.jsp` authentication bypasses. It is gated by
  forward/view parameter names, an absolute internal target, and a sensitive
  control path to avoid flagging ordinary JSP view selection. Real evidence is
  `acceptance/vulhub/teamcity/27198-java17.sh`: TeamCity baseline exposes
  unauthenticated users XML and creates a `SYSTEM_ADMIN` user through the
  forwarded REST endpoint, while protected mode blocks both requests.
- `request_path_confusion` also covers ambiguous servlet-container path
  decoding where an encoded single-dot or double-slash variant canonicalizes
  into protected deployment resources such as `WEB-INF` or `META-INF`. This
  targets Jetty CVE-2021-28164 style `/%2e/WEB-INF/web.xml` disclosure while
  leaving a direct `/WEB-INF/web.xml` request quiet. In
  `acceptance/vulhub/jetty/28164-java8.sh` the Jetty 9.4.37 baseline discloses
  `web.xml`. With the agent, `request_internal_resource` stops the request and
  this rule is the second line.
- `xpath_runtime` covers JAXP/Xalan, Jaxen, and Apache Commons JXPath entry
  points, including GeoTools-style property expressions that can otherwise be
  evaluated as XPath-like runtime calls.
- `jexl_runtime` and `el_runtime` cover Commons JEXL and Java/Jakarta Unified
  EL expression creation/evaluation paths when the expression attempts direct
  or reflective runtime process execution, covering Nexus-style JEXL/EL
  payloads without product-specific request signatures. On real Nexus
  Repository `jexl_runtime` stops the ExtDirect `previewAssets` JEXL filter of
  CVE-2019-7238 before it reaches `Runtime.exec(String)`
  (`acceptance/vulhub/nexus/7238-java8.sh`). On Nexus 3.21.1 `el_runtime` stops
  the authenticated ExtDirect `coreui_User.update` role payload of
  CVE-2020-10204 (`acceptance/vulhub/nexus/10204-java8.sh`) and the
  `memberNames` payload of CVE-2020-10199, sent to the authenticated
  `POST /service/rest/beta/repositories/go/group`
  (`acceptance/vulhub/nexus/10199-java8.sh`).
- `script_runtime` also covers command execution reached through dynamic script
  stack frames, including Groovy/Gremlin and JSR-223 script paths where the
  launched command may be a low-signal value such as `id`.
- `javascript_runtime` covers embedded JavaScript source evaluation through
  Rhino and JavaScript stack-attributed process execution. This targets Apache
  Druid-style request-supplied JavaScript parser functions while leaving
  harmless scripts alone unless they reach runtime execution primitives.
- `jiffle_runtime` covers JAI-EXT Jiffle map algebra scripts that contain Java
  runtime execution primitives before they are translated into Java source and
  compiled by Janino. This targets GeoServer/JAI-EXT CVE-2022-24816 and
  CVE-2023-35042 without depending on the GeoServer WMS/WPS endpoint path. The
  playground and acceptance suite include the Vulhub-shaped `/geoserver/wms`
  WPS XML `script` literal flow, and the detector logs script length rather
  than the raw script body. The real Java 17 Vulhub acceptance
  `acceptance/vulhub/geoserver/24816-java17.sh` verifies the full GeoServer
  2.17.2 path: baseline returns `uid=` from the injected `ras:Jiffle` script,
  while with the agent the server starts quietly and this rule stops the
  script. The second line is `java_compile_runtime`, on the Java source that
  Jiffle generates.
- `command_config_listener` covers process launches reached through
  server-configured executable listener stacks, such as Solr
  CVE-2017-12629 `RunExecutableListener` post-commit execution. This catches
  persisted configuration-triggered commands that are not necessarily present
  in the later trigger request body.
- `command_config_injection` covers command launches reached from mutable
  runtime configuration launchers, such as RocketMQ filter-server startup
  commands built from broker configuration in CVE-2023-33246. This is
  stack-gated so ordinary scheduler-launched low-signal commands such as
  `touch /tmp/success` are not treated as attacks by themselves. The direct
  process caller must be the configuration owner, or its launch helper called
  by that owner. `acceptance/vulhub/rocketmq/java8.sh` requires this rule on a
  real broker.
- `readFile_userinput_unwanted` covers request-controlled file read targets
  that use unwanted local or interpreter protocols such as `file:` or `php:`.
  This targets Metabase CVE-2021-41277-style GeoJSON fetches like
  `GET /api/geojson?url=file:////etc/passwd` at the file-read sink, without
  treating ordinary external map or feed URLs as local file reads. The
  playground and acceptance suite include the Vulhub-shaped `/api/geojson`
  request. In the real Java 11 container `readFile_unwanted` stops the same
  read (`acceptance/vulhub/metabase/41277-java11.sh`).
- Generic JDBC injection signatures use the lexical context of string literals
  and ordinary comments. A union or catalog reference alone requires a matching
  request value at the SQL operator. At the H2 console's direct JDBC execution
  site, a complete submitted SELECT, including a common table expression used
  by a report, is expected input. A constant predicate in that directly
  submitted report can select all rows. File and timing function signatures
  still apply. A fixed conjunction or unequal comparison in an application
  query can pass. The driver determines whether dollar-quoted text is a
  literal. PostgreSQL tags are case-sensitive. A matched request fragment must
  supply the executable separator and verb for a stacked statement. The SQL
  hook examines JDBC templates before preparation and statement execution.
  Option arguments and bound parameters keep their JDBC meaning. The agent also
  observes application calls through standard JDBC interfaces. Agent attachment
  can instrument already loaded, modifiable JDBC implementations. See
  [SQL syntax-aware detection](../detection.md#sql-syntax-aware-detection).
- The agent accepts ordinary HTTP requests without a User-Agent. Reflective
  file operations are attributed to their caller at the file API. A script
  extension alone is insufficient evidence for a background write. Archive
  traversal and configuration-persistence checks run independently.
- `readFile_userinput` checks input associated with protected file targets and
  relative request paths whose parent segments escape their starting directory.
  Ordinary absolute report paths can be selected by a managed rule. See
  [host file reads](../detection.md#host-file-reads). An ordinary extension
  does not suppress a request-controlled traversal. This applies at the Java
  file-read sink. It covers direct file-disclosure helpers such as the Vulhub
  WebLogic weak-password lab `GET /hello/file.jsp?path=/etc/passwd`, while
  keeping the decision at the file API boundary rather than on endpoint names
  alone. The real WebLogic weak-password script proves that the Java 6 baseline
  discloses `/etc/passwd`. The agent does not run on Java 6: it prints its
  `unsupported-java` skip line and the JVM starts unprotected.
- `writeFile_config_path` covers runtime configuration persistence stacks that
  write to unsafe filesystem targets, such as RocketMQ NameServer
  CVE-2023-37582 `configStorePath` updates that redirect config persistence to
  `/tmp`, web roots, cron/systemd paths, or other attacker-meaningful
  destinations. On the real NameServer this rule stops the write before the
  marker content is created (`acceptance/vulhub/rocketmq/37582-java8.sh`).
- `writeFile_generated_script` covers request-controlled generated interpreter
  scripts that contain execution primitives such as `system(...)` before the
  script is persisted. This targets OpenTSDB CVE-2020-35476 and CVE-2023-25826
  Gnuplot injection where graph parameters are written into a temporary plot
  script and later executed by an external interpreter.
  `acceptance/vulhub/opentsdb/java8.sh` requires this rule on OpenTSDB 2.4.0
  and 2.4.1.
- `classloader_remote` covers URL class-definition origins and JDK RMI codebase-loader selection.
  [Codebase policy](../detection.md#rmi-codebase-selection)
- `jmx_remote_config` covers request-time JMX/MBean invocations that mutate
  runtime configuration with a remote Spring/XBean-style config source. This
  targets Jolokia management-bridge RCE chains such as ActiveMQ
  `addNetworkConnector` plus `brokerConfig=xbean:http://...` while ignoring
  read-only or background MBean activity. The playground and acceptance suite
  include the Vulhub-shaped ActiveMQ `/api/jolokia/` Broker MBean invocation
  used by the CVE-2024-32114 plus CVE-2026-34197 chain.
- For `jmx_file_write`, see
  [JMX invocation arguments](../detection.md#jmx-invocation-arguments). The
  Log4j2 payload of ActiveMQ CVE-2022-41678 writes its JSP through a
  `RandomAccessFile` and is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet).
- At Java process sinks, `Runtime.exec(String)` uses the JDK's whitespace
  tokenization. For a direct POSIX shell invocation the syntax checks inspect
  the inline program supplied with `-c`. Later arguments are positional data.
  Quoted or escaped punctuation and shell comments are excluded from operator
  evidence, and ordinary positional parameter expansion alone is insufficient.
  The agent correlates request parameters with operators or command words in
  that program. Shell operators also count as evidence when RocketMQ's
  filter-server launcher starts the command, directly or through its own launch
  helper. A shell pipeline alone supplies no evidence about its source.
  Terminal redirection follows the same rule, including when a request supplies
  the redirection operator. Command-content signatures and the other
  stack-based policies are evaluated separately.
- Process detections record `details.decision_basis` at the point where the
  rule matches. It distinguishes argument evidence from the observed execution
  context, such as an expression or a script evaluation. The classifier takes
  one stack snapshot for the command-context predicates. Archive upload
  detections that depend on a deployment context record that basis as well. The
  reason label describes a decision already made. Rechecking the original
  classification still requires the context that produced it.
- The [native reader repair](../detection.md#deserialization-defenses) targets the JDK’s legacy JMX attribute display conversion.
- The [deserialization defenses](../detection.md#deserialization-defenses)
  describe the type policies for Groovy and Commons Collections. The
  [source audit](vulhub-coverage.md#source-audit) describes the limits of
  container-only records.
- `deserialization_gadget` extends Java object stream coverage beyond exact
  blacklist types to known ysoserial gadget families, including BeanShell,
  ROME, the
  [resolved c3p0 type policy](../detection.md#deserialization-defenses), and
  the Commons BeanUtils `BeanComparator` type used by Vulhub cases such as
  JMeter RMI, ActiveMQ object message deserialization, and ColdFusion AMF
  payloads. The playground and acceptance suite include the Vulhub-shaped
  `/flex2gateway/amf` `application/x-amf` Java object stream path for Adobe
  ColdFusion CVE-2017-3066. Real Java 8 Vulhub evidence is provided by
  `acceptance/vulhub/coldfusion/3066-java8.sh`: baseline command execution
  succeeds through the AMF gadget chain, while with the agent this rule stops
  the object stream before its gadget runs. Ordinary BeanUtils dynamic form and
  schema objects can be restored in the same stream. The serial guard delegates
  its enforcement decision to the normal policy evaluator. When composing a
  preconfigured JVM filter with a per-stream filter, either filter's rejection
  takes precedence. The
  [filter composition model](../../java-agent/verification/SerialFilterComposition.tla)
  covers construction, stream-specific attachment and tri-state decisions in
  this factory path. Run TLC with the
  [model configuration](../../java-agent/verification/SerialFilterComposition.cfg)
  from the model directory.
- `deserialization_cluster_message` covers dangerous Java deserialization
  gadget classes resolved while a cluster or message replication transport is
  unmarshalling data, such as Tomcat Tribes stack frames. This targets Tomcat
  CVE-2026-29146 post-padding-oracle deserialization sinks and
  CVE-2026-34486-style EncryptInterceptor bypass chains where an attacker sends
  a serialized gadget to the cluster receiver port, while avoiding ordinary
  cluster traffic that deserializes only benign application classes. Events
  include a `securityInterceptor` detail when the stack contains Tomcat Tribes
  `EncryptInterceptor`, and the playground and acceptance suite include the
  Vulhub-shaped CommonsCollections gadget resolution path under
  `EncryptInterceptor`, `XByteBuffer`, and `NioReplicationTask`. Real Java 8
  Vulhub evidence is provided by `acceptance/vulhub/tomcat/34486-java8.sh`:
  baseline `vulhub/tomcat:9.0.116` accepts the Vulhub-framed unencrypted
  CommonsCollections6 payload on the Tribes receiver and creates
  `/tmp/ohmyrasp-tomcat-34486-success`, while with the agent this rule or
  `deserialization_blacklist` stops the payload before the marker is created.
- `deserialization_logging_message` covers dangerous Java deserialization
  gadget classes resolved while a logging socket/server transport is
  unmarshalling remote log events. This targets Log4j CVE-2017-5645-style TCP
  server payloads while avoiding normal remote logging events that deserialize
  only Log4j event classes. `acceptance/vulhub/log4j/5645-java8.sh` requires
  this rule or `deserialization_blacklist` on the SocketServer of the real
  `vulhub/log4j:2.8.1`.
- `deserialization_webflow_state` covers dangerous Java deserialization gadget
  classes resolved while Spring WebFlow client-state repositories or CAS
  encrypted transcoders are restoring a flow execution snapshot. This targets
  Apereo CAS 4.1-style encrypted `execution` state payloads that decrypt into a
  ysoserial object stream, while avoiding ordinary WebFlow state restoration
  that only deserializes framework flow execution objects. The playground and
  acceptance suite include the Vulhub-shaped `/cas/login` POST with an
  `execution` client-state parameter. The real Java 8 Apereo CAS 4.1.5 Vulhub
  acceptance generates the default-key encrypted CommonsCollections4 state with
  Apereo-CAS-Attack: baseline creates `/tmp/ohmyrasp-cas415-success`, while
  with the agent this rule or `deserialization_blacklist` stops the state
  before the marker command is executed
  (`acceptance/vulhub/apereo-cas/415-java8.sh`).
- `deserialization_rmi_transport` covers dangerous Java deserialization gadget
  classes resolved while RMI server/registry transport dispatch is
  unmarshalling remote call arguments. This targets JMeter CVE-2018-1297-style
  distributed-test RMI payloads, Java RMI Registry gadget submissions, and
  Neo4j Shell CVE-2021-34371-style `setSessionVariable` calls carrying Rhino
  `NativeJavaObject` gadget graphs while avoiding ordinary RMI calls that
  deserialize only benign service DTOs. The playground and acceptance suite
  include the Vulhub-shaped `/neo4j-shell/setSessionVariable` RMI unmarshalling
  path with Neo4j Shell stack frames. Four real Java 8 servers are covered:
  JMeter 3.3 (`acceptance/vulhub/jmeter/1297-java8.sh`), the Neo4j Shell of
  Neo4j 3.4.18 (`acceptance/vulhub/neo4j/34371-java8.sh`), and the RMI Registry
  of JDK 8u111 with a direct bind
  (`acceptance/vulhub/java/rmi-registry-direct-java8.sh`) and with the JRMP
  bypass (`acceptance/vulhub/java/rmi-registry-bypass-java8.sh`). Each script
  requires this rule or the general rule for the class in its payload:
  `deserialization_gadget` for JMeter's BeanShell payload,
  `deserialization_blacklist` for the others.
- `deserialization_remoting_transport` covers dangerous Java deserialization
  gadget classes resolved while an application-server remoting transport is
  unmarshalling protocol frames. The initial transport family is WebLogic T3
  and IIOP dispatch, covering CVE-2018-2628-style T3 JRMPClient payloads and
  CVE-2023-21839-style IIOP/JNDI remote-reference flows while avoiding ordinary
  remoting calls that deserialize only benign peer metadata or service DTOs.
  The playground and acceptance suite include Vulhub-shaped WebLogic
  CVE-2018-2628 T3 JRMPClient and CVE-2023-21839 IIOP/JNDI deserialization
  replays. The real Java 6 WebLogic CVE-2018-2628 Vulhub boundary in
  `acceptance/vulhub/weblogic/2628-java6-legacy.sh` proves the baseline
  JRMPClient2 replay reaches the JRMP listener and creates a marker. The agent
  does not run on that Java 6u45: it prints its `unsupported-java` skip line
  and the JVM starts unprotected. The real Java 8 WebLogic CVE-2023-21839
  Vulhub acceptance proves the baseline IIOP/JNDI replay reaches an outbound
  LDAP listener and protected mode blocks the same remote lookup with
  `jndi_disable_all` before the listener is reached
  (`acceptance/vulhub/weblogic/21839-java8.sh`).
- `deserialization_jms_object_message` covers dangerous Java deserialization
  gadget classes resolved while a JMS provider is deserializing an
  `ObjectMessage` body. This targets ActiveMQ CVE-2015-5254-style broker or web
  console message browsing flows while avoiding ordinary JMS text/map/bytes
  messages and `ObjectMessage` values that deserialize only benign application
  DTOs. The playground and acceptance suite include the Vulhub-shaped ActiveMQ
  web-console `GET /admin/message.jsp` browse flow. The real ActiveMQ
  CVE-2015-5254 Vulhub probe verifies the jmet ROME `ObjectMessage` baseline on
  Oracle Java 7u21/ActiveMQ 5.11.1, where the agent does not run: it prints its
  `unsupported-java` skip line and the JVM starts unprotected.
- `deserialization_signed_object` covers `java.security.SignedObject`
  deserialization on remote CLI/remoting object-stream stacks. This targets
  Jenkins CVE-2017-1000353-style SignedObject blacklist-bypass payloads while
  avoiding ordinary application signature verification flows outside remote CLI
  transports. The playground and acceptance suite include the direct
  Vulhub-shaped Jenkins CLI `POST /cli` stream. Real Java 8 Vulhub evidence is
  provided by `acceptance/vulhub/jenkins/1000353-java8.sh`: baseline Jenkins
  2.46.1 accepts the CLI upload/download stream and creates
  `/tmp/ohmyrasp-jenkins-1000353-success`, while with the agent this rule or
  `deserialization_blacklist` stops the stream before the marker is created.
- `deserialization_session_file` covers file-backed servlet session
  deserialization when the session identifier is filesystem-shaped, such as a
  hidden-file name, traversal, slash, or encoded path separator. This targets
  Tomcat-style partial PUT session-store chains where a serialized object is
  written under the session work directory and later loaded through a crafted
  `JSESSIONID`, including URLDNS-style payloads that may not use a known gadget
  class. The playground and acceptance suite include the Vulhub-shaped Tomcat
  CVE-2025-24813 flow and assert on the `GET /` session load with
  `JSESSIONID=.deserialize`. Real Java 8 Vulhub evidence is provided by
  `acceptance/vulhub/tomcat/24813-java8.sh`: baseline Tomcat 9.0.97 accepts the
  partial `PUT /deserialize/session` session file, then resolves the URLDNS
  payload during the cookie-triggered session load, while with the agent this
  rule stops the load in Tomcat's `FileStore.load` before the DNS lookup
  occurs.
- The OpenWire rule for CVE-2023-46604 checks the actual constructor at the
  protocol's exception slot. [Detection behavior](../detection.md) ·
  [Application acceptance](vulhub-coverage.md#application-acceptances)
- The Spring HTTP Invoker and directly servlet-backed object-read policies
  require explicit selection. The
  [deserialization checks](../detection.md#deserialization-defenses) describe
  the actual calls and the independent class policy. On real Dubbo,
  CVE-2019-17564, `deserialization_blacklist` stops the object stream
  (`acceptance/vulhub/dubbo/java8.sh`). Three JBoss environments run on Java
  7u221, where the agent does not run: it prints its `unsupported-java` skip
  line and the JVM starts unprotected. Their probes verify the
  CommonsCollections5 object-stream baselines: `/invoker/readonly` of
  CVE-2017-12149 and `/invoker/JMXInvokerServlet` on JBoss AS 6.1.0, and
  `/jbossmq-httpil/HTTPServerILServlet` of CVE-2017-7504 on JBoss AS 4.0.5.
- `deserialization_hessian_type` applies at built-in Hessian object allocation.
  The local verification round-trips inert records through Caucho Hessian and Dubbo’s public Hessian2 serialization interface.
  The [XXL-JOB entry](vulhub-coverage.md) records the dependency boundary for the Vulhub image.
- `deserialization_xmlrpc_serialized` is an explicit policy for the Apache
  XML-RPC extension read. The resolved Java type policy applies independently.
  [Deserialization defenses](../detection.md#deserialization-defenses) The
  [Vulhub ledger](vulhub-coverage.md#application-acceptances) describes the
  OFBiz acceptances for CVE-2020-9496 and CVE-2023-49070.
- The [RMI registration policy](../detection.md#deserialization-defenses)
  governs remote proxy and reference registrations. The
  [packaged probe](../../java-agent/probes/rmi-registration-policy/check.py)
  exercises an ordinary report service with and without explicit operator
  selection.
- `deserialization_polymorphic_type` covers parser-supplied dangerous class
  resolution in Fastjson, Jackson, XStream, and SnakeYAML. This includes
  Fastjson autoType `JdbcRowSetImpl` JNDI chains, Fastjson 1.2.47-style
  `java.lang.Class` bypasses that later resolve the concrete dangerous class,
  Jackson wrapper-array `TemplatesImpl` and Spring XML application context
  gadgets, and SnakeYAML construction of `org.h2.jdbc.JdbcConnection`, which
  can immediately open attacker-controlled H2 JDBC URLs with `INIT` payloads as
  seen in HertzBeat-style YAML import RCE chains. The playground and acceptance
  suite include Vulhub-shaped `/fastjson` JSON POSTs for CVE-2017-18349 and
  Fastjson 1.2.47, plus real Java 8 Fastjson 1.2.24 and 1.2.45
  baseline/protected containers in `acceptance/vulhub/fastjson/java8.sh` and
  `acceptance/vulhub/fastjson/1283-java8.sh` (which requires
  `deserialization_fastjson_resource_url` for Fastjson 1.2.83 `jar:` resource
  lookups). They also include `/exploit` JSON POSTs for Jackson CVE-2017-7525
  and its Spring XML context bypass, and a SnakeYAML document that names
  `JdbcConnection`, as in HertzBeat CVE-2024-42323;
  `acceptance/vulhub/hertzbeat/java11.sh` requires this rule on real HertzBeat.
  The real Jackson Vulhub probe verifies both the CVE-2017-7525 `TemplatesImpl`
  baseline and the CVE-2017-17485 Spring XML baseline on Java 7u21, where the
  agent does not run: it prints its `unsupported-java` skip line and the JVM
  starts unprotected.
- `sql_h2_code_execution` covers H2 SQL statements that load remote scripts or
  define executable Java code through aliases, triggers, or similar code
  containers. This targets H2 console RCE flows such as CVE-2018-10054 without
  blocking ordinary H2 DDL like safe aliases for JDK methods, because the rule
  requires both an H2 code container and a dangerous execution primitive. The
  playground and acceptance suite include the Vulhub-shaped authenticated
  `/h2-console/query.do` SQL form post, plus the real Java 8 H2 1.4.197
  baseline/protected acceptance in
  `acceptance/vulhub/h2database/10054-java8.sh`.
  `acceptance/vulhub/dataease/32966-java21.sh` replays DataEase CVE-2025-32966
  on OpenJDK 21: the baseline creates a marker through a forged-token
  datasource validation request. With the agent,
  `request_jwt_verification_failure` stops the request, with
  `request_dynamic_script_config` and `jdbc_h2_init` as the later lines.
- `jdbc_mysql_deserialization` covers request-controlled MySQL/MariaDB JDBC
  URLs that enable Connector/J deserialization behavior through
  `autoDeserialize` plus interceptor or custom-collation trigger options. This
  targets Linkis-style rogue/fake MySQL datasource testing chains without
  blocking ordinary configured database connections. The playground and
  acceptance suite include the Vulhub-shaped Linkis CVE-2022-44645
  `/api/rest_j/v1/data-source-manager/op/connect/json` datasource test body,
  with aliases for the later JDBC-parameter blacklist bypass family
  CVE-2023-27987, CVE-2023-29215, and CVE-2023-46801. Real Java 8 Vulhub
  evidence is provided by `acceptance/vulhub/linkis/44645-java8.sh`: baseline
  Linkis connects to a rogue MySQL listener, while with the agent this rule
  stops the URL at `DriverManager.getConnection` before any rogue server
  connection is made.
- `sql_derby_code_execution` covers request-time Derby SQL that installs JARs,
  mutates `derby.database.classpath`, or creates Java external routines. This
  targets Nacos-style Derby ops endpoints that load attacker-provided Java code
  through SQL while avoiding startup/migration routines outside an active
  request. The playground and acceptance suite include the Vulhub-shaped Nacos
  CVE-2021-29442 `/nacos/v1/cs/ops/derby?sql=...` endpoint.
  `acceptance/vulhub/nacos/java8.sh` requires this rule on real Nacos, where
  the SQL would load the attacker's Java function, and checks that no command
  output is returned.
- `jndi_jaas_config` checks directory routing during JAAS login.
  `acceptance/vulhub/apache-druid/25194-java8.sh` requires it for Druid's Kafka
  client, CVE-2023-25194, with `jndi_disable_all` as the second line.
  [Naming policy](../detection.md#jaas-directory-lookups)
- `readFile_argument_expansion` covers request-time command argument parsers
  that expand `@file` arguments into local file contents, such as args4j in
  Jenkins CLI handling. The detector is gated to args4j and sensitive absolute
  or traversal-shaped paths, so ordinary local argfiles are ignored. The
  playground and acceptance suite include Vulhub-shaped Jenkins CVE-2024-23897
  CLI vectors for `help 1 "@/proc/self/environ"` and
  `connect-node "@/etc/passwd"`. `acceptance/vulhub/jenkins/23897-java17.sh`
  requires this rule on real Jenkins, with `readFile_unwanted` as the second
  line.
- `ssrf_userinput` checks request-supplied destinations and internal
  administrative routes. For local file URLs, the checks use path control,
  sensitive locations and the URL authority. Business values in the path or
  query of a fixed upstream and routine internal health checks can pass. XML
  attachment resolvers also check internal IP literals, including IPv6. Cloud
  metadata and DNS callback rules match destination hosts at DNS label
  boundaries. This targets GeoServer `TestWfsPost` CVE-2021-40822-style
  unauthenticated relays where a `url=` parameter is passed to a server-side
  HTTP client; `acceptance/vulhub/geoserver/40822-java17.sh` requires this rule
  for the relay to a listener. It also covers WebLogic UDDI Explorer SSRF where
  an `operator=` URL targets internal HTTP or Redis services, including
  CRLF-shaped Redis command payloads. The real UDDI script proves the baseline
  relay to a host listener on Java 6u45, where the agent does not run: it
  prints its `unsupported-java` skip line and the JVM starts unprotected.
  Public external URLs that are not request-controlled remain allowed.
- `ssrf_protocol`, `ssrf_userinput`, and related SSRF algorithms also cover XML
  attachment resolvers that fall back from MTOM/XOP content IDs to URL loading.
  This targets Apache CXF Aegis-style `xop:Include href` SSRF/file reads while
  leaving ordinary `cid:` attachments and public HTTP references alone. The
  playground and acceptance suite include the Vulhub-shaped `/test` multipart
  SOAP request for Apache CXF CVE-2024-28752.
  `acceptance/vulhub/apache-cxf/java8.sh` requires `ssrf_protocol` on the file
  that the attachment's data source opens.
- `fileUpload_path_traversal` covers multipart upload filenames that contain
  parent-directory or absolute-path attempts, including encoded forms. This
  targets arbitrary file writes such as Apache Flink `/jars/upload` filename
  traversal while still allowing ordinary relative subdirectory filenames. The
  playground and acceptance suite include the Vulhub-shaped Flink
  CVE-2020-17518 `POST /jars/upload` multipart request. Real Flink is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet): it reads the upload in
  its own Netty server, so this rule does not see the filename, and it then
  moves the file with `File.renameTo`, where the agent does not stop the `../`
  in the target (`acceptance/vulhub/flink/java8.sh`).
- `fileUpload_multipart_script` covers multipart uploads of server-side script
  and server config files such as JSP, JSPX, `.htaccess`, and `.user.ini`. The
  agent reads the filename where the application asks for it, from Servlet
  `Part`, Commons FileUpload, Jetty and Undertow multipart, and Spring
  `MultipartFile`. `acceptance/vulhub/struts2/upload-java17.sh` requires this
  rule for the uploads of S2-066 and S2-067. The Web Service Test Page of
  WebLogic, CVE-2018-2894, reads the filename with Jersey, which the agent does
  not hook, so the JSP sent to `/ws_utc/resources/setting/keystore` is
  [not blocked yet](vulhub-coverage.md#not-blocked-yet)
  (`acceptance/vulhub/weblogic/2894-java8.sh`).
- `fileUpload_multipart_expression` covers multipart upload filenames whose
  filename value itself contains a dangerous expression payload, including
  Struts2 S2-046/CVE-2017-5638-style OGNL parser expressions in the part
  `filename` header with NUL suffix splitting. It logs only inferred engine and
  filename length so expression payloads are not echoed into security logs. The
  playground and acceptance suite include the Vulhub-shaped `/index.action`
  multipart upload filename payload for S2-046/CVE-2017-5638.
- `fileUpload_java_archive` enforces the
  [declared upload policy](../detection.md#java-archive-upload-authorization)
  at the multipart filename hook. The playground declares a deployment freeze
  for its upload control. `acceptance/vulhub/metersphere/plugin-java8.sh`
  requires this rule for the plugin upload of MeterSphere under such a policy.
- `fileUpload_webdav` is wired to servlet HTTP request admission (WebDAV
  `MOVE`/`COPY` `Destination` headers) and `FileHookModule` rename/move sinks
  (`File.renameTo`, `Files.move`). Its detector covers WebDAV-style
  `MOVE`/`COPY` operations that produce server-side script files or write to
  unsafe absolute filesystem destinations. This targets ActiveMQ fileserver
  CVE-2016-3088 shapes such as moving an uploaded file from `/fileserver/2.txt`
  to `file:///opt/activemq/webapps/api/s.jsp` or `file:///etc/cron.d/root`
  while ignoring ordinary WebDAV renames inside the shared file area. The real
  ActiveMQ CVE-2016-3088 Vulhub probe verifies the PUT/MOVE webroot JSP write
  baseline on Oracle Java 7u21/ActiveMQ 5.11.1, where the agent does not run:
  it prints its `unsupported-java` skip line and the JVM starts unprotected.
- `archive_traversal` covers archive extraction where the current archive entry
  contains parent-directory, absolute-path, or NUL-path traversal and the
  subsequent file write uses that unsafe entry as the output path. The agent
  takes the entry from `ZipInputStream.getNextEntry` and
  `ZipFile.getInputStream`. This targets ZipSlip-style document preview chains
  such as kkFileView 4.3 writing a crafted `uno.py` under LibreOffice while
  ignoring sanitized extraction that rewrites unsafe entries to safe
  destinations. The playground and acceptance suite include the Vulhub-shaped
  `/onlinePreview` preview flow with the kkFileView POC ZIP entry. On real
  kkFileView `writeFile_script` stops the write of `uno.py`, and this rule is
  the second line (`acceptance/vulhub/kkfileview/java8.sh`).
- `java_compile_runtime` covers Java source compilation through JDK `JavacTool`
  and Janino-style source APIs when the source contains runtime execution
  primitives, covering GeoServer/JAI-EXT Jiffle-style code injection without
  matching product-specific request signatures.
- `xml_decoder_runtime` and `xml_decoder_webshell` cover JavaBeans XMLDecoder
  object graphs that invoke process/runtime primitives or create server-side
  script writers, covering WebLogic WorkContext XMLDecoder-style RCE without a
  WebLogic-specific path signature. The playground and acceptance suite include
  the Vulhub-shaped `/wls-wsat/CoordinatorPortType` SOAP `WorkContext`
  `XMLDecoder` flow for CVE-2017-10271. The real Vulhub WebLogic CVE-2017-10271
  script proves baseline Java 6u45 marker creation through
  `ProcessBuilder.start`. The agent does not run on that Java 6: it prints its
  `unsupported-java` skip line and the JVM starts unprotected.
- `xxe_protocol` lets a DTD pass that the application packages and its parser
  maps to its own archive
  ([packaged XML catalogs](../detection.md#packaged-xml-catalogs)). External
  entities that name a local file, another local JAR or a remote address are
  findings. The WebLogic scripts, `acceptance/vulhub/weblogic/14883-java8.sh`,
  `acceptance/vulhub/weblogic/21839-java8.sh` and
  `acceptance/vulhub/weblogic/2894-java8.sh`, require a start-up without a
  finding.
- The servlet hook module supports both `javax.servlet` and `jakarta.servlet`
  service descriptors, which lets the same detector and policy path run across
  Tomcat 8.5, 9, 10, and 11.
- `Base64HookModule` (`agents/java21`) instruments
  `java.util.Base64$Decoder.decode0` against the CVE-2026-114938 x64 AVX-512
  tail-underflow input shape (`>= 65` bytes, `1 <= (length & 63) <= 3`,
  `1 <= padding <= 2`, `padding <= remainder`, strict Base64 alphabet,
  non-MIME) using a zero-allocation fast path and logging only
  length/padding/remainder/alphabet metadata (`base64_avx512_tail_underflow`).
- `SqlHookModule` (`agents/java21`) instruments concrete JDBC driver and
  connection-pool `Statement` implementations (`H2`, `MySQL`, `PostgreSQL`,
  `MariaDB`, `SQLite`, `HSQLDB`, `Derby`, `Oracle`, `SQL Server`, `HikariCP`,
  `Commons DBCP`, `Tomcat JDBC`) and detects standalone structural SQL
  injection (quote-terminated comments and tautologies) even outside HTTP
  request contexts, while ignoring benign `WHERE 1=1 AND ...` query-builder
  prefixes.

## Notes

- Commented or disabled-by-default policy toggles from the source JavaScript
  catalog, such as broad "log every command" or "log every native library load",
  are intentionally not enabled in acceptance because they are not abnormal
  behavior signals by themselves.
- Dynamic hook delivery is still future work, but the current agent can register
  with the control plane, report heartbeats, pull policy assignment metadata,
  and upload attack detections to `/api/v1/events/attack`.
