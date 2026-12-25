# Vulhub Java Coverage Checklist

Use this checklist before selecting or implementing another Java-compatible
Vulhub target. A checked item means this repository has a behavior rule or sink
hook plus playground/acceptance coverage; the protected-side acceptance key is
listed in backticks where one exists. The rows of the
[seven attacks the agent does not stop](#not-blocked-yet) and of the scripts that
fail on a [harmless finding](#harmless-findings) say so.

Update this file in the same patch as any new Vulhub coverage. If a target is
only being evaluated, add it under "Candidates" first, then move it to the
covered section after the baseline/protected acceptance rows pass.

## Execution Rules

- [x] Keep this file as the durable work ledger: every evaluated Vulhub target
  must appear here with its component, CVE or path, expected baseline proof,
  JDK, and protected-side block condition before probing starts.
- [x] Do not mark a vulnerability or component as real Vulhub acceptance until
  the baseline container proves exploitation and the protected container blocks
  the same behavior with the agent.
- [x] When a target graduates from "Candidates", add or update the checked
  component/vulnerability row under "Covered Targets" and leave a new
  placeholder candidate row behind for the next target.
- [x] If an agent hook or shared detector behavior changes, rerun the Tomcat
  compatibility matrix: Java 25, 21 and 17 with Tomcat 11 -> 10.1 -> 9, Java 11
  with Tomcat 10.1 -> 9, then Java 8 with Tomcat 10.0 -> 9 -> 8.5.
- [x] During iterative main-Tomcat work, test Tomcat 11 first by default and
  run Tomcat 10/9 only after the current coverage work is complete, unless the
  changed code requires the full matrix immediately.
- [x] Run `python3 java-agent/scripts/check-vulhub-java-coverage.py` after
  updating this ledger to verify every scoped Java/JVM README path is
  mentioned, every scoped CVE token is present in the coverage corpus, every
  checked Covered Targets row has either real acceptance evidence or an
  explicit boundary reason, the Source Audit counts match the audited
  snapshot, and the placeholder candidate row remains present.

## Source Audit

At snapshot [`9b90d42`](https://github.com/vulhub/vulhub/tree/9b90d4276f84feed6333286afeb7e1250379a1da), the [catalog audit](../../java-agent/scripts/check-vulhub-java-coverage.py)
enumerates the upstream manifest and also reports Compose environments and
README aliases missing from that manifest. Its `--evidence-report` output
identifies which catalog entries fall within the Java roots used by this
checklist. A script reference or ledger entry establishes inventory coverage.
The evidence for a runtime block depends on the application, agent build and
observed outcome. The [offline decision check](../../java-agent/scripts/check-vulhub-event-decisions.py)
can compare retained hook arguments with current detector decisions. For servlet path-confusion events it checks both the decision and the recorded normalization of the original URI. A classifier match leaves the original dispatch and authorization unverified. For internal-identity events it compares the normalized User-Agent and URI with the fields emitted by the current classifier. Caller identity and actual authorization remain unknown. A plot-script pathname without the original bytes cannot verify a content-based write decision. For SQL identifiers, a retained reason and length cannot reconstruct the original value. MyBatis order summaries also lack the substitution offsets and final JDBC handoff. Older JMX events combine the bean name, operation and a display string. This field cannot establish successful target lookup or the type of the supplied argument. Historical host-file
reads with parent segments also depend on the original filesystem layout. The offline
check excludes those arguments from execution when the layout is missing. A retained
filename alone cannot identify the originating HTTP input or attachment data source.
See [host file reads](../detection.md#host-file-reads).

Historical Commons Collections events that identify only `ChainedTransformer`
record where the earlier agent stopped. They do not identify any component the
current agent would have read. The [stream regression](../../java-agent/probes/stream-resolution/StreamResolutionCheck.java)
checks ordinary chains and nested restricted types independently of those historical runs.

Java/JVM source scope currently covers 53 Vulhub roots and 149 README
environment or alias paths. The upstream catalogue lists 148 environments within these roots.

`activemq`, `aj-report`, `apache-cxf`, `apache-druid`, `apereo-cas`,
`coldfusion`, `confluence`, `dataease`, `dubbo`, `elasticsearch`, `fastjson`,
`flink`, `geoserver`, `glassfish`, `h2database`, `hadoop`, `hertzbeat`,
`hugegraph`, `jackson`, `java`, `jboss`, `jenkins`, `jetty`, `jimureport`,
`jira`, `jmeter`, `kafka`, `kkfileview`, `liferay-portal`, `linkis`, `log4j`,
`metabase`, `metersphere`, `mojarra`, `nacos`, `neo4j`, `nexus`, `ofbiz`,
`openfire`, `opentsdb`, `rocketmq`, `shiro`, `skywalking`, `solr`, `spark`,
`spring`, `struts2`, `teamcity`, `tomcat`, `unomi`, `weblogic`, `xstream`,
and `xxl-job`.

The Java/JVM README CVE-token audit is currently balanced: 130 unique Vulhub
CVE tokens are present in this checklist, `java-agent/acceptance/runtime/java25.sh`,
or `docs/development/algorithm-coverage.md`. Non-CVE or alias paths checked in
the same audit:

- [x] `fastjson/vuln` is a redirect README to `fastjson/1.2.24-rce`.
- [x] `kafka/CVE-2023-25194` is replayed through the Apache Druid sampler flow
  (`jndi_kafka_cve_2023_25194_druid_sampler_jaas`).
- [x] `geoserver/CVE-2022-24816` also names CVE-2023-35042 for the same
  JAI-EXT/Jiffle behavior.
- [x] `geoserver/CVE-2023-25157` also references CVE-2023-25158 for the same
  CQL filter SQL injection family.
- [x] `geoserver/CVE-2024-36401` also references CVE-2022-41852 for WFS
  `valueReference` XPath execution.
- [x] `nexus/CVE-2020-10204` also references the CVE-2018-16621 patch-bypass
  predecessor.
- [x] `nexus/CVE-2024-4956` also references Spring MVC CVE-2018-1271 path
  normalization behavior.
- [x] `ofbiz/CVE-2024-45195` also references CVE-2024-32113,
  CVE-2024-36104, and CVE-2024-38856 as incomplete-fix predecessors.
- [x] `tomcat/CVE-2026-34486` also references CVE-2026-29146 as the
  EncryptInterceptor padding-oracle predecessor.
- [x] `teamcity/CVE-2024-27198` also references CVE-2024-27199 for the same
  JetBrains TeamCity authentication-bypass vulnerability family.
- [x] `weblogic/CVE-2020-14882` also references the CVE-2020-14883 ShellSession
  execution half and the CVE-2019-2725 FileSystemXmlApplicationContext handle
  chain.

Image-backed Java service boundary audit:

- [x] `httpd/CVE-2021-40438` includes `vulhub/tomcat:8.5.19`, but the
  vulnerable process is Apache httpd `mod_proxy`; Tomcat is only the backend
  demonstration service and cannot protect the proxy SSRF path through Java
  RASP injection.
- [x] `kibana/CVE-2018-17246`, `kibana/CVE-2019-7609`, and
  `kibana/CVE-2020-7012` include Elasticsearch services, but the vulnerable
  process is Kibana's Node.js runtime; Elasticsearch is supporting storage and
  is not the injectable vulnerable Java application for these environments.
- [x] `base/jeecg-boot/3.5.3` is a Java base image only; there is no matching
  top-level Vulhub vulnerability README environment in the current snapshot.

## Java Runtimes

The agent is one JAR for Java 8 and every later version, so a target needs no
agent of its own. Each script attaches
`java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar`, whatever JDK its
image has.

- [x] The build uses a JDK 25 toolchain (`java-agent/build.gradle.kts`),
  compiles the agent for Java 21 and lowers its classes to Java 8
  (`:agents:all:agentAllJar`).
- [x] `java-agent/Dockerfile` pins the current Gradle release on JDK 25; CI
  derives the build image from that Dependabot-managed file.
- [x] `java-agent/acceptance/runtime/java<N>.sh` runs the playground on one
  JDK, newest Tomcat first: Tomcat 11, 10.1 and 9 on Java 17, 21 and 25; Tomcat
  10.1 and 9 on Java 11; Tomcat 10.0 (`jakarta.servlet`), 9 and 8.5 on Java 8.
- [x] Apache Tomcat's supported Java version table is the source of truth for
  these pairs: each JDK covers every supported Tomcat major version that can
  run on it, with the Servlet namespace of that Tomcat line. The 2026 table
  lists 11.0/Java 17+, 10.1/Java 11+, and 9.0/Java 8+ as supported. Tomcat
  10.0/Java 8+ and 8.5/Java 7+ are already EOL and stay in the matrix because
  they matter for Vulhub-era coverage.
- [x] Java 8 is the floor. On Java 6 or 7 the agent prints an
  `unsupported-java` skip line and the JVM starts without it. The rules on
  later JDKs cover the vulnerability classes of those environments, and each
  environment keeps a [boundary script](#java-6-and-7).

Most Vulhub images run Java 8. The current snapshot has 110 Java-ish final
`FROM` lines under `base/`: 84 Java 8/Tomcat 8 style images, 4 Java 11 images,
11 Java 17 images, 8 Java 7/Tomcat 7 legacy images, and 4 vendor or indirect
images (`adobecoldfusion/coldfusion2018`, `vulhub/elasticsearch:1.5.1`,
`docker.elastic.co/elasticsearch:7.6.2`, and `tomcat:6`).

## Application Acceptances

Each script below runs the Vulhub application twice: once without the agent, to
prove that the exploit works, and once with `ohmyrasp-agent-all.jar` in block
mode. The protected application has to start with the agent, and the agent has
to block the exploit by a rule that the script names. Most scripts also require
that start-up and the requests before the exploit raise no detection.

An entry names the rules in the script's order. The first is the one that stops
the attack first. A "second line" is a later check on the same attack, which
the script accepts too. A block by any other rule fails the script. The entries
describe what the scripts require, not the result of a run. An unticked entry
under "Blocked" fails now on a [harmless finding](#harmless-findings).

### Blocked

- [x] **ActiveMQ CVE-2023-46604, Java 11.**
  `acceptance/vulhub/activemq/46604-java11.sh` starts `vulhub/activemq:5.17.3`,
  serves a temporary Spring XML over HTTP, and sends Vulhub's OpenWire `poc.py`
  frame naming
  `org.springframework.context.support.ClassPathXmlApplicationContext`.
  Baseline creates `/tmp/ohmyrasp-activemq46604-success`. With the agent,
  `deserialization_protocol_class` stops the broker before it calls the
  constructor of the class the frame names, and the marker is absent.
- [x] **ActiveMQ CVE-2024-32114 and CVE-2026-34197, Java 17.**
  `acceptance/vulhub/activemq/java17.sh` starts `vulhub/activemq:6.1.1`
  baseline/protected containers for ActiveMQ CVE-2024-32114 plus
  CVE-2026-34197. The baseline unauthenticated Jolokia
  `addNetworkConnector(java.lang.String)` request reaches the vulnerable Broker
  MBean and returns Jolokia `status:200`. The script repeats the test on
  `vulhub/activemq:6.2.2` for the authenticated CVE-2026-34197: requests
  without credentials get 401, and the request with a changed password reaches
  the same MBean. The password is changed because the agent refuses the shipped
  `admin:admin`. With the agent, `jmx_remote_config` stops the request on both
  versions, and the DTDs of the JSP tag libraries are not reported as XXE.
- [x] **AJ-Report CNVD-2024-15077, Java 8.**
  `acceptance/vulhub/aj-report/java8.sh` starts `vulhub/aj-report:1.4.0` plus
  MySQL 5.7 baseline/protected container pairs for CNVD-2024-15077. The
  baseline `/dataSetParam/verification;swagger-ui/` validation-rule JavaScript
  executes `id` and returns `uid=0(root)`. With the agent,
  `request_dynamic_script_config` stops the request, with `javascript_runtime`
  as the second line, and no command output is returned.
- [x] **Apache CXF CVE-2024-28752, Java 8.**
  `acceptance/vulhub/apache-cxf/java8.sh` starts `vulhub/apache-cxf:3.2.14`
  baseline/protected containers for CVE-2024-28752 on OpenJDK 8. The baseline
  `/test` multipart SOAP request uses an Aegis/XOP `href="file:///etc/hosts"`
  reference and returns the base64-encoded hosts file in the SOAP fault. With
  the agent, `ssrf_protocol` stops the reference when CXF opens the file for
  it, and the hosts content is not returned.
- [x] **Apache Druid CVE-2023-25194, Java 8.**
  `acceptance/vulhub/apache-druid/25194-java8.sh` starts
  `vulhub/apache-druid:25.0.0` and sends the sampler a Kafka consumer
  configuration whose `sasl.jaas.config` names `JndiLoginModule` with an LDAP
  `user.provider.url`. The baseline reaches the attacker's LDAP listener. With
  the agent, `jndi_jaas_config` stops the configuration, with
  `jndi_disable_all` as the second line, and the listener receives no
  connection. See the [naming policy](../detection.md#jaas-directory-lookups).
- [x] **Apache Druid CVE-2021-25646, Java 8.**
  `acceptance/vulhub/apache-druid/java8.sh` starts `vulhub/apache-druid:0.20.0`
  baseline/protected containers for CVE-2021-25646 on OpenJDK 8. The baseline
  `/druid/indexer/v1/sampler` JavaScript parser function executes `id` and
  returns `uid=0(root)`. With the agent, `request_dynamic_script_config` stops
  the submitted function. The `/etc` firehose and the script engine are the
  second lines, `directory_userinput` and `javascript_runtime`, and no command
  output is returned.
- [x] **Apereo CAS 4.1 execution state, Java 8.**
  `acceptance/vulhub/apereo-cas/415-java8.sh` starts `vulhub/apereo-cas:4.1.5`
  and posts a login whose encrypted `execution` field holds a
  CommonsCollections4 payload from the public `apereo-cas-attack` tool. The
  baseline creates `/tmp/ohmyrasp-cas415-success`. With the agent,
  `deserialization_webflow_state` or `deserialization_blacklist` stops the
  state before it is read, and the marker is absent.
- [x] **Adobe ColdFusion CVE-2023-26360, Java 11.**
  `acceptance/vulhub/coldfusion/26360-java11.sh` starts
  `vulhub/coldfusion:2018.0.15`, verifies the image JRE is Java 11.0.12,
  attaches the agent through ColdFusion `jvm.config`, and keeps normal
  administrator readiness quiet. Baseline sends the Vulhub
  `/cf_scripts/scripts/ajax/ckeditor/plugins/filemanager/iedit.cfc`
  `_variables._metadata.classname=../../../../../../../../proc/self/environ`
  payload and receives the `cfuser` process environment. With the agent,
  `request_template_source` stops the request, with `readFile_userinput` and
  `readFile_unwanted` as the second lines, and `/proc/self/environ` is not
  returned.
- [x] **Adobe ColdFusion CVE-2023-29300, Java 11.**
  `acceptance/vulhub/coldfusion/29300-java11.sh` starts
  `vulhub/coldfusion:2018.0.15` baseline/protected containers on Java 11.0.12.
  Baseline posts the README-shaped WDDX `argumentCollection` payload containing
  `xcom.sun.rowset.JdbcRowSetImplx` and reaches a host LDAP listener through
  `dataSourceName`. With the agent, `request_typed_payload_deserialization`
  stops the POST on its `argumentCollection` field, no LDAP connection is made,
  and the event withholds the request body.
- [x] **Adobe ColdFusion CVE-2017-3066, Java 8.**
  `acceptance/vulhub/coldfusion/3066-java8.sh` starts `vulhub/coldfusion:11u3`,
  verifies the image JRE is Java 8u25, and builds a README-style
  ColdFusionPwn/CommonsBeanutils1 AMF body. Baseline posts `application/x-amf`
  to `/flex2gateway/amf` and creates `/tmp/ohmyrasp-coldfusion-3066-success`.
  With the agent, `deserialization_gadget` stops the AMF body, and the marker
  is absent.
- [x] **DataEase CVE-2025-32966, Java 21.**
  `acceptance/vulhub/dataease/32966-java21.sh` starts `vulhub/dataease:2.10.7`
  plus `mysql:8.4` baseline/protected pairs for CVE-2025-32966. The baseline
  forged `X-DE-TOKEN` `/de2api/datasource/validate` H2 JDBC payload creates
  `/tmp/ohmyrasp-dataease-32966`. With the agent,
  `request_jwt_verification_failure` stops the forged token before the
  datasource check, with `request_dynamic_script_config` and `jdbc_h2_init` as
  the second lines, and the marker is absent.
- [x] **DataEase CVE-2025-49001, Java 21.**
  `acceptance/vulhub/dataease/49001-java21.sh` starts `vulhub/dataease:2.10.7`
  plus `mysql:8.4` baseline/protected pairs. Baseline returns a clean `401` for
  `/de2api/user/info` without `X-DE-TOKEN`, but a valid-format arbitrary-secret
  admin JWT reaches the downstream continuation path and returns `400` with the
  signature failure in `DE-GATEWAY-FLAG`. With the agent, the request without a
  token keeps its 401 and raises no detection.
  `request_jwt_verification_failure` stops the forged token when the filter
  passes the request on (`rejected_token_dispatch`), and the event does not
  hold the token. See the
  [filter dispatch rule](../detection.md#jwt-rejection-and-filter-dispatch) and
  its
  [packaged-agent check](../../java-agent/probes/jwt-verification/check.py).
- [x] **DataEase CVE-2024-56511, Java 21.**
  `acceptance/vulhub/dataease/56511-java21.sh` starts `vulhub/dataease:2.10.3`
  plus `mysql:8.4` baseline/protected pairs. The baseline direct
  `/dataease/de2api/datasource/types` request returns `500`, while
  `--path-as-is /geo/../dataease/de2api/datasource/types` returns the
  datasource type list. With the agent, the direct request keeps its 500 and
  raises no detection, `request_path_confusion` stops the traversal, and the
  datasource list is not returned.
- [x] **Apache Dubbo CVE-2019-17564, Java 8.**
  `acceptance/vulhub/dubbo/java8.sh` starts `vulhub/dubbo:2.7.3` plus Zookeeper
  3.7.0 baseline/protected pairs for CVE-2019-17564 on OpenJDK 8. The baseline
  HTTP Invoker POST to `/org.vulhub.api.CalcService` deserializes a
  CommonsCollections6 object stream and creates `/tmp/ohmyrasp-dubbo-success`.
  With the agent, `deserialization_blacklist` stops the object stream, and the
  marker is absent.
- [x] **Elasticsearch WooYun-2015-110216, Java 8.**
  `acceptance/vulhub/elasticsearch/110216-java8.sh` starts
  `vulhub/elasticsearch:1.5.1-with-tomcat` baseline/protected containers on
  OpenJDK 8u181 and verifies both co-resident Java processes are injectable.
  The baseline indexes a JSP scriptlet field, creates the README-shaped
  filesystem snapshot repository under `/usr/local/tomcat/webapps/wwwroot/`,
  snapshots `yz.jsp`, and exposes the generated JSP snapshot artifact through
  Tomcat. With the agent, startup and repository setup raise no detection,
  `writeFile_script` stops the snapshot, and no JSP artifact is written or
  served.
- [x] **Elasticsearch CVE-2015-1427, Java 8.**
  `acceptance/vulhub/elasticsearch/1427-java8.sh` starts isolated
  `vulhub/elasticsearch:1.4.2` baseline/protected clusters on OpenJDK 8u181.
  The baseline indexes one document, posts the README-shaped Groovy
  `script_fields` sandbox-bypass search payload, executes
  `Runtime.exec(String)`, and creates `/tmp/ohmyrasp-es-1427-success`. With the
  agent, `script_runtime` stops the Groovy script, and the marker is absent.
- [x] **Elasticsearch CVE-2014-3120, Java 8.**
  `acceptance/vulhub/elasticsearch/3120-java8.sh` starts isolated
  `vulhub/elasticsearch:1.1.1` baseline/protected clusters on OpenJDK 8u181.
  The baseline indexes one document, posts the README-shaped MVEL `_search`
  `script_fields` payload, executes `Runtime.exec(String)`, and creates
  `/tmp/ohmyrasp-es-3120-success`. With the agent, `script_runtime` stops the
  MVEL script, and the marker is absent.
- [x] **Elasticsearch CVE-2015-3337, Java 8.**
  `acceptance/vulhub/elasticsearch/3337-java8.sh` builds the Vulhub
  `vulhub/elasticsearch:1.4.4` plus `elasticsearch-head` plugin image and
  starts isolated baseline/protected clusters on OpenJDK 8u181. The baseline
  README-shaped `/_plugin/head/../../.../etc/passwd` request returns passwd
  content. With the agent, `readFile_unwanted` stops the plugin resource read,
  and passwd content is not returned.
- [x] **Elasticsearch CVE-2015-5531, Java 8.**
  `acceptance/vulhub/elasticsearch/5531-java8.sh` builds the Vulhub
  `vulhub/elasticsearch:1.6.0` image with `path.repo` configured and starts
  isolated baseline/protected clusters on OpenJDK 8u181. Both sides register
  the README-shaped filesystem snapshot repositories quietly; the baseline
  encoded `/_snapshot/test/backdata%2f..%2f...%2fetc%2fpasswd` traversal
  returns passwd bytes in Elasticsearch's parse-error body. With the agent,
  `readFile_unwanted` stops the snapshot read, and passwd content is not
  returned.
- [x] **Fastjson 1.2.83, Java 8.** `acceptance/vulhub/fastjson/1283-java8.sh`
  starts `vulhub/fastjson:1.2.83` and posts `@type` names that Fastjson looks
  up as class resources. The baseline fetches
  `jar:http://<listener>/probe!/Probe` from the listener. With the agent,
  `deserialization_fastjson_resource_url` stops the remote name and the two
  local ones, `jar:file:/proc/self/fd/3!/Probe` and
  `jar:file:/dev/fd/3!/Probe`. The listener receives no request, and ordinary
  JSON raises no detection before or after.
- [x] **Fastjson 1.2.24 (CVE-2017-18349) and 1.2.45, Java 8.**
  `acceptance/vulhub/fastjson/java8.sh` starts `vulhub/fastjson:1.2.24`
  baseline/protected containers for CVE-2017-18349 and `vulhub/fastjson:1.2.45`
  baseline/protected containers for the 1.2.47 autoType bypass. The baselines
  parse `JdbcRowSetImpl` RMI/JNDI payloads and reach an outbound RMI listener.
  With the agent, `request_typed_payload_deserialization` stops the request,
  with `deserialization_polymorphic_type` and `jndi_disable_all` as the second
  lines, and the listener receives no connection.
- [x] **Apache Flink CVE-2020-17519, Java 8.**
  `acceptance/vulhub/flink/17519-java8.sh` starts `vulhub/flink:1.11.2`
  baseline/protected containers for CVE-2020-17519 on OpenJDK 8. The baseline
  Netty REST `/jobmanager/logs/..%252f...` traversal returns `/etc/passwd`.
  With the agent, `readFile_unwanted` stops the log read, and passwd content is
  not returned.
- [x] **GeoServer CVE-2022-24816 and CVE-2023-35042, Java 17.**
  `acceptance/vulhub/geoserver/24816-java17.sh` starts
  `vulhub/geoserver:2.17.2` and sends the Vulhub `ras:Jiffle` WPS XML request.
  The baseline returns `uid=` from the command in the Jiffle script. With the
  agent, `jiffle_runtime` stops the script before it is compiled, with
  `java_compile_runtime` as the second line, and no command output is returned.
- [x] **GeoServer CVE-2023-25157 and CVE-2023-25158, Java 17.**
  `acceptance/vulhub/geoserver/25157-java17.sh` starts
  `vulhub/geoserver:2.22.1` plus `postgis/postgis:14-3.3-alpine`
  baseline/protected pairs. The baseline WFS `GetFeature` request with the
  README `CQL_FILTER` payload reaches PostGIS and returns the PostgreSQL cast
  error evidence. With the agent, ordinary CQL traffic works and raises no
  detection, `request_ogc_filter_sql_injection` stops the request, and neither
  the response nor the event log holds PostgreSQL or raw SQL details.
- [x] **GeoServer CVE-2021-40822, Java 17.**
  `acceptance/vulhub/geoserver/40822-java17.sh` starts
  `vulhub/geoserver:2.19.1` baseline/protected containers. The baseline
  `/geoserver/TestWfsPost` form post relays a request-parameter-controlled
  `url` to an isolated listener. With the agent, `ssrf_userinput` stops the
  connection (`http_direct_connect`), and the listener receives nothing. See
  the [HTTP transport rules](../detection.md#http-transport-evidence).
- [x] **GeoServer CVE-2024-36401, Java 17.**
  `acceptance/vulhub/geoserver/java17.sh` starts `vulhub/geoserver:2.23.2`
  baseline/protected containers for CVE-2024-36401. The baseline WFS
  `GetPropertyValue` request with a `valueReference`
  `Runtime.exec('cat /etc/passwd')` expression reaches the vulnerable sink and
  returns the expected `ProcessImpl cannot be cast` error. With the agent,
  `request_expression_parameter` stops the request, with `xpath_runtime` as the
  second line, and the DTDs that the runtime reads itself are not reported as
  XXE. CVE-2022-41852 uses the same expression path.
- [x] **GlassFish CVE-2017-1000028, Java 8.**
  `acceptance/vulhub/glassfish/1000028-java8.sh` starts `vulhub/glassfish:4.1`
  baseline/protected containers on OpenJDK 8u342. The baseline README-shaped
  overlong UTF-8 `/theme/META-INF/%c0%ae%c0%ae/...` traversal returns
  `/etc/passwd`. With the agent, `readFile_unwanted` stops the read, and passwd
  content is not returned.
- [x] **H2 Console CVE-2018-10054, Java 8.**
  `acceptance/vulhub/h2database/10054-java8.sh` starts
  `vulhub/spring-with-h2database:1.4.197` baseline/protected containers for H2
  CVE-2018-10054 on OpenJDK 8. Both containers first log in to
  `jdbc:h2:mem:test`; the baseline `/h2-console/query.do` trigger JavaScript
  executes `id` and returns `uid=0(root)` in the H2 error response. With the
  agent, the login works, `sql_h2_code_execution` stops the statement, with
  `javascript_runtime` as the second line, and no command output is returned.
- [x] **H2 Console CVE-2022-23221, Java 8.**
  `acceptance/vulhub/h2database/23221-java8.sh` starts
  `vulhub/spring-with-h2database:2.0.206` baseline/protected containers for H2
  CVE-2022-23221 on OpenJDK 8. The baseline `/h2-console/login.do` JDBC URL
  uses `INIT=CREATE TRIGGER ... //javascript` to execute `id` and returns
  `uid=0(root)` in the H2 error response. With the agent,
  `request_dynamic_script_config` stops the login request, with `jdbc_h2_init`
  as the second line, and no command output is returned.
- [x] **H2 Console CVE-2021-42392, Java 8.**
  `acceptance/vulhub/h2database/42392-java8.sh` starts
  `vulhub/spring-with-h2database:2.0.204` baseline/protected containers for H2
  CVE-2021-42392 on OpenJDK 8. The baseline `/h2-console/login.do` request uses
  `driver=javax.naming.InitialContext` and an LDAP URL, reaching an outbound
  LDAP listener. With the agent, `request_jndi_lookup` stops the request, with
  `jndi_disable_all` as the second line, and the listener receives no
  connection.
- [x] **Apache Hadoop YARN application submission, Java 8.**
  `acceptance/vulhub/hadoop/yarn-java8.sh` starts the `vulhub/hadoop:2.8.1`
  ResourceManager/NodeManager cluster on Java 8u131. The baseline
  unauthenticated REST `/ws/v1/cluster/apps` submit request schedules an
  application master command and the NodeManager creates
  `/tmp/ohmyrasp-yarn-success`. With the agent, which gets
  `-Dohmyrasp.yarn.submitRole=submitter` here, `request_remote_job_submission`
  stops the submission because the caller lacks the role
  (`required_submit_role_denied`), and the marker is absent. See the
  [YARN submission rule](../detection.md#hadoop-yarn-rest-submission-authorization).
- [x] **HertzBeat CVE-2024-42323, Java 11.**
  `acceptance/vulhub/hertzbeat/java11.sh` starts `vulhub/hertzbeat:1.4.4`
  baseline/protected containers for HertzBeat CVE-2024-42323. The baseline
  authenticated YAML import constructs `org.h2.jdbc.JdbcConnection` and creates
  `/tmp/ohmyrasp-hertzbeat-success`. With the agent,
  `deserialization_polymorphic_type` stops the type that the YAML names, and
  the marker is absent.
- [x] **HugeGraph CVE-2024-27348, Java 11.**
  `acceptance/vulhub/hugegraph/java11.sh` starts `vulhub/hugegraph:1.2.0`
  baseline/protected containers for HugeGraph CVE-2024-27348. The baseline
  unauthenticated Gremlin/Groovy request reflects into `ProcessBuilder.start`
  and creates `/tmp/ohmyrasp-hugegraph-success`. With the agent,
  `script_runtime` stops the process that the Gremlin script starts, with
  `command_common` as the second line, and the marker is absent.
- [x] **Java RMI codebase, Java 8.**
  `acceptance/vulhub/java/rmi-codebase-java8.sh` starts `vulhub/j2ee:8u222`
  baseline/protected containers for `java/rmi-codebase` with host networking
  for RMI Registry port 1099 and the exported remote object port 64000. The
  baseline sends an `ICalc.sum(List)` call carrying a serializable class
  annotated with a temporary HTTP `java.rmi.server.codebase` and creates
  `/tmp/ohmyrasp-rmi-codebase-success` during server-side deserialization. With
  the agent, `classloader_remote` stops the class from the HTTP codebase, the
  event names the codebase URL, and the marker is absent. See
  [RMI codebase selection](../detection.md#rmi-codebase-selection).
- [x] **Java RMI Registry JRMP bypass, Java 8.**
  `acceptance/vulhub/java/rmi-registry-bypass-java8.sh` starts
  `vulhub/j2ee:8u111` baseline/protected containers for
  `java/rmi-registry-bind-deserialization-bypass` with host networking for
  Registry port 1099 and a temporary JRMP listener on port 8888. The baseline
  binds a dynamic `Remote` proxy whose `UnicastRef` points to the JRMP
  listener, receives the CommonsCollections6 second-stage payload, and creates
  `/tmp/ohmyrasp-rmi-registry-bypass-success`. With the agent,
  `deserialization_blacklist` or `deserialization_rmi_transport` stops the
  second-stage payload, and the marker is absent.
- [x] **Java RMI Registry bind, Java 8.**
  `acceptance/vulhub/java/rmi-registry-direct-java8.sh` starts
  `vulhub/j2ee:8u111` baseline/protected containers for
  `java/rmi-registry-bind-deserialization` with host networking for Registry
  port 1099. The baseline sends ysoserial `RMIRegistryExploit`
  CommonsCollections6 directly to the Registry and creates
  `/tmp/ohmyrasp-rmi-registry-direct-success`. With the agent,
  `deserialization_blacklist` or `deserialization_rmi_transport` stops the
  payload, and the marker is absent. The current Vulhub compose file names
  `vulhub/j2ee:8u131`, but the README and the vulnerability boundary are
  `<= 8u111`: the JDK's own `ObjectInputFilter` rejects direct
  CommonsCollections and BeanShell payloads on 8u131.
- [x] **Jenkins CVE-2017-1000353, Java 8.**
  `acceptance/vulhub/jenkins/1000353-java8.sh` starts `vulhub/jenkins:2.46.1`
  on OpenJDK 8u212 and generates the Vulhub `SignedObject` CLI payload with
  OpenJDK 8u292. The baseline `/cli` upload/download exploit creates
  `/tmp/ohmyrasp-jenkins-1000353-success`. With the agent,
  `deserialization_blacklist` or `deserialization_signed_object` stops the
  payload, and the marker is absent.
- [x] **Jenkins CVE-2018-1000861, Java 8.**
  `acceptance/vulhub/jenkins/1000861-java8.sh` starts `vulhub/jenkins:2.138`.
  The baseline creates `/tmp/ohmyrasp-jenkins-1000861-success` through the
  unauthenticated `SecureGroovyScript/checkScript?sandbox=true` Groovy
  syntax-validation chain. With the agent, `request_dynamic_script_config`
  stops the request, with `script_runtime` as the second line, and the marker
  is absent.
- [x] **Jenkins CVE-2024-23897, Java 17.**
  `acceptance/vulhub/jenkins/23897-java17.sh` starts `vulhub/jenkins:2.441` on
  Temurin 17.0.9. The baseline downloads `jnlpJars/jenkins-cli.jar` and
  discloses `/etc/passwd` through `connect-node "@/etc/passwd"`. With the
  agent, `readFile_argument_expansion` stops the `@file` argument, with
  `readFile_unwanted` as the second line, and passwd content is not returned.
- [x] **Eclipse Jetty CVE-2021-28164, Java 8.**
  `acceptance/vulhub/jetty/28164-java8.sh` starts `vulhub/jetty:9.4.37` on Java
  8u292 with the Vulhub `ROOT` webapp. The baseline direct `/WEB-INF/web.xml`
  request returns 404, while the ambiguous `/%2e/WEB-INF/web.xml` request
  discloses the deployment descriptor. With the agent,
  `request_internal_resource` stops the request, with `request_path_confusion`
  as the second line, and the descriptor is not returned.
- [x] **Eclipse Jetty CVE-2021-28169, Java 8.**
  `acceptance/vulhub/jetty/28169-java8.sh` starts `vulhub/jetty:9.4.40`. The
  baseline refuses `/static?/WEB-INF/web.xml` and discloses the deployment
  descriptor through the double-encoded `/static?/%2557EB-INF/web.xml`. With
  the agent, `request_internal_resource` stops the request, with
  `request_path_confusion` as the second line, and an ordinary `ConcatServlet`
  request works before and after without a detection.
- [x] **Eclipse Jetty CVE-2021-34429, Java 8.**
  `acceptance/vulhub/jetty/34429-java8.sh` starts `vulhub/jetty:9.4.40`. The
  baseline refuses `/WEB-INF/web.xml` and discloses it through
  `/%u002e/WEB-INF/web.xml`, `/.%00/WEB-INF/web.xml` and
  `/a/b/..%00/WEB-INF/web.xml`. With the agent, `request_internal_resource`
  stops each of the three, with `request_path_confusion` as the second line,
  and an ordinary request works before and after without a detection.
- [x] **JimuReport CVE-2023-4450, Java 17.**
  `acceptance/vulhub/jimureport/java17.sh` starts `vulhub/jimureport:1.6.0`
  plus MySQL baseline/protected containers for CVE-2023-4450. The baseline
  FreeMarker SSTI SQL body executes `cat /etc/passwd` and returns passwd
  content. With the agent, `request_template_parameter` stops the request, with
  `template_runtime` as the second line, and passwd content is not returned.
- [x] **Apache JMeter CVE-2018-1297, Java 8.**
  `acceptance/vulhub/jmeter/1297-java8.sh` starts `vulhub/jmeter:3.3`
  baseline/protected containers for CVE-2018-1297 on Java 8u20. The baseline
  sends the README-style ysoserial `RMIRegistryExploit` BeanShell1 payload to
  RMI port 1099 and creates `/tmp/ohmyrasp-jmeter1297-success`. With the agent,
  `deserialization_gadget` or `deserialization_rmi_transport` stops the
  payload, and the marker is absent. The protected container also sets
  `jmeter.home`, which JMeter otherwise derives from its class path.
- [x] **kkFileView ZipSlip, Java 8.** `acceptance/vulhub/kkfileview/java8.sh`
  starts `vulhub/kkfileview:4.3.0`. The baseline previews the crafted
  `test.zip`, overwrites LibreOffice `uno.py`, then previews `sample.odt` and
  creates `/tmp/ohmyrasp-kkfileview-success`. With the agent,
  `writeFile_script` stops the extraction, with `archive_traversal` as the
  second line, and both `uno.py` and the marker stay untouched.
- [ ] **Liferay Portal CVE-2020-7961, Java 8.**
  `acceptance/vulhub/liferay-portal/7961-java8.sh` starts
  `vulhub/liferay-portal:7.2.0-ga1` sequential baseline/protected containers
  for CVE-2020-7961 on OpenJDK 8. The baseline JSONWS
  `+defaultData:com.mchange.v2.c3p0.WrapperConnectionPoolDataSource` payload
  loads a controlled `LifExp.class` from the attacker HTTP server and creates
  `/tmp/ohmyrasp-liferay-7961-success`. With the agent,
  `request_typed_parameter_deserialization` stops the request, with
  `classloader_remote` as the second line, and the marker is absent.
- [x] **Apache Linkis CVE-2022-44645, Java 8.**
  `acceptance/vulhub/linkis/44645-java8.sh` starts Linkis 1.3.0 on OpenJDK 8.
  The baseline connects to a rogue MySQL listener through the Vulhub
  `autoDeserialize` datasource test flow. With the agent,
  `jdbc_mysql_deserialization` stops the connection, and the rogue listener
  receives none. The later Linkis JDBC blacklist bypasses reuse the same sink.
- [x] **Apache Log4j CVE-2017-5645, Java 8.**
  `acceptance/vulhub/log4j/5645-java8.sh` starts `vulhub/log4j:2.8.1`
  baseline/protected containers for CVE-2017-5645 on OpenJDK 8u151. The
  baseline sends a ysoserial CommonsCollections5 payload to TCP port 4712 and
  creates `/tmp/ohmyrasp-log4j5645-success`. With the agent,
  `deserialization_blacklist` or `deserialization_logging_message` stops the
  payload, and the marker is absent.
- [x] **Apache Log4j CVE-2021-44228 in Solr, Java 8.**
  `acceptance/vulhub/log4j/solr-java8.sh` starts `vulhub/solr:8.11.0`
  baseline/protected containers for Log4j CVE-2021-44228. The baseline Solr
  admin request logs a `${jndi:ldap://...}` action value and reaches an
  outbound LDAP listener. With the agent, `jndi_disable_all` stops the lookup,
  and the listener receives no connection.
- [x] **Metabase CVE-2021-41277, Java 11.**
  `acceptance/vulhub/metabase/41277-java11.sh` starts `vulhub/metabase:0.40.4`
  baseline/protected containers for Metabase CVE-2021-41277. The baseline
  `/api/geojson?url=file:////etc/passwd` request returns passwd content. With
  the agent, `readFile_unwanted` stops the read of `/etc/passwd`, and its
  content is not returned.
- [x] **MeterSphere CVE-2021-45788, Java 8.**
  `acceptance/vulhub/metersphere/45788-java8.sh` starts
  `vulhub/metersphere:1.15.4` with MySQL and Kafka and asks for a test-case
  list whose sort order is `,if(1=1,sleep(2),0)`. The baseline answers after
  the database slept. With the agent, an ordinary sorted list raises no
  detection. `sql_identifier_injection` stops the statement before the database
  sees it (`mapper_substitution_at_jdbc`), the answer comes in under a second
  without case data, and the event log holds neither the CSRF token, the
  session id nor the raw sort value. See the
  [mapper rule](../detection.md#mybatis-dynamic-sql).
- [x] **MeterSphere plugin upload, Java 8.**
  `acceptance/vulhub/metersphere/plugin-java8.sh` verifies that
  `vulhub/metersphere:1.16.3` on OpenJDK 8 exposes `/plugin/list` without
  login, accepts the official Vulhub Backdoor plugin JAR through `/plugin/add`,
  executes `org.vulhub.Evil` through `/plugin/customMethod`, and creates
  `/tmp/ohmyrasp-metersphere-plugin-success`. With the agent, which gets the
  deployment policy `ohmyrasp.archiveUpload.POST/plugin/add=deny` here,
  `fileUpload_java_archive` stops the upload (`archive_upload_denied`), the
  plugin JAR is not written under `/opt/metersphere/data/body/plugin`, and
  `customMethod` cannot create the marker. Without such a policy an archive
  upload is not blocked
  ([Java archive upload authorization](../detection.md#java-archive-upload-authorization)).
- [x] **Nacos CVE-2021-29441, Java 8.**
  `acceptance/vulhub/nacos/29441-java8.sh` starts `vulhub/nacos:1.4.0`
  baseline/protected containers on OpenJDK 8. The baseline lists users and
  creates a new user through `/nacos/v1/auth/users` with
  `User-Agent: Nacos-Server`. With the agent, `request_internal_identity` stops
  both the listing and the creation, and no user is created.
- [x] **Nacos CVE-2021-29442, Java 8.** `acceptance/vulhub/nacos/java8.sh`
  starts `vulhub/nacos:1.4.0` baseline/protected containers for CVE-2021-29442
  on OpenJDK 8. The baseline Vulhub `poc.py` loads a Derby SQLJ JAR through the
  unauthenticated `/nacos/v1/cs/ops/data/removal` and `/nacos/v1/cs/ops/derby`
  flow, creates an `Exec.exec` Java function, and returns `uid=0(root)` from
  `Runtime.exec("id")`. With the agent, `sql_derby_code_execution` stops the
  SQL, and no command output is returned.
- [x] **Neo4j Shell CVE-2021-34371, Java 8.**
  `acceptance/vulhub/neo4j/34371-java8.sh` starts `vulhub/neo4j:3.4.18`
  baseline/protected containers for CVE-2021-34371 on Java 8u292 with host
  networking for Neo4j Shell RMI ports 1337 and 34444. The baseline builds and
  runs the Vulhub `rhino_gadget` attacker against `setSessionVariable` and
  creates `/tmp/ohmyrasp-neo4j34371-success`. With the agent, attached through
  `dbms.jvm.additional`, `deserialization_rmi_transport` or
  `deserialization_blacklist` stops the call, and the marker is absent.
- [x] **Nexus Repository CVE-2020-10199, Java 8.**
  `acceptance/vulhub/nexus/10199-java8.sh` starts `vulhub/nexus:3.21.1` and
  posts a Go group repository whose member name is an EL expression to
  `/service/rest/beta/repositories/go/group`. The baseline shows the evaluated
  process object and creates `/tmp/ohmyrasp-nexus10199-success`. With the
  agent, `el_runtime` stops the expression, and the marker is absent.
- [x] **Nexus Repository CVE-2020-10204, Java 8.**
  `acceptance/vulhub/nexus/10204-java8.sh` starts `vulhub/nexus:3.21.1`
  baseline/protected containers. The baseline ExtDirect `coreui_User`
  `updateRole` `memberNames` EL payload creates
  `/tmp/ohmyrasp-nexus10204-success`. With the agent, `el_runtime` stops the
  expression, and the marker is absent. This covers CVE-2018-16621, the
  predecessor that the same Vulhub README names.
- [x] **Nexus Repository CVE-2024-4956, Java 8.**
  `acceptance/vulhub/nexus/4956-java8.sh` starts `vulhub/nexus:3.68.0`
  baseline/protected containers for CVE-2024-4956. The baseline
  repeated-encoded-slash traversal discloses `/etc/passwd`. With the agent,
  `readFile_unwanted` stops the read, and passwd content is not returned. This
  covers the canonicalization root cause of Spring MVC CVE-2018-1271, which the
  same Vulhub README names.
- [x] **Nexus Repository CVE-2019-7238, Java 8.**
  `acceptance/vulhub/nexus/7238-java8.sh` starts `vulhub/nexus:3.14.0`
  baseline/protected containers for CVE-2019-7238 on Oracle Java 8u192. Both
  containers first upload a minimal Maven artifact to `maven-releases`; the
  baseline unauthenticated `/service/extdirect` `previewAssets` JEXL filter
  executes the README-shaped `Runtime.exec("touch ...")` expression and creates
  `/tmp/ohmyrasp-nexus7238-success`. With the agent, `jexl_runtime` stops the
  expression, and the marker is absent.
- [ ] **Apache OFBiz CVE-2024-38856, Java 8.**
  `acceptance/vulhub/ofbiz/38856-java8.sh` starts `vulhub/ofbiz:18.12.14`
  baseline/protected containers for CVE-2024-38856 on OpenJDK 8u342. The
  baseline unauthenticated `/webtools/control/main/ProgramExport` multipart
  Groovy submission uses the README Unicode `\u0065xecute()` bypass and returns
  `java.lang.Exception: uid=0(root)`. With the agent, `script_runtime` stops
  the decoded script, with `request_dynamic_script_config` as the second line,
  and no command output is returned.
- [ ] **Apache OFBiz CVE-2024-45195, Java 8.**
  `acceptance/vulhub/ofbiz/45195-java8.sh` starts `vulhub/ofbiz:18.12.15`
  baseline/protected containers for CVE-2024-45195 on OpenJDK 8u342. The
  baseline unauthenticated `/webtools/control/forgotPassword/viewdatafile`
  remote CSV/XML import writes a JSP webshell over
  `applications/accounting/webapp/accounting/index.jsp` and executes `id`
  through `/accounting/index.jsp?cmd=id`, returning `uid=0(root)`. With the
  agent, `request_remote_import_script_write` stops the request, with
  `writeFile_script` as the second line, and the original `index.jsp` is not
  replaced.
- [x] **Apache OFBiz CVE-2024-45507, Java 8.**
  `acceptance/vulhub/ofbiz/45507-java8.sh` starts `vulhub/ofbiz:18.12.15`
  baseline/protected containers for CVE-2024-45507 on OpenJDK 8u342. The
  baseline unauthenticated `/webtools/control/forgotPassword/StatsSinceStart`
  request loads a remote Widget-Screen XML through `statsDecoratorLocation` and
  creates `/tmp/ohmyrasp-ofbiz45507-success`. With the agent,
  `request_template_source` stops the request, the remote XML is not fetched,
  and the marker is absent.
- [x] **Apache OFBiz CVE-2023-49070, Java 8.**
  `acceptance/vulhub/ofbiz/49070-java8.sh` starts `vulhub/ofbiz:18.12.09`
  baseline/protected containers for CVE-2023-49070 on OpenJDK 8u342. The
  baseline
  `/webtools/control/xmlrpc;/?USERNAME=&PASSWORD=&requirePasswordChange=Y`
  request deserializes a CommonsBeanutils1 `<serializable>` value and creates
  `/tmp/ohmyrasp-ofbiz-49070-success`. With the agent,
  `request_empty_credential_bypass` stops the request, because the
  authentication bypass travels with the payload. `deserialization_gadget` is
  the second line, and the marker is absent. The
  [packaged parser check](../../java-agent/probes/http-invoker/XmlRpcReadCheck.java)
  exercises the XML-RPC library selected by both OFBiz releases using local
  values. See the
  [17.12.01 build manifest](https://github.com/apache/ofbiz-framework/blob/release17.12.01/build.gradle)
  and the build manifest in the
  [18.12.09 source archive](https://archive.apache.org/dist/ofbiz/apache-ofbiz-18.12.09.zip).
- [x] **Apache OFBiz CVE-2023-51467, Java 8.**
  `acceptance/vulhub/ofbiz/51467-java8.sh` starts `vulhub/ofbiz:18.12.10`
  baseline/protected containers for CVE-2023-51467 on OpenJDK 8u342. The
  baseline unauthenticated
  `/webtools/control/ProgramExport/?USERNAME=&PASSWORD=&requirePasswordChange=Y`
  Groovy submission returns `java.lang.Exception: uid=0(root)` from
  `'id'.execute().text`. With the agent, `request_empty_credential_bypass`
  stops the request, because the authentication bypass travels with the script.
  `script_runtime` is the second line, and no command output is returned.
- [ ] **Apache OFBiz CVE-2020-9496, Java 8.**
  `acceptance/vulhub/ofbiz/9496-java8.sh` starts `vulhub/ofbiz:17.12.01`
  baseline/protected containers for CVE-2020-9496 on OpenJDK 8u342. The
  baseline `/webtools/control/xmlrpc` request deserializes a CommonsBeanutils1
  `<serializable>` value and creates `/tmp/ohmyrasp-ofbiz-9496-success`. With
  the agent, `deserialization_gadget` stops the payload, and the marker is
  absent.
- [x] **Openfire CVE-2023-32315, Java 17.**
  `acceptance/vulhub/openfire/java17.sh` starts `vulhub/openfire:4.7.4`
  baseline/protected containers for CVE-2023-32315. The baseline `%u002e%u002e`
  setup traversal creates a new administrator in `OFUSER` and
  `admin.authorizedJIDs`. With the agent, `request_path_confusion` stops both
  the `%u002e%u002e` form and the lenient `%2>%2>` form, and no administrator
  is stored.
- [x] **OpenTSDB CVE-2020-35476 and CVE-2023-25826, Java 8.**
  `acceptance/vulhub/opentsdb/java8.sh` starts `vulhub/opentsdb:2.4.0` for
  CVE-2020-35476 and `vulhub/opentsdb:2.4.1` for CVE-2023-25826. The baselines
  create `/tmp/ohmyrasp-opentsdb-35476-success` through `yrange=system(...)`
  and `/tmp/ohmyrasp-opentsdb-25826-success` through `key=;system ...`. With
  the agent, `writeFile_generated_script` stops the generated gnuplot script in
  both versions, and neither marker is created.
- [x] **Apache RocketMQ CVE-2023-37582, Java 8.**
  `acceptance/vulhub/rocketmq/37582-java8.sh` starts `vulhub/rocketmq:5.1.0`
  baseline/protected NameServer containers for CVE-2023-37582 on OpenJDK 8. The
  baseline `rocketmq-attack` `AttackNamesrv` flow mutates `configStorePath` and
  writes attacker content to a traversal `.sh` marker under `/tmp`. With the
  agent, `writeFile_config_path` stops the configuration write, and the marker
  content is absent.
- [x] **Apache RocketMQ CVE-2023-33246, Java 8.**
  `acceptance/vulhub/rocketmq/java8.sh` starts `vulhub/rocketmq:5.1.0`
  baseline/protected containers for CVE-2023-33246 on OpenJDK 8. The baseline
  `rocketmq-attack` `AttackBroker` flow mutates broker filter-server
  configuration and creates `/tmp/ohmyrasp-rocketmq33246-success`. With the
  agent, `command_config_injection` stops the filter-server command, which the
  broker starts on a timer, and the marker is absent.
- [x] **Apache Shiro CVE-2016-4437, Java 8.**
  `acceptance/vulhub/shiro/4437-java8.sh` starts `vulhub/shiro:1.2.4` on
  OpenJDK 8u102. The baseline sends a default-key `rememberMe` cookie carrying
  a ysoserial CommonsBeanutils1 payload and creates
  `/tmp/ohmyrasp-shiro-4437-success`. With the agent, `deserialization_gadget`
  stops the payload in the cookie, with `request_default_crypto_cookie` as the
  second line, and the marker is absent.
- [x] **Apache Shiro CVE-2010-3863 and CVE-2020-1957, Java 8.**
  `acceptance/vulhub/shiro/java8.sh` starts `vulhub/shiro:1.0.0`
  baseline/protected containers for CVE-2010-3863 and `vulhub/shiro:1.5.1`
  baseline/protected containers for CVE-2020-1957. The baselines redirect
  direct `/admin` or `/admin/` requests to login while `/./admin` and
  `/xxx/..;/admin/` bypass authentication and reach the admin/account page.
  With the agent, `request_path_confusion` stops both bypasses, and the page is
  not returned.
- [x] **SkyWalking 8.3.0 `metricName`, Java 8.**
  `acceptance/vulhub/skywalking/java8.sh` starts the OAP server and the web UI
  of `vulhub/skywalking:8.3.0` and sends a GraphQL `queryLogs` request whose
  `metricName` is `sqli/**/where/**/1=1--`. The baseline answers with the H2
  error that holds the `select count(1) total from ...` statement. With the
  agent, a request with the metric name `service_instance_jvm_memory.max`
  raises no detection, `sql_userinput` stops the statement and names
  `metricName` as the input, and the SQL text is in neither the response nor
  the event log.
- [x] **Apache Solr CVE-2019-0193, Java 8.**
  `acceptance/vulhub/solr/dataimport-java8.sh` starts `vulhub/solr:8.1.1`
  baseline/protected containers for Solr CVE-2019-0193. The baseline
  `dataConfig` script runs
  `java.lang.Runtime.getRuntime().exec("touch /tmp/ohmyrasp-solr0193-success")`
  and creates the marker file. With the agent, `javascript_runtime` stops the
  script, the import is reported as failed, and the marker is absent.
- [x] **Apache Solr RemoteStreaming, Java 8.**
  `acceptance/vulhub/solr/remotestreaming-java8.sh` starts `vulhub/solr:8.8.1`
  baseline/protected containers for the RemoteStreaming arbitrary file-read
  playground. Both containers first enable
  `requestDispatcher.requestParsers.enableRemoteStreaming` through the Solr
  config API. The baseline `stream.url=file:///etc/passwd` debug dump returns
  passwd content. With the agent, the config request raises no detection,
  `readFile_unwanted` stops the read, and passwd content is not returned.
- [x] **Apache Solr CVE-2017-12629 `RunExecutableListener`, Java 8.**
  `acceptance/vulhub/solr/runexec-java8.sh` starts `vulhub/solr:7.0.1`
  baseline/protected containers for Solr CVE-2017-12629 RCE. Both containers
  first add a post-commit `solr.RunExecutableListener` through the Solr config
  API. The baseline update commit executes
  `sh -c touch /tmp/ohmyrasp-solr12629-success` and creates the marker file.
  With the agent, the config request raises no detection,
  `command_config_listener` stops the command, and the marker is absent.
- [x] **Apache Solr CVE-2019-17558, Java 8.**
  `acceptance/vulhub/solr/velocity-java8.sh` starts `vulhub/solr:8.2.0`
  baseline/protected containers for Solr CVE-2019-17558. Both containers first
  enable `VelocityResponseWriter` parameter templates through the Solr config
  API. The baseline `v.template.custom` payload reaches
  `Runtime.exec("cat /etc/passwd")` and returns passwd content. With the agent,
  the config request raises no detection, `template_runtime` stops the
  template, and passwd content is not returned.
- [x] **Apache Solr CVE-2017-12629 XML parser, Java 8.**
  `acceptance/vulhub/solr/xxe-java8.sh` starts `vulhub/solr:7.0.1`
  baseline/protected containers for Solr CVE-2017-12629 XXE. The baseline
  `defType=xmlparser` query uses the `lucene-queryparser-7.0.1.jar` DTD
  indirection path to read `/etc/passwd` into Solr's error response. With the
  agent, `xxe_protocol` stops the external entity, and passwd content is not
  returned. The hook checks the parser's transport boundary, as described in
  [Algorithm Coverage](algorithm-coverage.md).
- [x] **Apache Spark application submission, Java 8.**
  `acceptance/vulhub/spark/java8.sh` starts standalone Spark 2.3.1
  baseline/protected master and worker containers on Java 8u171 plus a local
  payload JAR server. The baseline unauthenticated REST
  `/v1/submissions/create` request fetches the Java payload JAR and the worker
  creates `/tmp/ohmyrasp-spark-success`. With the agent, which gets
  `-Dohmyrasp.spark.submitRole=submitter` in the master here,
  `request_remote_job_submission` stops the submission because the caller lacks
  the role (`required_submit_role_denied`), and the marker is absent. See the
  [Spark submit rule](../detection.md#spark-rest-submission-authorization) and
  its [packaged-agent test](../../java-agent/probes/spark-submit/check.py),
  which compares authorized and denied dispatch of the same job.
- [x] **Spring Framework CVE-2025-41242, Java 17.**
  `acceptance/vulhub/spring/boot-jetty-java17.sh` starts
  `vulhub/spring-boot-jetty:3.2.4` baseline/protected containers for
  CVE-2025-41242. The baseline raw ghost-bits path traversal request reads
  `/etc/passwd`. With the agent, `request_path_confusion` stops the request,
  with `readFile_unwanted` as the second line, and passwd content is not
  returned.
- [x] **Spring Data Commons CVE-2018-1273, Java 8.**
  `acceptance/vulhub/spring/data-commons-java8.sh` starts
  `vulhub/spring-data-commons:2.0.5` on OpenJDK 8u162. The baseline sends
  `POST /users?page=&size=5` with a `username[...]` SpEL parameter name and
  creates `/tmp/ohmyrasp-spring1273-success` through `Runtime.exec(String)`.
  With the agent, `request_expression_parameter_name` stops the request, with
  `spel_runtime` as the second line, and the marker is absent.
- [x] **Spring Data REST CVE-2017-8046, Java 8.**
  `acceptance/vulhub/spring/data-rest-java8.sh` starts
  `vulhub/spring-rest-data:2.6.6` on OpenJDK 8u162. The baseline sends
  `PATCH /customers/1` with a JSON Patch SpEL path and creates
  `/tmp/ohmyrasp-spring8046-success` through `Runtime.exec(String)` even though
  the vulnerable request returns 400 after SpEL evaluation. With the agent,
  `request_json_patch_expression` stops the request, with `spel_runtime` as the
  second line, and the marker is absent.
- [x] **Spring Cloud Function CVE-2022-22963, Java 8.**
  `acceptance/vulhub/spring/function-java8.sh` starts
  `vulhub/spring-cloud-function:3.2.2` on OpenJDK 8u292. The baseline sends
  `POST /functionRouter` with the `spring.cloud.function.routing-expression`
  SpEL header and creates `/tmp/ohmyrasp-spring22963-success` through
  `Runtime.exec(String)`. With the agent, `request_expression_header` stops the
  request, with `spel_runtime` as the second line, and the marker is absent.
- [x] **Spring Cloud Gateway CVE-2022-22947, Java 8.**
  `acceptance/vulhub/spring/gateway-java8.sh` starts
  `vulhub/spring-cloud-gateway:3.1.0` on OpenJDK 8u292. The baseline registers
  an actuator route with an `AddResponseHeader` SpEL value, refreshes the
  gateway, and creates `/tmp/ohmyrasp-spring22947-success` through
  `Runtime.exec(String[])`. With the agent, registering the route raises no
  detection, `spel_runtime` stops the expression on refresh, and the marker is
  absent.
- [x] **Spring Framework CVE-2022-22965, Java 11.**
  `acceptance/vulhub/spring/java11.sh` starts `vulhub/spring-webmvc:5.3.17`
  baseline/protected containers for Spring Framework CVE-2022-22965. The
  baseline data-binding request reconfigures Tomcat AccessLogValve, writes
  `webapps/ROOT/tomcatwar.jsp`, and verifies the JSP webshell executes `id`.
  With the agent, `request_java_bean_pollution` stops the request, with
  `writeFile_script` as the second line, and the JSP is not written.
- [x] **Spring Messaging CVE-2018-1270, Java 8.**
  `acceptance/vulhub/spring/messaging-java8.sh` starts
  `vulhub/spring-messaging:5.0.4` on OpenJDK 8u162. The baseline uses the
  Vulhub SockJS downgrade flow, subscribes with a STOMP `selector` SpEL header,
  sends to `/app/hello`, and creates `/tmp/ohmyrasp-spring1270-success` through
  `Runtime.exec(String)`. With the agent, the connection frame is accepted,
  `request_message_selector_expression` stops the subscription, with
  `spel_runtime` as the second line, and the marker is absent.
- [x] **Spring Security CVE-2022-22978, Java 8.**
  `acceptance/vulhub/spring/security-22978-java8.sh` starts
  `vulhub/spring-security:5.6.3` on OpenJDK 8u212. The baseline denies
  `/admin/index` with 403 but returns the admin page for `/admin/%0atest` and
  `/admin/%0dtest`. With the agent, `request_path_confusion` stops both the
  line feed and the carriage return, and the admin page is not returned.
- [x] **Spring Security OAuth CVE-2016-4977, Java 8.**
  `acceptance/vulhub/spring/security-oauth-java8.sh` starts
  `vulhub/spring-security-oauth2:2.0.8` on OpenJDK 8u162. The baseline uses
  Basic Auth with a password set for the test (the agent refuses the shipped
  `admin:admin`) and a Vulhub-style no-whitespace
  `Character.toString(...).concat(...)` SpEL payload in `response_type` to
  create `/tmp/ohmyrasp-spring4977-success` through `Runtime.exec(String)`.
  With the agent, `request_expression_parameter` stops the request, with
  `spel_runtime` as the second line, and the marker is absent.
- [x] **Struts2 S2-001, Java 8.** `acceptance/vulhub/struts2/s2001-java8.sh`
  builds the local Vulhub `struts2/s2-001` image from `S2-001.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline validation-error `POST /login.action` flow evaluates the
  submitted `username` OGNL value during Struts form-field repopulation and
  creates `/tmp/ohmyrasp-s2001-success`. With the agent,
  `request_expression_parameter` stops the request, with `ognl_blacklist` as
  the second line, and the marker is absent.
- [x] **Struts2 S2-005, Java 8.** `acceptance/vulhub/struts2/s2005-java8.sh`
  builds the local Vulhub `struts2/s2-005` image from `S2-005.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline `/example/HelloWorld.action` parameter-name OGNL payload
  uses the Vulhub-style `\u0023` escape chain, executes
  `Runtime.exec(String[])`, and creates `/tmp/ohmyrasp-s2005-success`. With the
  agent, `ognl_blacklist` stops the expression, with
  `request_expression_parameter_name` as the second line, and the marker is
  absent.
- [x] **Struts2 S2-007, Java 8.** `acceptance/vulhub/struts2/s2007-java8.sh`
  builds the local Vulhub `struts2/s2-007` image from `S2-007.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline integer conversion-error `POST /user.action` flow
  evaluates the submitted `age` OGNL value during Struts validation error
  rendering and creates `/tmp/ohmyrasp-s2007-success`. With the agent,
  `request_expression_parameter` stops the request, with `ognl_blacklist` as
  the second line, and the marker is absent.
- [x] **Struts2 S2-008, Java 8.** `acceptance/vulhub/struts2/s2008-java8.sh`
  builds the local Vulhub `struts2/s2-008` image from `S2-008.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline devMode
  `GET /devmode.action?debug=command&expression=...` flow evaluates the command
  expression and creates `/tmp/ohmyrasp-s2008-success`. With the agent,
  `ognl_blacklist` stops the expression, with `request_expression_parameter` as
  the second line, and the marker is absent.
- [x] **Struts2 S2-009, Java 8.** `acceptance/vulhub/struts2/s2009-java8.sh`
  builds the local Vulhub `struts2/s2-009` image from `S2-009.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline delegated OGNL `name` plus `z[(name)('meh')]` query
  creates `/tmp/ohmyrasp-s2009-success`. With the agent, `ognl_blacklist` stops
  the expression, with `request_expression_parameter` as the second line, and
  the marker is absent.
- [x] **Struts2 S2-012, Java 8.** `acceptance/vulhub/struts2/s2012-java8.sh`
  builds the local Vulhub `struts2/s2-012` image from `S2-012.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline non-empty `POST /user.action` `name` flow reaches the
  redirect result `/index.jsp?name=${name}`, evaluates the submitted OGNL
  value, and creates `/tmp/ohmyrasp-s2012-success`. With the agent,
  `ognl_blacklist` stops the expression, with `request_expression_parameter` as
  the second line, and the marker is absent.
- [x] **Struts2 S2-013 and S2-014, Java 8.**
  `acceptance/vulhub/struts2/s2013-java8.sh` builds the local Vulhub
  `struts2/s2-013` image from `S2-013.war` on `vulhub/tomcat:8.5` and starts
  baseline/protected containers on OpenJDK 8u121. The baseline
  `GET /link.action?a=${...}` includeParams flow evaluates the submitted
  dollar-OGNL value while rendering the `<s:a>` URL, returns a link containing
  `a=java.lang.*Process`, and creates `/tmp/ohmyrasp-s2013-success`. With the
  agent, `ognl_blacklist` stops the expression, and the marker is absent.
- [x] **Struts2 S2-015, Java 8.** `acceptance/vulhub/struts2/s2015-java8.sh`
  builds the local Vulhub `struts2/s2-015` image from `S2-015.war` on
  `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline action-name path `${...}.action` flow reaches the
  wildcard result `/{1}.jsp`, uses the Vulhub `denyMethodExecution=false` and
  `allowStaticMethodAccess` bypass chain, executes `Runtime.exec(String)`,
  returns the missing evaluated JSP result, and creates
  `/usr/local/tomcat/ohmyrasp-s2015-success`. With the agent, `ognl_blacklist`
  stops the expression, with `request_expression_path` as the second line, and
  the marker is absent.
- [x] **Struts2 S2-016, Java 8.** `acceptance/vulhub/struts2/s2016-java8.sh`
  builds the local Vulhub `struts2/s2-016` image from the upstream `ROOT.war`
  on `vulhub/tomcat:8.5` and starts baseline/protected containers on OpenJDK
  8u121. The baseline `GET /index.action?redirect:${...}` parameter-name flow
  uses the Vulhub `denyMethodExecution=false` and `allowStaticMethodAccess`
  bypass chain, executes `Runtime.exec(String)`, and creates
  `/tmp/ohmyrasp-s2016-success`. With the agent, `ognl_blacklist` stops the
  expression, with `request_expression_parameter_name` as the second line, and
  the marker is absent.
- [ ] **Struts2 S2-032, Java 8.** `acceptance/vulhub/struts2/s2032-java8.sh`
  starts the Vulhub `vulhub/struts2:2.3.28` baseline/protected image on OpenJDK
  8u252. The baseline
  `GET /index.action?method:...&cmd=touch /tmp/ohmyrasp-s2032-success`
  dynamic-method-invocation parameter-name flow evaluates the submitted method
  OGNL expression, executes `Runtime.exec(String)`, returns the README-shaped
  command response, and creates `/tmp/ohmyrasp-s2032-success`. With the agent,
  `ognl_blacklist` stops the expression, with
  `request_expression_parameter_name` as the second line, and the marker is
  absent.
- [ ] **Struts2 S2-045, Java 8.** `acceptance/vulhub/struts2/s2045-java8.sh`
  starts `vulhub/struts2:2.3.30` baseline/protected containers for
  S2-045/CVE-2017-5638. The baseline `Content-Type` OGNL payload executes `id`
  and returns `uid=0(root)`. With the agent, `ognl_blacklist` stops the
  expression, with `request_expression_header` as the second line, and no
  command output is returned.
- [ ] **Struts2 S2-046, Java 8.** `acceptance/vulhub/struts2/s2046-java8.sh`
  starts the same `vulhub/struts2:2.3.30` baseline/protected image for
  S2-046/CVE-2017-5638. The baseline raw multipart filename payload keeps the
  Vulhub NUL separator, executes `id`, and returns `uid=0(root)`. With the
  agent, `ognl_blacklist` stops the expression, and no command output is
  returned.
- [x] **Struts2 S2-048, Java 8.** `acceptance/vulhub/struts2/s2048-java8.sh`
  starts `vulhub/struts2:2.3.32-showcase` baseline/protected containers for
  S2-048/CVE-2017-9791 on Java 8u181. The baseline showcase
  `/integration/saveGangster.action` Gangster Name OGNL payload returns
  `uid=0(root)`. With the agent, `ognl_blacklist` stops the expression, with
  `request_expression_parameter` as the second line, and no command output is
  returned.
- [x] **Struts2 S2-052, Java 8.** `acceptance/vulhub/struts2/s2052-java8.sh`
  starts `vulhub/struts2:2.5.12-rest-showcase` baseline/protected containers
  for S2-052. The baseline Vulhub REST/XStream XML polymorphic gadget reaches
  `ProcessBuilder.start` and creates `/tmp/ohmyrasp-s2052-success`. With the
  agent, `deserialization_polymorphic_type` stops the type that the XML names,
  with `request_xml_polymorphic_gadget` as the second line, and the marker is
  absent.
- [x] **Struts2 S2-053, Java 8.** `acceptance/vulhub/struts2/s2053-java8.sh`
  starts `vulhub/struts2:s2-053` baseline/protected containers for S2-053 on
  Java 8u121. The baseline `redirectUri` payload keeps the Vulhub-required
  trailing newline and returns `uid=0(root)` from `/hello.action`. With the
  agent, `ognl_blacklist` stops the expression, with
  `request_expression_parameter` as the second line, and no command output is
  returned.
- [x] **Struts2 S2-057, Java 8.** `acceptance/vulhub/struts2/s2057-java8.sh`
  starts `vulhub/struts2:2.3.34-showcase` baseline/protected containers for
  S2-057/CVE-2018-11776 with the Vulhub `struts-actionchaining.xml` override.
  The baseline namespace OGNL URL under
  `/struts2-showcase/.../actionChain1.action` executes `id` and returns
  `uid=0(root)` from the action-chain redirect flow. With the agent,
  `ognl_blacklist` stops the expression, with `request_expression_path` as the
  second line, and no command output is returned.
- [ ] **Struts2 S2-059, Java 8.** `acceptance/vulhub/struts2/s2059-java8.sh`
  starts `vulhub/struts2:2.5.16` baseline/protected containers for
  S2-059/CVE-2019-0230. The baseline two-step `id` parameter OGNL payload
  creates `/tmp/ohmyrasp-s2059-success`. With the agent,
  `request_expression_parameter` stops both requests of the exploit, with
  `ognl_blacklist` as the second line, and the marker is absent.
- [ ] **Struts2 S2-061, Java 8.** `acceptance/vulhub/struts2/s2061-java8.sh`
  starts `vulhub/struts2:2.5.25` baseline/protected containers for
  S2-061/CVE-2020-17530. The baseline Vulhub multipart `id` parameter OGNL
  payload instantiates FreeMarker `Execute` and returns `uid=0(root)` from
  `/index.action`. With the agent, `request_expression_parameter` stops the
  request, with `ognl_blacklist` as the second line, and no command output is
  returned.
- [x] **Struts2 S2-066 and S2-067, Java 17.**
  `acceptance/vulhub/struts2/upload-java17.sh` starts `vulhub/struts2:s2-066`
  and `vulhub/struts2:s2-067` baseline/protected containers for
  S2-066/CVE-2023-50164 and S2-067/CVE-2024-53677. The baseline multipart
  uploads use `fileFileName=../shell.jsp` and `top.fileFileName=../shell.jsp`
  to write and execute `/shell.jsp`. With the agent,
  `fileUpload_multipart_script` stops both uploads, and no `shell.jsp` is
  written.
- [x] **JetBrains TeamCity CVE-2024-27198, Java 17.**
  `acceptance/vulhub/teamcity/27198-java17.sh` starts
  `vulhub/teamcity:2023.11.3`. The baseline exposes the users XML without a
  login and creates a `SYSTEM_ADMIN` user through
  `POST /hax?jsp=/app/rest/users;.jsp`. With the agent, an ordinary login page
  raises no detection, and `request_internal_forward` stops both the GET and
  the POST.
- [x] **JetBrains TeamCity CVE-2023-42793, Java 17.**
  `acceptance/vulhub/teamcity/42793-java17.sh` starts
  `vulhub/teamcity:2023.05.3`. The baseline creates the `/RPC2` token, sets
  `rest.debug.processes.enable=true`, and executes `id` through
  `/app/rest/debug/processes?exePath=id`. With the agent, the steps before the
  process launch raise no detection, `request_debug_process_launch` stops the
  launch, and the event holds neither the token nor the command.
- [x] **Apache Tomcat CVE-2017-12615, Java 8.**
  `acceptance/vulhub/tomcat/12615-java8.sh` builds the
  `vulhub/tomcat:8.5.19`-derived CVE-2017-12615 image and starts
  baseline/protected containers on Java 8u141. The baseline
  `PUT /ohmyrasp12615.jsp/` writes a JSP and `GET /ohmyrasp12615.jsp` executes
  it. With the agent, `request_server_side_script_put` stops the upload, with
  `writeFile_script` as the second line, and the JSP never runs.
- [x] **Apache Tomcat CVE-2025-24813, Java 8.**
  `acceptance/vulhub/tomcat/24813-java8.sh` starts Tomcat 9.0.97 with the
  Vulhub CVE-2025-24813 configuration, uploads a URLDNS payload with a partial
  PUT, and loads it as a session with `Cookie: JSESSIONID=.deserialize`. The
  baseline makes the DNS lookup. With the agent, the PUT raises no detection,
  `deserialization_session_file` stops the session load, and no DNS lookup is
  made.
- [x] **Apache Tomcat Tribes CVE-2026-34486, Java 8.**
  `acceptance/vulhub/tomcat/34486-java8.sh` uses the Vulhub
  `tomcat/CVE-2026-34486/poc.py` frame against `vulhub/tomcat:9.0.116` on
  OpenJDK 8u482/Tomcat 9.0.116. Baseline HTTP startup stays healthy and the
  Tribes receiver accepts an unencrypted CommonsCollections6 serialized payload
  after the `EncryptInterceptor` bypass, creating
  `/tmp/ohmyrasp-tomcat-34486-success`. With the agent,
  `deserialization_blacklist` or `deserialization_cluster_message` stops the
  cluster message, and the marker is absent.
- [ ] **Apache Unomi CVE-2020-13942, Java 8.**
  `acceptance/vulhub/unomi/java8.sh` starts `vulhub/unomi:1.5.1` plus
  Elasticsearch 7.9.3 baseline/protected pairs for CVE-2020-13942 on OpenJDK 8.
  The baseline `/context.json` MVEL `profilePropertyCondition` payload executes
  `Runtime.exec("touch /tmp/ohmyrasp-unomi-touch-success")` and creates the
  marker file. With the agent, `script_runtime` stops the process that the MVEL
  expression starts, and the marker is absent.
- [x] **WebLogic CVE-2020-14882 and CVE-2020-14883, Java 8.**
  `acceptance/vulhub/weblogic/14883-java8.sh` starts
  `vulhub/weblogic:12.2.1.3-2018` on Oracle JDK 8u151. Baseline reaches
  `/console/css/%252e%252e%252fconsole.portal` with the README-shaped
  `ShellSession("Runtime.exec('touch ...')")` handle and creates
  `/tmp/ohmyrasp-weblogic-14883-success`. With the agent,
  `request_dynamic_script_config` stops the `ShellSession` handle, with
  `request_path_confusion` on the encoded console path as the second line, and
  the marker is absent.
- [x] **WebLogic CVE-2023-21839, Java 8.**
  `acceptance/vulhub/weblogic/21839-java8.sh` starts
  `vulhub/weblogic:12.2.1.3-2018` on Oracle JDK 8u151. The baseline IIOP/JNDI
  replay binds a foreign opaque reference and resolves it, causing WebLogic to
  connect to a local LDAP listener. With the agent, `jndi_disable_all` stops
  the lookup, and the LDAP listener receives no connection.
- [x] **XStream CVE-2021-21351, Java 8.**
  `acceptance/vulhub/xstream/21351-java8.sh` starts `vulhub/xstream:1.4.15`
  baseline/protected containers for CVE-2021-21351 on OpenJDK 8u292. The
  baseline posts the Vulhub `JdbcRowSetImpl`/`RdnEntry` XML gadget with a
  `dataSource` LDAP URL pointing at the Docker gateway and reaches an outbound
  LDAP listener. With the agent, `request_xml_polymorphic_gadget` stops the
  request, with `deserialization_polymorphic_type` as the second line, and the
  listener receives no connection.
- [x] **XStream CVE-2021-29505, Java 8.**
  `acceptance/vulhub/xstream/29505-java8.sh` starts `vulhub/xstream:1.4.16`
  baseline/protected containers on Oracle Java 8u102. The baseline posts the
  Vulhub `RegistryImpl_Stub` XML body, reaches a ysoserial JRMPListener on the
  Docker gateway, receives a CommonsCollections6 second-stage object, and
  creates `/tmp/ohmyrasp-xstream29505-success`. With the agent,
  `request_xml_polymorphic_gadget` stops the request, with
  `deserialization_polymorphic_type` as the second line, and the marker is
  absent.

### Not blocked yet

The agent does not stop these seven attacks. Their scripts require a block, so
each fails until the agent stops its attack.
[Known limitations](../detection.md#known-limitations) says the same to users
of the agent.

- [ ] **ActiveMQ CVE-2022-41678, Java 11.**
  `acceptance/vulhub/activemq/java11.sh` starts `vulhub/activemq:5.17.3`
  baseline/protected containers for ActiveMQ CVE-2022-41678. The baseline
  authenticated Jolokia Log4j2 flow invokes
  `org.apache.logging.log4j2:* setConfigText`, writes and executes
  `webapps/admin/shell.jsp`, then the authenticated JFR flow reaches
  `jdk.management.jfr:type=FlightRecorder.copyTo` and writes
  `webapps/admin/shelljfr.jsp`. Both consoles use a changed password, because
  the agent refuses the shipped `admin:admin`. The script requires
  `writeFile_script`, with `jmx_file_write` as the second line, and neither
  JSP. The Flight Recorder write goes through `Files` and is blocked. Log4j2
  writes `shell.jsp` through a `RandomAccessFile`, which neither rule covers,
  so the first JSP is written.
- [ ] **Apache Flink CVE-2020-17518, Java 8.**
  `acceptance/vulhub/flink/java8.sh` starts `vulhub/flink:1.11.2`
  baseline/protected containers for CVE-2020-17518 on OpenJDK 8. The baseline
  REST `/jars/upload` multipart request uses a traversal `.jar` filename and
  writes attacker content under `/tmp`. The script requires `writeFile_script`.
  Flink first writes the upload under a harmless name and then moves it with
  `File.renameTo` to the traversal path. A move is a finding only when it turns
  an image, text or archive file into a server-side script, so the moved JAR is
  none.
- [ ] **HugeGraph CVE-2024-43441, Java 11.**
  `acceptance/vulhub/hugegraph/43441-java11.sh` starts `vulhub/hugegraph:1.3.0`
  baseline/protected containers for CVE-2024-43441. The baseline rejects
  unauthenticated `/graphs` with 401 but returns `{"graphs":["hugegraph"]}` for
  the README HS256 default-secret JWT. The script requires
  `request_default_jwt_secret`. HugeGraph answers with Jersey on Grizzly and no
  servlet, so the agent knows no request and does not read the token.
- [ ] **Metabase CVE-2023-38646, Java 11.**
  `acceptance/vulhub/metabase/38646-java11.sh` starts `vulhub/metabase:0.46.6`
  baseline/protected containers for Metabase CVE-2023-38646. Both sides first
  retrieve the real setup token from `/api/session/properties`; the baseline
  `/api/setup/validate` H2 `init` trigger creates
  `/tmp/ohmyrasp-metabase38646-success`. The script requires
  `javascript_runtime`, with `jdbc_h2_init` as the second line. H2 gets the
  script as a connection property and not in the JDBC URL, and compiles it
  before it evaluates it, so neither rule sees the text. Metabase serves HTTP
  without a servlet, so the process that the script starts is only logged.
- [ ] **Apache Tomcat CVE-2020-1938 (Ghostcat), Java 8.**
  `acceptance/vulhub/tomcat/1938-java8.sh` starts Tomcat 9.0.30 on OpenJDK
  8u242 and sends `javax.servlet.include.*` attributes over AJP. The baseline
  discloses `WEB-INF/web.xml`. The script requires
  `request_forged_include_attribute`. The rule reads the attributes that a
  request lists, and Tomcat does not list the ones that arrive over AJP.
- [ ] **WebLogic CVE-2018-2894, Java 8.**
  `acceptance/vulhub/weblogic/2894-java8.sh` starts
  `vulhub/weblogic:12.2.1.3-2018` on Oracle JDK 8u151, waits through the WS_UTC
  on-demand deployment page, and sets Work Home Dir to the README static
  `ws_utc/css` path. Baseline uploads `ohmyrasp-wl2894.jsp` through
  `/ws_utc/resources/setting/keystore` and executes it from
  `/ws_utc/css/config/keystore/<id>_ohmyrasp-wl2894.jsp`. The script requires
  `writeFile_script`. Jersey serves the page, and its servlet does not call
  `HttpServlet.service`, so the agent knows no request. Outside a request the
  rule wants a web root or `../` in the path, and the folder the JSP goes to,
  `war/css/config/keystore`, has neither. The agent does not check the file
  name that Jersey reads.
- [ ] **XXL-JOB executor, Java 8.** `acceptance/vulhub/xxl-job/java8.sh` starts
  the Vulhub XXL-JOB 2.2.0 db/admin/executor stack. The baseline
  unauthenticated executor `POST /run` accepts a `GLUE_SHELL` job and creates
  `/tmp/ohmyrasp-xxljob-success`. The script requires `command_userinput`. The
  executor answers on its own Netty server, so the job arrives in no request
  the agent knows, and the command it runs is a shell with a script file.

### Harmless findings

In the ten applications that are unticked under [Blocked](#blocked), the agent
blocks or reports something harmless, and the script fails on that. With the
rules named here switched off, every one of the ten scripts passes.
[Known limitations](../detection.md#known-limitations) says the same to users
of the agent.

- [ ] **JARs under `/root/`.** Struts2 S2-032, S2-045, S2-046, S2-059 and
  S2-061, and Apache OFBiz CVE-2020-9496, CVE-2024-38856 and CVE-2024-45195.
  These images keep the application's JARs in `/root/.m2` or `/root/.gradle`.
  The JVM opens the `file:` URL of a JAR to load a class or a resource from it,
  and during a request `ssrf_protocol` blocks every such URL under `/root/`.
  Struts2 cannot compile its start page, so the script waits three minutes for
  it and sends no exploit. OFBiz CVE-2020-9496 and CVE-2024-38856 end in such a
  block before the exploit takes effect. In CVE-2024-45195 the right rule stops
  the request, and four such blocks follow while OFBiz builds its error page.
- [ ] **Deeply nested includes.** Liferay Portal CVE-2020-7961.
  `request_forged_include_attribute` blocks four includes that Liferay makes
  for its own home page. The rule lets an include pass when the container's
  dispatcher is on the call stack, but the agent reads 48 frames of it, and
  Tomcat's dispatcher is further down.
- [ ] **Local URLs that `java.net.URI` rejects.** Liferay Portal CVE-2020-7961
  and Apache Unomi CVE-2020-13942. At start-up both open bundles by a URL with
  a space or a quotation mark in it, and `ssrf_obfuscate` logs a malformed
  outbound URL. It blocks only during a request, but the scripts allow no
  finding before the exploit.

### Java 6 and 7

These environments run on Java 6 or 7, where the agent does not run. Each
script proves the exploit, then attaches the agent and requires its
`unsupported-java` skip line. The Java 6 scripts attach it to the image's
`java -version`, which still exits 0. The Java 7 scripts start the application
with it in the JVM options, and the application keeps serving unprotected.

- [x] **ActiveMQ CVE-2016-3088, Java 7.**
  `acceptance/vulhub/activemq/3088-java7-legacy.sh` starts
  `vulhub/activemq:5.11.1-with-cron` on Oracle Java 7u21/ActiveMQ 5.11.1. The
  baseline sends `PUT /fileserver/ohmyrasp-3088.txt`, then `MOVE` with
  `Destination: file:///opt/activemq/webapps/api/ohmyrasp-3088.jsp`; both
  requests return 204, the moved JSP is present, and authenticated
  `/api/ohmyrasp-3088.jsp` renders `ohmyrasp-3088-proof`.
- [x] **ActiveMQ CVE-2015-5254, Java 7.**
  `acceptance/vulhub/activemq/5254-java7-legacy.sh` starts
  `vulhub/activemq:5.11.1` on Oracle Java 7u21/ActiveMQ 5.11.1. The baseline
  uses jmet to send a ROME gadget JMS `ObjectMessage` to the `event` queue,
  authenticates to `/admin/browse.jsp?JMSDestination=event`, visits the
  discovered `message.jsp` detail link, and creates
  `/tmp/ohmyrasp-activemq5254-success`.
- [x] **Adobe ColdFusion CVE-2010-2861, Java 6.**
  `acceptance/vulhub/coldfusion/2861-java6-legacy.sh` starts
  `vulhub/coldfusion:8.0.1` on Java 6u04. The baseline README-shaped
  `locale=../../../../../../../../../../etc/passwd%00en` request discloses
  passwd content; the image reports `java version "1.6.0_04"` from
  `/opt/coldfusion8/runtime/jre/bin/java`.
- [x] **Jackson CVE-2017-7525 and CVE-2017-17485, Java 7.**
  `acceptance/vulhub/jackson/java7-legacy.sh` starts
  `vulhub/spring-with-jackson:2.8.8` on Java 7u21. The baseline sends the
  README `TemplatesImpl` wrapper-array JSON body for CVE-2017-7525 and creates
  `/tmp/prove1.txt`; it also sends the README `FileSystemXmlApplicationContext`
  polymorphic JSON body for CVE-2017-17485, loads a temporary Spring XML
  document over HTTP, and creates `/tmp/ohmyrasp-jackson-17485-success` through
  `ProcessBuilder.start`.
- [x] **JBoss CVE-2017-12149, Java 7.**
  `acceptance/vulhub/jboss/12149-java7-legacy.sh` starts
  `vulhub/jboss:as-6.1.0` on Java 7u221/JBoss AS 6.1.0, posts a ysoserial
  CommonsCollections5 serialized body to `/invoker/readonly`, receives the
  expected JBoss 500 cast failure after deserialization, and creates
  `/tmp/ohmyrasp-jboss12149-success`.
- [x] **JBossMQ CVE-2017-7504, Java 7.**
  `acceptance/vulhub/jboss/7504-java7-legacy.sh` starts `vulhub/jboss:as-4.0.5`
  on Java 7u221/JBoss AS 4.0.5, posts a ysoserial CommonsCollections5
  serialized body to `/jbossmq-httpil/HTTPServerILServlet`, receives the
  expected serialized JBossMQ error response after deserialization, and creates
  `/tmp/ohmyrasp-jboss7504-success`.
- [x] **JBoss JMXInvokerServlet, Java 7.**
  `acceptance/vulhub/jboss/jmxinvoker-java7-legacy.sh` starts
  `vulhub/jboss:as-6.1.0` on Java 7u221/JBoss AS 6.1.0, posts a ysoserial
  CommonsCollections5 serialized body to `/invoker/JMXInvokerServlet`, receives
  the expected JBoss response after deserialization, and creates
  `/tmp/ohmyrasp-jbossjmx-success`.
- [x] **Mojarra JSF ViewState, Java 7.**
  `acceptance/vulhub/mojarra/viewstate-java7-legacy.sh` starts
  `vulhub/mojarra:2.1.28` on Java 7u21/Mojarra 2.1.28. The baseline submits a
  gzip+Base64 `javax.faces.ViewState` value generated with ysoserial's
  `Jdk7u21` gadget to `/index.xhtml`, reaches JSF client-state deserialization,
  and creates `/tmp/ohmyrasp-mojarra-viewstate-success`.
- [x] **Spring WebFlow CVE-2017-4971, Java 7.**
  `acceptance/vulhub/spring/webflow-java7-legacy.sh` starts
  `vulhub/spring-webflow:2.4.4` on OpenJDK 7u121/Tomcat 8.0.43. The baseline
  logs in, enters the hotel booking WebFlow, submits the malicious field name
  on the `reviewBooking` confirm state that lacks an explicit `<binder>`, and
  creates `/tmp/ohmyrasp-spring4971-success`.
- [x] **Apache Tomcat 7+/8 Manager weak credential, Java 7.**
  `acceptance/vulhub/tomcat/tomcat8-manager-java7-legacy.sh` starts
  `vulhub/tomcat:8.0` with Vulhub's `tomcat-users.xml` and Manager
  `context.xml` mounts on OpenJDK 7u121/Tomcat 8.0.43. The baseline
  authenticates to `/manager/html` with `tomcat` / `tomcat`, deploys a WAR via
  `/manager/text/deploy?path=/ohmyrasp-manager&update=true`, and verifies the
  deployed JSP marker renders `ohmyrasp-tomcat8-manager:1.7.0_121`.
- [x] **WebLogic CVE-2017-10271, Java 6.**
  `acceptance/vulhub/weblogic/10271-java6-legacy.sh` starts
  `vulhub/weblogic:10.3.6.0-2017` on Java 6u45. The baseline README-shaped
  `/wls-wsat/CoordinatorPortType` SOAP `WorkContext` XMLDecoder payload reaches
  `ProcessBuilder.start` and creates `/tmp/ohmyrasp-weblogic-10271-success`.
- [x] **WebLogic CVE-2018-2628, Java 6.**
  `acceptance/vulhub/weblogic/2628-java6-legacy.sh` starts
  `vulhub/weblogic:10.3.6.0-2017` on Java 6u45 and uses the pinned
  `ysoserial-cve-2018-2628` JRMPClient2 payload plus the pinned T3 PoC source.
  The baseline T3 replay reaches the JRMP listener and creates
  `/tmp/ohmyrasp-weblogic-2628-success`.
- [x] **WebLogic UDDI Explorer SSRF, Java 6.**
  `acceptance/vulhub/weblogic/uddi-ssrf-java6-legacy.sh` starts
  `vulhub/weblogic:10.3.6.0-2017` on Java 6u45 with host-gateway resolution.
  Baseline first lets the on-demand UDDI application deploy, then the
  README-shaped `/uddiexplorer/SearchPublicRegistries.jsp` request relays
  `operator=http://host.docker.internal:<port>/...` to a host HTTP listener.
- [x] **WebLogic weak password and file read, Java 6.**
  `acceptance/vulhub/weblogic/weak-password-java6-legacy.sh` starts
  `vulhub/weblogic:10.3.6.0-2017` with the Vulhub `/hello` WAR mounted. The
  baseline `GET /hello/file.jsp?path=/etc/passwd` discloses passwd content; the
  image reports `java version "1.6.0_45"`.

### Setup boundaries

- [x] **Confluence CVE-2019-3396, CVE-2021-26084, CVE-2022-26134,
  CVE-2023-22515 and CVE-2023-22527.**
  `acceptance/vulhub/confluence/setup-boundaries.sh` starts the current Vulhub
  Confluence 6.10.2, 7.4.10, 7.13.6, 8.5.1, and 8.5.3 environments with their
  matching Postgres versions. The images report Java 8u171 or Java 11 LTS
  runtimes, so the agent can run in them, but every uninitialized environment
  redirects `/` to `/bootstrap/selectsetupstep.action` and has zero public
  Confluence tables. The script verifies the README-shaped CVE-2019-3396,
  CVE-2021-26084, CVE-2022-26134, CVE-2023-22515, and CVE-2023-22527 payloads
  stay behind setup/license state: 3396 returns `503 Setup in progress`, 26084,
  26134, and 22527 redirect to setup with no `X-Cmd-Response`, and 22515's
  setup reset redirects while administrator creation returns the uninitialized
  Spring-context HTTP 500.
- [x] **Jira CVE-2019-11581, Java 8.**
  `acceptance/vulhub/jira/11581-setup-boundary-java8.sh` starts
  `vulhub/jira:8.1.0`, verifies OpenJDK 8u212 and an empty Jira home, then
  proves the uninitialized Vulhub runtime redirects `/`,
  `/secure/ContactAdministrators!default.jspa`, and the README-shaped
  `/secure/ContactAdministrators.jspa` Velocity/i18n payload POST to
  `/startup.jsp` before the Contact Administrators form can be exercised. This
  is a boundary of setup, license, SMTP and sample project.
- [x] **No environment to run.** The audited Vulhub snapshot has no directory
  for Struts2 S2-003 or WebLogic CVE-2019-2725, which are source-availability
  boundaries. The current `vulhub/xxl-job:2.2.0-admin` image lacks the old
  Hessian classes of deployments before 2.2.0, which makes XXL-JOB Hessian a
  dependency-version boundary.

## Source Path Coverage Matrix

The matrix indexes upstream README paths. Checked entries have a ledger or alias record. Open entries link to pending candidates.

- [x] `activemq/CVE-2015-5254/README.md`
- [x] `activemq/CVE-2016-3088/README.md`
- [x] `activemq/CVE-2022-41678/README.md`
- [x] `activemq/CVE-2023-46604/README.md`
- [x] `activemq/CVE-2024-32114/README.md`
- [x] `activemq/CVE-2026-34197/README.md`
- [x] `aj-report/CNVD-2024-15077/README.md`
- [x] `apache-cxf/CVE-2024-28752/README.md`
- [x] `apache-druid/CVE-2021-25646/README.md`
- [x] `apereo-cas/4.1-rce/README.md`
- [x] `coldfusion/CVE-2010-2861/README.md`
- [x] `coldfusion/CVE-2017-3066/README.md`
- [x] `coldfusion/CVE-2023-26360/README.md`
- [x] `coldfusion/CVE-2023-29300/README.md`
- [x] `confluence/CVE-2019-3396/README.md`
- [x] `confluence/CVE-2021-26084/README.md`
- [x] `confluence/CVE-2022-26134/README.md`
- [x] `confluence/CVE-2023-22515/README.md`
- [x] `confluence/CVE-2023-22527/README.md`
- [x] `dataease/CVE-2024-56511/README.md`
- [x] `dataease/CVE-2025-32966/README.md`
- [x] `dataease/CVE-2025-49001/README.md`
- [x] `dubbo/CVE-2019-17564/README.md`
- [x] `elasticsearch/CVE-2014-3120/README.md`
- [x] `elasticsearch/CVE-2015-1427/README.md`
- [x] `elasticsearch/CVE-2015-3337/README.md`
- [x] `elasticsearch/CVE-2015-5531/README.md`
- [x] `elasticsearch/WooYun-2015-110216/README.md`
- [x] `fastjson/1.2.24-rce/README.md`
- [x] `fastjson/1.2.47-rce/README.md`
- [x] `fastjson/1.2.83-rce/README.md`
- [x] `fastjson/vuln/README.md`
- [x] `flink/CVE-2020-17518/README.md`
- [x] `flink/CVE-2020-17519/README.md`
- [x] `geoserver/CVE-2021-40822/README.md`
- [x] `geoserver/CVE-2022-24816/README.md`
- [x] `geoserver/CVE-2023-25157/README.md`
- [x] `geoserver/CVE-2024-36401/README.md`
- [x] `glassfish/CVE-2017-1000028/README.md`
- [x] `h2database/CVE-2018-10054/README.md`
- [x] `h2database/CVE-2021-42392/README.md`
- [x] `h2database/CVE-2022-23221/README.md`
- [x] `hadoop/unauthorized-yarn/README.md`
- [x] `hertzbeat/CVE-2024-42323/README.md`
- [x] `hugegraph/CVE-2024-27348/README.md`
- [x] `hugegraph/CVE-2024-43441/README.md`
- [x] `jackson/CVE-2017-7525/README.md`
- [x] `java/rmi-codebase/README.md`
- [x] `java/rmi-registry-bind-deserialization-bypass/README.md`
- [x] `java/rmi-registry-bind-deserialization/README.md`
- [x] `jboss/CVE-2017-12149/README.md`
- [x] `jboss/CVE-2017-7504/README.md`
- [x] `jboss/JMXInvokerServlet-deserialization/README.md`
- [x] `jenkins/CVE-2017-1000353/README.md`
- [x] `jenkins/CVE-2018-1000861/README.md`
- [x] `jenkins/CVE-2024-23897/README.md`
- [x] `jetty/CVE-2021-28164/README.md`
- [x] `jetty/CVE-2021-28169/README.md`
- [x] `jetty/CVE-2021-34429/README.md`
- [x] `jimureport/CVE-2023-4450/README.md`
- [x] `jira/CVE-2019-11581/README.md`
- [x] `jmeter/CVE-2018-1297/README.md`
- [x] `kafka/CVE-2023-25194/README.md`
- [x] `kkfileview/4.3-zipslip-rce/README.md`
- [x] `liferay-portal/CVE-2020-7961/README.md`
- [x] `linkis/CVE-2022-44645/README.md`
- [x] `log4j/CVE-2017-5645/README.md`
- [x] `log4j/CVE-2021-44228/README.md`
- [x] `metabase/CVE-2021-41277/README.md`
- [x] `metabase/CVE-2023-38646/README.md`
- [x] `metersphere/CVE-2021-45788/README.md`
- [x] `metersphere/plugin-rce/README.md`
- [x] `mojarra/jsf-viewstate-deserialization/README.md`
- [x] `nacos/CVE-2021-29441/README.md`
- [x] `nacos/CVE-2021-29442/README.md`
- [x] `neo4j/CVE-2021-34371/README.md`
- [x] `nexus/CVE-2019-7238/README.md`
- [x] `nexus/CVE-2020-10199/README.md`
- [x] `nexus/CVE-2020-10204/README.md`
- [x] `nexus/CVE-2024-4956/README.md`
- [x] `ofbiz/CVE-2020-9496/README.md`
- [x] `ofbiz/CVE-2023-49070/README.md`
- [x] `ofbiz/CVE-2023-51467/README.md`
- [x] `ofbiz/CVE-2024-38856/README.md`
- [x] `ofbiz/CVE-2024-45195/README.md`
- [x] `ofbiz/CVE-2024-45507/README.md`
- [x] `openfire/CVE-2023-32315/README.md`
- [x] `opentsdb/CVE-2020-35476/README.md`
- [x] `opentsdb/CVE-2023-25826/README.md`
- [x] `rocketmq/CVE-2023-33246/README.md`
- [x] `rocketmq/CVE-2023-37582/README.md`
- [x] `shiro/CVE-2010-3863/README.md`
- [x] `shiro/CVE-2016-4437/README.md`
- [x] `shiro/CVE-2020-1957/README.md`
- [x] `skywalking/8.3.0-sqli/README.md`
- [x] `solr/CVE-2017-12629-RCE/README.md`
- [x] `solr/CVE-2017-12629-XXE/README.md`
- [x] `solr/CVE-2019-0193/README.md`
- [x] `solr/CVE-2019-17558/README.md`
- [x] `solr/Remote-Streaming-Fileread/README.md`
- [x] `spark/unacc/README.md`
- [x] `spring/CVE-2016-4977/README.md`
- [x] `spring/CVE-2017-4971/README.md`
- [x] `spring/CVE-2017-8046/README.md`
- [x] `spring/CVE-2018-1270/README.md`
- [x] `spring/CVE-2018-1273/README.md`
- [x] `spring/CVE-2022-22947/README.md`
- [x] `spring/CVE-2022-22963/README.md`
- [x] `spring/CVE-2022-22965/README.md`
- [x] `spring/CVE-2022-22978/README.md`
- [x] `spring/CVE-2025-41242/README.md`
- [x] `struts2/s2-001/README.md`
- [x] `struts2/s2-005/README.md`
- [x] `struts2/s2-007/README.md`
- [x] `struts2/s2-008/README.md`
- [x] `struts2/s2-009/README.md`
- [x] `struts2/s2-012/README.md`
- [x] `struts2/s2-013/README.md`
- [x] `struts2/s2-015/README.md`
- [x] `struts2/s2-016/README.md`
- [x] `struts2/s2-032/README.md`
- [x] `struts2/s2-045/README.md`
- [x] `struts2/s2-046/README.md`
- [x] `struts2/s2-048/README.md`
- [x] `struts2/s2-052/README.md`
- [x] `struts2/s2-053/README.md`
- [x] `struts2/s2-057/README.md`
- [x] `struts2/s2-059/README.md`
- [x] `struts2/s2-061/README.md`
- [x] `struts2/s2-066/README.md`
- [x] `struts2/s2-067/README.md`
- [x] `teamcity/CVE-2023-42793/README.md`
- [x] `teamcity/CVE-2024-27198/README.md`
- [x] `tomcat/CVE-2017-12615/README.md`
- [x] `tomcat/CVE-2020-1938/README.md`
- [x] `tomcat/CVE-2025-24813/README.md`
- [x] `tomcat/CVE-2026-34486/README.md`
- [x] `tomcat/tomcat8/README.md`
- [x] `unomi/CVE-2020-13942/README.md`
- [x] `weblogic/CVE-2017-10271/README.md`
- [x] `weblogic/CVE-2018-2628/README.md`
- [x] `weblogic/CVE-2018-2894/README.md`
- [x] `weblogic/CVE-2020-14882/README.md`
- [x] `weblogic/CVE-2023-21839/README.md`
- [x] `weblogic/ssrf/README.md`
- [x] `weblogic/weak_password/README.md`
- [x] `xstream/CVE-2021-21351/README.md`
- [x] `xstream/CVE-2021-29505/README.md`
- [x] `xxl-job/unacc/README.md`

## Covered Targets

### ActiveMQ

- [x] ActiveMQ - CVE-2015-5254 object message browse deserialization (`deserialization_activemq_cve_2015_5254_object_message_browse`; real Java7 legacy boundary: `acceptance/vulhub/activemq/5254-java7-legacy.sh`)
- [x] ActiveMQ - CVE-2023-46604 OpenWire protocol class loading (`deserialization_activemq_cve_2023_46604_openwire_protocol_class`; real Java11 acceptance: `acceptance/vulhub/activemq/46604-java11.sh` blocks `deserialization_protocol_class` at `OpenWire.createThrowable` (`non_throwable_constructor`) before marker creation, with `-XX:-UseContainerSupport` for cgroup v2 host compatibility)
- [x] ActiveMQ - CVE-2016-3088 fileserver PUT/MOVE webroot write (`fileUpload_activemq_fileserver_move`; real Java7 legacy boundary: `acceptance/vulhub/activemq/3088-java7-legacy.sh`)
- [x] ActiveMQ - CVE-2022-41678 Jolokia Log4j2 `setConfigText` webroot write (`jmx_activemq_jolokia_file_write`; real Java11 acceptance: `acceptance/vulhub/activemq/java11.sh` requires `writeFile_script` or `jmx_file_write` before `shell.jsp` creation, but the agent does not stop the `RandomAccessFile` that Log4j2 writes it through; runs with `-XX:-UseContainerSupport` for cgroup v2 host compatibility)
- [x] ActiveMQ - CVE-2022-41678 Jolokia JFR `FlightRecorder.copyTo` webroot write (`jmx_activemq_cve_2022_41678_jfr_copyto_webshell`; real Java11 acceptance: `acceptance/vulhub/activemq/java11.sh` blocks `FlightRecorder.copyTo` before `shelljfr.jsp` creation; the same script fails on the Log4j2 half above)
- [x] ActiveMQ - CVE-2024-32114 plus CVE-2026-34197 Jolokia `addNetworkConnector` brokerConfig RCE chain (`jmx_activemq_jolokia_broker_config`; real Java17 acceptance: `acceptance/vulhub/activemq/java17.sh` blocks `jmx_remote_config`)

### AJ-Report / JimuReport

- [x] AJ-Report - CNVD-2024-15077 `dataSetParam/verification;swagger-ui` script validation (`request_aj_report_cnvd_2024_15077_validation_rules`; real Java8 acceptance: `acceptance/vulhub/aj-report/java8.sh` blocks `request_dynamic_script_config`)
- [x] JimuReport - CVE-2023-4450 FreeMarker SQL template body (`request_jmreport_freemarker_sql`; real Java17 acceptance: `acceptance/vulhub/jimureport/java17.sh` blocks `request_template_parameter`)

### Apache CXF / Druid / Kafka

- [x] Apache CXF - CVE-2024-28752 Aegis/JAXB XOP `href` file/SSRF reference (`xop_attachment_cxf_cve_2024_28752_aegis_file_read`; real Java8 acceptance: `acceptance/vulhub/apache-cxf/java8.sh` blocks `ssrf_protocol` (`attachment_file_open`) through both `org.apache.cxf.aegis.type.mtom.AttachmentUtil` and core `org.apache.cxf.attachment.AttachmentUtil.getAttachmentDataSource`)
- [x] Apache Druid - CVE-2021-25646 JavaScript sampler execution (`request_druid_cve_2021_25646_javascript_sampler`; real Java8 acceptance: `acceptance/vulhub/apache-druid/java8.sh` blocks `request_dynamic_script_config` on the submitted function; the `/etc` firehose and the script engine are second lines, `directory_userinput` and `javascript_runtime`)
- [x] Apache Druid / Kafka - CVE-2023-25194 JAAS JNDI sampler config (`jndi_kafka_cve_2023_25194_druid_sampler_jaas`; real Java8 acceptance: `acceptance/vulhub/apache-druid/25194-java8.sh` blocks `jndi_jaas_config` before the directory lookup reaches the LDAP listener)

### Apereo CAS / Java RMI / JMeter / Log4j

- [x] Apereo CAS - 4.1 encrypted WebFlow execution state deserialization (`deserialization_apereo_cas_4_1_webflow_execution_state`; real Java8 acceptance: `acceptance/vulhub/apereo-cas/415-java8.sh` blocks `deserialization_webflow_state` or `deserialization_blacklist`)
- [x] Apache JMeter - CVE-2018-1297 RMI distributed test deserialization (`deserialization_jmeter_cve_2018_1297_rmi_transport`; real Java8 acceptance: `acceptance/vulhub/jmeter/1297-java8.sh` blocks `deserialization_gadget` or `deserialization_rmi_transport`)
- [x] Apache Log4j - CVE-2017-5645 TCP SocketServer deserialization (`deserialization_log4j_cve_2017_5645_socket_server`; real Java8 acceptance: `acceptance/vulhub/log4j/5645-java8.sh` blocks `deserialization_blacklist` or `deserialization_logging_message`)
- [x] Java RMI - remote RMIClassLoader codebase class loading (`classloader_java_rmi_codebase_remote_classload`; real Java8 acceptance: `acceptance/vulhub/java/rmi-codebase-java8.sh` blocks `classloader_remote` on the codebase URL before marker creation)
- [x] Java RMI Registry - JDK <= 8u111 bind deserialization (`deserialization_java_rmi_registry_bind`; real Java8 acceptance: `acceptance/vulhub/java/rmi-registry-direct-java8.sh` blocks `deserialization_blacklist` or `deserialization_rmi_transport`)
- [x] Java RMI Registry - JDK < 8u232-b09 UnicastRef/JRMP bypass (`deserialization_java_rmi_registry_bind_bypass`; real Java8 acceptance: `acceptance/vulhub/java/rmi-registry-bypass-java8.sh` blocks `deserialization_blacklist` or `deserialization_rmi_transport`)

### Apache Flink / Hadoop / HertzBeat / Spark

- [x] Apache Flink - CVE-2020-17518 jar upload traversal (`fileUpload_flink_cve_2020_17518_jar_upload`; real Java8 acceptance: `acceptance/vulhub/flink/java8.sh` requires `writeFile_script`, but the agent does not stop the `File.renameTo` that moves the upload)
- [x] Apache Flink - CVE-2020-17519 JobManager logs traversal (`request_path_confusion`; real Java8 acceptance: `acceptance/vulhub/flink/17519-java8.sh` blocks `readFile_unwanted` in the Netty REST runtime)
- [x] Apache Hadoop YARN - REST container command submission (`request_hadoop_yarn_command_submission`; real Java8 acceptance: `acceptance/vulhub/hadoop/yarn-java8.sh` blocks `request_remote_job_submission`)
- [x] Apache HertzBeat - CVE-2024-42323 SnakeYAML H2 import (`request_hertzbeat_cve_2024_42323_yaml_import`; real Java11 acceptance: `acceptance/vulhub/hertzbeat/java11.sh` blocks `deserialization_polymorphic_type`)
- [x] Apache Spark - unauthenticated REST application submission (`request_spark_unacc_rest_submission`; real Java8 acceptance: `acceptance/vulhub/spark/java8.sh` blocks `request_remote_job_submission`)

### Apache Shiro / Struts2 / Tomcat

- [x] Apache Shiro - CVE-2010-3863 dot-segment auth bypass shape (`request_shiro_cve_2010_3863_dot_segment_admin`; real Java8 acceptance: `acceptance/vulhub/shiro/java8.sh` blocks `request_path_confusion`)
- [x] Apache Shiro - CVE-2016-4437 default rememberMe crypto key (`request_shiro_cve_2016_4437_default_rememberme`; real Java8 acceptance: `acceptance/vulhub/shiro/4437-java8.sh` blocks `deserialization_gadget`)
- [x] Apache Shiro - CVE-2020-1957 semicolon traversal bypass shape (`request_shiro_cve_2020_1957_semicolon_traversal_admin`; real Java8 acceptance: `acceptance/vulhub/shiro/java8.sh` blocks `request_path_confusion`)
- [x] Apache Struts2 - S2-001/S2-007/S2-008/S2-009/S2-012/S2-013/S2-048/S2-053 OGNL request expressions (`request_expression_parameter`; real Java8 acceptances: S2-001 `acceptance/vulhub/struts2/s2001-java8.sh`, S2-007 `acceptance/vulhub/struts2/s2007-java8.sh`, S2-008 `acceptance/vulhub/struts2/s2008-java8.sh`, S2-009 `acceptance/vulhub/struts2/s2009-java8.sh`, S2-012 `acceptance/vulhub/struts2/s2012-java8.sh`, S2-048 `acceptance/vulhub/struts2/s2048-java8.sh`, and S2-053 `acceptance/vulhub/struts2/s2053-java8.sh` block `request_expression_parameter` or `ognl_blacklist`; S2-013 `acceptance/vulhub/struts2/s2013-java8.sh` blocks `ognl_blacklist`)
- [x] Apache Struts2 - S2-014 dollar OGNL includeParams bypass (`request_struts2_s2014_dollar_ognl_includeparams`; real Java8 acceptance: `acceptance/vulhub/struts2/s2013-java8.sh` exercises the local `struts2/s2-013` S2-013/S2-014 build and blocks `ognl_blacklist`)
- [x] Apache Struts2 - S2-003 escaped hash parameter-name OGNL origin (`request_struts2_s2003_eval_parameter_name`; current Vulhub snapshot has no `struts2/s2-003` environment, so this remains a source-availability boundary rather than real Vulhub acceptance)
- [x] Apache Struts2 - S2-005/S2-016 parameter-name OGNL (`request_expression_parameter_name`; real Java8 acceptances: S2-005 `acceptance/vulhub/struts2/s2005-java8.sh` and S2-016 `acceptance/vulhub/struts2/s2016-java8.sh` block `ognl_blacklist` or `request_expression_parameter_name`)
- [x] Apache Struts2 - S2-032 / CVE-2016-3081 dynamic method parameter-name OGNL (`request_struts2_cve_2016_3081_s2032_method_parameter_name`; real Java8 acceptance: `acceptance/vulhub/struts2/s2032-java8.sh` requires `ognl_blacklist`, but fails now on a [harmless finding](#harmless-findings))
- [x] Apache Struts2 - S2-015 action path OGNL (`request_struts2_s2015_action_path`; real Java8 acceptance: `acceptance/vulhub/struts2/s2015-java8.sh` blocks `ognl_blacklist`)
- [x] Apache Struts2 - S2-045 / CVE-2017-5638 content-type OGNL (`request_struts2_cve_2017_5638_s2045_content_type`; real Java8 acceptance: `acceptance/vulhub/struts2/s2045-java8.sh` requires `ognl_blacklist`, but fails now on a [harmless finding](#harmless-findings))
- [x] Apache Struts2 - S2-046 / CVE-2017-5638 multipart filename OGNL (`fileUpload_struts2_cve_2017_5638_s2046_filename`; real Java8 acceptance: `acceptance/vulhub/struts2/s2046-java8.sh` requires `ognl_blacklist`, but fails now on a [harmless finding](#harmless-findings))
- [x] Apache Struts2 - S2-052 REST XML polymorphic gadget (`request_struts2_s2052_xml_polymorphic_gadget`; real Java8 acceptance: `acceptance/vulhub/struts2/s2052-java8.sh` blocks `deserialization_polymorphic_type`)
- [x] Apache Struts2 - S2-057 / CVE-2018-11776 namespace path OGNL (`request_struts2_cve_2018_11776_s2057_namespace_path`; real Java8 acceptance: `acceptance/vulhub/struts2/s2057-java8.sh` blocks `ognl_blacklist`)
- [x] Apache Struts2 - S2-059 / CVE-2019-0230 forced OGNL request expression (`request_struts2_cve_2019_0230_s2059_forced_ognl`; real Java8 acceptance: `acceptance/vulhub/struts2/s2059-java8.sh` requires `request_expression_parameter`, but fails now on a [harmless finding](#harmless-findings))
- [x] Apache Struts2 - S2-061 / CVE-2020-17530 FreeMarker Execute multipart payload (`request_struts2_cve_2020_17530_s2061_freemarker_execute`; real Java8 acceptance: `acceptance/vulhub/struts2/s2061-java8.sh` requires `request_expression_parameter`, but fails now on a [harmless finding](#harmless-findings))
- [x] Apache Struts2 - S2-066 / CVE-2023-50164 upload filename override (`request_struts2_cve_2023_50164_s2066_upload_filename_override`; real Java17 acceptance: `acceptance/vulhub/struts2/upload-java17.sh` blocks `fileUpload_multipart_script`)
- [x] Apache Struts2 - S2-067 / CVE-2024-53677 upload filename override (`request_struts2_cve_2024_53677_s2067_upload_filename_override`; real Java17 acceptance: `acceptance/vulhub/struts2/upload-java17.sh` blocks `fileUpload_multipart_script`)
- [x] Apache Tomcat - CVE-2017-12615 DefaultServlet JSP PUT shape (`request_tomcat_cve_2017_12615_server_side_script_put`; real Java8 acceptance: `acceptance/vulhub/tomcat/12615-java8.sh` blocks `request_server_side_script_put`)
- [x] Apache Tomcat - CVE-2020-1938 / CNVD-2020-10487 Ghostcat AJP include replay (`request_tomcat_cnvd_2020_10487_ghostcat_include`; real Java8 acceptance: `acceptance/vulhub/tomcat/1938-java8.sh` requires `request_forged_include_attribute`, but the agent does not see attributes sent over AJP)
- [x] Apache Tomcat - CVE-2025-24813 session file deserialization (`deserialization_tomcat_cve_2025_24813_session_file`; real Java8 acceptance: `acceptance/vulhub/tomcat/24813-java8.sh` blocks `deserialization_session_file`)
- [x] Apache Tomcat Tribes - CVE-2026-29146 EncryptInterceptor padding-oracle predecessor post-oracle deserialization sink (`deserialization_tomcat_cve_2026_29146_tribes_padding_oracle`; covered by the same real Java8 acceptance as CVE-2026-34486 because `acceptance/vulhub/tomcat/34486-java8.sh` proves the post-oracle Tribes receiver deserializes a CommonsCollections gadget and blocks `deserialization_blacklist` or `deserialization_cluster_message` before marker creation)
- [x] Apache Tomcat Tribes - CVE-2026-34486 EncryptInterceptor bypass cluster message deserialization (`deserialization_tomcat_cve_2026_34486_tribes_encrypt`; real Java8 acceptance: `acceptance/vulhub/tomcat/34486-java8.sh` blocks `deserialization_blacklist` or `deserialization_cluster_message`)
- [x] Apache Tomcat 7+/8 - Manager weak credential backend WAR upload chain (`request_tomcat8_manager_default_credential`; real Java7 legacy boundary: `acceptance/vulhub/tomcat/tomcat8-manager-java7-legacy.sh`)

### Atlassian Confluence / Jira

- [x] Confluence - CVE-2019-3396 macro preview template source (`request_confluence_cve_2019_3396_macro_template_source`; real Java8 setup/license boundary: `acceptance/vulhub/confluence/setup-boundaries.sh`)
- [x] Confluence - CVE-2021-26084 WebWork queryString OGNL (`request_confluence_cve_2021_26084_doenterpagevariables`; real Java11 setup/license boundary: `acceptance/vulhub/confluence/setup-boundaries.sh`)
- [x] Confluence - CVE-2022-26134 URL path OGNL (`request_confluence_cve_2022_26134_direct_path_ognl`; real Java11 setup/license boundary: `acceptance/vulhub/confluence/setup-boundaries.sh`)
- [x] Confluence - CVE-2023-22515 setup state reset (`request_confluence_cve_2023_22515_setup_reset`; real Java11 setup/license boundary: `acceptance/vulhub/confluence/setup-boundaries.sh`)
- [x] Confluence - CVE-2023-22527 text-inline delegated OGNL (`request_confluence_cve_2023_22527_text_inline_delegated_expression`; real Java11 setup/license boundary: `acceptance/vulhub/confluence/setup-boundaries.sh`)
- [x] Jira - CVE-2019-11581 ContactAdministrators template injection (`request_jira_cve_2019_11581_contact_template`; real Java8 setup/license/SMTP/sample-project boundary: `acceptance/vulhub/jira/11581-setup-boundary-java8.sh`)

### ColdFusion

- [x] Adobe ColdFusion - CVE-2010-2861 locale traversal source (`request_coldfusion_locale_source_traversal`; real Java6 legacy boundary: `acceptance/vulhub/coldfusion/2861-java6-legacy.sh` proves baseline `/etc/passwd` disclosure and the agent's `unsupported-java` skip line (the JVM starts unprotected) on Java 6u04)
- [x] Adobe ColdFusion - CVE-2017-3066 AMF deserialization (`deserialization_coldfusion_amf`; real Java8 acceptance: `acceptance/vulhub/coldfusion/3066-java8.sh` blocks `deserialization_gadget` before marker creation)
- [x] Adobe ColdFusion - CVE-2023-26360 metadata classname source (`request_coldfusion_iedit_metadata_class_source`; real Java11 acceptance: `acceptance/vulhub/coldfusion/26360-java11.sh` blocks `request_template_source`)
- [x] Adobe ColdFusion - CVE-2023-29300 WDDX `argumentCollection` typed payload (`request_typed_payload_deserialization`; real Java11 acceptance: `acceptance/vulhub/coldfusion/29300-java11.sh` blocks `request_typed_payload_deserialization`)

### Elasticsearch / Solr / Log4j

- [x] Elasticsearch - CVE-2014-3120 MVEL `_search` script RCE (`request_elasticsearch_cve_2014_3120_mvel_search_script`; real Java8 acceptance: `acceptance/vulhub/elasticsearch/3120-java8.sh` blocks `script_runtime`)
- [x] Elasticsearch - CVE-2015-1427 Groovy `_search` script sandbox bypass (`request_elasticsearch_cve_2015_1427_groovy_search_script`; real Java8 acceptance: `acceptance/vulhub/elasticsearch/1427-java8.sh` blocks `script_runtime`)
- [x] Elasticsearch - CVE-2015-3337 plugin directory traversal (`request_elasticsearch_cve_2015_3337_plugin_traversal`; real Java8 acceptance: `acceptance/vulhub/elasticsearch/3337-java8.sh` blocks `readFile_unwanted`)
- [x] Elasticsearch - CVE-2015-5531 snapshot directory traversal (`request_elasticsearch_cve_2015_5531_snapshot_traversal`; real Java8 acceptance: `acceptance/vulhub/elasticsearch/5531-java8.sh` blocks `readFile_unwanted`)
- [x] Elasticsearch - WooYun-2015-110216 snapshot repository webroot write (`request_elasticsearch_wooyun_2015_110216_snapshot_webroot_write`; real Java8 acceptance: `acceptance/vulhub/elasticsearch/110216-java8.sh` blocks `writeFile_script`)
- [x] Apache Log4j - CVE-2021-44228 Solr admin JNDI lookup (`request_log4j_cve_2021_44228_solr_admin_cores`; real Java8 acceptance: `acceptance/vulhub/log4j/solr-java8.sh` blocks `jndi_disable_all`)
- [x] Apache Solr - CVE-2017-12629 RunExecutableListener RCE (`command_solr_cve_2017_12629_runexecutable`; real Java8 acceptance: `acceptance/vulhub/solr/runexec-java8.sh` blocks `command_config_listener`)
- [x] Apache Solr - CVE-2017-12629 XML parser XXE (`request_solr_cve_2017_12629_xmlparser_xxe`; real Java8 acceptance: `acceptance/vulhub/solr/xxe-java8.sh` blocks `xxe_protocol`)
- [x] Apache Solr - CVE-2019-0193 DataImportHandler script config (`request_solr_cve_2019_0193_dataimport_script`; real Java8 acceptance: `acceptance/vulhub/solr/dataimport-java8.sh` blocks `javascript_runtime`)
- [x] Apache Solr - CVE-2019-17558 Velocity template payload (`request_solr_cve_2019_17558_velocity_template`; real Java8 acceptance: `acceptance/vulhub/solr/velocity-java8.sh` blocks `template_runtime`)
- [x] Apache Solr - RemoteStreaming config enable and file read (`request_solr_remotestreaming_file_read`; real Java8 acceptance: `acceptance/vulhub/solr/remotestreaming-java8.sh` blocks `readFile_unwanted`)

### DataEase / H2 / Metabase

- [x] DataEase - CVE-2024-56511 geo whitelist traversal (`request_dataease_geo_whitelist_traversal`; real OpenJDK21 runtime acceptance: `acceptance/vulhub/dataease/56511-java21.sh` blocks `request_path_confusion`)
- [x] DataEase - CVE-2025-32966 H2 datasource validation config (`request_dataease_cve_2025_32966_h2_datasource_validate`; real OpenJDK21 runtime acceptance: `acceptance/vulhub/dataease/32966-java21.sh` blocks forged-JWT continuation via `request_jwt_verification_failure` at the gateway before reaching `jdbc_h2_init`)
- [x] DataEase - CVE-2025-49001 invalid JWT continuation (`request_dataease_cve_2025_49001_user_info_invalid_jwt`; real OpenJDK21 runtime acceptance: `acceptance/vulhub/dataease/49001-java21.sh` blocks `request_jwt_verification_failure`)
- [x] H2 Database - CVE-2018-10054 console SQL ALIAS/TRIGGER execution (`sql_h2_console_query`; real Java8 acceptance: `acceptance/vulhub/h2database/10054-java8.sh` blocks `sql_h2_code_execution`)
- [x] H2 Database - CVE-2021-42392 console JNDI driver URL (`request_h2_cve_2021_42392_console_jndi_driver`; real Java8 acceptance: `acceptance/vulhub/h2database/42392-java8.sh` blocks `request_jndi_lookup`)
- [x] H2 Database - CVE-2022-23221 console JDBC INIT login URL (`request_h2_console_login_jdbc_init`; real Java8 acceptance: `acceptance/vulhub/h2database/23221-java8.sh` blocks `request_dynamic_script_config`)
- [x] Metabase - CVE-2021-41277 GeoJSON local file URL (`readFile_metabase_cve_2021_41277_geojson_file_url`; real Java11 acceptance: `acceptance/vulhub/metabase/41277-java11.sh` blocks `readFile_unwanted`)
- [x] Metabase - CVE-2023-38646 setup validate H2 INIT (`request_metabase_cve_2023_38646_setup_validate`; real Java11 acceptance: `acceptance/vulhub/metabase/38646-java11.sh` requires `javascript_runtime` or `jdbc_h2_init`, but the agent does not see H2's `init` property or the compiled script)

### Dubbo / JBoss / WebLogic

- [x] Apache Dubbo - CVE-2019-17564 HTTP Invoker deserialization (`deserialization_dubbo_cve_2019_17564_http_invoker`; real Java8 acceptance: `acceptance/vulhub/dubbo/java8.sh` blocks `deserialization_blacklist`)
- [x] JBoss - CVE-2017-12149 ReadOnlyAccessFilter Java object stream (`deserialization_jboss_cve_2017_12149_readonly`; real Java7 legacy boundary: `acceptance/vulhub/jboss/12149-java7-legacy.sh`)
- [x] JBoss - JMXInvokerServlet Java object stream (`deserialization_jboss_jmxinvoker`; real Java7 legacy boundary: `acceptance/vulhub/jboss/jmxinvoker-java7-legacy.sh`)
- [x] JBossMQ - CVE-2017-7504 HTTPServerILServlet Java object stream (`deserialization_jboss_cve_2017_7504_httpil`; real Java7 legacy boundary: `acceptance/vulhub/jboss/7504-java7-legacy.sh`)
- [x] WebLogic - weak password console login and JSP file read (`request_weblogic_weak_password_console_login`, `readFile_weblogic_weak_password_file_read`; real Java6 legacy boundary: `acceptance/vulhub/weblogic/weak-password-java6-legacy.sh` proves the Vulhub `/hello/file.jsp?path=/etc/passwd` file-read baseline and the agent's `unsupported-java` skip line (the JVM starts unprotected) on Java 6u45)
- [x] WebLogic - UDDI Explorer SSRF shape (`ssrf_weblogic_uddi`; real Java6 legacy boundary: `acceptance/vulhub/weblogic/uddi-ssrf-java6-legacy.sh` proves baseline UDDI `operator=` SSRF to a host listener and the agent's `unsupported-java` skip line (the JVM starts unprotected) on Java 6u45)
- [x] WebLogic - CVE-2017-10271 WorkContext XMLDecoder (`xml_decoder_runtime_weblogic_workcontext`; real Java6 legacy boundary: `acceptance/vulhub/weblogic/10271-java6-legacy.sh` proves baseline WorkContext XMLDecoder `ProcessBuilder.start` marker creation and the agent's `unsupported-java` skip line (the JVM starts unprotected) on Java 6u45)
- [x] WebLogic - CVE-2018-2628 T3 JRMPClient deserialization replay (`deserialization_weblogic_cve_2018_2628_t3_jrmpclient`; real Java6 legacy boundary: `acceptance/vulhub/weblogic/2628-java6-legacy.sh` proves baseline JRMPClient2 marker creation and the agent's `unsupported-java` skip line (the JVM starts unprotected) on Java 6u45)
- [x] WebLogic - CVE-2018-2894 WS_UTC Web Service Test Page JSP upload (`fileUpload_weblogic_cve_2018_2894_ws_utc_jsp`; real Java8 acceptance: `acceptance/vulhub/weblogic/2894-java8.sh` requires `writeFile_script`, but the agent does not see requests served by Jersey's servlet or the file name that Jersey reads)
- [x] WebLogic - CVE-2020-14882 / CVE-2020-14883 console ShellSession handle (`request_weblogic_cve_2020_14883_console_shellsession`; real Java8 acceptance: `acceptance/vulhub/weblogic/14883-java8.sh` blocks `request_dynamic_script_config` before ShellSession execution)
- [x] WebLogic - CVE-2019-2725 console FileSystemXmlApplicationContext handle (`request_weblogic_cve_2019_2725_console_filesystemxml`; current Vulhub snapshot has no `weblogic/CVE-2019-2725` environment, so this remains a source-availability boundary rather than real Vulhub acceptance)
- [x] WebLogic - CVE-2023-21839 IIOP JNDI deserialization replay (`deserialization_weblogic_cve_2023_21839_iiop_jndi`; real Java8 acceptance: `acceptance/vulhub/weblogic/21839-java8.sh` blocks `jndi_disable_all` before the protected WebLogic container connects to the LDAP listener)

### GeoServer / GlassFish / Jetty / Openfire

- [x] GeoServer - CVE-2021-40822 TestWfsPost SSRF (`ssrf_geoserver_cve_2021_40822_testwfspost`; real Java17 acceptance: `acceptance/vulhub/geoserver/40822-java17.sh` blocks `ssrf_userinput` at `HTTP.connect` (`http_direct_connect`) before any relay request reaches the listener)
- [x] GeoServer - CVE-2022-24816 / CVE-2023-35042 Jiffle WPS runtime script (`jiffle_runtime_geoserver_cve_2022_24816_wms`, `jiffle_runtime_geoserver_cve_2023_35042_jai_ext_wms`; real Java17 acceptance: `acceptance/vulhub/geoserver/24816-java17.sh` blocks `jiffle_runtime` on the Jiffle script, with `java_compile_runtime` as the second line)
- [x] GeoServer - CVE-2022-41852 WFS valueReference XPath reference (`request_geoserver_cve_2022_41852_wfs_valuereference_get`; covered by the same real Java17 acceptance as CVE-2024-36401 because `acceptance/vulhub/geoserver/java17.sh` proves the shared WFS `GetPropertyValue` `valueReference=exec(...)` XPath expression reaches `Runtime.exec` in the baseline and blocks `request_expression_parameter` before command-output evidence is returned)
- [x] GeoServer - CVE-2023-25157 CQL filter SQL injection (`request_geoserver_cve_2023_25157_cql_filter_sqli`; real Java17 acceptance: `acceptance/vulhub/geoserver/25157-java17.sh` blocks `request_ogc_filter_sql_injection`)
- [x] GeoServer - CVE-2023-25158 CQL filter SQL injection reference (`request_geoserver_cve_2023_25158_cql_filter_sqli`; covered by the same real Java17 acceptance: `acceptance/vulhub/geoserver/25157-java17.sh`)
- [x] GeoServer - CVE-2024-36401 WFS valueReference XPath (`request_geoserver_cve_2024_36401_wfs_valuereference_get`; real Java17 acceptance: `acceptance/vulhub/geoserver/java17.sh` blocks `request_expression_parameter`)
- [x] GlassFish - CVE-2017-1000028 overlong UTF-8 traversal (`request_glassfish_cve_2017_1000028_overlong_traversal`; real Java8 acceptance: `acceptance/vulhub/glassfish/1000028-java8.sh` blocks `readFile_unwanted`)
- [x] Jetty - CVE-2021-28164/CVE-2021-28169/CVE-2021-34429 internal resource decoding (`request_jetty_cve_2021_28164_encoded_dot_webinf`, `request_jetty_cve_2021_28169_concat_double_decode`, `request_jetty_cve_2021_34429_unicode_dot_webinf`, `request_jetty_cve_2021_34429_nul_dot_webinf`, `request_jetty_cve_2021_34429_nul_dotdot_webinf`; real Java8 acceptances: Jetty 9.4.37 `acceptance/vulhub/jetty/28164-java8.sh`, Jetty 9.4.40 ConcatServlet `acceptance/vulhub/jetty/28169-java8.sh`, and Jetty 9.4.40 all 3 ambiguous-path variants `acceptance/vulhub/jetty/34429-java8.sh` block `request_internal_resource`, with `request_path_confusion` as the second line, while keeping benign static/root requests quiet)
- [x] Openfire - CVE-2008-6508 setup traversal auth bypass shape (`request_openfire_cve_2008_6508_setup_traversal`; covered by the same real Java17 acceptance as CVE-2023-32315 because `openfire/CVE-2023-32315/README.md` identifies CVE-2008-6508 as the original setup traversal predecessor and `acceptance/vulhub/openfire/java17.sh` proves the current setup traversal family with `%u002e%u002e` and lenient `%2>` variants blocks `request_path_confusion` before administrator persistence)
- [x] Openfire - CVE-2023-32315 setup Unicode traversal (`request_openfire_cve_2023_32315_unicode_setup_traversal`; real Java17 acceptance: `acceptance/vulhub/openfire/java17.sh` blocks `request_path_confusion`)

### HugeGraph / Liferay / Nacos / Nexus

- [x] Apache HugeGraph - CVE-2024-27348 Gremlin Groovy execution (`request_hugegraph_cve_2024_27348_gremlin_rce`; real Java11 acceptance: `acceptance/vulhub/hugegraph/java11.sh` blocks `script_runtime`)
- [x] Apache HugeGraph - CVE-2024-43441 default JWT secret (`request_hugegraph_cve_2024_43441_default_jwt_secret`; real Java11 acceptance: `acceptance/vulhub/hugegraph/43441-java11.sh` requires `request_default_jwt_secret`, but the agent does not see requests served by Jersey on Grizzly)
- [x] Liferay Portal - CVE-2020-7961 JSONWS typed parameter (`request_liferay_jsonws_typed_parameter`; real Java8 acceptance: `acceptance/vulhub/liferay-portal/7961-java8.sh` requires `request_typed_parameter_deserialization`, ahead of `URLClassLoader` class-definition, with zero startup detections, but fails now on a [harmless finding](#harmless-findings))
- [x] Nacos - CVE-2021-29441 `Nacos-Server` identity bypass (`request_nacos_cve_2021_29441_list_users`, `request_nacos_cve_2021_29441_create_user`; real Java8 acceptance: `acceptance/vulhub/nacos/29441-java8.sh` blocks `request_internal_identity`)
- [x] Nacos - CVE-2021-29442 Derby ops SQL execution (`sql_nacos_cve_2021_29442_derby_ops_code_execution`; real Java8 acceptance: `acceptance/vulhub/nacos/java8.sh` blocks `sql_derby_code_execution`)
- [x] Nexus Repository - CVE-2019-7238 ExtDirect JEXL filter (`request_nexus_cve_2019_7238_extdirect_jexl_filter`; real Java8 acceptance: `acceptance/vulhub/nexus/7238-java8.sh` blocks `jexl_runtime`)
- [x] Nexus Repository - CVE-2018-16621 ExtDirect role EL predecessor (`request_nexus_cve_2018_16621_extdirect_role_el`; covered by the same real Java8 acceptance as CVE-2020-10204 because `acceptance/vulhub/nexus/10204-java8.sh` proves the shared ExtDirect `coreui_User.update` `roles` EL payload reaches marker-creating command execution and blocks `el_runtime` before marker creation)
- [x] Nexus Repository - CVE-2020-10199 Go group EL (`request_nexus_cve_2020_10199_go_group_el`; real Java8 acceptance: `acceptance/vulhub/nexus/10199-java8.sh` blocks `el_runtime`)
- [x] Nexus Repository - CVE-2020-10204 ExtDirect role EL (`request_nexus_cve_2020_10204_extdirect_role_el`; real Java8 acceptance: `acceptance/vulhub/nexus/10204-java8.sh` blocks `el_runtime`)
- [x] Nexus Repository - CVE-2024-4956 encoded slash traversal (`request_nexus_cve_2024_4956_encoded_slash_traversal`; real Java8 acceptance: `acceptance/vulhub/nexus/4956-java8.sh` blocks `readFile_unwanted` at the file read)

### Jenkins / Mojarra / Neo4j / XXL-JOB

- [x] Jenkins - CVE-2017-1000353 CLI SignedObject deserialization (`deserialization_jenkins_cve_2017_1000353_cli_signed_object`; real Java8 acceptance: `acceptance/vulhub/jenkins/1000353-java8.sh` blocks `deserialization_blacklist` or `deserialization_signed_object`)
- [x] Jenkins - CVE-2018-1000861 Groovy checkScript validation (`request_jenkins_cve_2018_1000861_checkscript`; real Java8 acceptance: `acceptance/vulhub/jenkins/1000861-java8.sh` blocks `request_dynamic_script_config`)
- [x] Jenkins - CVE-2024-23897 CLI argument file expansion (`readFile_jenkins_cve_2024_23897_proc_environ`, `readFile_jenkins_cve_2024_23897_connect_node_passwd`; real Java17 acceptance: `acceptance/vulhub/jenkins/23897-java17.sh` blocks `readFile_argument_expansion`)
- [x] Mojarra JSF - ViewState deserialization (`request_mojarra_jsf_viewstate_deserialization`; real Java7 legacy boundary: `acceptance/vulhub/mojarra/viewstate-java7-legacy.sh`)
- [x] Neo4j Shell - CVE-2021-34371 RMI `setSessionVariable` deserialization (`deserialization_neo4j_cve_2021_34371_shell_rmi`; real Java8 acceptance: `acceptance/vulhub/neo4j/34371-java8.sh` blocks `deserialization_rmi_transport` or `deserialization_blacklist`)
- [x] XXL-JOB - unauthenticated executor shell job submission (`request_xxl_job_executor_run_shell`; real Java8 acceptance: `acceptance/vulhub/xxl-job/java8.sh` requires `command_userinput`, but the agent does not see requests served by the executor's Netty server)
- [x] XXL-JOB - Hessian API type deserialization (`deserialization_xxl_job_hessian_api`; real Java8 Vulhub probe remains a dependency-version boundary because current `vulhub/xxl-job:2.2.0-admin` lacks the old Hessian classes) The [codec allocation check](../../java-agent/probes/hessian-allocation/HessianAllocationCheck.java) verifies in-memory records independently.

### Linkis / kkFileView / TeamCity

- [x] Apache Linkis - CVE-2022-44645 MySQL JDBC `autoDeserialize` datasource test (`jdbc_linkis_cve_2022_44645_mysql_datasource_connect`; real Java8 acceptance: `acceptance/vulhub/linkis/44645-java8.sh` blocks `jdbc_mysql_deserialization` at `DriverManager.getConnection`)
- [x] Apache Linkis - CVE-2023-27987/CVE-2023-29215/CVE-2023-46801 JDBC blacklist bypass family (`jdbc_linkis_cve_2023_46801_mysql_datasource_connect`; covered by the same real Java8 acceptance as CVE-2022-44645 because `acceptance/vulhub/linkis/44645-java8.sh` proves the generic MySQL `autoDeserialize` sink blocks with `jdbc_mysql_deserialization` at `DriverManager.getConnection` before any rogue MySQL connection)
- [x] kkFileView - 4.3 ZipSlip preview archive traversal (`archive_kkfileview_zipslip_preview`; real Java8 acceptance: `acceptance/vulhub/kkfileview/java8.sh` blocks `writeFile_script`)
- [x] JetBrains TeamCity - CVE-2023-42793 debug process launch chain (`request_teamcity_cve_2023_42793_debug_process_launch`; real Java17 acceptance: `acceptance/vulhub/teamcity/42793-java17.sh` blocks `request_debug_process_launch`)
- [x] JetBrains TeamCity - CVE-2024-27198 JSP internal forward auth bypass (`request_teamcity_cve_2024_27198_internal_forward`; real Java17 acceptance: `acceptance/vulhub/teamcity/27198-java17.sh` blocks `request_internal_forward`)

### MeterSphere / OFBiz / OpenTSDB / RocketMQ

- [x] MeterSphere - CVE-2021-45788 case-list sort SQL injection (`request_metersphere_cve_2021_45788_case_sort_sqli`; real Java8 acceptance: `acceptance/vulhub/metersphere/45788-java8.sh` blocks `sql_identifier_injection` at `Connection.prepareStatement` (`mapper_substitution_at_jdbc`) while keeping normal `asc` sorting quiet)
- [x] MeterSphere - plugin add Java archive upload (`fileUpload_metersphere_plugin_add_jar_upload`; real Java8 acceptance: `acceptance/vulhub/metersphere/plugin-java8.sh` blocks `fileUpload_java_archive` at `MultipartUpload.filename` under explicit deployment policy `ohmyrasp.archiveUpload.POST/plugin/add=deny` (`archive_upload_denied`) before disk write)
- [x] OFBiz - CVE-2020-9496 XML-RPC serialized payload (`deserialization_ofbiz_cve_2020_9496_xmlrpc_serialized`; real Java8 acceptance: `acceptance/vulhub/ofbiz/9496-java8.sh` requires `deserialization_gadget`, but fails now on a [harmless finding](#harmless-findings))
- [x] OFBiz - CVE-2023-49070 XML-RPC serialized payload (`deserialization_ofbiz_cve_2023_49070_xmlrpc_serialized`; real Java8 acceptance: `acceptance/vulhub/ofbiz/49070-java8.sh` blocks `request_empty_credential_bypass`)
- [x] OFBiz - CVE-2023-51467 ProgramExport Groovy expression (`request_ofbiz_cve_2023_51467_programexport`; real Java8 acceptance: `acceptance/vulhub/ofbiz/51467-java8.sh` blocks `request_empty_credential_bypass`)
- [x] OFBiz - CVE-2024-32113 controller-view state desync predecessor (`request_ofbiz_cve_2024_32113_viewdatafile_remote_import`; covered by the same real Java8 acceptance as CVE-2024-45195 because `acceptance/vulhub/ofbiz/45195-java8.sh` proves the shared unauthenticated controller/view state desync reaches `viewdatafile` remote JSP import and blocks `request_remote_import_script_write` before webroot replacement)
- [x] OFBiz - CVE-2024-36104 controller-view state desync predecessor (`request_ofbiz_cve_2024_36104_viewdatafile_remote_import`; covered by the same real Java8 acceptance as CVE-2024-45195 because `acceptance/vulhub/ofbiz/45195-java8.sh` proves the shared unauthenticated controller/view state desync reaches `viewdatafile` remote JSP import and blocks `request_remote_import_script_write` before webroot replacement)
- [x] OFBiz - CVE-2024-38856 ProgramExport multipart Groovy expression (`request_ofbiz_cve_2024_38856_programexport`; real Java8 acceptance: `acceptance/vulhub/ofbiz/38856-java8.sh` requires `script_runtime`, but fails now on a [harmless finding](#harmless-findings))
- [x] OFBiz - CVE-2024-45195 viewdatafile remote import JSP write (`request_ofbiz_cve_2024_45195_viewdatafile_remote_import`; real Java8 acceptance: `acceptance/vulhub/ofbiz/45195-java8.sh` requires `request_remote_import_script_write`, but fails now on a [harmless finding](#harmless-findings))
- [x] OFBiz - CVE-2024-45507 remote decorator template source (`request_ofbiz_cve_2024_45507_remote_decorator_source`; real Java8 acceptance: `acceptance/vulhub/ofbiz/45507-java8.sh` blocks `request_template_source`)
- [x] OpenTSDB - CVE-2020-35476 generated yrange script (`writeFile_opentsdb_cve_2020_35476_generated_yrange_script`, `request_opentsdb_cve_2020_35476_yrange_plot_command`; real Java8 acceptance: `acceptance/vulhub/opentsdb/java8.sh` blocks `writeFile_generated_script`)
- [x] OpenTSDB - CVE-2023-25826 generated key script (`writeFile_opentsdb_cve_2023_25826_generated_key_script`, `request_opentsdb_cve_2023_25826_key_plot_command`; real Java8 acceptance: `acceptance/vulhub/opentsdb/java8.sh` blocks `writeFile_generated_script`)
- [x] RocketMQ - CVE-2023-33246 filterserver command config (`command_rocketmq_cve_2023_33246_filterserver`; real Java8 acceptance: `acceptance/vulhub/rocketmq/java8.sh` blocks `command_config_injection`)
- [x] RocketMQ - CVE-2023-37582 nameserver config path write (`writeFile_rocketmq_cve_2023_37582_namesrv_config_path`; real Java8 acceptance: `acceptance/vulhub/rocketmq/37582-java8.sh` blocks `writeFile_config_path`)

### Spring / SkyWalking / Unomi

- [x] Spring Security OAuth - CVE-2016-4977 response_type SpEL (`request_spring_cve_2016_4977_oauth_response_type_spel`; real Java8 acceptance: `acceptance/vulhub/spring/security-oauth-java8.sh` blocks `request_expression_parameter`)
- [x] Spring WebFlow - CVE-2017-4971 binding SpEL (`request_spring_cve_2017_4971_webflow_binding_spel`; real Java7 legacy boundary: `acceptance/vulhub/spring/webflow-java7-legacy.sh`)
- [x] Spring Data REST - CVE-2017-8046 JSON Patch SpEL (`request_spring_cve_2017_8046_json_patch_spel`; real Java8 acceptance: `acceptance/vulhub/spring/data-rest-java8.sh` blocks `request_json_patch_expression`)
- [x] Spring Messaging - CVE-2018-1270 STOMP selector SpEL (`request_spring_cve_2018_1270_stomp_selector`; real Java8 acceptance: `acceptance/vulhub/spring/messaging-java8.sh` blocks `request_message_selector_expression`)
- [x] Spring Framework - CVE-2018-1271 path normalization reference (`request_spring_cve_2018_1271_path_normalization_reference`; covered by the same real Java8 acceptance as Nexus CVE-2024-4956 because `acceptance/vulhub/nexus/4956-java8.sh` proves the repeated-encoded-slash canonicalization bypass discloses `/etc/passwd` and blocks `readFile_unwanted` before passwd content is returned)
- [x] Spring Data Commons - CVE-2018-1273 binder SpEL (`request_spring_cve_2018_1273_data_commons_binding_spel`; real Java8 acceptance: `acceptance/vulhub/spring/data-commons-java8.sh` blocks `request_expression_parameter_name`)
- [x] Spring Cloud Gateway - CVE-2022-22947 route SpEL (`request_spring_cve_2022_22947_gateway_route_spel`; real Java8 acceptance: `acceptance/vulhub/spring/gateway-java8.sh` blocks `spel_runtime`)
- [x] Spring Cloud Function - CVE-2022-22963 routing-expression SpEL (`request_spring_cve_2022_22963_functionrouter_spel`; real Java8 acceptance: `acceptance/vulhub/spring/function-java8.sh` blocks `request_expression_header`)
- [x] Spring Framework - CVE-2022-22965 Tomcat access-log JSP write (`request_spring_cve_2022_22965_tomcatwar_accesslog_jsp`; real Java11 acceptance: `acceptance/vulhub/spring/java11.sh` blocks `request_java_bean_pollution`)
- [x] Spring Security - CVE-2022-22978 RegexRequestMatcher LF/CR bypass (`request_spring_cve_2022_22978_regex_requestmatcher_lf`, `request_spring_cve_2022_22978_regex_requestmatcher_cr`; real Java8 acceptance: `acceptance/vulhub/spring/security-22978-java8.sh` blocks `request_path_confusion`)
- [x] Spring Framework - CVE-2025-41242 ghost-bits path traversal (`request_spring_cve_2025_41242_ghostbits_path_traversal`; real Java17 acceptance: `acceptance/vulhub/spring/boot-jetty-java17.sh` blocks `request_path_confusion`)
- [x] SkyWalking 8.3.0 - GraphQL metricName SQL identifier injection (`request_skywalking_8_3_0_graphql_metricname_sqli`; real Java8 acceptance: `acceptance/vulhub/skywalking/java8.sh` blocks `sql_userinput` on the H2 statement that holds the request's `metricName`)
- [x] Apache Unomi - CVE-2020-13942 MVEL context expression (`request_unomi_cve_2020_13942_context_mvel`; real Java8 acceptance: `acceptance/vulhub/unomi/java8.sh` requires `script_runtime`, but fails now on a [harmless finding](#harmless-findings))

### Serialization Frameworks

- [x] Fastjson - 1.2.24 / CVE-2017-18349 autoType `JdbcRowSetImpl` (`deserialization_fastjson_cve_2017_18349_1224_autotype`; real Java8 acceptance: `acceptance/vulhub/fastjson/java8.sh` blocks `request_typed_payload_deserialization`)
- [x] Fastjson - 1.2.47 autoType bypass (`deserialization_fastjson_1247_autotype_bypass`; real Java8 acceptance: `acceptance/vulhub/fastjson/java8.sh` blocks `request_typed_payload_deserialization`)
- [x] Fastjson - 1.2.83 `jar:` protocol class-resource lookup (`deserialization_fastjson_resource_url`; real Java8 acceptance: `acceptance/vulhub/fastjson/1283-java8.sh` blocks `deserialization_fastjson_resource_url` at `ParserConfig.checkAutoType.getResourceAsStream` for both remote `jar:http://` and cached `/proc/self/fd` / `/dev/fd` probes while keeping benign JSON GET/POST traffic quiet)
- [x] Jackson - CVE-2017-7525 `TemplatesImpl` polymorphic JSON (`deserialization_jackson_cve_2017_7525_templatesimpl`; real Java7 legacy boundary: `acceptance/vulhub/jackson/java7-legacy.sh`)
- [x] Jackson - CVE-2017-17485 Spring XML polymorphic JSON bypass (`deserialization_jackson_cve_2017_17485_spring_xml`; real Java7 legacy boundary: `acceptance/vulhub/jackson/java7-legacy.sh`)
- [x] SnakeYAML - H2 `JdbcConnection` type (`deserialization_snakeyaml_h2_type`; real Java11 acceptance: `acceptance/vulhub/hertzbeat/java11.sh` blocks `deserialization_polymorphic_type`)
- [x] XStream - CVE-2021-21351 `JdbcRowSetImpl` JNDI XML gadget (`request_xstream_cve_2021_21351_jdbcrowset_jndi_xml_gadget`; real Java8 acceptance: `acceptance/vulhub/xstream/21351-java8.sh` blocks `request_xml_polymorphic_gadget` before the LDAP listener is reached)
- [x] XStream - CVE-2021-29505 `RegistryImpl_Stub` RMI XML gadget (`request_xstream_cve_2021_29505_registryimpl_rmi_xml_gadget`; real Java8 acceptance: `acceptance/vulhub/xstream/29505-java8.sh` blocks `request_xml_polymorphic_gadget`)

## Candidates

- [ ] _Add the next Java Vulhub candidate here before probing it._
