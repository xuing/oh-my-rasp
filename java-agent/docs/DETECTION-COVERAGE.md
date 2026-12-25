# OhMyRASP Detection Coverage

> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent
> sources and acceptance suite, not written by hand. Re-run after changing hooks,
> rules, cases or acceptance scripts. `--check` fails CI when this file is stale.

## Summary

| Metric | Count |
|--------|------:|
| Hook modules (places where the agent watches) | 20 |
| Rules | 39 |
| Rules that the rule cases show at work | 25 |
| End-to-end vulnerability acceptance scenarios | 139 |
| JDK versions the scenarios run on | 6 |

## Where the agent watches

The modules that `HookRegistry` installs. Each adds calls to the methods that carry out one kind of operation.

| Hook module | What it watches |
|-------------|-----------------|
| `AgentReachHookModule` | Lets every class loader of the program find the agent. Those of OSGi and of some application servers know only what their module asks for, so code that we change could not call us there. A loader is asked for a class through `loadClass`, whatever it does then. |
| `EntranceHookModule` | Where a server hands a request to the program. Whatever it calls is found by the shape of the method, so no list of products is needed. The first of these calls on a thread is where the request comes in, and the others change nothing. |
| `ParameterHookModule` | The program asks a request for its parameters, and we see what it gets. We never ask ourselves, because asking makes the server read the body, with whatever settings it has by then. |
| `RequestBodyHookModule` | The program reads the body of a request: the stream that a server or a filter gives it, or the reader of Tomcat. |
| `WebFluxHookModule` | Spring without servlets. The request is bound while its handler is put together, and goes along with the subscription. |
| `ArrivalHookModule` | Where bytes come in from others. Every server reads from one of these, whichever protocol it speaks. |
| `ProcessHookModule` | Every way to start a program ends in one method of the platform. |
| `LoadHookModule` | Where a program gets code or whole objects from: a directory, a class loader, a library, a configuration that names classes. |
| `FileHookModule` | Where the platform opens, deletes, moves and lists files, and what is written into them. |
| `ArchiveHookModule` | Which entry of an archive the program is unpacking. Its name is the word of whoever made the archive. |
| `ConnectHookModule` | Where the program connects to others, which address it was given, and what they answer. |
| `EvaluateHookModule` | What an interpreter or a compiler is given. All we need from one is its text, and a method that stays on the stack while the text is at work. |
| `CreateHookModule` | Data names a type, and a library is about to look for the class or to create an object of it. |
| `QueryHookModule` | What is sent to a database, and where a connection to one begins. A driver or a pool of connections is known by the methods that the standard asks for, whatever its classes are called. |
| `IncludeHookModule` | A document makes the program that reads it open something else: an entity of XML, or an attachment of a message. |
| `ManageHookModule` | The management interface of the platform calls an operation of some bean. |
| `ForwardHookModule` | A program hands a request on to another page of its own, or includes one, by asking for it by its path. Every server answers the same standard method, and only there is the path still as the program wrote it. |
| `ResponseHookModule` | What a server writes into an answer. Only policies that look at answers need it, and a hook returns at once without one. |
| `KnownBugHookModule` | Bugs of the platform and of libraries that do their harm without any operation we could judge. Each is stopped where it is. |
| `NamedRuleHookModule` | Methods of single products whose holes nothing general can see. Each has a rule of its own. |

## Rule scope

A rule is named after what somebody else decided about an operation, so one rule covers every product and library
in which that can happen. [Rule cases](RULE-CASES.md) run one operation each and check the answer on every tested
Java version. A [probe](../probes/run.py) runs the packaged agent on one scenario, and an acceptance script runs a
real application. Stored policies may still use the older names in the [registry](../rules/registry.json).

| Rule | It fires when | Shown by |
|---|---|---|
| `base64_avx512_tail_underflow`<br>Base64 input that corrupts memory | Base64 input has the length and padding that make the JDK's fast decoder for AVX-512 processors write outside its buffer (CVE-2026-114938). | [cases](../rules/cases/base64_avx512_tail_underflow.toml) |
| `change_settings`<br>Setting of the framework changed | A request reaches a setting of the framework or of a database driver that it should not be able to change, such as the class loader behind a form field. | [cases](../rules/cases/change_settings.toml), 7 acceptance scripts |
| `command_grammar`<br>Command changed from outside | Text from outside becomes part of the grammar of a command: it adds a second command, an option that runs code, or an environment variable that loads a library. | [cases](../rules/cases/command_grammar.toml), [own-servers](../probes/own-servers/), [process-launch](../probes/process-launch/), 9 acceptance scripts |
| `command_semantic_decision`<br>Command judged by the decision model | The optional decision model judged a suspicious command, from its arguments and the request, to be an attack. | - |
| `connect_inside`<br>Connection back to this machine | A request makes the application connect to the machine it runs on, to the address where a cloud provider keeps credentials for it, or over a protocol that is not meant for documents. | [cases](../rules/cases/connect_inside.toml), [connections](../probes/connections/), [http-transport](../probes/http-transport/), [own-servers](../probes/own-servers/), 2 acceptance scripts |
| `connect_private`<br>Connection into the private network | A client from outside makes the application connect to an address of the private network, where the client cannot go itself. | [cases](../rules/cases/connect_private.toml), 6 acceptance scripts |
| `create_type`<br>Type that only attacks create | Data that is being turned into objects names a class that is no use to the application and does harm when it is created. | [cases](../rules/cases/create_type.toml), [hessian-allocation](../probes/hessian-allocation/), [http-invoker](../probes/http-invoker/), [openwire-throwable](../probes/openwire-throwable/), [rmi-registration-policy](../probes/rmi-registration-policy/), [serial-filter](../probes/serial-filter/), 27 acceptance scripts |
| `deploy`<br>Application deployed by a stranger | A request brings a complete web application that this server will run. People the application let in may deploy one, so for them it is only recorded. | [cases](../rules/cases/deploy.toml), [multipart-archive](../probes/multipart-archive/), 7 acceptance scripts |
| `deserialization_semantic_decision`<br>Deserialization judged by the decision model | The optional decision model judged a suspicious deserialization, from the class and the request, to be an attack. | - |
| `eval_regex`<br>Evaluated code matches a pattern | Code the application evaluates matches a regular expression from the policy. Checked only when the policy has a rule for it. | [cases](../rules/cases/eval_regex.toml), 1 acceptance script |
| `expression_semantic_decision`<br>Expression judged by the decision model | The optional decision model judged a suspicious expression or script, from its text and the request, to be an attack. | - |
| `fileUpload_semantic_decision`<br>Upload judged by the decision model | The optional decision model judged a suspicious file upload, from the file name and the request, to be an attack. | - |
| `jndi_semantic_decision`<br>JNDI lookup judged by the decision model | The optional decision model judged a suspicious JNDI lookup, from the name and the request, to be an attack. | - |
| `known_attack`<br>Something only attackers do | The operation is one that no application needs: a shell connected to another machine, a lookup at a service that tells attackers their attack works, a chart that runs a command when it is drawn, or a database driver told to run a script from elsewhere. | [cases](../rules/cases/known_attack.toml), [plot-stream](../probes/plot-stream/), [process-launch](../probes/process-launch/), [write-namespace](../probes/write-namespace/), 3 acceptance scripts |
| `load_code`<br>Code loaded from a place chosen outside | The application is about to load code, or an object that brings its own code, from a place that a request or content such as a log message named: a remote class, a directory lookup, a native library, a script for a database. | [cases](../rules/cases/load_code.toml), [jmx-dispatch](../probes/jmx-dispatch/), [jndi-route](../probes/jndi-route/), [own-servers](../probes/own-servers/), [rmi-codebase](../probes/rmi-codebase/), 19 acceptance scripts |
| `mislead_check`<br>Path that misleads a login | The path of a request is written so that a login takes it for one page and the server opens another, or a request makes the application hand it on to a page that the server hides. | [cases](../rules/cases/mislead_check.toml), [entrances](../probes/entrances/), 11 acceptance scripts |
| `query_grammar`<br>Query changed from outside | Text from a request is more than a value in a query: it adds a condition, a clause or another statement. | [cases](../rules/cases/query_grammar.toml), [mybatis-mapping](../probes/mybatis-mapping/), 4 acceptance scripts |
| `read_elsewhere`<br>Read outside the chosen folder | A request makes the application read or list something outside the folder the application chose. | [cases](../rules/cases/read_elsewhere.toml), [entrances](../probes/entrances/), [file-read](../probes/file-read/), [own-servers](../probes/own-servers/), [xml-resolution](../probes/xml-resolution/), 8 acceptance scripts |
| `read_private`<br>Private file read | A request, or content such as an XML document, makes the application read a file that belongs to the operating system or keeps secrets. | [cases](../rules/cases/read_private.toml), [entrances](../probes/entrances/), [file-read](../probes/file-read/), 16 acceptance scripts |
| `readFile_semantic_decision`<br>File read judged by the decision model | The optional decision model judged a suspicious file read, from the path and the request, to be an attack. | - |
| `request_default_credential`<br>Login with a default password | A request to a login or administration page uses the user name and password that a product is delivered with. It is only recorded, because the login itself is an ordinary one. | [cases](../rules/cases/request_default_credential.toml), [servlet-admission](../probes/servlet-admission/), 1 acceptance script |
| `request_default_jwt_secret`<br>Token signed with a default secret | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. | [cases](../rules/cases/request_default_jwt_secret.toml), 2 acceptance scripts |
| `request_internal_identity`<br>Request poses as an internal service | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. | [cases](../rules/cases/request_internal_identity.toml), 2 acceptance scripts |
| `request_jwt_verification_failure`<br>Request goes on after its token failed | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. | [jwt-verification](../probes/jwt-verification/), 3 acceptance scripts |
| `request_remote_job_submission`<br>Job from somebody without the role for it | Spark or YARN takes a job over its REST interface from somebody without the role that the deployment asks for. A job runs any program, so only the deployment can say who may send one. Checked only when it names that role. | [spark-submit](../probes/spark-submit/), [yarn-submit](../probes/yarn-submit/), 2 acceptance scripts |
| `request_scanner`<br>Request from a security scanner | The request's user agent names a known scanner, such as sqlmap or Nikto. Checked only when the policy has a rule for it. | [cases](../rules/cases/request_scanner.toml), [servlet-admission](../probes/servlet-admission/) |
| `request_semantic_decision`<br>Request judged by the decision model | The optional decision model judged a suspicious request, from its path, parameters and headers, to be an attack. | - |
| `response_dataLeak`<br>Personal data in a response | A response holds what looks like a Chinese identity card number, a mobile phone number or a bank card number. Checked only when the policy has a rule for it. | [servlet-admission](../probes/servlet-admission/) |
| `run_script`<br>Whole script handed in | A request hands in a complete shell script or program text, and the application is about to run it. People the application let in may use such a feature, so for them it is only recorded. | [cases](../rules/cases/run_script.toml), [own-servers](../probes/own-servers/), 1 acceptance script |
| `sql_regex`<br>SQL matches a pattern | A SQL query matches a regular expression from the policy. Checked only when the policy has a rule for it. | [cases](../rules/cases/sql_regex.toml), 1 acceptance script |
| `sql_semantic_decision`<br>SQL judged by the decision model | The optional decision model judged a suspicious SQL query, from its text and the request, to be an attack. | - |
| `ssrf_semantic_decision`<br>Outgoing request judged by the decision model | The optional decision model judged a suspicious outgoing connection, from its destination and the request, to be an attack. | - |
| `start_program`<br>Program chosen from outside | The application is about to start a program that a request chose, or that content such as a template or a serialized object chose. Only the application itself should choose which programs run. | [cases](../rules/cases/start_program.toml), [process-launch](../probes/process-launch/), [spring-process](../probes/spring-process/), 4 acceptance scripts |
| `write_code`<br>Code written by a request | Text from a request is about to run as code: it calls methods, names classes or creates objects in an expression, a template, a script or Java source. | [cases](../rules/cases/write_code.toml), [compiler-rule-switch](../probes/compiler-rule-switch/), 52 acceptance scripts |
| `write_elsewhere`<br>Change outside the chosen folder | A request, or an archive that is being unpacked, makes the application write or delete a file outside the folder the application chose. | [cases](../rules/cases/write_elsewhere.toml), [file-read](../probes/file-read/), [jmx-dispatch](../probes/jmx-dispatch/), [write-namespace](../probes/write-namespace/), 8 acceptance scripts |
| `write_runnable`<br>File that the server will run | A request named a file that this server runs when somebody asks for it, such as a JSP page. | [cases](../rules/cases/write_runnable.toml), [file-streams](../probes/file-streams/), [write-namespace](../probes/write-namespace/), 14 acceptance scripts |
| `writeFile_semantic_decision`<br>File write judged by the decision model | The optional decision model judged a suspicious file write, from the path and the request, to be an attack. | - |
| `xss_userinput`<br>Script in request input | A request parameter holds script or markup that could run in a visitor's browser. The rule reads the request only and does not confirm that a page shows it. Checked only when the policy has a rule for it. | [cases](../rules/cases/xss_userinput.toml), [servlet-admission](../probes/servlet-admission/) |
| `xxe_semantic_decision`<br>XML entity judged by the decision model | The optional decision model judged a suspicious external reference in an XML document, from its address and the request, to be an attack. | - |

## Tested vulnerability matrix

End-to-end acceptance scenarios that run a real vulnerable application under
the agent. Counts by JDK version:

| JDK | Scenarios |
|-----|----------:|
| java7-legacy | 9 |
| java8 | 99 |
| java11 | 10 |
| java17 | 12 |
| java21 | 3 |
| java6-legacy | 5 |
| unknown | 1 |
| **total** | **139** |

123 of the 139 scripts run the exploit against a JVM the agent supports.
The other 16 show a boundary and no block: the 14 `java6-legacy` and `java7-legacy`
scripts show the agent skipping an old JVM, which then runs unprotected, and the setup or licence
scripts show a payload held behind a setup state.

Top application families by scenario count:

| Application | Scenarios |
|-------------|----------:|
| struts2 | 19 |
| spring | 10 |
| weblogic | 7 |
| ofbiz | 6 |
| activemq | 5 |
| elasticsearch | 5 |
| solr | 5 |
| coldfusion | 4 |
| geoserver | 4 |
| nexus | 4 |
| tomcat | 4 |
| dataease | 3 |
| h2 | 3 |
| jboss | 3 |
| jenkins | 3 |
| jetty | 3 |
| rmi | 3 |
| druid | 2 |
| fastjson | 2 |
| flink | 2 |

<details><summary>Full scenario list</summary>

### java7-legacy (9)

- activemq-3088
- activemq-5254
- jackson
- jboss-12149
- jboss-7504
- jboss-jmxinvoker
- mojarra-viewstate
- spring-webflow
- tomcat8-manager

### java8 (99)

- aj-report
- apereo-cas-415
- coldfusion-3066
- cxf
- druid
- druid-25194
- dubbo
- elasticsearch-110216
- elasticsearch-1427
- elasticsearch-3120
- elasticsearch-3337
- elasticsearch-5531
- fastjson
- fastjson-1283
- flink
- flink-17519
- glassfish-1000028
- h2-10054
- h2-23221
- h2-42392
- hadoop-yarn
- jenkins-1000353
- jenkins-1000861
- jetty-28164
- jetty-28169
- jetty-34429
- jira-11581-setup-boundary
- jmeter-1297
- kkfileview
- liferay-7961
- linkis-44645
- log4j-5645
- log4j-solr
- metersphere-45788
- metersphere-plugin
- nacos
- nacos-29441
- neo4j-34371
- nexus-10199
- nexus-10204
- nexus-4956
- nexus-7238
- ofbiz-38856
- ofbiz-45195
- ofbiz-45507
- ofbiz-49070
- ofbiz-51467
- ofbiz-9496
- opentsdb
- rmi-codebase
- rmi-registry-bypass
- rmi-registry-direct
- rocketmq
- rocketmq-37582
- shiro
- shiro-4437
- skywalking
- solr-dataimport
- solr-remotestreaming
- solr-runexec
- solr-velocity
- solr-xxe
- spark
- spring-data-commons
- spring-data-rest
- spring-function
- spring-gateway
- spring-messaging
- spring-security-22978
- spring-security-oauth
- struts2-s2001
- struts2-s2005
- struts2-s2007
- struts2-s2008
- struts2-s2009
- struts2-s2012
- struts2-s2013
- struts2-s2015
- struts2-s2016
- struts2-s2032
- struts2-s2045
- struts2-s2046
- struts2-s2048
- struts2-s2052
- struts2-s2053
- struts2-s2057
- struts2-s2059
- struts2-s2061
- tomcat-12615
- tomcat-1938
- tomcat-24813
- tomcat-34486
- unomi
- weblogic-14883
- weblogic-21839
- weblogic-2894
- xstream-21351
- xstream-29505
- xxljob

### java11 (10)

- activemq
- activemq-46604
- coldfusion-26360
- coldfusion-29300
- hertzbeat
- hugegraph
- hugegraph-43441
- metabase-38646
- metabase-41277
- spring

### java17 (12)

- activemq
- geoserver
- geoserver-24816
- geoserver-25157
- geoserver-40822
- jenkins-23897
- jimureport
- openfire
- spring-boot-jetty
- struts2-upload
- teamcity-27198
- teamcity-42793

### java21 (3)

- dataease-32966
- dataease-49001
- dataease-56511

### java6-legacy (5)

- coldfusion-2861
- weblogic-10271
- weblogic-2628
- weblogic-uddi-ssrf
- weblogic-weak-password

### unknown (1)

- confluence-setup-boundaries

</details>

