# OhMyRASP Detection Coverage

> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent
> sources and acceptance suite, not written by hand. Re-run after changing hooks,
> rules, cases or acceptance scripts. `--check` fails CI when this file is stale.

## Summary

| Metric | Count |
|--------|------:|
| Hook modules (places where the agent watches) | 23 |
| Rules | 41 |
| Rules that the rule cases show at work | 27 |
| End-to-end vulnerability acceptance scenarios | 140 |

## Where the agent watches

The modules that `HookRegistry` installs. Each adds calls to the methods that carry out one kind of operation.

| Hook module | What it watches |
|-------------|-----------------|
| `AgentReachHookModule` | Lets every class loader of the program find the agent. Those of OSGi and of some application servers know only what their module asks for, so code that we change could not call us there. A loader is asked for a class through `loadClass`, whatever it does then. |
| `OwnRightsHookModule` | Lets the agent do its own work in a program that guards its files against classes which it does not know. The agent could write no event there, and would never hear that somebody switched it to another mode. So this has to work while it is off, too. |
| `EntranceHookModule` | Where a server hands a request to the program. Whatever it calls is found by the shape of the method, so no list of products is needed. The first of these calls on a thread is where the request comes in, and the others change nothing. |
| `ParameterHookModule` | The program asks a request for its parameters, and we see what it gets. We never ask ourselves, because asking makes the server read the body, with whatever settings it has by then. |
| `CipherHookModule` | What a program decrypts, which a client may have encrypted for it, and what it signs, which shows whether its secret is a published one. |
| `RequestBodyHookModule` | The program reads the body of a request: the stream that a server or a filter gives it, or the reader of Tomcat. |
| `WebFluxHookModule` | Spring without servlets. It returns the work for a request and does it later, in other threads. |
| `LoginHookModule` | Logins of servers that serve more than servlets, where each knows the connection of the one whom it let in, and of products and libraries that keep him to themselves. |
| `ArrivalHookModule` | Where bytes come in from others. Every server reads from one of these, whichever protocol it speaks. |
| `ProcessHookModule` | Every way of the platform to start a program ends in one method. A few libraries have a way of their own. |
| `LoadHookModule` | Where a program gets code or whole objects from: a directory, a class loader, a library, a configuration that names classes. |
| `FileHookModule` | Where the platform opens, deletes, moves and lists files, and what is written into them. |
| `ArchiveHookModule` | Which entry of an archive the program is unpacking. Its name is the word of whoever made the archive. |
| `ConnectHookModule` | Where the program connects to others, which address it was given, and what they answer. |
| `EvaluateHookModule` | What an interpreter or a compiler is given. All we need from one is its text, and a method that stays on the stack while the text is at work. |
| `CreateHookModule` | Data names a type, and a library is about to look for the class or to create an object of it. |
| `QueryHookModule` | What is asked of a database, a directory or a document, and where a connection to a database begins. A driver, a pool of connections or a manager of entities is known by the methods that the standard asks for, whatever its classes are called. Other libraries have a line for the method that is given the text of a question. |
| `IncludeHookModule` | A document makes the program that reads it open something else: an entity of XML, a schema, another stylesheet, a picture, or an attachment of a message. |
| `ManageHookModule` | The management interface of the platform calls an operation of some bean. |
| `ForwardHookModule` | A program hands a request on to another page of its own, or includes one, by asking for it by its path. Every server answers the same standard method, and only there is the path still as the program wrote it. |
| `ResponseHookModule` | What a server writes into an answer. None of these methods calls another one. |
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
| `change_settings`<br>Setting of the framework changed | A request reaches a setting of the framework or of a database driver that it should not be able to change, such as the class loader behind a form field. | [cases](../rules/cases/change_settings.toml), [2 acceptance scripts](#change_settings) |
| `command_grammar`<br>Command changed from outside | Text from outside becomes part of the grammar of a command: it adds a second command, an option that runs code, or an environment variable that loads a library. | [cases](../rules/cases/command_grammar.toml), [own-servers](../probes/own-servers/), [platform](../probes/platform/), [2 acceptance scripts](#command_grammar) |
| `command_semantic_decision`<br>Command judged by the decision model | The optional decision model judged a suspicious command, from its arguments and the request, to be an attack. | - |
| `connect_inside`<br>Connection back to this machine | A request makes the application connect to the machine it runs on, to the address where a cloud provider keeps credentials for it, or over a protocol that is not meant for documents. | [cases](../rules/cases/connect_inside.toml), [connections](../probes/connections/), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/) |
| `connect_private`<br>Connection into the private network | A client from outside makes the application connect to an address of the private network, where the client cannot go itself. | [cases](../rules/cases/connect_private.toml), [1 acceptance script](#connect_private) |
| `create_type`<br>Type that only attacks create | Data that is being turned into objects names a class that is no use to the application and does harm when it is created. | [cases](../rules/cases/create_type.toml), [libraries](../probes/libraries/), [20 acceptance scripts](#create_type) |
| `deploy`<br>Application deployed by a stranger | A request brings a complete web application that this server will run. People the application let in may deploy one, so for them it is only recorded. | [cases](../rules/cases/deploy.toml), [1 acceptance script](#deploy) |
| `deserialization_semantic_decision`<br>Deserialization judged by the decision model | The optional decision model judged a suspicious deserialization, from the class and the request, to be an attack. | - |
| `eval_regex`<br>Evaluated code matches a pattern | Code the application evaluates matches a regular expression from the policy. Checked only when the policy has a rule for it. Every piece of code takes as much longer as the expression does. | [cases](../rules/cases/eval_regex.toml) |
| `expression_semantic_decision`<br>Expression judged by the decision model | The optional decision model judged a suspicious expression or script, from its text and the request, to be an attack. | - |
| `fileUpload_semantic_decision`<br>Upload judged by the decision model | The optional decision model judged a suspicious file upload, from the file name and the request, to be an attack. | - |
| `jndi_semantic_decision`<br>JNDI lookup judged by the decision model | The optional decision model judged a suspicious JNDI lookup, from the name and the request, to be an attack. | - |
| `known_attack`<br>Something only attackers do | The operation is one that no application needs: a shell connected to another machine, a lookup at a service that tells attackers their attack works, or a database driver told to run a script from elsewhere. | [cases](../rules/cases/known_attack.toml), [1 acceptance script](#known_attack) |
| `known_vulnerability`<br>Known vulnerability of one product | The request has what only an attack on one published vulnerability of one product has, such as the path that gets past the login of TeamCity (CVE-2023-42793). The event names the vulnerability and the product. Requests like that are not part of the ordinary use of any version. | [cases](../rules/cases/known_vulnerability.toml), [2 acceptance scripts](#known_vulnerability) |
| `load_code`<br>Code loaded from a place chosen outside | The application is about to load code, or an object that brings its own code, from a place that a request or content such as a log message named: a remote class, a directory lookup, a native library, a script for a database. | [cases](../rules/cases/load_code.toml), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/), [11 acceptance scripts](#load_code) |
| `mislead_check`<br>Path that misleads a login | The path of a request is written so that a login takes it for one page and the server opens another, or a request makes the application hand it on to a page that the server hides. | [cases](../rules/cases/mislead_check.toml), [entrances](../probes/entrances/), [12 acceptance scripts](#mislead_check) |
| `page_grammar`<br>Script in a page from outside | Text from the address or a form of a request stands in the page that answers it, in a place where the visitor's browser runs it: as a script, as code of a tag, or as a tag that loads another page. When a page of the same site sent the request, it is only recorded. | [cases](../rules/cases/page_grammar.toml), [entrances](../probes/entrances/), [1 acceptance script](#page_grammar) |
| `query_grammar`<br>Query changed from outside | Text from a request is more than a value in a query: it adds a condition, a clause or another statement. | [cases](../rules/cases/query_grammar.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), [3 acceptance scripts](#query_grammar) |
| `read_elsewhere`<br>Read outside the chosen folder | A request makes the application read or list something outside the folder the application chose. | [cases](../rules/cases/read_elsewhere.toml), [entrances](../probes/entrances/), [platform](../probes/platform/) |
| `read_memory`<br>Memory of the program handed out | A request makes the application write down everything it keeps in memory, with the passwords and logins of everybody who uses it. People the application let in may have that, and for a client in the same private network it is only recorded. | [cases](../rules/cases/read_memory.toml), [platform](../probes/platform/) |
| `read_private`<br>Private file read | A request, or content such as an XML document, makes the application read a file that belongs to the operating system or keeps secrets. | [cases](../rules/cases/read_private.toml), [entrances](../probes/entrances/), [libraries](../probes/libraries/), [own-servers](../probes/own-servers/), [platform](../probes/platform/), [reactive-context](../probes/reactive-context/), [11 acceptance scripts](#read_private) |
| `readFile_semantic_decision`<br>File read judged by the decision model | The optional decision model judged a suspicious file read, from the path and the request, to be an attack. | - |
| `request_default_credential`<br>Login with a default password | A request to a login or administration page uses the user name and password that a product is delivered with. It is only recorded, because the login itself is an ordinary one. | [cases](../rules/cases/request_default_credential.toml) |
| `request_default_jwt_secret`<br>Token signed with a default secret | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. | [cases](../rules/cases/request_default_jwt_secret.toml), [1 acceptance script](#request_default_jwt_secret) |
| `request_internal_identity`<br>Request poses as an internal service | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. | [cases](../rules/cases/request_internal_identity.toml), [1 acceptance script](#request_internal_identity) |
| `request_jwt_verification_failure`<br>Request goes on after its token failed | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. | [jwt-verification](../probes/jwt-verification/), [2 acceptance scripts](#request_jwt_verification_failure) |
| `request_remote_job_submission`<br>Job from somebody without the role for it | Spark or YARN takes a job over its REST interface from somebody without the role that the deployment asks for. A job runs any program, so only the deployment can say who may send one. Checked only when it names that role. | [spark-submit](../probes/spark-submit/), [yarn-submit](../probes/yarn-submit/), [2 acceptance scripts](#request_remote_job_submission) |
| `request_scanner`<br>Request from a security scanner | The request's user agent names a known scanner, such as sqlmap or Nikto. Checked only when the policy has a rule for it. | [cases](../rules/cases/request_scanner.toml) |
| `request_semantic_decision`<br>Request judged by the decision model | The optional decision model judged a suspicious request, from its path, parameters and headers, to be an attack. | - |
| `response_dataLeak`<br>Personal data in a response | A response holds what looks like a Chinese identity card number, a mobile phone number or a bank card number. Checked only when the policy has a rule for it, because every answer has to be read for that. | [entrances](../probes/entrances/) |
| `run_script`<br>Whole script handed in | A request hands in a complete shell script or program text, and the application is about to run it. People the application let in may use such a feature, so for them it is only recorded. | [cases](../rules/cases/run_script.toml), [own-servers](../probes/own-servers/), [3 acceptance scripts](#run_script) |
| `sql_regex`<br>SQL matches a pattern | A SQL query matches a regular expression from the policy. Checked only when the policy has a rule for it. Every query takes as much longer as the expression does. | [cases](../rules/cases/sql_regex.toml) |
| `sql_semantic_decision`<br>SQL judged by the decision model | The optional decision model judged a suspicious SQL query, from its text and the request, to be an attack. | - |
| `ssrf_semantic_decision`<br>Outgoing request judged by the decision model | The optional decision model judged a suspicious outgoing connection, from its destination and the request, to be an attack. | - |
| `start_program`<br>Program chosen from outside | The application is about to start a program that a request chose, or that content such as a template or a serialized object chose. Only the application itself should choose which programs run. | [cases](../rules/cases/start_program.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), [19 acceptance scripts](#start_program) |
| `write_code`<br>Code written by a request | Text from a request is about to run as code: it calls methods, names classes or creates objects in an expression, a template, a script or Java source. | [cases](../rules/cases/write_code.toml), [libraries](../probes/libraries/), [platform](../probes/platform/), [31 acceptance scripts](#write_code) |
| `write_elsewhere`<br>Change outside the chosen folder | A request, or an archive that is being unpacked, makes the application write or delete a file outside the folder the application chose. | [cases](../rules/cases/write_elsewhere.toml), [entrances](../probes/entrances/), [platform](../probes/platform/), [3 acceptance scripts](#write_elsewhere) |
| `write_runnable`<br>File that the server will run | A request named a file that this server runs when somebody asks for it, such as a JSP page. | [cases](../rules/cases/write_runnable.toml), [platform](../probes/platform/), [6 acceptance scripts](#write_runnable) |
| `writeFile_semantic_decision`<br>File write judged by the decision model | The optional decision model judged a suspicious file write, from the path and the request, to be an attack. | - |
| `xxe_semantic_decision`<br>XML entity judged by the decision model | The optional decision model judged a suspicious external reference in an XML document, from its address and the request, to be an attack. | - |

## Real applications

124 of the 140 acceptance scripts attack a real application on a JVM that the agent supports.
The other 16 show a boundary and no block: the 14 for Java 6 and 7 show the agent skipping an old JVM,
which then runs unprotected, and the setup or licence scripts show an attack that the application's own setup holds up.

### change_settings

[linkis/44645-java8](../acceptance/vulhub/linkis/44645-java8.sh), [spring/java11](../acceptance/vulhub/spring/java11.sh)

### command_grammar

[hugegraph/java11](../acceptance/vulhub/hugegraph/java11.sh), [rocketmq/java8](../acceptance/vulhub/rocketmq/java8.sh)

### connect_private

[geoserver/40822-java17](../acceptance/vulhub/geoserver/40822-java17.sh)

### create_type

[activemq/46604-java11](../acceptance/vulhub/activemq/46604-java11.sh), [apereo-cas/415-java8](../acceptance/vulhub/apereo-cas/415-java8.sh), [coldfusion/3066-java8](../acceptance/vulhub/coldfusion/3066-java8.sh), [dubbo/java8](../acceptance/vulhub/dubbo/java8.sh), [fastjson/java8](../acceptance/vulhub/fastjson/java8.sh), [hertzbeat/java11](../acceptance/vulhub/hertzbeat/java11.sh), [java/rmi-registry-bypass-java8](../acceptance/vulhub/java/rmi-registry-bypass-java8.sh), [java/rmi-registry-direct-java8](../acceptance/vulhub/java/rmi-registry-direct-java8.sh), [jenkins/1000353-java8](../acceptance/vulhub/jenkins/1000353-java8.sh), [jmeter/1297-java8](../acceptance/vulhub/jmeter/1297-java8.sh), [log4j/5645-java8](../acceptance/vulhub/log4j/5645-java8.sh), [neo4j/34371-java8](../acceptance/vulhub/neo4j/34371-java8.sh), [ofbiz/49070-java8](../acceptance/vulhub/ofbiz/49070-java8.sh), [ofbiz/9496-java8](../acceptance/vulhub/ofbiz/9496-java8.sh), [shiro/4437-java8](../acceptance/vulhub/shiro/4437-java8.sh), [struts2/s2052-java8](../acceptance/vulhub/struts2/s2052-java8.sh), [tomcat/24813-java8](../acceptance/vulhub/tomcat/24813-java8.sh), [tomcat/34486-java8](../acceptance/vulhub/tomcat/34486-java8.sh), [xstream/21351-java8](../acceptance/vulhub/xstream/21351-java8.sh), [xstream/29505-java8](../acceptance/vulhub/xstream/29505-java8.sh)

### deploy

[tomcat/tomcat8-manager-java7-legacy](../acceptance/vulhub/tomcat/tomcat8-manager-java7-legacy.sh)

### known_attack

[tomcat/1938-java8](../acceptance/vulhub/tomcat/1938-java8.sh)

### known_vulnerability

[confluence/setup-boundaries](../acceptance/vulhub/confluence/setup-boundaries.sh), [teamcity/42793-java17](../acceptance/vulhub/teamcity/42793-java17.sh)

### load_code

[activemq/java17](../acceptance/vulhub/activemq/java17.sh), [apache-druid/25194-java8](../acceptance/vulhub/apache-druid/25194-java8.sh), [coldfusion/29300-java11](../acceptance/vulhub/coldfusion/29300-java11.sh), [fastjson/1283-java8](../acceptance/vulhub/fastjson/1283-java8.sh), [h2database/23221-java8](../acceptance/vulhub/h2database/23221-java8.sh), [h2database/42392-java8](../acceptance/vulhub/h2database/42392-java8.sh), [java/rmi-codebase-java8](../acceptance/vulhub/java/rmi-codebase-java8.sh), [log4j/solr-java8](../acceptance/vulhub/log4j/solr-java8.sh), [metabase/38646-java11](../acceptance/vulhub/metabase/38646-java11.sh), [nacos/java8](../acceptance/vulhub/nacos/java8.sh), [weblogic/21839-java8](../acceptance/vulhub/weblogic/21839-java8.sh)

### mislead_check

[dataease/56511-java21](../acceptance/vulhub/dataease/56511-java21.sh), [glassfish/1000028-java8](../acceptance/vulhub/glassfish/1000028-java8.sh), [jetty/28164-java8](../acceptance/vulhub/jetty/28164-java8.sh), [jetty/28169-java8](../acceptance/vulhub/jetty/28169-java8.sh), [jetty/34429-java8](../acceptance/vulhub/jetty/34429-java8.sh), [nexus/4956-java8](../acceptance/vulhub/nexus/4956-java8.sh), [openfire/java17](../acceptance/vulhub/openfire/java17.sh), [shiro/java8](../acceptance/vulhub/shiro/java8.sh), [spring/boot-jetty-java17](../acceptance/vulhub/spring/boot-jetty-java17.sh), [spring/security-22978-java8](../acceptance/vulhub/spring/security-22978-java8.sh), [teamcity/27198-java17](../acceptance/vulhub/teamcity/27198-java17.sh), [weblogic/14883-java8](../acceptance/vulhub/weblogic/14883-java8.sh)

### page_grammar

[activemq/8006-java8](../acceptance/vulhub/activemq/8006-java8.sh)

### query_grammar

[geoserver/25157-java17](../acceptance/vulhub/geoserver/25157-java17.sh), [metersphere/45788-java8](../acceptance/vulhub/metersphere/45788-java8.sh), [skywalking/java8](../acceptance/vulhub/skywalking/java8.sh)

### read_private

[apache-cxf/java8](../acceptance/vulhub/apache-cxf/java8.sh), [apache-druid/java8](../acceptance/vulhub/apache-druid/java8.sh), [coldfusion/26360-java11](../acceptance/vulhub/coldfusion/26360-java11.sh), [elasticsearch/3337-java8](../acceptance/vulhub/elasticsearch/3337-java8.sh), [elasticsearch/5531-java8](../acceptance/vulhub/elasticsearch/5531-java8.sh), [flink/17519-java8](../acceptance/vulhub/flink/17519-java8.sh), [jenkins/23897-java17](../acceptance/vulhub/jenkins/23897-java17.sh), [metabase/41277-java11](../acceptance/vulhub/metabase/41277-java11.sh), [solr/remotestreaming-java8](../acceptance/vulhub/solr/remotestreaming-java8.sh), [solr/xxe-java8](../acceptance/vulhub/solr/xxe-java8.sh), [spring/boot-jetty-java17](../acceptance/vulhub/spring/boot-jetty-java17.sh)

### request_default_jwt_secret

[hugegraph/43441-java11](../acceptance/vulhub/hugegraph/43441-java11.sh)

### request_internal_identity

[nacos/29441-java8](../acceptance/vulhub/nacos/29441-java8.sh)

### request_jwt_verification_failure

[dataease/32966-java21](../acceptance/vulhub/dataease/32966-java21.sh), [dataease/49001-java21](../acceptance/vulhub/dataease/49001-java21.sh)

### request_remote_job_submission

[hadoop/yarn-java8](../acceptance/vulhub/hadoop/yarn-java8.sh), [spark/java8](../acceptance/vulhub/spark/java8.sh)

### run_script

[metersphere/plugin-java8](../acceptance/vulhub/metersphere/plugin-java8.sh), [solr/runexec-java8](../acceptance/vulhub/solr/runexec-java8.sh), [xxl-job/java8](../acceptance/vulhub/xxl-job/java8.sh)

### start_program

[aj-report/java8](../acceptance/vulhub/aj-report/java8.sh), [apache-druid/java8](../acceptance/vulhub/apache-druid/java8.sh), [elasticsearch/1427-java8](../acceptance/vulhub/elasticsearch/1427-java8.sh), [elasticsearch/3120-java8](../acceptance/vulhub/elasticsearch/3120-java8.sh), [geoserver/java17](../acceptance/vulhub/geoserver/java17.sh), [h2database/10054-java8](../acceptance/vulhub/h2database/10054-java8.sh), [hugegraph/java11](../acceptance/vulhub/hugegraph/java11.sh), [jenkins/1000861-java8](../acceptance/vulhub/jenkins/1000861-java8.sh), [jimureport/java17](../acceptance/vulhub/jimureport/java17.sh), [liferay-portal/7961-java8](../acceptance/vulhub/liferay-portal/7961-java8.sh), [nexus/7238-java8](../acceptance/vulhub/nexus/7238-java8.sh), [ofbiz/38856-java8](../acceptance/vulhub/ofbiz/38856-java8.sh), [ofbiz/45507-java8](../acceptance/vulhub/ofbiz/45507-java8.sh), [ofbiz/51467-java8](../acceptance/vulhub/ofbiz/51467-java8.sh), [solr/dataimport-java8](../acceptance/vulhub/solr/dataimport-java8.sh), [solr/velocity-java8](../acceptance/vulhub/solr/velocity-java8.sh), [spring/security-oauth-java8](../acceptance/vulhub/spring/security-oauth-java8.sh), [teamcity/42793-java17](../acceptance/vulhub/teamcity/42793-java17.sh), [weblogic/14883-java8](../acceptance/vulhub/weblogic/14883-java8.sh)

### write_code

[elasticsearch/110216-java8](../acceptance/vulhub/elasticsearch/110216-java8.sh), [geoserver/24816-java17](../acceptance/vulhub/geoserver/24816-java17.sh), [h2database/23221-java8](../acceptance/vulhub/h2database/23221-java8.sh), [nexus/10199-java8](../acceptance/vulhub/nexus/10199-java8.sh), [nexus/10204-java8](../acceptance/vulhub/nexus/10204-java8.sh), [ofbiz/45195-java8](../acceptance/vulhub/ofbiz/45195-java8.sh), [opentsdb/java8](../acceptance/vulhub/opentsdb/java8.sh), [solr/velocity-java8](../acceptance/vulhub/solr/velocity-java8.sh), [spring/data-commons-java8](../acceptance/vulhub/spring/data-commons-java8.sh), [spring/data-rest-java8](../acceptance/vulhub/spring/data-rest-java8.sh), [spring/function-java8](../acceptance/vulhub/spring/function-java8.sh), [spring/gateway-java8](../acceptance/vulhub/spring/gateway-java8.sh), [spring/messaging-java8](../acceptance/vulhub/spring/messaging-java8.sh), [struts2/s2001-java8](../acceptance/vulhub/struts2/s2001-java8.sh), [struts2/s2005-java8](../acceptance/vulhub/struts2/s2005-java8.sh), [struts2/s2007-java8](../acceptance/vulhub/struts2/s2007-java8.sh), [struts2/s2008-java8](../acceptance/vulhub/struts2/s2008-java8.sh), [struts2/s2009-java8](../acceptance/vulhub/struts2/s2009-java8.sh), [struts2/s2012-java8](../acceptance/vulhub/struts2/s2012-java8.sh), [struts2/s2013-java8](../acceptance/vulhub/struts2/s2013-java8.sh), [struts2/s2015-java8](../acceptance/vulhub/struts2/s2015-java8.sh), [struts2/s2016-java8](../acceptance/vulhub/struts2/s2016-java8.sh), [struts2/s2032-java8](../acceptance/vulhub/struts2/s2032-java8.sh), [struts2/s2045-java8](../acceptance/vulhub/struts2/s2045-java8.sh), [struts2/s2046-java8](../acceptance/vulhub/struts2/s2046-java8.sh), [struts2/s2048-java8](../acceptance/vulhub/struts2/s2048-java8.sh), [struts2/s2053-java8](../acceptance/vulhub/struts2/s2053-java8.sh), [struts2/s2057-java8](../acceptance/vulhub/struts2/s2057-java8.sh), [struts2/s2059-java8](../acceptance/vulhub/struts2/s2059-java8.sh), [struts2/s2061-java8](../acceptance/vulhub/struts2/s2061-java8.sh), [unomi/java8](../acceptance/vulhub/unomi/java8.sh)

### write_elsewhere

[flink/java8](../acceptance/vulhub/flink/java8.sh), [kkfileview/java8](../acceptance/vulhub/kkfileview/java8.sh), [rocketmq/37582-java8](../acceptance/vulhub/rocketmq/37582-java8.sh)

### write_runnable

[activemq/java11](../acceptance/vulhub/activemq/java11.sh), [elasticsearch/110216-java8](../acceptance/vulhub/elasticsearch/110216-java8.sh), [ofbiz/45195-java8](../acceptance/vulhub/ofbiz/45195-java8.sh), [struts2/upload-java17](../acceptance/vulhub/struts2/upload-java17.sh), [tomcat/12615-java8](../acceptance/vulhub/tomcat/12615-java8.sh), [weblogic/2894-java8](../acceptance/vulhub/weblogic/2894-java8.sh)

A script that stands under two rules accepts either of them, and one that a third rule stops fails.
The [Vulhub ledger](../../docs/development/vulhub-coverage.md) describes each script. [Known
vulnerabilities](VULNERABILITIES.md) says for each kind of vulnerability, and for each one that is used in attacks,
what stops it or why nothing does.
