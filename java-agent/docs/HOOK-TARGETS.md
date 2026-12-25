# Hook Targets in Third-Party Libraries

> **Generated** by `scripts/gen-hook-targets.py` from `probes/hook-targets/recorded/` and
> `probes/hook-targets/libraries.toml`, not written by hand. Regenerate it after the
> `hook-targets` probe records a new map; `--check` fails CI when this file is stale.

A hook aimed at a library matches a class name and a method. When a release renames the method,
the hook stops applying silently. The `hook-targets` probe runs the packaged agent over
every class of real library JARs and records which methods come out calling back into the agent.
This page summarises that recorded map; the full rows are in
[`recorded/primary.txt`](../probes/hook-targets/recorded/primary.txt), the versions and why they
were chosen in [`libraries.toml`](../probes/hook-targets/libraries.toml).

## At run time

The agent JAR carries a table derived from this map: per hook module, the classes it hooks on some
recorded version, the methods it hooks there and, for each method, the agent methods it calls from it.
A running agent writes one diagnostic line when it loads such a class and the module calls none of those
agent methods from any of those methods, so a version the probe never saw is
reported where it runs ([docs/agent.md](../../docs/agent.md#hooks-that-did-not-apply)). The probe
runs the agent with that report on over the libraries below and fails on a version that the module does
not hook unless [`hook-miss.toml`](../probes/hook-targets/hook-miss.toml) explains it:

| Hook module | Class | Check | Why |
|---|---|---|---|
| `CreateHookModule` | `com/alibaba/fastjson/parser/ParserConfig` | absent | ParserConfig.checkAutoType came with fastjson 1.2.25; on 1.2.24 TypeUtils.loadClass resolves the type. |
| `EvaluateHookModule` | `com/sun/el/ExpressionFactoryImpl` | absent | Expressly keeps the old name for a class that only extends its own factory, which is hooked. |
| `EvaluateHookModule` | `org/apache/velocity/runtime/RuntimeInstance` | absent | RuntimeInstance.evaluate came with Velocity 1.6; on 1.5 the evaluate methods of Velocity and VelocityEngine do the work. |
| `KnownBugHookModule` | `org/elasticsearch/transport/Lz4TransportDecompressor` | never | Elasticsearch 9.6 decodes from a buffer that ends where the block ends, so there is nothing to stop. |

`absent`: not reported when the class declares no method of a name the module looks for (a release from
before the hooked code existed). `never`: not reported.

## Hooked methods per library version

| Library | Version | Hooked methods |
|---|---|--:|
| `com.alibaba:fastjson` | 1.2.24 | 3 |
| `com.alibaba:fastjson` | 1.2.47 | 6 |
| `com.alibaba:fastjson` | 1.2.68 | 6 |
| `com.alibaba:fastjson` | 1.2.83 | 6 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.10 | 3 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.40 | 4 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.66 | 4 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.6.7 | 3 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.9.10 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.13.5 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.17.2 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.23.0 | 2 |
| `com.thoughtworks.xstream:xstream` | 1.4.5 | 6 |
| `com.thoughtworks.xstream:xstream` | 1.4.10 | 6 |
| `com.thoughtworks.xstream:xstream` | 1.4.17 | 6 |
| `com.thoughtworks.xstream:xstream` | 1.4.21 | 6 |
| `org.yaml:snakeyaml` | 1.17 | 1 |
| `org.yaml:snakeyaml` | 1.33 | 1 |
| `org.yaml:snakeyaml` | 2.0 | 1 |
| `org.yaml:snakeyaml` | 2.7 | 1 |
| `ognl:ognl` | 2.7.3 | 7 |
| `ognl:ognl` | 3.0.21 | 7 |
| `ognl:ognl` | 3.1.26 | 7 |
| `ognl:ognl` | 3.3.4 | 7 |
| `ognl:ognl` | 3.4.17 | 7 |
| `org.apache.struts:struts2-core` | 2.5.30 | 9 |
| `org.apache.struts:struts2-core` | 6.3.0.2 | 10 |
| `org.apache.struts:struts2-core` | 6.13.0 | 10 |
| `org.apache.struts:struts2-core` | 7.0.3 | 10 |
| `org.apache.struts:struts2-core` | 7.5.1 | 10 |
| `org.apache.struts.xwork:xwork-core` | 2.3.20 | 7 |
| `org.apache.struts.xwork:xwork-core` | 2.3.37 | 6 |
| `org.apache.velocity:velocity` | 1.5 | 6 |
| `org.apache.velocity:velocity` | 1.7 | 8 |
| `org.apache.velocity:velocity-engine-core` | 2.0 | 6 |
| `org.apache.velocity:velocity-engine-core` | 2.3 | 6 |
| `org.apache.velocity:velocity-engine-core` | 2.4.1 | 7 |
| `org.freemarker:freemarker` | 2.3.18 | 4 |
| `org.freemarker:freemarker` | 2.3.22 | 4 |
| `org.freemarker:freemarker` | 2.3.34 | 7 |
| `org.apache.commons:commons-text` | 1.2 | 1 |
| `org.apache.commons:commons-text` | 1.9 | 2 |
| `org.apache.commons:commons-text` | 1.15.0 | 2 |
| `org.apache.logging.log4j:log4j-core` | 2.0 | 3 |
| `org.apache.logging.log4j:log4j-core` | 2.14.1 | 1 |
| `org.apache.logging.log4j:log4j-core` | 2.26.1 | 1 |
| `org.apache.commons:commons-lang3` | 3.0 | 1 |
| `org.apache.commons:commons-lang3` | 3.22.0 | 1 |
| `org.mvel:mvel2` | 2.1.3.Final | 38 |
| `org.mvel:mvel2` | 2.4.15.Final | 40 |
| `org.mvel:mvel2` | 2.6.0.Final | 40 |
| `org.codehaus.groovy:groovy` | 2.4.21 | 16 |
| `org.codehaus.groovy:groovy` | 3.0.25 | 18 |
| `org.apache.groovy:groovy` | 4.0.31 | 21 |
| `org.apache.groovy:groovy` | 5.0.8 | 20 |
| `org.codehaus.groovy:groovy-jsr223` | 2.5.23 | 2 |
| `org.codehaus.groovy:groovy-jsr223` | 3.0.25 | 2 |
| `org.apache.groovy:groovy-jsr223` | 4.0.31 | 2 |
| `org.apache.groovy:groovy-jsr223` | 5.0.8 | 2 |
| `org.mozilla:rhino` | 1.7.7.2 | 6 |
| `org.mozilla:rhino` | 1.7.14 | 6 |
| `org.mozilla:rhino` | 1.8.1 | 6 |
| `org.mozilla:rhino` | 1.9.2 | 6 |
| `commons-jexl:commons-jexl` | 1.1 | 2 |
| `org.apache.commons:commons-jexl` | 2.0.1 | 15 |
| `org.apache.commons:commons-jexl` | 2.1.1 | 20 |
| `org.apache.commons:commons-jexl3` | 3.0 | 26 |
| `org.apache.commons:commons-jexl3` | 3.2.1 | 29 |
| `org.apache.commons:commons-jexl3` | 3.5.0 | 29 |
| `org.apache.commons:commons-jexl3` | 3.7.1 | 30 |
| `javax.el:javax.el-api` | 3.0.0 | 3 |
| `jakarta.el:jakarta.el-api` | 3.0.3 | 3 |
| `jakarta.el:jakarta.el-api` | 4.0.0 | 3 |
| `jakarta.el:jakarta.el-api` | 5.0.1 | 3 |
| `jakarta.el:jakarta.el-api` | 6.0.1 | 3 |
| `org.apache.tomcat:tomcat-jasper-el` | 8.5.100 | 4 |
| `org.apache.tomcat:tomcat-jasper-el` | 9.0.124 | 4 |
| `org.apache.tomcat:tomcat-jasper-el` | 10.1.62 | 4 |
| `org.apache.tomcat:tomcat-jasper-el` | 11.0.29 | 4 |
| `org.glassfish:jakarta.el` | 3.0.4 | 7 |
| `org.glassfish:jakarta.el` | 4.0.2 | 4 |
| `org.glassfish:javax.el` | 3.0.0 | 7 |
| `org.glassfish:javax.el` | 3.0.1-b12 | 7 |
| `de.odysseus.juel:juel-impl` | 2.2.7 | 4 |
| `com.github.albfernandez:jboss-el` | 1.1.0 | 4 |
| `com.github.albfernandez:jboss-el` | 1.1.1 | 4 |
| `xalan:xalan` | 2.7.1 | 6 |
| `xalan:xalan` | 2.7.3 | 6 |
| `jaxen:jaxen` | 1.1.6 | 2 |
| `jaxen:jaxen` | 1.2.0 | 2 |
| `jaxen:jaxen` | 2.0.6 | 2 |
| `commons-jxpath:commons-jxpath` | 1.3 | 19 |
| `commons-jxpath:commons-jxpath` | 1.4.0 | 19 |
| `org.codehaus.janino:commons-compiler` | 2.7.8 | 1 |
| `org.codehaus.janino:commons-compiler` | 3.0.16 | 1 |
| `org.codehaus.janino:commons-compiler` | 3.1.12 | 1 |
| `commons-lang:commons-lang` | 2.4 | 1 |
| `commons-lang:commons-lang` | 2.6 | 1 |
| `org.glassfish.expressly:expressly` | 5.0.0 | 4 |
| `org.glassfish.expressly:expressly` | 6.0.0 | 4 |
| `com.googlecode.aviator:aviator` | 2.3.3 | 8 |
| `com.googlecode.aviator:aviator` | 4.2.10 | 13 |
| `com.googlecode.aviator:aviator` | 5.4.4 | 18 |
| `com.alibaba:QLExpress` | 3.1.7 | 3 |
| `com.alibaba:QLExpress` | 3.3.4 | 2 |
| `com.alibaba:qlexpress4` | 4.0.0 | 4 |
| `com.alibaba:qlexpress4` | 4.1.4 | 6 |
| `bsh:bsh` | 1.3.0 | 4 |
| `bsh:bsh` | 2.0b1 | 4 |
| `org.apache-extras.beanshell:bsh` | 2.0b6 | 6 |
| `org.python:jython-slim` | 2.7.2 | 10 |
| `org.python:jython-slim` | 2.7.5 | 10 |
| `org.jruby:jruby-core` | 1.7.27 | 9 |
| `org.jruby:jruby-core` | 9.4.16.1 | 13 |
| `org.jruby:jruby-core` | 10.1.3.1 | 13 |
| `org.openjdk.nashorn:nashorn-core` | 15.0 | 4 |
| `org.openjdk.nashorn:nashorn-core` | 15.7 | 4 |
| `org.mozilla:rhino-engine` | 1.7.14 | 2 |
| `org.mozilla:rhino-engine` | 1.9.3 | 2 |
| `org.graalvm.js:js-scriptengine` | 20.3.9 | 2 |
| `org.graalvm.js:js-scriptengine` | 25.5.5.0.3 | 2 |
| `org.springframework:spring-beans` | 3.2.18.RELEASE | 1 |
| `org.springframework:spring-beans` | 4.3.30.RELEASE | 1 |
| `org.springframework:spring-beans` | 5.3.39 | 1 |
| `org.springframework:spring-beans` | 6.2.19 | 1 |
| `org.springframework:spring-beans` | 7.1.0 | 1 |
| `org.springframework:spring-expression` | 3.2.18.RELEASE | 11 |
| `org.springframework:spring-expression` | 4.3.30.RELEASE | 11 |
| `org.springframework:spring-expression` | 5.3.39 | 11 |
| `org.springframework:spring-expression` | 6.2.19 | 11 |
| `org.springframework:spring-expression` | 7.1.0 | 11 |
| `org.springframework:spring-web` | 3.2.18.RELEASE | 7 |
| `org.springframework:spring-web` | 4.3.30.RELEASE | 10 |
| `org.springframework:spring-web` | 5.3.39 | 19 |
| `org.springframework:spring-web` | 6.2.19 | 16 |
| `org.springframework:spring-web` | 7.1.0 | 16 |
| `org.springframework:spring-test` | 4.3.30.RELEASE | 9 |
| `org.springframework:spring-test` | 5.3.39 | 9 |
| `org.springframework:spring-test` | 6.2.19 | 9 |
| `com.caucho:hessian` | 4.0.51 | 4 |
| `com.caucho:hessian` | 4.0.63 | 4 |
| `com.caucho:hessian` | 4.0.66 | 4 |
| `com.alibaba:hessian-lite` | 3.2.2 | 1 |
| `com.alibaba:hessian-lite` | 3.2.5 | 1 |
| `com.alibaba:hessian-lite` | 3.2.8 | 1 |
| `com.alibaba:hessian-lite` | 3.2.13 | 1 |
| `org.apache.activemq:activemq-client` | 5.8.0 | 3 |
| `org.apache.activemq:activemq-client` | 5.15.16 | 5 |
| `org.apache.activemq:activemq-client` | 5.17.3 | 5 |
| `org.apache.activemq:activemq-client` | 5.19.12 | 5 |
| `org.apache.activemq:activemq-client` | 6.4.0 | 5 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.8.0 | 6 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.15.16 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.17.3 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.19.12 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 6.4.0 | 7 |
| `org.elasticsearch:elasticsearch` | 7.17.29 | 1 |
| `org.elasticsearch:elasticsearch` | 8.19.23 | 2 |
| `org.elasticsearch:elasticsearch` | 9.6.0 | 1 |
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 40 |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 44 |
| `org.apache.spark:spark-core_2.13` | 4.3.0 | 42 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.7.7 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.8.1 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.3.6 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.4.3 | 1 |
| `io.netty:netty-transport-native-epoll` | 4.0.56.Final | 2 |
| `io.netty:netty-transport-native-epoll` | 4.1.16.Final | 2 |
| `io.netty:netty-transport-classes-epoll` | 4.1.139.Final | 2 |
| `io.netty:netty-transport-classes-epoll` | 4.2.22.Final | 2 |
| `io.netty:netty-transport-native-kqueue` | 4.1.16.Final | 2 |
| `io.netty:netty-transport-classes-kqueue` | 4.1.139.Final | 2 |
| `io.netty:netty-transport-classes-kqueue` | 4.2.22.Final | 2 |
| `io.netty:netty-transport-classes-io_uring` | 4.2.22.Final (no hook, see below) | 0 |
| `javax.servlet:javax.servlet-api` | 3.0.1 | 2 |
| `javax.servlet:javax.servlet-api` | 3.1.0 | 2 |
| `javax.servlet:javax.servlet-api` | 4.0.1 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 5.0.0 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 6.0.0 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 6.1.0 | 3 |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 | 51 |
| `org.apache.tomcat:tomcat-catalina` | 8.5.100 | 49 |
| `org.apache.tomcat:tomcat-catalina` | 9.0.124 | 48 |
| `org.apache.tomcat:tomcat-catalina` | 10.0.27 | 47 |
| `org.apache.tomcat:tomcat-catalina` | 10.1.62 | 48 |
| `org.apache.tomcat:tomcat-catalina` | 11.0.29 | 46 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 | 54 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.62 | 54 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 11.0.29 | 52 |
| `io.undertow:undertow-servlet` | 1.4.28.Final | 17 |
| `io.undertow:undertow-servlet` | 2.0.42.Final | 17 |
| `io.undertow:undertow-servlet` | 2.2.39.Final | 17 |
| `io.undertow:undertow-servlet` | 2.3.27.Final | 17 |
| `io.undertow:undertow-servlet-jakarta` | 2.2.20.Final | 17 |
| `org.eclipse.jetty:jetty-server` | 9.4.57.v20241219 | 11 |
| `org.eclipse.jetty:jetty-server` | 10.0.26 | 14 |
| `org.eclipse.jetty:jetty-server` | 11.0.26 | 14 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.0.41 | 25 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 29 |
| `org.eclipse.jetty.ee11:jetty-ee11-servlet` | 12.1.15 | 29 |
| `org.eclipse.jetty.ee9:jetty-ee9-nested` | 12.0.41 | 14 |
| `org.eclipse.jetty.ee8:jetty-ee8-nested` | 12.0.41 | 14 |
| `xerces:xercesImpl` | 2.9.1 | 1 |
| `xerces:xercesImpl` | 2.11.0 | 1 |
| `xerces:xercesImpl` | 2.12.2 | 1 |
| `javax.activation:activation` | 1.1.1 | 1 |
| `com.sun.activation:javax.activation` | 1.2.0 | 1 |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 1 |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 | 1 |
| `jakarta.activation:jakarta.activation-api` | 2.1.3 | 1 |
| `com.h2database:h2` | 1.4.197 | 38 |
| `com.h2database:h2` | 1.4.200 | 38 |
| `com.h2database:h2` | 2.1.214 | 26 |
| `com.h2database:h2` | 2.3.232 | 26 |
| `mysql:mysql-connector-java` | 5.1.49 | 68 |
| `com.mysql:mysql-connector-j` | 8.0.33 | 56 |
| `com.mysql:mysql-connector-j` | 9.7.0 | 56 |
| `org.mariadb.jdbc:mariadb-java-client` | 2.7.11 | 25 |
| `org.mariadb.jdbc:mariadb-java-client` | 3.5.11 | 39 |
| `org.postgresql:postgresql` | 9.4.1212 | 28 |
| `org.postgresql:postgresql` | 42.7.15 | 28 |
| `org.xerial:sqlite-jdbc` | 3.8.10.2 | 25 |
| `org.xerial:sqlite-jdbc` | 3.55.0.0 | 47 |
| `com.microsoft.sqlserver:mssql-jdbc` | 6.1.0.jre8 | 48 |
| `com.microsoft.sqlserver:mssql-jdbc` | 12.4.1.jre11 | 48 |
| `com.oracle.database.jdbc:ojdbc8` | 12.2.0.1 | 298 |
| `com.oracle.database.jdbc:ojdbc8` | 23.26.4.0.0 | 400 |
| `org.hsqldb:hsqldb` | 2.3.4 | 30 |
| `org.hsqldb:hsqldb` | 2.7.4 | 34 |
| `org.apache.derby:derby` | 10.10.2.0 | 73 |
| `org.apache.derby:derby` | 10.17.1.0 | 72 |

## Versions with no hook

Each is listed under `none` in `libraries.toml` with its reason. A reason starting with FINDING
is a hook that should be fixed.

| Library | Version | Reason |
|---|---|---|
| `io.netty:netty-transport-classes-io_uring` | 4.2.22.Final | FINDING: no hook knows this channel, so what it receives and where it connects to is not seen |

## Hook modules with no library target

Hook modules that rewrite no method of any listed library, from
[`allowlist.toml`](../probes/hook-targets/allowlist.toml). The probe fails when an entry stops being needed.

| Hook module | Why |
|---|---|
| `ArchiveHookModule` | Only java.util.zip. |
| `FileHookModule` | Only java.io, java.nio.file and what is behind them. |
| `ManageHookModule` | Only the management interface of the JDK. |
| `ProcessHookModule` | Only java.lang.ProcessImpl. |

## Version gaps

A method (class and method name) that the agent hooks in some versions of a library and not in
others. Most are renames between major versions (`javax` to `jakarta`, a moved package, a new
signature); each is a place to check that the hook still covers what it did.

| Library | Hooked in | Not hooked in | Methods |
|---|---|---|---|
| `com.alibaba.fastjson2:fastjson2` | 2.0.40 2.0.66 | 2.0.10 | `com/alibaba/fastjson2/internal/asm/ClassWriter.loadClass` |
| `com.alibaba:QLExpress` | 3.1.7 | 3.3.4 | `com/ql/util/express/ExpressClassLoader.loadClass` |
| `com.alibaba:fastjson` | 1.2.47 1.2.68 1.2.83 | 1.2.24 | `com/alibaba/fastjson/parser/ParserConfig.checkAutoType` |
| `com.alibaba:qlexpress4` | 4.1.4 | 4.0.0 | `com/alibaba/qlexpress4/Express4Runner.addFunctionsDefinedInScript`<br>`com/alibaba/qlexpress4/Express4Runner.executeTemplate` |
| `com.googlecode.aviator:aviator` | 2.3.3 | 4.2.10 5.4.4 | `com/googlecode/aviator/AviatorEvaluator.innerCompile` |
| `com.googlecode.aviator:aviator` | 4.2.10 5.4.4 | 2.3.3 | `com/googlecode/aviator/AviatorEvaluatorInstance.compile`<br>`com/googlecode/aviator/AviatorEvaluatorInstance.execute`<br>`com/googlecode/aviator/AviatorEvaluatorInstance.innerCompile` |
| `com.h2database:h2` | 1.4.197 1.4.200 | 2.1.214 2.3.232 | `org/h2/jdbc/JdbcPreparedStatement.execute`<br>`org/h2/jdbc/JdbcPreparedStatement.executeLargeUpdate`<br>`org/h2/jdbc/JdbcPreparedStatement.executeUpdate` |
| `com.oracle.database.jdbc:ojdbc8` | 12.2.0.1 | 23.26.4.0.0 | `oracle/jdbc/driver/T2CConnection.prepareCall` |
| `com.oracle.database.jdbc:ojdbc8` | 23.26.4.0.0 | 12.2.0.1 | `oracle/jdbc/driver/AbstractShardingConnection.prepareCall`<br>`oracle/jdbc/driver/AbstractShardingConnection.prepareStatement`<br>`oracle/jdbc/driver/AbstractTrueCacheConnection.prepareCall`<br>`oracle/jdbc/driver/AbstractTrueCacheConnection.prepareStatement`<br>and 29 more |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 2.0.1 2.1.3 | `javax/activation/URLDataSource.<init>` |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 2.1.3 | 1.2.2 | `jakarta/activation/URLDataSource.<init>` |
| `jakarta.el:jakarta.el-api` | 3.0.3 | 4.0.0 5.0.1 6.0.1 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `jakarta.el:jakarta.el-api` | 4.0.0 5.0.1 6.0.1 | 3.0.3 | `jakarta/el/ELProcessor.eval`<br>`jakarta/el/ELProcessor.getValue`<br>`jakarta/el/ELProcessor.setValue` |
| `javax.servlet:javax.servlet-api` | 4.0.1 | 3.0.1 3.1.0 | `javax/servlet/http/HttpFilter.doFilter` |
| `org.apache.activemq:activemq-client` | 5.15.16 5.17.3 5.19.12 6.4.0 | 5.8.0 | `org/apache/activemq/openwire/v10/BaseDataStreamMarshaller.createThrowable`<br>`org/apache/activemq/openwire/v11/BaseDataStreamMarshaller.createThrowable`<br>`org/apache/activemq/openwire/v12/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.activemq:activemq-client` | 5.8.0 | 5.15.16 5.17.3 5.19.12 6.4.0 | `org/apache/activemq/openwire/v8/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.activemq:activemq-openwire-legacy` | 5.15.16 5.17.3 5.19.12 6.4.0 | 5.8.0 | `org/apache/activemq/openwire/v8/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.commons:commons-jexl` | 2.1.1 | 2.0.1 | `org/apache/commons/jexl2/UnifiedJEXL.createTemplate` |
| `org.apache.commons:commons-jexl3` | 3.2.1 3.5.0 3.7.1 | 3.0 | `org/apache/commons/jexl3/internal/Source.<init>` |
| `org.apache.commons:commons-jexl3` | 3.7.1 | 3.0 3.2.1 3.5.0 | `org/apache/commons/jexl3/internal/introspection/RecordGetExecutor.<init>` |
| `org.apache.commons:commons-text` | 1.9 1.15.0 | 1.2 | `org/apache/commons/text/StringSubstitutor.resolveVariable` |
| `org.apache.derby:derby` | 10.10.2.0 | 10.17.1.0 | `org/apache/derby/jdbc/AutoloadedDriver.connect`<br>`org/apache/derby/jdbc/Driver20.connect`<br>`org/apache/derby/jdbc/EmbeddedDriver.connect` |
| `org.apache.derby:derby` | 10.17.1.0 | 10.10.2.0 | `org/apache/derby/iapi/jdbc/AutoloadedDriver.connect`<br>`org/apache/derby/iapi/jdbc/InternalDriver.connect` |
| `org.apache.groovy:groovy` | 4.0.31 | 5.0.8 | `org/codehaus/groovy/reflection/SunClassLoader.loadClass` |
| `org.apache.logging.log4j:log4j-core` | 2.0 | 2.14.1 2.26.1 | `org/apache/logging/log4j/core/util/BundleResourceLoader.loadClass`<br>`org/apache/logging/log4j/core/util/ClassLoaderResourceLoader.loadClass` |
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 3.5.10 | `org/spark_project/jetty/continuation/ContinuationFilter.doFilter`<br>`org/spark_project/jetty/http/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/spark_project/jetty/server/HttpInput.read`<br>`org/spark_project/jetty/server/HttpOutput.write`<br>and 30 more |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 2.4.8 | `org/apache/spark/ui/HttpSecurityFilter.doFilter`<br>`org/apache/spark/ui/XssSafeRequest.getParameter`<br>`org/apache/spark/ui/XssSafeRequest.getParameterMap`<br>`org/apache/spark/ui/XssSafeRequest.getParameterValues`<br>and 34 more |
| `org.apache.struts:struts2-core` | 2.5.30 6.3.0.2 6.13.0 | 7.0.3 7.5.1 | `com/opensymphony/xwork2/ognl/OgnlUtil.getValue`<br>`com/opensymphony/xwork2/ognl/OgnlUtil.setValue`<br>`com/opensymphony/xwork2/util/classloader/ReloadingClassLoader.loadClass`<br>`com/opensymphony/xwork2/util/classloader/ResourceStoreClassLoader.loadClass`<br>and 1 more |
| `org.apache.struts:struts2-core` | 6.3.0.2 6.13.0 | 2.5.30 7.0.3 7.5.1 | `com/opensymphony/xwork2/config/providers/XmlDocConfigurationProvider.loadClass` |
| `org.apache.struts:struts2-core` | 7.0.3 7.5.1 | 2.5.30 6.3.0.2 6.13.0 | `org/apache/struts2/config/providers/XmlDocConfigurationProvider.loadClass`<br>`org/apache/struts2/ognl/OgnlUtil.getValue`<br>`org/apache/struts2/ognl/OgnlUtil.setValue`<br>`org/apache/struts2/util/classloader/ReloadingClassLoader.loadClass`<br>and 2 more |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.62 11.0.29 | 9.0.124 | `jakarta/servlet/ServletRequestWrapper.getRequestDispatcher`<br>`jakarta/servlet/http/HttpFilter.doFilter`<br>`jakarta/servlet/http/HttpServlet.service` |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 | 10.1.62 11.0.29 | `javax/servlet/ServletRequestWrapper.getRequestDispatcher`<br>`javax/servlet/http/HttpFilter.doFilter`<br>`javax/servlet/http/HttpServlet.service` |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 10.1.62 | 11.0.29 | `org/apache/catalina/filters/FailedRequestFilter.doFilter`<br>`org/apache/catalina/filters/WebdavFixFilter.doFilter` |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 | 8.5.100 9.0.124 10.0.27 10.1.62 11.0.29 | `org/apache/catalina/connector/CoyoteInputStream.readLine`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameter`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameterMap`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameterValues`<br>and 1 more |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 8.5.100 | 9.0.124 10.0.27 10.1.62 11.0.29 | `org/apache/catalina/ssi/SSIFilter.doFilter` |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 8.5.100 9.0.124 10.0.27 10.1.62 | 11.0.29 | `org/apache/catalina/filters/FailedRequestFilter.doFilter`<br>`org/apache/catalina/filters/WebdavFixFilter.doFilter` |
| `org.apache.tomcat:tomcat-catalina` | 8.5.100 9.0.124 10.1.62 11.0.29 | 7.0.109 10.0.27 | `org/apache/catalina/filters/RateLimitFilter.doFilter` |
| `org.apache.velocity:velocity` | 1.7 | 1.5 | `org/apache/velocity/runtime/RuntimeInstance.evaluate` |
| `org.apache.velocity:velocity-engine-core` | 2.4.1 | 2.0 2.3 | `org/apache/velocity/runtime/resource/loader/DefaultDatabaseObjectsFactory.prepareStatement` |
| `org.codehaus.groovy:groovy` | 3.0.25 | 2.4.21 | `groovy/lang/GroovyClassLoader$InnerLoader.loadClass`<br>`org/codehaus/groovy/runtime/ProxyGeneratorAdapter$InnerLoader.loadClass` |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 12.0.41 | `org/eclipse/jetty/ee10/servlet/Dispatcher$ParameterRequestWrapper.getRequestDispatcher`<br>`org/eclipse/jetty/ee10/servlet/util/ServletInputStreamWrapper.read` |
| `org.eclipse.jetty:jetty-http` | 9.4.57.v20241219 | 10.0.26 11.0.26 12.0.41 12.1.15 | `org/eclipse/jetty/http/MultiPartFormInputStream$MultiPart.getSubmittedFileName` |
| `org.eclipse.jetty:jetty-server` | 10.0.26 11.0.26 | 9.4.57.v20241219 | `org/eclipse/jetty/server/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/eclipse/jetty/server/MultiPartInputStreamParser$MultiPart.getSubmittedFileName` |
| `org.eclipse.jetty:jetty-util` | 9.4.57.v20241219 | 10.0.26 11.0.26 12.0.41 12.1.15 | `org/eclipse/jetty/util/MultiPartInputStreamParser$MultiPart.getSubmittedFileName` |
| `org.elasticsearch:elasticsearch` | 7.17.29 8.19.23 | 9.6.0 | `org/elasticsearch/transport/Lz4TransportDecompressor.decodeBlock` |
| `org.elasticsearch:elasticsearch` | 8.19.23 9.6.0 | 7.17.29 | `org/elasticsearch/plugins/UberModuleClassLoader.loadClass` |
| `org.freemarker:freemarker` | 2.3.34 | 2.3.18 2.3.22 | `freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameter`<br>`freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameterMap`<br>`freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameterValues` |
| `org.glassfish:jakarta.el` | 3.0.4 | 4.0.2 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `org.hsqldb:hsqldb` | 2.7.4 | 2.3.4 | `org/hsqldb/jdbc/JDBCStatement.executeLargeUpdate` |
| `org.jruby:jruby-core` | 9.4.16.1 10.1.3.1 | 1.7.27 | `org/jruby/embed/osgi/OSGiIsolatedScriptingContainer$BundleGetResources.loadClass`<br>`org/jruby/util/ClassesLoader.loadClass`<br>`org/jruby/util/OneShotClassLoader.loadClass`<br>`org/jruby/util/SelfFirstJRubyClassLoader.loadClass` |
| `org.mariadb.jdbc:mariadb-java-client` | 2.7.11 | 3.5.11 | `org/mariadb/jdbc/Driver.connect`<br>`org/mariadb/jdbc/MariaDbConnection.prepareCall`<br>`org/mariadb/jdbc/MariaDbConnection.prepareStatement`<br>`org/mariadb/jdbc/MariaDbDatabaseMetaData.executeQuery`<br>and 5 more |
| `org.mariadb.jdbc:mariadb-java-client` | 3.5.11 | 2.7.11 | `org/mariadb/jdbc/BasePreparedStatement.addBatch`<br>`org/mariadb/jdbc/BasePreparedStatement.execute`<br>`org/mariadb/jdbc/BasePreparedStatement.executeLargeUpdate`<br>`org/mariadb/jdbc/BasePreparedStatement.executeQuery`<br>and 10 more |
| `org.mvel:mvel2` | 2.4.15.Final 2.6.0.Final | 2.1.3.Final | `org/mvel2/jsr223/MvelScriptEngine.compile`<br>`org/mvel2/jsr223/MvelScriptEngine.eval` |
| `org.openjdk.nashorn:nashorn-core` | 15.0 | 15.7 | `org/openjdk/nashorn/internal/runtime/linker/JavaAdapterClassLoader$2.loadClass` |
| `org.openjdk.nashorn:nashorn-core` | 15.7 | 15.0 | `org/openjdk/nashorn/internal/runtime/linker/JavaAdapterClassLoader$1.loadClass` |
| `org.python:jython-slim` | 2.7.2 | 2.7.5 | `org/python/util/PyFilter.doFilter`<br>`org/python/util/PyServlet.service` |
| `org.python:jython-slim` | 2.7.5 | 2.7.2 | `org/python/servlet/PyFilter.doFilter`<br>`org/python/servlet/PyServlet.service` |
| `org.springframework:spring-core` | 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | `org/springframework/aot/hint/annotation/RegisterReflectionReflectiveProcessor.loadClass`<br>`org/springframework/aot/nativex/feature/ThrowawayClassLoader.loadClass` |
| `org.springframework:spring-test` | 4.3.30.RELEASE 5.3.39 | 6.2.19 | `org/springframework/test/web/servlet/setup/PatternMappingFilterProxy.doFilter` |
| `org.springframework:spring-test` | 6.2.19 | 4.3.30.RELEASE 5.3.39 | `org/springframework/test/web/servlet/setup/MockMvcFilterDecorator.doFilter` |
| `org.springframework:spring-web` | 3.2.18.RELEASE | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | `org/springframework/web/filter/AbstractRequestLoggingFilter$RequestCachingRequestWrapper$RequestCachingInputStream.read` |
| `org.springframework:spring-web` | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | 6.2.19 7.1.0 | `org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterValues` |
| `org.springframework:spring-web` | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE | `org/springframework/web/util/ContentCachingRequestWrapper$ContentCachingInputStream.read`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameter`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterMap`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterValues` |
| `org.springframework:spring-web` | 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE | `org/springframework/http/server/reactive/ServletHttpHandlerAdapter.service`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterValues`<br>and 3 more |
| `org.xerial:sqlite-jdbc` | 3.55.0.0 | 3.8.10.2 | `org/sqlite/javax/SQLitePooledConnectionHandle.prepareCall`<br>`org/sqlite/javax/SQLitePooledConnectionHandle.prepareStatement`<br>`org/sqlite/jdbc3/JDBC3PreparedStatement.executeLargeUpdate`<br>`org/sqlite/jdbc3/JDBC3Statement.executeLargeUpdate` |
| `org.xerial:sqlite-jdbc` | 3.8.10.2 | 3.55.0.0 | `org/sqlite/jdbc4/JDBC4Connection.prepareStatement` |
