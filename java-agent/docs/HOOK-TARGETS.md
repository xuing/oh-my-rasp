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

A hooked method is one class, method and descriptor that the agent rewrites to call into itself. The
call-site rewriting that the agent applies to any class (JDBC and multipart call sites) is not
counted, only hooks on named targets.

## What the map does not show

The transformers run on class files with no class loader that resolves anything and with
`classBeingRedefined` unset, so that the result does not depend on the checker's classpath. Two paths
of the running agent are therefore absent from the map and no recorded row speaks for them:

- The JDBC hook that recognises an already-loaded statement implementation which inherits a JDBC
  interface keys on the loaded class, not on its bytes. A driver class matched only that way is not
  listed here.
- Behaviour that depends on a loader other than a plain application loader, such as an OSGi framework
  loader.

Entries under `META-INF/versions/` are scanned for multi-release JARs (`Multi-Release: true`) and
recorded with that prefix; a JAR that is not multi-release does not load them, so they are skipped.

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
| `ExpressionHookModule` | `org/apache/velocity/runtime/RuntimeInstance` | absent | RuntimeInstance.evaluate came with Velocity 1.6; on 1.5 the Velocity and VelocityEngine evaluate methods, which the module hooks there, do the work. |
| `PolymorphicDeserializationHookModule` | `com/alibaba/fastjson/parser/ParserConfig` | absent | ParserConfig.checkAutoType came with fastjson 1.2.25; on 1.2.24 TypeUtils.loadClass, which the module hooks there, resolves the type. |
| `ServletParameterHookModule` | `org/eclipse/jetty/server/Request` | absent | Jetty 12 moved the servlet request implementation out of jetty-server into the ee8/ee9/ee10/ee11 artifacts; the core Request has no servlet parameter accessor. |
| `SqlHookModule` | `com/github/pagehelper/parser/CountSqlParser` | absent | PageHelper 6.x extracted CountSqlParser into an interface and moved getSimpleCountSql to DefaultCountSqlParser, which SqlHookModule hooks. |
| `SqlHookModule` | `org/apache/ibatis/builder/SqlSourceBuilder` | absent | SqlSourceBuilder.removeExtraWhitespaces came with MyBatis 3.5.0 (shrinkWhitespacesInSql); before it nothing compacts the SQL text. |

`absent`: not reported when the class declares no method of a name the module looks for (a release from
before the hooked code existed). `never`: not reported.

## Hooked methods per library version

| Library | Version | Hooked methods |
|---|---|--:|
| `com.alibaba:fastjson` | 1.2.24 | 2 |
| `com.alibaba:fastjson` | 1.2.47 | 5 |
| `com.alibaba:fastjson` | 1.2.68 | 5 |
| `com.alibaba:fastjson` | 1.2.83 | 5 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.10 | 2 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.40 | 2 |
| `com.alibaba.fastjson2:fastjson2` | 2.0.66 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.6.7 | 3 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.9.10 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.13.5 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.17.2 | 2 |
| `com.fasterxml.jackson.core:jackson-databind` | 2.23.0 | 2 |
| `com.thoughtworks.xstream:xstream` | 1.4.5 | 11 |
| `com.thoughtworks.xstream:xstream` | 1.4.10 | 12 |
| `com.thoughtworks.xstream:xstream` | 1.4.17 | 12 |
| `com.thoughtworks.xstream:xstream` | 1.4.21 | 12 |
| `org.yaml:snakeyaml` | 1.17 | 1 |
| `org.yaml:snakeyaml` | 1.33 | 1 |
| `org.yaml:snakeyaml` | 2.0 | 1 |
| `org.yaml:snakeyaml` | 2.7 | 1 |
| `ognl:ognl` | 2.7.3 | 7 |
| `ognl:ognl` | 3.0.21 | 7 |
| `ognl:ognl` | 3.1.26 | 7 |
| `ognl:ognl` | 3.3.4 | 7 |
| `ognl:ognl` | 3.4.17 | 7 |
| `org.apache.struts:struts2-core` | 2.5.30 | 4 |
| `org.apache.struts:struts2-core` | 6.3.0.2 | 4 |
| `org.apache.struts:struts2-core` | 6.9.0 | 4 |
| `org.apache.struts:struts2-core` | 7.0.3 | 4 |
| `org.apache.struts.xwork:xwork-core` | 2.3.20 | 5 |
| `org.apache.struts.xwork:xwork-core` | 2.3.37 | 4 |
| `org.apache.velocity:velocity` | 1.5 | 6 |
| `org.apache.velocity:velocity` | 1.7 | 8 |
| `org.apache.velocity:velocity-engine-core` | 2.0 | 6 |
| `org.apache.velocity:velocity-engine-core` | 2.3 | 6 |
| `org.apache.velocity:velocity-engine-core` | 2.4.1 | 6 |
| `org.mvel:mvel2` | 2.1.3.Final | 39 |
| `org.mvel:mvel2` | 2.4.15.Final | 39 |
| `org.mvel:mvel2` | 2.6.0.Final | 39 |
| `org.codehaus.groovy:groovy` | 2.4.21 | 8 |
| `org.codehaus.groovy:groovy` | 3.0.25 | 8 |
| `org.apache.groovy:groovy` | 4.0.31 | 10 |
| `org.apache.groovy:groovy` | 5.0.8 | 10 |
| `org.codehaus.groovy:groovy-jsr223` | 2.5.23 | 1 |
| `org.codehaus.groovy:groovy-jsr223` | 3.0.25 | 1 |
| `org.apache.groovy:groovy-jsr223` | 4.0.31 | 1 |
| `org.apache.groovy:groovy-jsr223` | 5.0.8 | 1 |
| `org.mozilla:rhino` | 1.7.7.2 | 5 |
| `org.mozilla:rhino` | 1.7.14 | 5 |
| `org.mozilla:rhino` | 1.8.1 | 5 |
| `org.mozilla:rhino` | 1.9.2 | 5 |
| `commons-jexl:commons-jexl` | 1.1 | 2 |
| `org.apache.commons:commons-jexl` | 2.0.1 | 13 |
| `org.apache.commons:commons-jexl` | 2.1.1 | 18 |
| `org.apache.commons:commons-jexl3` | 3.0 | 24 |
| `org.apache.commons:commons-jexl3` | 3.2.1 | 27 |
| `org.apache.commons:commons-jexl3` | 3.5.0 | 27 |
| `org.apache.commons:commons-jexl3` | 3.7.1 | 28 |
| `javax.el:javax.el-api` | 2.2.1 (no hook, see below) | 0 |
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
| `xalan:xalan` | 2.7.1 | 5 |
| `xalan:xalan` | 2.7.3 | 5 |
| `jaxen:jaxen` | 1.1.6 | 2 |
| `jaxen:jaxen` | 1.2.0 | 2 |
| `jaxen:jaxen` | 2.0.6 | 2 |
| `commons-jxpath:commons-jxpath` | 1.3 | 19 |
| `commons-jxpath:commons-jxpath` | 1.4.0 | 19 |
| `org.codehaus.janino:janino` | 2.7.8 | 2 |
| `org.codehaus.janino:janino` | 3.0.16 | 1 |
| `org.codehaus.janino:janino` | 3.1.12 | 1 |
| `org.codehaus.janino:commons-compiler` | 2.7.8 | 1 |
| `org.codehaus.janino:commons-compiler` | 3.0.16 | 2 |
| `org.codehaus.janino:commons-compiler` | 3.1.12 | 2 |
| `org.springframework:spring-core` | 3.2.18.RELEASE | 1 |
| `org.springframework:spring-core` | 4.3.30.RELEASE | 1 |
| `org.springframework:spring-core` | 5.3.39 | 1 |
| `org.springframework:spring-core` | 6.2.19 | 1 |
| `org.springframework:spring-core` | 7.1.0 | 1 |
| `org.springframework:spring-beans` | 3.2.18.RELEASE | 12 |
| `org.springframework:spring-beans` | 4.3.30.RELEASE | 12 |
| `org.springframework:spring-beans` | 5.3.39 | 12 |
| `org.springframework:spring-beans` | 6.2.19 | 12 |
| `org.springframework:spring-beans` | 7.1.0 | 12 |
| `org.springframework:spring-context` | 3.2.18.RELEASE | 16 |
| `org.springframework:spring-context` | 4.3.30.RELEASE | 16 |
| `org.springframework:spring-context` | 5.3.39 | 16 |
| `org.springframework:spring-context` | 6.2.19 | 15 |
| `org.springframework:spring-context` | 7.1.0 | 15 |
| `org.springframework:spring-expression` | 3.2.18.RELEASE | 11 |
| `org.springframework:spring-expression` | 4.3.30.RELEASE | 11 |
| `org.springframework:spring-expression` | 5.3.39 | 11 |
| `org.springframework:spring-expression` | 6.2.19 | 11 |
| `org.springframework:spring-expression` | 7.1.0 | 11 |
| `org.springframework:spring-web` | 3.2.18.RELEASE | 9 |
| `org.springframework:spring-web` | 4.3.30.RELEASE | 13 |
| `org.springframework:spring-web` | 5.3.39 | 21 |
| `org.springframework:spring-web` | 6.2.19 | 16 |
| `org.springframework:spring-web` | 7.1.0 | 17 |
| `org.springframework:spring-test` | 4.3.30.RELEASE | 13 |
| `org.springframework:spring-test` | 5.3.39 | 11 |
| `org.springframework:spring-test` | 6.2.19 | 11 |
| `org.apache.xbean:xbean-spring` | 3.18 | 6 |
| `org.apache.xbean:xbean-spring` | 4.19 | 6 |
| `com.caucho:hessian` | 4.0.51 | 8 |
| `com.caucho:hessian` | 4.0.63 | 8 |
| `com.caucho:hessian` | 4.0.66 | 8 |
| `com.alibaba:hessian-lite` | 3.2.2 | 7 |
| `com.alibaba:hessian-lite` | 3.2.5 | 7 |
| `com.alibaba:hessian-lite` | 3.2.8 | 7 |
| `com.alibaba:hessian-lite` | 3.2.13 | 7 |
| `args4j:args4j` | 2.0.31 | 1 |
| `args4j:args4j` | 2.33 | 1 |
| `args4j:args4j` | 2.37 | 1 |
| `org.mybatis:mybatis` | 3.2.8 | 13 |
| `org.mybatis:mybatis` | 3.4.6 | 14 |
| `org.mybatis:mybatis` | 3.5.6 | 15 |
| `org.mybatis:mybatis` | 3.5.19 | 18 |
| `org.mybatis:mybatis` | 3.6.0 | 18 |
| `com.github.pagehelper:pagehelper` | 4.2.1 | 7 |
| `com.github.pagehelper:pagehelper` | 5.1.11 | 15 |
| `com.github.pagehelper:pagehelper` | 5.3.3 | 22 |
| `com.github.pagehelper:pagehelper` | 6.1.1 | 24 |
| `org.apache.xmlrpc:xmlrpc-common` | 3.0 | 1 |
| `org.apache.xmlrpc:xmlrpc-common` | 3.1.3 | 1 |
| `org.apache.activemq:activemq-client` | 5.15.16 | 5 |
| `org.apache.activemq:activemq-client` | 5.17.3 | 5 |
| `org.apache.activemq:activemq-client` | 5.19.12 | 5 |
| `org.apache.activemq:activemq-client` | 6.1.8 | 5 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.15.16 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.17.3 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 5.19.12 | 7 |
| `org.apache.activemq:activemq-openwire-legacy` | 6.1.8 | 7 |
| `org.elasticsearch:elasticsearch` | 7.17.29 | 3 |
| `org.elasticsearch:elasticsearch` | 8.19.23 | 4 |
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 26 |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 30 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.7.7 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.8.1 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.3.6 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.4.3 | 1 |
| `javax.servlet:javax.servlet-api` | 3.0.1 | 6 |
| `javax.servlet:javax.servlet-api` | 3.1.0 | 6 |
| `javax.servlet:javax.servlet-api` | 4.0.1 | 6 |
| `jakarta.servlet:jakarta.servlet-api` | 5.0.0 | 6 |
| `jakarta.servlet:jakarta.servlet-api` | 6.0.0 | 6 |
| `jakarta.servlet:jakarta.servlet-api` | 6.1.0 | 6 |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 | 42 |
| `org.apache.tomcat:tomcat-catalina` | 8.5.100 | 37 |
| `org.apache.tomcat:tomcat-catalina` | 9.0.124 | 37 |
| `org.apache.tomcat:tomcat-catalina` | 10.0.27 | 37 |
| `org.apache.tomcat:tomcat-catalina` | 10.1.62 | 37 |
| `org.apache.tomcat:tomcat-catalina` | 11.0.29 | 37 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 | 46 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.62 | 46 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 11.0.29 | 46 |
| `org.apache.tomcat:tomcat-jasper` | 9.0.124 | 1 |
| `org.apache.tomcat:tomcat-jasper` | 10.1.62 | 1 |
| `org.apache.tomcat:tomcat-jasper` | 11.0.29 | 1 |
| `org.apache.shiro:shiro-web` | 1.2.4 (no hook, see below) | 0 |
| `org.apache.shiro:shiro-web` | 1.13.0 (no hook, see below) | 0 |
| `org.apache.shiro:shiro-web` | 2.0.6 (no hook, see below) | 0 |
| `org.apache.shiro:shiro-web` | 3.0.2 (no hook, see below) | 0 |
| `org.glassfish.jersey.core:jersey-server` | 2.25.1 (no hook, see below) | 0 |
| `org.glassfish.jersey.core:jersey-server` | 2.46 (no hook, see below) | 0 |
| `org.glassfish.jersey.core:jersey-server` | 3.0.18 (no hook, see below) | 0 |
| `org.glassfish.jersey.core:jersey-server` | 3.1.12 (no hook, see below) | 0 |
| `org.glassfish.jersey.core:jersey-server` | 4.0.3 (no hook, see below) | 0 |
| `org.glassfish.jersey.media:jersey-media-multipart` | 2.25.1 (no hook, see below) | 0 |
| `org.glassfish.jersey.media:jersey-media-multipart` | 2.46 (no hook, see below) | 0 |
| `org.glassfish.jersey.media:jersey-media-multipart` | 3.0.18 (no hook, see below) | 0 |
| `org.glassfish.jersey.media:jersey-media-multipart` | 3.1.12 (no hook, see below) | 0 |
| `org.glassfish.jersey.media:jersey-media-multipart` | 4.0.3 (no hook, see below) | 0 |
| `commons-fileupload:commons-fileupload` | 1.2.2 | 1 |
| `commons-fileupload:commons-fileupload` | 1.3.3 | 1 |
| `commons-fileupload:commons-fileupload` | 1.4 | 1 |
| `commons-fileupload:commons-fileupload` | 1.6.0 | 1 |
| `io.undertow:undertow-servlet` | 1.4.28.Final | 17 |
| `io.undertow:undertow-servlet` | 2.0.42.Final | 17 |
| `io.undertow:undertow-servlet` | 2.2.39.Final | 17 |
| `io.undertow:undertow-servlet` | 2.3.27.Final | 17 |
| `io.undertow:undertow-servlet-jakarta` | 2.2.20.Final | 17 |
| `org.eclipse.jetty:jetty-util` | 9.4.57.v20241219 | 3 |
| `org.eclipse.jetty:jetty-server` | 9.4.57.v20241219 | 18 |
| `org.eclipse.jetty:jetty-server` | 10.0.26 | 25 |
| `org.eclipse.jetty:jetty-server` | 11.0.26 | 25 |
| `org.eclipse.jetty:jetty-server` | 12.0.41 (no hook, see below) | 0 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.0.41 | 28 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 31 |
| `org.eclipse.jetty.ee11:jetty-ee11-servlet` | 12.1.15 | 31 |
| `org.eclipse.jetty.ee9:jetty-ee9-nested` | 12.0.41 | 19 |
| `org.eclipse.jetty.ee8:jetty-ee8-nested` | 12.0.41 | 19 |
| `xerces:xercesImpl` | 2.9.1 | 6 |
| `xerces:xercesImpl` | 2.11.0 | 6 |
| `xerces:xercesImpl` | 2.12.2 | 6 |
| `javax.activation:activation` | 1.1.1 | 2 |
| `com.sun.activation:javax.activation` | 1.2.0 | 2 |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 2 |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 | 2 |
| `jakarta.activation:jakarta.activation-api` | 2.1.3 | 2 |
| `org.apache.cxf:cxf-rt-databinding-aegis` | 2.7.18 | 1 |
| `org.apache.cxf:cxf-rt-databinding-aegis` | 3.6.9 | 1 |
| `org.apache.cxf:cxf-rt-databinding-aegis` | 4.0.11 | 1 |
| `org.apache.cxf:cxf-core` | 3.6.9 | 1 |
| `org.apache.cxf:cxf-core` | 4.0.11 | 1 |
| `net.sf.sevenzipjbinding:sevenzipjbinding` | 16.02-2.01 (no hook, see below) | 0 |
| `net.sf.sevenzipjbinding:sevenzipjbinding` | 26.06-2.3 (no hook, see below) | 0 |
| `org.apache.skywalking:storage-jdbc-hikaricp-plugin` | 8.9.1 (no hook, see below) | 0 |
| `org.apache.skywalking:storage-jdbc-hikaricp-plugin` | 9.7.0 (no hook, see below) | 0 |
| `com.h2database:h2` | 1.4.197 | 39 |
| `com.h2database:h2` | 1.4.200 | 39 |
| `com.h2database:h2` | 2.1.214 | 28 |
| `com.h2database:h2` | 2.3.232 | 28 |

## Versions with no hook

Each is listed under `none` in `libraries.toml` with its reason. A reason starting with FINDING
is a hook that should be fixed.

| Library | Version | Reason |
|---|---|---|
| `javax.el:javax.el-api` | 2.2.1 | javax.el.ELProcessor, the class the hook wants, first appears in EL 3.0; ExpressionFactory has no concrete method the hook rewrites |
| `org.apache.shiro:shiro-web` | 1.2.4 | FINDING: the agent opens the request at HttpServlet.service, after AbstractShiroFilter, so what the filter does with the rememberMe cookie carries no request |
| `org.apache.shiro:shiro-web` | 1.13.0 | FINDING: the agent opens the request at HttpServlet.service, after AbstractShiroFilter, so what the filter does with the rememberMe cookie carries no request |
| `org.apache.shiro:shiro-web` | 2.0.6 | FINDING: the agent opens the request at HttpServlet.service, after AbstractShiroFilter, so what the filter does with the rememberMe cookie carries no request |
| `org.apache.shiro:shiro-web` | 3.0.2 | FINDING: the agent opens the request at HttpServlet.service, after AbstractShiroFilter, so what the filter does with the rememberMe cookie carries no request |
| `org.glassfish.jersey.core:jersey-server` | 2.25.1 | FINDING: the agent opens the request at HttpServlet.service, so Jersey served without a servlet container runs with no request |
| `org.glassfish.jersey.core:jersey-server` | 2.46 | FINDING: the agent opens the request at HttpServlet.service, so Jersey served without a servlet container runs with no request |
| `org.glassfish.jersey.core:jersey-server` | 3.0.18 | FINDING: the agent opens the request at HttpServlet.service, so Jersey served without a servlet container runs with no request |
| `org.glassfish.jersey.core:jersey-server` | 3.1.12 | FINDING: the agent opens the request at HttpServlet.service, so Jersey served without a servlet container runs with no request |
| `org.glassfish.jersey.core:jersey-server` | 4.0.3 | FINDING: the agent opens the request at HttpServlet.service, so Jersey served without a servlet container runs with no request |
| `org.glassfish.jersey.media:jersey-media-multipart` | 2.25.1 | FINDING: no hook reads the file name that ContentDisposition.getFileName returns for an upload |
| `org.glassfish.jersey.media:jersey-media-multipart` | 2.46 | FINDING: no hook reads the file name that ContentDisposition.getFileName returns for an upload |
| `org.glassfish.jersey.media:jersey-media-multipart` | 3.0.18 | FINDING: no hook reads the file name that ContentDisposition.getFileName returns for an upload |
| `org.glassfish.jersey.media:jersey-media-multipart` | 3.1.12 | FINDING: no hook reads the file name that ContentDisposition.getFileName returns for an upload |
| `org.glassfish.jersey.media:jersey-media-multipart` | 4.0.3 | FINDING: no hook reads the file name that ContentDisposition.getFileName returns for an upload |
| `org.eclipse.jetty:jetty-server` | 12.0.41 | the servlet classes the hooks name moved to the jetty-ee8, ee9, ee10 and ee11 artifacts below |
| `net.sf.sevenzipjbinding:sevenzipjbinding` | 16.02-2.01 | FINDING: ArchiveHookModule hooks java.util.zip only, so the entry names of an archive read through 7-Zip JBinding are not seen |
| `net.sf.sevenzipjbinding:sevenzipjbinding` | 26.06-2.3 | FINDING: ArchiveHookModule hooks java.util.zip only, so the entry names of an archive read through 7-Zip JBinding are not seen |
| `org.apache.skywalking:storage-jdbc-hikaricp-plugin` | 8.9.1 | the agent judges the finished SQL text where it reaches JDBC, not where the log query names its table |
| `org.apache.skywalking:storage-jdbc-hikaricp-plugin` | 9.7.0 | the agent judges the finished SQL text where it reaches JDBC, not where the log query names its table |

## Hook modules with no library target

Hook modules that rewrite no method of any listed library, from
[`allowlist.toml`](../probes/hook-targets/allowlist.toml). The probe fails when an entry stops being needed.

| Hook module | Why |
|---|---|
| `ArchiveHookModule` | JDK-only: rewrites java.util.zip.ZipInputStream and ZipFile. |
| `Base64HookModule` | JDK-only: rewrites java.util.Base64$Decoder. |
| `ClassLoaderHookModule` | JDK-only: rewrites java.net.URLClassLoader, sun.rmi.server.LoaderHandler and URLClassPath loaders. |
| `FileHookModule` | JDK-only: rewrites java.io and java.nio.file classes. |
| `JavaBeansHookModule` | JDK-only: rewrites java.beans.Expression and Statement and the com.sun.beans.decoder DocumentHandler, MethodElementHandler, PropertyElementHandler and NewElementHandler. |
| `JmxHookModule` | JDK-only: rewrites the JDK's DefaultMBeanServerInterceptor and BadAttributeValueExpException. |
| `JndiHookModule` | JDK-only: rewrites javax.naming.InitialContext and com.sun.jndi URL contexts. |
| `JwtHookModule` | Not a library: its target is io.dataease.auth.filter.CommunityTokenFilter, a class of the DataEase application. |
| `NativeLibraryHookModule` | JDK-only: rewrites java.lang.Runtime.load0. |
| `NetworkHookModule` | JDK-only: rewrites java.net.URL, InetAddress and the JDK's HTTP clients. |
| `ObjectInputStreamHookModule` | JDK-only: rewrites java.io.ObjectInputStream. |
| `RmiRegistryHookModule` | JDK-only: rewrites sun.rmi.registry.RegistryImpl. |

## Version gaps

A method (class and method name) that the agent hooks in some versions of a library and not in
others. Most are renames between major versions (`javax` to `jakarta`, a moved package, a new
signature); each is a place to check that the hook still covers what it did.

| Library | Hooked in | Not hooked in | Methods |
|---|---|---|---|
| `com.alibaba:fastjson` | 1.2.47 1.2.68 1.2.83 | 1.2.24 | `com/alibaba/fastjson/parser/ParserConfig.checkAutoType` |
| `com.github.pagehelper:pagehelper` | 4.2.1 | 5.1.11 5.3.3 6.1.1 | `com/github/pagehelper/dialect/Db2Dialect.getPageSql`<br>`com/github/pagehelper/dialect/HsqldbDialect.getPageSql`<br>`com/github/pagehelper/dialect/InformixDialect.getPageSql`<br>`com/github/pagehelper/dialect/MySqlDialect.getPageSql`<br>and 2 more |
| `com.github.pagehelper:pagehelper` | 4.2.1 5.1.11 5.3.3 | 6.1.1 | `com/github/pagehelper/parser/CountSqlParser.getSimpleCountSql` |
| `com.github.pagehelper:pagehelper` | 5.1.11 5.3.3 6.1.1 | 4.2.1 | `com/github/pagehelper/dialect/helper/Db2Dialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/HerdDBDialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/HsqldbDialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/InformixDialect.getPageSql`<br>and 10 more |
| `com.github.pagehelper:pagehelper` | 5.3.3 6.1.1 | 4.2.1 5.1.11 | `com/github/pagehelper/dialect/helper/AS400Dialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/CirroDataDialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/FirebirdDialect.getPageSql`<br>`com/github/pagehelper/dialect/helper/Oracle9iDialect.getPageSql`<br>and 3 more |
| `com.github.pagehelper:pagehelper` | 6.1.1 | 4.2.1 5.1.11 5.3.3 | `com/github/pagehelper/dialect/helper/XuguDialect.getPageSql`<br>`com/github/pagehelper/dialect/rowbounds/XuguRowBoundsDialect.getPageSql`<br>`com/github/pagehelper/parser/defaults/DefaultCountSqlParser.getSimpleCountSql` |
| `com.h2database:h2` | 1.4.197 1.4.200 | 2.1.214 2.3.232 | `org/h2/jdbc/JdbcPreparedStatement.execute`<br>`org/h2/jdbc/JdbcPreparedStatement.executeLargeUpdate`<br>`org/h2/jdbc/JdbcPreparedStatement.executeUpdate` |
| `com.h2database:h2` | 2.1.214 2.3.232 | 1.4.197 1.4.200 | `org/h2/jdbc/meta/DatabaseMetaLegacy.executeQuery` |
| `com.thoughtworks.xstream:xstream` | 1.4.10 1.4.17 1.4.21 | 1.4.5 | `com/thoughtworks/xstream/mapper/SecurityMapper.realClass` |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 2.0.1 2.1.3 | `javax/activation/URLDataSource.<init>`<br>`javax/activation/URLDataSource.getInputStream` |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 2.1.3 | 1.2.2 | `jakarta/activation/URLDataSource.<init>`<br>`jakarta/activation/URLDataSource.getInputStream` |
| `jakarta.el:jakarta.el-api` | 3.0.3 | 4.0.0 5.0.1 6.0.1 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `jakarta.el:jakarta.el-api` | 4.0.0 5.0.1 6.0.1 | 3.0.3 | `jakarta/el/ELProcessor.eval`<br>`jakarta/el/ELProcessor.getValue`<br>`jakarta/el/ELProcessor.setValue` |
| `javax.el:javax.el-api` | 3.0.0 | 2.2.1 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `org.apache.commons:commons-jexl` | 2.1.1 | 2.0.1 | `org/apache/commons/jexl2/UnifiedJEXL.createTemplate` |
| `org.apache.commons:commons-jexl3` | 3.2.1 3.5.0 3.7.1 | 3.0 | `org/apache/commons/jexl3/internal/Source.<init>` |
| `org.apache.commons:commons-jexl3` | 3.7.1 | 3.0 3.2.1 3.5.0 | `org/apache/commons/jexl3/internal/introspection/RecordGetExecutor.<init>` |
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 3.5.10 | `org/spark_project/jetty/http/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/spark_project/jetty/http/MultiPartFormInputStream.getPart`<br>`org/spark_project/jetty/http/MultiPartFormInputStream.getParts`<br>`org/spark_project/jetty/server/HttpInput.read`<br>and 19 more |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 2.4.8 | `org/apache/spark/ui/XssSafeRequest.getParameter`<br>`org/apache/spark/ui/XssSafeRequest.getParameterMap`<br>`org/apache/spark/ui/XssSafeRequest.getParameterNames`<br>`org/apache/spark/ui/XssSafeRequest.getParameterValues`<br>and 23 more |
| `org.apache.struts:struts2-core` | 2.5.30 6.3.0.2 6.9.0 | 7.0.3 | `com/opensymphony/xwork2/ognl/OgnlUtil.getValue`<br>`com/opensymphony/xwork2/ognl/OgnlUtil.setValue`<br>`com/opensymphony/xwork2/util/classloader/FileResourceStore.getFile` |
| `org.apache.struts:struts2-core` | 7.0.3 | 2.5.30 6.3.0.2 6.9.0 | `org/apache/struts2/ognl/OgnlUtil.getValue`<br>`org/apache/struts2/ognl/OgnlUtil.setValue`<br>`org/apache/struts2/util/classloader/FileResourceStore.getFile` |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.62 11.0.29 | 9.0.124 | `jakarta/servlet/ServletRequestWrapper.<init>`<br>`jakarta/servlet/ServletRequestWrapper.setRequest`<br>`jakarta/servlet/http/HttpServlet.service`<br>`jakarta/servlet/http/HttpServletRequestWrapper.getPart`<br>and 1 more |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 | 10.1.62 11.0.29 | `javax/servlet/ServletRequestWrapper.<init>`<br>`javax/servlet/ServletRequestWrapper.setRequest`<br>`javax/servlet/http/HttpServlet.service`<br>`javax/servlet/http/HttpServletRequestWrapper.getPart`<br>and 1 more |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 | 8.5.100 9.0.124 10.0.27 10.1.62 11.0.29 | `org/apache/catalina/connector/CoyoteInputStream.readLine`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameter`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameterMap`<br>`org/apache/catalina/websocket/WsHttpServletRequestWrapper.getParameterNames`<br>and 3 more |
| `org.apache.velocity:velocity` | 1.7 | 1.5 | `org/apache/velocity/runtime/RuntimeInstance.evaluate` |
| `org.codehaus.janino:commons-compiler` | 3.0.16 3.1.12 | 2.7.8 | `org/codehaus/commons/compiler/util/resource/DirectoryResourceCreator.getFile` |
| `org.codehaus.janino:janino` | 2.7.8 | 3.0.16 3.1.12 | `org/codehaus/janino/util/resource/DirectoryResourceCreator.getFile` |
| `org.codehaus.janino:janino` | 2.7.8 3.0.16 | 3.1.12 | `org/codehaus/janino/Compiler$2.getFile` |
| `org.codehaus.janino:janino` | 3.1.12 | 2.7.8 3.0.16 | `org/codehaus/janino/Compiler$3.getFile` |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 12.0.41 | `org/eclipse/jetty/ee10/servlet/util/ServletInputStreamWrapper.read` |
| `org.eclipse.jetty:jetty-server` | 10.0.26 11.0.26 | 9.4.57.v20241219 12.0.41 | `org/eclipse/jetty/server/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/eclipse/jetty/server/MultiPartFormInputStream.getPart`<br>`org/eclipse/jetty/server/MultiPartFormInputStream.getParts`<br>`org/eclipse/jetty/server/MultiPartInputStreamParser$MultiPart.getSubmittedFileName`<br>and 2 more |
| `org.eclipse.jetty:jetty-server` | 9.4.57.v20241219 10.0.26 11.0.26 | 12.0.41 | `org/eclipse/jetty/server/Dispatcher.forward`<br>`org/eclipse/jetty/server/Dispatcher.include`<br>`org/eclipse/jetty/server/HttpInput.read`<br>`org/eclipse/jetty/server/HttpOutput.write`<br>and 12 more |
| `org.elasticsearch:elasticsearch` | 8.19.23 | 7.17.29 | `org/elasticsearch/common/settings/LocallyMountedSecrets.getFile` |
| `org.glassfish:jakarta.el` | 3.0.4 | 4.0.2 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `org.mybatis:mybatis` | 3.4.6 3.5.6 3.5.19 3.6.0 | 3.2.8 | `org/apache/ibatis/executor/statement/SimpleStatementHandler.queryCursor` |
| `org.mybatis:mybatis` | 3.5.19 3.6.0 | 3.2.8 3.4.6 3.5.6 | `org/apache/ibatis/scripting/xmltags/TrimSqlNode$FilteredDynamicContext.lambda$applyPrefix$0`<br>`org/apache/ibatis/scripting/xmltags/TrimSqlNode$FilteredDynamicContext.lambda$applySuffix$1`<br>`org/apache/ibatis/scripting/xmltags/TrimSqlNode$FilteredDynamicContext.lambda$applySuffix$2` |
| `org.mybatis:mybatis` | 3.5.6 3.5.19 3.6.0 | 3.2.8 3.4.6 | `org/apache/ibatis/builder/SqlSourceBuilder.removeExtraWhitespaces` |
| `org.springframework:spring-beans` | 3.2.18.RELEASE 4.3.30.RELEASE | 5.3.39 6.2.19 7.1.0 | `org/springframework/beans/factory/support/AbstractAutowireCapableBeanFactory$8.run` |
| `org.springframework:spring-beans` | 5.3.39 | 3.2.18.RELEASE 4.3.30.RELEASE 6.2.19 7.1.0 | `org/springframework/beans/factory/support/AbstractAutowireCapableBeanFactory.lambda$invokeCustomInitMethod$7` |
| `org.springframework:spring-beans` | 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | `org/springframework/beans/factory/support/AbstractBeanDefinition.setInitMethodNames` |
| `org.springframework:spring-context` | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | 6.2.19 7.1.0 | `org/springframework/remoting/rmi/RemoteInvocationSerializingExporter.doReadRemoteInvocation` |
| `org.springframework:spring-test` | 4.3.30.RELEASE | 5.3.39 6.2.19 | `org/springframework/mock/web/portlet/MockMultipartActionRequest.getFile`<br>`org/springframework/mock/web/portlet/MockMultipartActionRequest.getFiles` |
| `org.springframework:spring-web` | 3.2.18.RELEASE | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | `org/springframework/web/filter/AbstractRequestLoggingFilter$RequestCachingRequestWrapper$RequestCachingInputStream.read` |
| `org.springframework:spring-web` | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | 6.2.19 7.1.0 | `org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterNames`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterValues`<br>and 1 more |
| `org.springframework:spring-web` | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE | `org/springframework/web/util/ContentCachingRequestWrapper$ContentCachingInputStream.read`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameter`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterMap`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterNames`<br>and 1 more |
| `org.springframework:spring-web` | 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE | `org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterNames`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterValues`<br>and 2 more |
| `org.springframework:spring-web` | 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 6.2.19 | `org/springframework/http/converter/multipart/PartGenerator.getParts` |
