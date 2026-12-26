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
| `CreateHookModule` | `org/apache/dubbo/common/utils/PojoUtils` | never | Dubbo 3.2 and later look for the class in DefaultSerializeClassChecker, which has a hook of its own. |
| `CreateHookModule` | `org/apache/fory/resolver/TypeResolver` | absent | In Fory before 1.0 this is an interface without code, and ClassResolver, which is hooked, looks for the class. |
| `EvaluateHookModule` | `co/elastic/clients/elasticsearch/_types/Script$Builder` | never | The text of a script goes into InlineScript in version 7 and into ScriptSource from version 9 on. Both are hooked. |
| `EvaluateHookModule` | `com/mitchellbosecke/pebble/PebbleEngine` | absent | getLiteralTemplate came with Pebble 3. Before that a StringLoader hands out the text, and it is hooked. |
| `EvaluateHookModule` | `com/sun/el/ExpressionFactoryImpl` | absent | Expressly keeps the old name for a class that only extends its own factory, which is hooked. |
| `KnownBugHookModule` | `org/elasticsearch/transport/Lz4TransportDecompressor` | never | Elasticsearch 9.6 decodes from a buffer that ends where the block ends, so there is nothing to stop. |
| `LoginHookModule` | `io/vertx/ext/web/impl/RoutingContextImpl` | absent | Since Vert.x Web 4.5.12 UserContextImpl has the user of a request, and it is hooked. |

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
| `org.yaml:snakeyaml` | 1.17 | 2 |
| `org.yaml:snakeyaml` | 1.33 | 2 |
| `org.yaml:snakeyaml` | 2.0 | 2 |
| `org.yaml:snakeyaml` | 2.7 | 2 |
| `com.esotericsoftware:kryo` | 3.0.3 | 1 |
| `com.esotericsoftware:kryo` | 4.0.3 | 1 |
| `com.esotericsoftware:kryo` | 5.6.2 | 1 |
| `com.alipay.sofa:hessian` | 3.5.6 | 4 |
| `com.alipay.sofa:hessian` | 4.0.4 | 4 |
| `com.alibaba:dubbo` | 2.6.12 | 5 |
| `org.apache.dubbo:dubbo-common` | 2.7.23 | 3 |
| `org.apache.dubbo:dubbo-common` | 3.3.8 | 3 |
| `de.ruedigermoeller:fst` | 2.57 | 1 |
| `org.codehaus.castor:castor-xml` | 1.3.3 | 2 |
| `org.codehaus.castor:castor-xml` | 1.4.1 | 2 |
| `com.cedarsoftware:json-io` | 4.14.0 | 2 |
| `com.cedarsoftware:json-io` | 4.24.0 | 1 |
| `com.cedarsoftware:json-io` | 4.119.0 | 2 |
| `com.esotericsoftware.yamlbeans:yamlbeans` | 1.17 | 1 |
| `org.jboss.marshalling:jboss-marshalling` | 1.3.19.GA | 1 |
| `org.jboss.marshalling:jboss-marshalling` | 2.0.16.Final | 1 |
| `org.apache.fury:fury-core` | 0.5.1 | 6 |
| `org.apache.fury:fury-core` | 0.10.3 | 8 |
| `org.apache.fory:fory-core` | 0.12.3 | 7 |
| `org.apache.fory:fory-core` | 1.7.8 | 9 |
| `com.dyuproject.protostuff:protostuff-runtime` | 1.0.8 | 1 |
| `io.protostuff:protostuff-runtime` | 1.8.0 | 1 |
| `com.owlike:genson` | 1.6 | 1 |
| `wsdl4j:wsdl4j` | 1.5.3 | 2 |
| `wsdl4j:wsdl4j` | 1.6.3 | 2 |
| `org.apache.cxf:cxf-rt-wsdl` | 3.5.11 | 2 |
| `org.apache.cxf:cxf-rt-wsdl` | 4.2.5 | 2 |
| `org.apache.ws.commons.schema:XmlSchema` | 1.4.7 | 1 |
| `org.apache.ws.xmlschema:xmlschema-core` | 2.3.3 | 1 |
| `com.sun.xml.ws:rt` | 2.3.7 | 3 |
| `com.sun.xml.ws:rt` | 4.0.5 | 3 |
| `org.apache.xmlgraphics:batik-bridge` | 1.7 | 1 |
| `org.apache.xmlgraphics:batik-bridge` | 1.20 | 1 |
| `org.apache.xmlgraphics:fop` | 1.1 | 1 |
| `org.apache.xmlgraphics:fop-core` | 2.12 | 1 |
| `org.xhtmlrenderer:core-renderer` | R8 | 4 |
| `org.xhtmlrenderer:flying-saucer-core` | 9.1.22 | 3 |
| `org.xhtmlrenderer:flying-saucer-core` | 10.9.0 | 3 |
| `org.xhtmlrenderer:flying-saucer-pdf` | 9.1.22 | 1 |
| `org.xhtmlrenderer:flying-saucer-pdf` | 10.9.0 | 1 |
| `com.openhtmltopdf:openhtmltopdf-core` | 1.0.10 | 2 |
| `com.openhtmltopdf:openhtmltopdf-pdfbox` | 1.0.10 | 1 |
| `io.github.openhtmltopdf:openhtmltopdf-core` | 1.4.1 | 2 |
| `io.github.openhtmltopdf:openhtmltopdf-pdfbox` | 1.4.1 | 1 |
| `com.github.librepdf:openpdf` | 1.3.45 | 1 |
| `com.lowagie:itext` | 2.1.7 | 1 |
| `com.itextpdf:itextpdf` | 5.5.13 | 1 |
| `com.itextpdf.tool:xmlworker` | 5.5.13 | 2 |
| `com.itextpdf:styled-xml-parser` | 7.1.10 | 6 |
| `com.itextpdf:styled-xml-parser` | 9.8.0 | 4 |
| `ognl:ognl` | 2.7.3 | 13 |
| `ognl:ognl` | 3.0.21 | 13 |
| `ognl:ognl` | 3.1.26 | 13 |
| `ognl:ognl` | 3.3.4 | 13 |
| `ognl:ognl` | 3.4.17 | 13 |
| `org.apache.struts:struts2-core` | 2.5.30 | 9 |
| `org.apache.struts:struts2-core` | 6.3.0.2 | 10 |
| `org.apache.struts:struts2-core` | 6.13.0 | 10 |
| `org.apache.struts:struts2-core` | 7.0.3 | 10 |
| `org.apache.struts:struts2-core` | 7.5.1 | 10 |
| `org.apache.struts.xwork:xwork-core` | 2.3.20 | 7 |
| `org.apache.struts.xwork:xwork-core` | 2.3.37 | 6 |
| `org.apache.velocity:velocity` | 1.5 | 7 |
| `org.apache.velocity:velocity` | 1.7 | 10 |
| `org.apache.velocity:velocity-engine-core` | 2.0 | 8 |
| `org.apache.velocity:velocity-engine-core` | 2.3 | 8 |
| `org.apache.velocity:velocity-engine-core` | 2.4.1 | 9 |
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
| `org.mvel:mvel2` | 2.1.3.Final | 57 |
| `org.mvel:mvel2` | 2.4.15.Final | 61 |
| `org.mvel:mvel2` | 2.6.0.Final | 61 |
| `org.codehaus.groovy:groovy` | 2.4.21 | 14 |
| `org.codehaus.groovy:groovy` | 3.0.25 | 16 |
| `org.apache.groovy:groovy` | 4.0.31 | 18 |
| `org.apache.groovy:groovy` | 5.0.8 | 17 |
| `org.codehaus.groovy:groovy-jsr223` | 2.5.23 | 4 |
| `org.codehaus.groovy:groovy-jsr223` | 3.0.25 | 4 |
| `org.apache.groovy:groovy-jsr223` | 4.0.31 | 4 |
| `org.apache.groovy:groovy-jsr223` | 5.0.8 | 4 |
| `org.mozilla:rhino` | 1.7.7.2 | 9 |
| `org.mozilla:rhino` | 1.7.14 | 9 |
| `org.mozilla:rhino` | 1.8.1 | 10 |
| `org.mozilla:rhino` | 1.9.2 | 10 |
| `commons-jexl:commons-jexl` | 1.1 | 2 |
| `org.apache.commons:commons-jexl` | 2.0.1 | 11 |
| `org.apache.commons:commons-jexl` | 2.1.1 | 16 |
| `org.apache.commons:commons-jexl3` | 3.0 | 15 |
| `org.apache.commons:commons-jexl3` | 3.2.1 | 17 |
| `org.apache.commons:commons-jexl3` | 3.5.0 | 17 |
| `org.apache.commons:commons-jexl3` | 3.7.1 | 17 |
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
| `it.geosolutions.jaiext.jiffle:jt-jiffle-language` | 1.1.20 | 2 |
| `it.geosolutions.jaiext.jiffle:jt-jiffle-language` | 1.1.31 | 2 |
| `com.github.albfernandez:jboss-el` | 1.1.0 | 4 |
| `com.github.albfernandez:jboss-el` | 1.1.1 | 4 |
| `xalan:xalan` | 2.7.1 | 18 |
| `xalan:xalan` | 2.7.3 | 18 |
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
| `com.googlecode.aviator:aviator` | 2.3.3 | 9 |
| `com.googlecode.aviator:aviator` | 4.2.10 | 13 |
| `com.googlecode.aviator:aviator` | 5.4.4 | 17 |
| `com.alibaba:QLExpress` | 3.1.7 | 3 |
| `com.alibaba:QLExpress` | 3.3.4 | 2 |
| `com.alibaba:qlexpress4` | 4.0.0 | 4 |
| `com.alibaba:qlexpress4` | 4.1.4 | 6 |
| `bsh:bsh` | 1.3.0 | 5 |
| `bsh:bsh` | 2.0b1 | 5 |
| `org.apache-extras.beanshell:bsh` | 2.0b6 | 9 |
| `org.python:jython-slim` | 2.7.2 | 15 |
| `org.python:jython-slim` | 2.7.5 | 15 |
| `org.jruby:jruby-core` | 1.7.27 | 7 |
| `org.jruby:jruby-core` | 9.4.16.1 | 13 |
| `org.jruby:jruby-core` | 10.1.3.1 | 13 |
| `com.github.jnr:jnr-posix` | 2.5.2 | 1 |
| `com.github.jnr:jnr-posix` | 3.0.61 | 2 |
| `com.github.jnr:jnr-posix` | 3.2.9 | 2 |
| `com.zaxxer:nuprocess` | 0.9.7 | 3 |
| `com.zaxxer:nuprocess` | 1.2.6 | 3 |
| `com.zaxxer:nuprocess` | 2.0.6 | 6 |
| `com.zaxxer:nuprocess` | 4.0.0 | 6 |
| `org.jetbrains.pty4j:pty4j` | 0.12.10 | 1 |
| `org.jetbrains.pty4j:pty4j` | 0.14.0 | 1 |
| `org.openjdk.nashorn:nashorn-core` | 15.0 | 8 |
| `org.openjdk.nashorn:nashorn-core` | 15.7 | 8 |
| `org.mozilla:rhino-engine` | 1.7.14 | 4 |
| `org.mozilla:rhino-engine` | 1.9.3 | 4 |
| `org.graalvm.js:js-scriptengine` | 20.3.9 | 4 |
| `org.graalvm.js:js-scriptengine` | 25.5.5.0.3 | 4 |
| `org.apache.commons:commons-compress` | 1.4.1 | 21 |
| `org.apache.commons:commons-compress` | 1.21 | 32 |
| `org.apache.commons:commons-compress` | 1.28.0 | 38 |
| `org.apache.ant:ant` | 1.7.1 | 7 |
| `org.apache.ant:ant` | 1.10.15 | 8 |
| `org.codehaus.plexus:plexus-archiver` | 2.2 | 4 |
| `net.lingala.zip4j:zip4j` | 1.3.3 | 1 |
| `net.lingala.zip4j:zip4j` | 2.1.4 | 4 |
| `net.lingala.zip4j:zip4j` | 2.12.0 | 4 |
| `com.github.junrar:junrar` | 4.0.0 | 4 |
| `com.github.junrar:junrar` | 7.5.10 | 4 |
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
| `org.springframework.security:spring-security-web` | 5.0.19.RELEASE | 28 |
| `org.springframework.security:spring-security-web` | 5.8.16 | 33 |
| `org.springframework.security:spring-security-web` | 6.5.11 | 36 |
| `org.springframework.security:spring-security-web` | 7.1.2 | 34 |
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
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 42 |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 46 |
| `org.apache.spark:spark-core_2.13` | 4.3.0 | 44 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.7.7 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 2.8.1 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.3.6 | 1 |
| `org.apache.hadoop:hadoop-yarn-server-resourcemanager` | 3.4.3 | 1 |
| `io.netty:netty-transport` | 4.0.56.Final | 1 |
| `io.netty:netty-transport` | 4.1.16.Final | 1 |
| `io.netty:netty-transport` | 4.1.139.Final | 1 |
| `io.netty:netty-transport` | 4.2.22.Final | 1 |
| `io.netty:netty-handler` | 4.0.56.Final | 1 |
| `io.netty:netty-handler` | 4.1.16.Final | 1 |
| `io.netty:netty-handler` | 4.1.139.Final | 1 |
| `io.netty:netty-handler` | 4.2.22.Final | 1 |
| `org.apache.tomcat:tomcat-coyote` | 8.5.100 | 4 |
| `org.apache.tomcat:tomcat-coyote` | 9.0.125 | 4 |
| `org.apache.tomcat:tomcat-coyote` | 11.0.30 | 4 |
| `org.apache.tomcat:tomcat-coyote-ffm` | 9.0.125 | 1 |
| `org.apache.tomcat:tomcat-coyote-ffm` | 11.0.30 | 1 |
| `org.wildfly.openssl:wildfly-openssl-java` | 1.0.12.Final | 2 |
| `org.wildfly.openssl:wildfly-openssl-java` | 2.3.0.Final | 2 |
| `org.conscrypt:conscrypt-openjdk-uber` | 1.0.0 | 3 |
| `org.conscrypt:conscrypt-openjdk-uber` | 2.5.2 | 3 |
| `org.conscrypt:conscrypt-openjdk-uber` | 2.10.0 | 1 |
| `org.bouncycastle:bcprov-jdk15on` | 1.57 | 1 |
| `org.bouncycastle:bcprov-jdk15on` | 1.70 | 1 |
| `org.bouncycastle:bcprov-jdk18on` | 1.87 | 1 |
| `org.bouncycastle:bctls-jdk15on` | 1.60 | 3 |
| `org.bouncycastle:bctls-jdk18on` | 1.87 | 3 |
| `io.netty:netty-transport-native-epoll` | 4.0.56.Final | 1 |
| `io.netty:netty-transport-native-epoll` | 4.1.16.Final | 1 |
| `io.netty:netty-transport-classes-epoll` | 4.1.139.Final | 1 |
| `io.netty:netty-transport-classes-epoll` | 4.2.22.Final | 1 |
| `io.netty:netty-transport-native-kqueue` | 4.1.16.Final | 1 |
| `io.netty:netty-transport-classes-kqueue` | 4.1.139.Final | 1 |
| `io.netty:netty-transport-classes-kqueue` | 4.2.22.Final | 1 |
| `io.netty:netty-transport-classes-io_uring` | 4.2.22.Final | 1 |
| `io.netty.incubator:netty-incubator-transport-classes-io_uring` | 0.0.26.Final | 1 |
| `javax.servlet:javax.servlet-api` | 3.0.1 | 2 |
| `javax.servlet:javax.servlet-api` | 3.1.0 | 2 |
| `javax.servlet:javax.servlet-api` | 4.0.1 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 5.0.0 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 6.0.0 | 3 |
| `jakarta.servlet:jakarta.servlet-api` | 6.1.0 | 3 |
| `org.apache.tomcat:tomcat-catalina` | 7.0.109 | 54 |
| `org.apache.tomcat:tomcat-catalina` | 8.5.100 | 52 |
| `org.apache.tomcat:tomcat-catalina` | 9.0.124 | 51 |
| `org.apache.tomcat:tomcat-catalina` | 10.0.27 | 50 |
| `org.apache.tomcat:tomcat-catalina` | 10.1.62 | 51 |
| `org.apache.tomcat:tomcat-catalina` | 11.0.29 | 49 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 9.0.124 | 58 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 10.1.62 | 58 |
| `org.apache.tomcat.embed:tomcat-embed-core` | 11.0.29 | 56 |
| `io.undertow:undertow-servlet` | 1.4.28.Final | 18 |
| `io.undertow:undertow-servlet` | 2.0.42.Final | 18 |
| `io.undertow:undertow-servlet` | 2.2.39.Final | 18 |
| `io.undertow:undertow-servlet` | 2.3.27.Final | 18 |
| `io.undertow:undertow-servlet-jakarta` | 2.2.20.Final | 18 |
| `io.undertow:undertow-core` | 1.3.33.Final | 1 |
| `io.undertow:undertow-core` | 1.4.28.Final | 1 |
| `io.undertow:undertow-core` | 2.0.42.Final | 1 |
| `io.undertow:undertow-core` | 2.2.39.Final | 1 |
| `io.undertow:undertow-core` | 2.3.27.Final | 1 |
| `io.undertow:undertow-core` | 2.4.4.Final | 1 |
| `org.jboss.remoting:jboss-remoting` | 5.0.0.Final | 1 |
| `org.jboss.remoting:jboss-remoting` | 5.0.32.Final | 1 |
| `org.elasticsearch:elasticsearch-entitlement` | 8.18.0 | 1 |
| `org.elasticsearch:elasticsearch-entitlement` | 8.19.27 | 1 |
| `org.elasticsearch:elasticsearch-entitlement` | 9.0.0 | 1 |
| `org.elasticsearch:elasticsearch-entitlement` | 9.6.0 | 1 |
| `org.glassfish.main.admin:admin-util` | 4.1.2 | 1 |
| `org.glassfish.main.admin:admin-util` | 5.1.0 | 1 |
| `org.glassfish.main.admin:admin-util` | 7.0.26 | 1 |
| `org.glassfish.main.admin:admin-util` | 8.0.5 | 1 |
| `org.camunda.bpm:camunda-engine-rest-core` | 7.5.0 | 4 |
| `org.camunda.bpm:camunda-engine-rest-core` | 7.15.0 | 6 |
| `org.camunda.bpm:camunda-engine-rest-core` | 7.24.0 | 6 |
| `org.camunda.bpm:camunda-engine-rest-core-jakarta` | 7.20.0 | 6 |
| `org.camunda.bpm:camunda-engine-rest-core-jakarta` | 7.24.0 | 6 |
| `us.springett:alpine-server` | 2.0.0 | 9 |
| `us.springett:alpine-server` | 3.0.1 | 9 |
| `us.springett:alpine-server` | 3.11.0 | 10 |
| `org.glassfish.jersey.core:jersey-server` | 2.0 | 1 |
| `org.glassfish.jersey.core:jersey-server` | 2.48 | 1 |
| `org.glassfish.jersey.core:jersey-server` | 3.1.12 | 1 |
| `org.glassfish.jersey.core:jersey-server` | 4.0.3 | 1 |
| `org.apache.cxf:cxf-rt-frontend-jaxrs` | 2.7.18 | 9 |
| `org.apache.cxf:cxf-rt-frontend-jaxrs` | 3.5.11 | 12 |
| `org.apache.cxf:cxf-rt-frontend-jaxrs` | 4.2.5 | 13 |
| `org.jboss.resteasy:resteasy-jaxrs` | 3.0.8.Final | 6 |
| `org.jboss.resteasy:resteasy-jaxrs` | 3.11.2.Final | 6 |
| `org.jboss.resteasy:resteasy-core` | 4.0.0.Final | 6 |
| `org.jboss.resteasy:resteasy-core` | 4.7.10.Final | 2 |
| `org.jboss.resteasy:resteasy-core` | 6.2.20.Final | 2 |
| `io.quarkus.resteasy.reactive:resteasy-reactive` | 1.11.0.Final | 1 |
| `io.quarkus.resteasy.reactive:resteasy-reactive` | 2.12.0.Final | 1 |
| `io.quarkus.resteasy.reactive:resteasy-reactive` | 3.40.2 | 1 |
| `cn.dev33:sa-token-core` | 1.18.0 | 2 |
| `cn.dev33:sa-token-core` | 1.34.0 | 2 |
| `cn.dev33:sa-token-core` | 1.46.0 | 2 |
| `org.pac4j:pac4j-core` | 1.9.9 | 1 |
| `org.pac4j:pac4j-core` | 4.5.10 | 1 |
| `org.pac4j:pac4j-core` | 5.7.11 | 1 |
| `org.pac4j:pac4j-core` | 6.7.1 | 1 |
| `io.vertx:vertx-web` | 3.9.16 | 1 |
| `io.vertx:vertx-web` | 4.5.11 | 1 |
| `io.vertx:vertx-web` | 4.5.38 | 1 |
| `io.vertx:vertx-web` | 5.2.5 | 1 |
| `io.micronaut:micronaut-security` | 1.4.0 | 1 |
| `io.micronaut.security:micronaut-security` | 3.11.4 | 1 |
| `io.micronaut.security:micronaut-security` | 4.18.3 | 1 |
| `io.micronaut.security:micronaut-security` | 5.5.4 | 1 |
| `org.neo4j:neo4j-bolt` | 5.26.35 | 2 |
| `org.neo4j:neo4j-bolt` | 2026.11.0 | 2 |
| `org.eclipse.jetty:jetty-server` | 9.4.57.v20241219 | 13 |
| `org.eclipse.jetty:jetty-server` | 10.0.26 | 16 |
| `org.eclipse.jetty:jetty-server` | 11.0.26 | 16 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.0.41 | 27 |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 31 |
| `org.eclipse.jetty.ee11:jetty-ee11-servlet` | 12.1.15 | 31 |
| `org.eclipse.jetty.ee9:jetty-ee9-nested` | 12.0.41 | 16 |
| `org.eclipse.jetty.ee8:jetty-ee8-nested` | 12.0.41 | 16 |
| `xerces:xercesImpl` | 2.9.1 | 2 |
| `xerces:xercesImpl` | 2.11.0 | 2 |
| `xerces:xercesImpl` | 2.12.2 | 2 |
| `javax.activation:activation` | 1.1.1 | 1 |
| `com.sun.activation:javax.activation` | 1.2.0 | 1 |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 1 |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 | 1 |
| `jakarta.activation:jakarta.activation-api` | 2.1.3 | 1 |
| `com.h2database:h2` | 1.4.197 | 39 |
| `com.h2database:h2` | 1.4.200 | 39 |
| `com.h2database:h2` | 2.1.214 | 27 |
| `com.h2database:h2` | 2.3.232 | 27 |
| `com.unboundid:unboundid-ldapsdk` | 3.2.1 | 2 |
| `com.unboundid:unboundid-ldapsdk` | 7.0.7 | 2 |
| `org.apache.directory.api:api-ldap-model` | 1.0.3 | 5 |
| `org.apache.directory.api:api-ldap-model` | 2.1.9 | 7 |
| `org.ldaptive:ldaptive` | 2.3.2 | 1 |
| `net.sf.saxon:Saxon-HE` | 9.9.1-8 | 9 |
| `net.sf.saxon:Saxon-HE` | 12.9 | 11 |
| `net.sf.saxon:Saxon-HE` | 13.1 | 11 |
| `org.hibernate:hibernate-core` | 4.3.11.Final | 6 |
| `org.hibernate:hibernate-core` | 5.0.12.Final | 6 |
| `org.hibernate:hibernate-core` | 5.2.18.Final | 14 |
| `org.hibernate:hibernate-core` | 5.6.15.Final | 20 |
| `org.hibernate.orm:hibernate-core` | 6.6.59.Final | 16 |
| `org.hibernate.orm:hibernate-core` | 7.4.18.Final | 17 |
| `org.eclipse.persistence:org.eclipse.persistence.jpa` | 2.7.16 | 3 |
| `org.apache.openjpa:openjpa-persistence` | 3.2.2 | 3 |
| `com.datastax.cassandra:cassandra-driver-core` | 3.11.5 | 5 |
| `com.datastax.oss:java-driver-core` | 4.17.0 | 1 |
| `org.neo4j.driver:neo4j-java-driver` | 1.7.5 | 5 |
| `org.neo4j.driver:neo4j-java-driver` | 4.4.20 | 5 |
| `org.neo4j.driver:neo4j-java-driver` | 5.28.16 | 3 |
| `org.mongodb:mongodb-driver-core` | 5.17.0 | 1 |
| `co.elastic.clients:elasticsearch-java` | 7.17.29 | 1 |
| `co.elastic.clients:elasticsearch-java` | 8.19.27 | 1 |
| `co.elastic.clients:elasticsearch-java` | 9.6.0 | 1 |
| `com.jfinal:enjoy` | 4.9.21 | 18 |
| `com.jfinal:enjoy` | 5.3.0 | 20 |
| `com.mitchellbosecke:pebble` | 2.4.0 | 6 |
| `io.pebbletemplates:pebble` | 3.1.6 | 7 |
| `io.pebbletemplates:pebble` | 4.2.2 | 7 |
| `com.hubspot.jinjava:jinjava` | 2.7.7 | 8 |
| `com.hubspot.jinjava:jinjava` | 2.8.5 | 8 |
| `com.ibeetl:beetl` | 2.9.10 | 6 |
| `com.ibeetl:beetl-core` | 3.21.3.RELEASE | 4 |
| `org.rythmengine:rythm-engine` | 1.4.2 | 8 |
| `com.github.jknack:handlebars` | 4.3.1 | 6 |
| `com.github.jknack:handlebars` | 4.6.1 | 6 |
| `org.antlr:ST4` | 4.3.4 | 15 |
| `org.apache.camel:camel-core` | 2.25.4 | 3 |
| `org.apache.camel:camel-core-languages` | 3.14.10 | 5 |
| `org.apache.camel:camel-core-languages` | 3.22.4 | 5 |
| `org.apache.camel:camel-core-languages` | 4.24.0 | 5 |
| `org.drools:drools-compiler` | 7.74.1.Final | 1 |
| `org.drools:drools-compiler` | 8.44.2.Final | 1 |
| `org.graalvm.sdk:graal-sdk` | 20.3.9 | 2 |
| `org.graalvm.sdk:graal-sdk` | 22.3.5 | 2 |
| `org.graalvm.polyglot:polyglot` | 25.0.1 | 2 |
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
| `org.apache.derby:derby` | 10.10.2.0 | 74 |
| `org.apache.derby:derby` | 10.17.1.0 | 73 |
| `org.apache.felix:org.apache.felix.framework` | 4.6.1 | 5 |
| `org.apache.felix:org.apache.felix.framework` | 7.0.5 | 6 |
| `org.eclipse.platform:org.eclipse.osgi` | 3.12.100 | 17 |
| `org.eclipse.platform:org.eclipse.osgi` | 3.18.600 | 17 |

## Versions with no hook

None: every version has at least one hooked method.

## Hook modules with no library target

Hook modules that rewrite no method of any listed library, from
[`allowlist.toml`](../probes/hook-targets/allowlist.toml). The probe fails when an entry stops being needed.

| Hook module | Why |
|---|---|
| `FileHookModule` | Only java.io, java.nio.file and what is behind them. |
| `ManageHookModule` | Only the management interface of the JDK. |

## Version gaps

A method (class and method name) that the agent hooks in some versions of a library and not in
others. Most are renames between major versions (`javax` to `jakarta`, a moved package, a new
signature); each is a place to check that the hook still covers what it did.

| Library | Hooked in | Not hooked in | Methods |
|---|---|---|---|
| `co.elastic.clients:elasticsearch-java` | 7.17.29 | 8.19.27 9.6.0 | `co/elastic/clients/elasticsearch/_types/InlineScript$Builder.source` |
| `co.elastic.clients:elasticsearch-java` | 8.19.27 | 7.17.29 9.6.0 | `co/elastic/clients/elasticsearch/_types/Script$Builder.source` |
| `co.elastic.clients:elasticsearch-java` | 9.6.0 | 7.17.29 8.19.27 | `co/elastic/clients/elasticsearch/_types/ScriptSource$Builder.scriptString` |
| `com.alibaba.fastjson2:fastjson2` | 2.0.40 2.0.66 | 2.0.10 | `com/alibaba/fastjson2/internal/asm/ClassWriter.loadClass` |
| `com.alibaba:QLExpress` | 3.1.7 | 3.3.4 | `com/ql/util/express/ExpressClassLoader.loadClass` |
| `com.alibaba:fastjson` | 1.2.47 1.2.68 1.2.83 | 1.2.24 | `com/alibaba/fastjson/parser/ParserConfig.checkAutoType` |
| `com.alibaba:qlexpress4` | 4.1.4 | 4.0.0 | `com/alibaba/qlexpress4/Express4Runner.addFunctionsDefinedInScript`<br>`com/alibaba/qlexpress4/Express4Runner.executeTemplate` |
| `com.cedarsoftware:json-io` | 4.119.0 | 4.14.0 4.24.0 | `com/cedarsoftware/io/JsonParser.stringToClass`<br>`com/cedarsoftware/io/JsonParser.typeHoldingItems` |
| `com.cedarsoftware:json-io` | 4.14.0 | 4.24.0 4.119.0 | `com/cedarsoftware/util/io/MetaUtils.classForName` |
| `com.cedarsoftware:json-io` | 4.24.0 | 4.14.0 4.119.0 | `com/cedarsoftware/io/JsonParser.loadType` |
| `com.googlecode.aviator:aviator` | 2.3.3 | 4.2.10 5.4.4 | `com/googlecode/aviator/AviatorEvaluator.innerCompile` |
| `com.googlecode.aviator:aviator` | 4.2.10 5.4.4 | 2.3.3 | `com/googlecode/aviator/AviatorEvaluatorInstance.compile`<br>`com/googlecode/aviator/AviatorEvaluatorInstance.execute`<br>`com/googlecode/aviator/AviatorEvaluatorInstance.innerCompile` |
| `com.h2database:h2` | 1.4.197 1.4.200 | 2.1.214 2.3.232 | `org/h2/jdbc/JdbcPreparedStatement.execute`<br>`org/h2/jdbc/JdbcPreparedStatement.executeLargeUpdate`<br>`org/h2/jdbc/JdbcPreparedStatement.executeUpdate` |
| `com.itextpdf:styled-xml-parser` | 7.1.10 | 9.8.0 | `com/itextpdf/styledxmlparser/resolver/resource/ResourceResolver.retrieveImageExtended`<br>`com/itextpdf/styledxmlparser/resolver/resource/ResourceResolver.retrieveStream`<br>`com/itextpdf/styledxmlparser/resolver/resource/ResourceResolver.retrieveStyleSheet` |
| `com.itextpdf:styled-xml-parser` | 9.8.0 | 7.1.10 | `com/itextpdf/styledxmlparser/resolver/resource/ResourceResolver.retrieveBytesFromBase64Src` |
| `com.oracle.database.jdbc:ojdbc8` | 12.2.0.1 | 23.26.4.0.0 | `oracle/jdbc/driver/T2CConnection.prepareCall` |
| `com.oracle.database.jdbc:ojdbc8` | 23.26.4.0.0 | 12.2.0.1 | `oracle/jdbc/driver/AbstractShardingConnection.prepareCall`<br>`oracle/jdbc/driver/AbstractShardingConnection.prepareStatement`<br>`oracle/jdbc/driver/AbstractTrueCacheConnection.prepareCall`<br>`oracle/jdbc/driver/AbstractTrueCacheConnection.prepareStatement`<br>and 29 more |
| `com.zaxxer:nuprocess` | 2.0.6 4.0.0 | 0.9.7 1.2.6 | `com/zaxxer/nuprocess/linux/LinProcessFactory.runProcess`<br>`com/zaxxer/nuprocess/osx/OsxProcessFactory.runProcess`<br>`com/zaxxer/nuprocess/windows/WinProcessFactory.runProcess` |
| `io.pebbletemplates:pebble` | 3.1.6 | 4.2.2 | `com/mitchellbosecke/pebble/PebbleEngine.getLiteralTemplate`<br>`com/mitchellbosecke/pebble/loader/StringLoader.getReader`<br>`com/mitchellbosecke/pebble/template/PebbleTemplateImpl.evaluate` |
| `io.pebbletemplates:pebble` | 4.2.2 | 3.1.6 | `io/pebbletemplates/pebble/PebbleEngine.getLiteralTemplate`<br>`io/pebbletemplates/pebble/loader/StringLoader.getReader`<br>`io/pebbletemplates/pebble/template/PebbleTemplateImpl.evaluate` |
| `io.vertx:vertx-web` | 3.9.16 4.5.11 | 4.5.38 5.2.5 | `io/vertx/ext/web/impl/RoutingContextImpl.setUser` |
| `io.vertx:vertx-web` | 4.5.38 5.2.5 | 3.9.16 4.5.11 | `io/vertx/ext/web/impl/UserContextImpl.setUser` |
| `jakarta.activation:jakarta.activation-api` | 1.2.2 | 2.0.1 2.1.3 | `javax/activation/URLDataSource.<init>` |
| `jakarta.activation:jakarta.activation-api` | 2.0.1 2.1.3 | 1.2.2 | `jakarta/activation/URLDataSource.<init>` |
| `jakarta.el:jakarta.el-api` | 3.0.3 | 4.0.0 5.0.1 6.0.1 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `jakarta.el:jakarta.el-api` | 4.0.0 5.0.1 6.0.1 | 3.0.3 | `jakarta/el/ELProcessor.eval`<br>`jakarta/el/ELProcessor.getValue`<br>`jakarta/el/ELProcessor.setValue` |
| `javax.servlet:javax.servlet-api` | 4.0.1 | 3.0.1 3.1.0 | `javax/servlet/http/HttpFilter.doFilter` |
| `net.lingala.zip4j:zip4j` | 1.3.3 | 2.1.4 2.12.0 | `net/lingala/zip4j/unzip/UnzipEngine.<init>` |
| `net.lingala.zip4j:zip4j` | 2.1.4 2.12.0 | 1.3.3 | `net/lingala/zip4j/io/inputstream/ZipInputStream.close`<br>`net/lingala/zip4j/io/inputstream/ZipInputStream.getNextEntry`<br>`net/lingala/zip4j/tasks/AbstractExtractFileTask.extractFile` |
| `net.sf.saxon:Saxon-HE` | 12.9 13.1 | 9.9.1-8 | `net/sf/saxon/lib/CatalogResourceResolver.resolve`<br>`net/sf/saxon/lib/DirectResourceResolver.resolve` |
| `org.apache.activemq:activemq-client` | 5.15.16 5.17.3 5.19.12 6.4.0 | 5.8.0 | `org/apache/activemq/openwire/v10/BaseDataStreamMarshaller.createThrowable`<br>`org/apache/activemq/openwire/v11/BaseDataStreamMarshaller.createThrowable`<br>`org/apache/activemq/openwire/v12/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.activemq:activemq-client` | 5.8.0 | 5.15.16 5.17.3 5.19.12 6.4.0 | `org/apache/activemq/openwire/v8/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.activemq:activemq-openwire-legacy` | 5.15.16 5.17.3 5.19.12 6.4.0 | 5.8.0 | `org/apache/activemq/openwire/v8/BaseDataStreamMarshaller.createThrowable` |
| `org.apache.ant:ant` | 1.10.15 | 1.7.1 | `org/apache/tools/ant/util/SplitClassLoader.loadClass` |
| `org.apache.commons:commons-compress` | 1.21 | 1.4.1 1.28.0 | `org/apache/commons/compress/archivers/examples/Expander.lambda$expand$2`<br>`org/apache/commons/compress/archivers/examples/Expander.lambda$expand$4` |
| `org.apache.commons:commons-compress` | 1.21 1.28.0 | 1.4.1 | `org/apache/commons/compress/archivers/arj/ArjArchiveInputStream.close`<br>`org/apache/commons/compress/archivers/arj/ArjArchiveInputStream.getNextEntry`<br>`org/apache/commons/compress/archivers/examples/Expander.lambda$expand$0`<br>`org/apache/commons/compress/archivers/sevenz/SevenZFile.close`<br>and 4 more |
| `org.apache.commons:commons-compress` | 1.28.0 | 1.4.1 1.21 | `org/apache/commons/compress/archivers/examples/Expander.lambda$expand$3`<br>`org/apache/commons/compress/archivers/examples/Expander.lambda$expand$5` |
| `org.apache.commons:commons-jexl` | 2.1.1 | 2.0.1 | `org/apache/commons/jexl2/UnifiedJEXL.createTemplate` |
| `org.apache.commons:commons-text` | 1.9 1.15.0 | 1.2 | `org/apache/commons/text/StringSubstitutor.resolveVariable` |
| `org.apache.cxf:cxf-rt-frontend-jaxrs` | 3.5.11 4.2.5 | 2.7.18 | `org/apache/cxf/jaxrs/impl/HttpServletRequestFilter.getParameter`<br>`org/apache/cxf/jaxrs/impl/HttpServletRequestFilter.getParameterMap`<br>`org/apache/cxf/jaxrs/impl/HttpServletRequestFilter.getParameterValues` |
| `org.apache.cxf:cxf-rt-frontend-jaxrs` | 4.2.5 | 2.7.18 3.5.11 | `org/apache/cxf/jaxrs/provider/RequestDispatcherProvider$HttpServletRequestFilter.getParameterValues` |
| `org.apache.derby:derby` | 10.10.2.0 | 10.17.1.0 | `org/apache/derby/jdbc/AutoloadedDriver.connect`<br>`org/apache/derby/jdbc/Driver20.connect`<br>`org/apache/derby/jdbc/EmbeddedDriver.connect`<br>`org/apache/derby/jdbc/InternalDriver.connect` |
| `org.apache.derby:derby` | 10.17.1.0 | 10.10.2.0 | `org/apache/derby/iapi/jdbc/AutoloadedDriver.connect`<br>`org/apache/derby/iapi/jdbc/InternalDriver.connect` |
| `org.apache.dubbo:dubbo-common` | 2.7.23 | 3.3.8 | `org/apache/dubbo/common/utils/PojoUtils.realize0` |
| `org.apache.dubbo:dubbo-common` | 3.3.8 | 2.7.23 | `org/apache/dubbo/common/utils/DefaultSerializeClassChecker.loadClass` |
| `org.apache.felix:org.apache.felix.framework` | 7.0.5 | 4.6.1 | `org/apache/felix/framework/BundleWiringImpl$1.loadClass` |
| `org.apache.fory:fory-core` | 1.7.8 | 0.12.3 | `org/apache/fory/resolver/TypeResolver.loadClass` |
| `org.apache.fury:fury-core` | 0.10.3 | 0.5.1 | `org/apache/fury/util/ClassLoaderUtils$FuryJarClassLoader.loadClass` |
| `org.apache.groovy:groovy` | 4.0.31 | 5.0.8 | `org/codehaus/groovy/reflection/SunClassLoader.loadClass` |
| `org.apache.logging.log4j:log4j-core` | 2.0 | 2.14.1 2.26.1 | `org/apache/logging/log4j/core/util/BundleResourceLoader.loadClass`<br>`org/apache/logging/log4j/core/util/ClassLoaderResourceLoader.loadClass` |
| `org.apache.spark:spark-core_2.12` | 2.4.8 | 3.5.10 | `org/spark_project/jetty/continuation/ContinuationFilter.doFilter`<br>`org/spark_project/jetty/http/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/spark_project/jetty/server/HttpInput.read`<br>`org/spark_project/jetty/server/HttpOutput.resetBuffer`<br>and 31 more |
| `org.apache.spark:spark-core_2.12` | 3.5.10 | 2.4.8 | `org/apache/spark/ui/HttpSecurityFilter.doFilter`<br>`org/apache/spark/ui/XssSafeRequest.getParameter`<br>`org/apache/spark/ui/XssSafeRequest.getParameterMap`<br>`org/apache/spark/ui/XssSafeRequest.getParameterValues`<br>and 35 more |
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
| `org.camunda.bpm:camunda-engine-rest-core` | 7.15.0 | 7.5.0 7.24.0 | `org/camunda/bpm/engine/rest/filter/EmptyBodyFilter.doFilter` |
| `org.camunda.bpm:camunda-engine-rest-core` | 7.15.0 7.24.0 | 7.5.0 | `org/camunda/bpm/engine/rest/filter/EmptyBodyFilter$1$1.read` |
| `org.camunda.bpm:camunda-engine-rest-core` | 7.24.0 | 7.5.0 7.15.0 | `org/camunda/bpm/engine/rest/filter/AbstractEmptyBodyFilter.doFilter` |
| `org.codehaus.groovy:groovy` | 3.0.25 | 2.4.21 | `groovy/lang/GroovyClassLoader$InnerLoader.loadClass`<br>`org/codehaus/groovy/runtime/ProxyGeneratorAdapter$InnerLoader.loadClass` |
| `org.conscrypt:conscrypt-openjdk-uber` | 1.0.0 2.5.2 | 2.10.0 | `org/conscrypt/ConscryptFileDescriptorSocket$SSLInputStream.read`<br>`org/conscrypt/ConscryptFileDescriptorSocket.getInputStream` |
| `org.eclipse.jetty.ee10:jetty-ee10-servlet` | 12.1.15 | 12.0.41 | `org/eclipse/jetty/ee10/servlet/Dispatcher$ParameterRequestWrapper.getRequestDispatcher`<br>`org/eclipse/jetty/ee10/servlet/util/ServletInputStreamWrapper.read` |
| `org.eclipse.jetty:jetty-http` | 9.4.57.v20241219 | 10.0.26 11.0.26 12.0.41 12.1.15 | `org/eclipse/jetty/http/MultiPartFormInputStream$MultiPart.getSubmittedFileName` |
| `org.eclipse.jetty:jetty-server` | 10.0.26 11.0.26 | 9.4.57.v20241219 | `org/eclipse/jetty/server/MultiPartFormInputStream$MultiPart.getSubmittedFileName`<br>`org/eclipse/jetty/server/MultiPartInputStreamParser$MultiPart.getSubmittedFileName` |
| `org.eclipse.jetty:jetty-util` | 9.4.57.v20241219 | 10.0.26 11.0.26 12.0.41 12.1.15 | `org/eclipse/jetty/util/MultiPartInputStreamParser$MultiPart.getSubmittedFileName` |
| `org.elasticsearch:elasticsearch` | 7.17.29 8.19.23 | 9.6.0 | `org/elasticsearch/transport/Lz4TransportDecompressor.decodeBlock` |
| `org.elasticsearch:elasticsearch` | 8.19.23 9.6.0 | 7.17.29 | `org/elasticsearch/plugins/UberModuleClassLoader.loadClass` |
| `org.freemarker:freemarker` | 2.3.34 | 2.3.18 2.3.22 | `freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameter`<br>`freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameterMap`<br>`freemarker/ext/jakarta/servlet/IncludePage$CustomParamsRequest.getParameterValues` |
| `org.glassfish.main.common:internal-api` | 8.0.5 | 4.1.2 5.1.0 7.0.26 | `org/glassfish/internal/api/CompositeClassLoader.loadClass` |
| `org.glassfish:jakarta.el` | 3.0.4 | 4.0.2 | `javax/el/ELProcessor.eval`<br>`javax/el/ELProcessor.getValue`<br>`javax/el/ELProcessor.setValue` |
| `org.hibernate:hibernate-core` | 5.2.18.Final 5.6.15.Final | 4.3.11.Final 5.0.12.Final | `org/hibernate/engine/spi/SessionDelegatorBaseImpl.createQuery`<br>`org/hibernate/internal/AbstractSharedSessionContract.createQuery` |
| `org.hibernate:hibernate-core` | 5.6.15.Final | 4.3.11.Final 5.0.12.Final 5.2.18.Final | `org/hibernate/engine/spi/SessionLazyDelegator.createQuery` |
| `org.hsqldb:hsqldb` | 2.7.4 | 2.3.4 | `org/hsqldb/jdbc/JDBCStatement.executeLargeUpdate` |
| `org.jboss.resteasy:resteasy-core` | 4.0.0.Final | 4.7.10.Final 6.2.20.Final | `org/jboss/resteasy/util/HttpServletRequestDelegate.getParameter`<br>`org/jboss/resteasy/util/HttpServletRequestDelegate.getParameterMap`<br>`org/jboss/resteasy/util/HttpServletRequestDelegate.getParameterValues`<br>`org/jboss/resteasy/util/HttpServletRequestDelegate.getRequestDispatcher` |
| `org.jruby:jruby-core` | 9.4.16.1 10.1.3.1 | 1.7.27 | `jnr/posix/BaseNativePOSIX.posix_spawnp`<br>`org/jruby/embed/osgi/OSGiIsolatedScriptingContainer$BundleGetResources.loadClass`<br>`org/jruby/util/ClassesLoader.loadClass`<br>`org/jruby/util/OneShotClassLoader.loadClass`<br>and 1 more |
| `org.mariadb.jdbc:mariadb-java-client` | 2.7.11 | 3.5.11 | `org/mariadb/jdbc/Driver.connect`<br>`org/mariadb/jdbc/MariaDbConnection.prepareCall`<br>`org/mariadb/jdbc/MariaDbConnection.prepareStatement`<br>`org/mariadb/jdbc/MariaDbDatabaseMetaData.executeQuery`<br>and 5 more |
| `org.mariadb.jdbc:mariadb-java-client` | 3.5.11 | 2.7.11 | `org/mariadb/jdbc/BasePreparedStatement.addBatch`<br>`org/mariadb/jdbc/BasePreparedStatement.execute`<br>`org/mariadb/jdbc/BasePreparedStatement.executeLargeUpdate`<br>`org/mariadb/jdbc/BasePreparedStatement.executeQuery`<br>and 10 more |
| `org.mvel:mvel2` | 2.4.15.Final 2.6.0.Final | 2.1.3.Final | `org/mvel2/jsr223/MvelScriptEngine.compile`<br>`org/mvel2/jsr223/MvelScriptEngine.eval` |
| `org.neo4j.driver:neo4j-java-driver` | 1.7.5 | 4.4.20 5.28.16 | `org/neo4j/driver/v1/Statement.<init>` |
| `org.neo4j.driver:neo4j-java-driver` | 1.7.5 4.4.20 | 5.28.16 | `org/neo4j/driver/internal/shaded/io/netty/channel/DefaultChannelPipeline.fireChannelRead`<br>`org/neo4j/driver/internal/shaded/io/netty/handler/ssl/ReferenceCountedOpenSslEngine.unwrap` |
| `org.neo4j.driver:neo4j-java-driver` | 4.4.20 5.28.16 | 1.7.5 | `org/neo4j/driver/Query.<init>` |
| `org.openjdk.nashorn:nashorn-core` | 15.0 | 15.7 | `org/openjdk/nashorn/internal/runtime/linker/JavaAdapterClassLoader$2.loadClass` |
| `org.openjdk.nashorn:nashorn-core` | 15.7 | 15.0 | `org/openjdk/nashorn/internal/runtime/linker/JavaAdapterClassLoader$1.loadClass` |
| `org.python:jython-slim` | 2.7.2 | 2.7.5 | `org/python/util/PyFilter.doFilter`<br>`org/python/util/PyServlet.service` |
| `org.python:jython-slim` | 2.7.5 | 2.7.2 | `org/python/servlet/PyFilter.doFilter`<br>`org/python/servlet/PyServlet.service` |
| `org.springframework.security:spring-security-web` | 5.0.19.RELEASE 5.8.16 6.5.11 | 7.1.2 | `org/springframework/security/web/access/channel/ChannelProcessingFilter.doFilter`<br>`org/springframework/security/web/access/intercept/FilterSecurityInterceptor.doFilter` |
| `org.springframework.security:spring-security-web` | 5.8.16 6.5.11 7.1.2 | 5.0.19.RELEASE | `org/springframework/security/web/FilterInvocation$DummyRequest.getParameter`<br>`org/springframework/security/web/FilterInvocation$DummyRequest.getParameterMap`<br>`org/springframework/security/web/FilterInvocation$DummyRequest.getParameterValues`<br>`org/springframework/security/web/access/intercept/AuthorizationFilter.doFilter`<br>and 1 more |
| `org.springframework.security:spring-security-web` | 6.5.11 7.1.2 | 5.0.19.RELEASE 5.8.16 | `org/springframework/security/web/FilterChainProxy$FirewallFilter.doFilter`<br>`org/springframework/security/web/ObservationFilterChainDecorator$ObservationFilter.doFilter`<br>`org/springframework/security/web/authentication/ui/DefaultResourcesFilter.doFilter` |
| `org.springframework:spring-core` | 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | `org/springframework/aot/hint/annotation/RegisterReflectionReflectiveProcessor.loadClass`<br>`org/springframework/aot/nativex/feature/ThrowawayClassLoader.loadClass` |
| `org.springframework:spring-test` | 4.3.30.RELEASE 5.3.39 | 6.2.19 | `org/springframework/test/web/servlet/setup/PatternMappingFilterProxy.doFilter` |
| `org.springframework:spring-test` | 6.2.19 | 4.3.30.RELEASE 5.3.39 | `org/springframework/test/web/servlet/setup/MockMvcFilterDecorator.doFilter` |
| `org.springframework:spring-web` | 3.2.18.RELEASE | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | `org/springframework/web/filter/AbstractRequestLoggingFilter$RequestCachingRequestWrapper$RequestCachingInputStream.read` |
| `org.springframework:spring-web` | 3.2.18.RELEASE 4.3.30.RELEASE 5.3.39 | 6.2.19 7.1.0 | `org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/HttpPutFormContentFilter$HttpPutFormContentRequestWrapper.getParameterValues` |
| `org.springframework:spring-web` | 4.3.30.RELEASE 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE | `org/springframework/web/util/ContentCachingRequestWrapper$ContentCachingInputStream.read`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameter`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterMap`<br>`org/springframework/web/util/ContentCachingRequestWrapper.getParameterValues` |
| `org.springframework:spring-web` | 5.3.39 6.2.19 7.1.0 | 3.2.18.RELEASE 4.3.30.RELEASE | `org/springframework/http/server/reactive/ServletHttpHandlerAdapter.service`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameter`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterMap`<br>`org/springframework/web/filter/FormContentFilter$FormContentRequestWrapper.getParameterValues`<br>and 3 more |
| `org.xerial:sqlite-jdbc` | 3.55.0.0 | 3.8.10.2 | `org/sqlite/javax/SQLitePooledConnectionHandle.prepareCall`<br>`org/sqlite/javax/SQLitePooledConnectionHandle.prepareStatement`<br>`org/sqlite/jdbc3/JDBC3PreparedStatement.executeLargeUpdate`<br>`org/sqlite/jdbc3/JDBC3Statement.executeLargeUpdate` |
| `org.xerial:sqlite-jdbc` | 3.8.10.2 | 3.55.0.0 | `org/sqlite/jdbc4/JDBC4Connection.prepareStatement` |
