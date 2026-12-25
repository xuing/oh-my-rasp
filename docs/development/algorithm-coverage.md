# Algorithm Coverage

Which acceptance script shows which rule at work. [How the agent decides](../detection.md)
explains the rules, and the [rule scope table](../../java-agent/docs/DETECTION-COVERAGE.md#rule-scope)
lists all of them with their cases and probes. The
[Vulhub ledger](vulhub-coverage.md) describes each script.

A rule is not about a product or a library. Most applications below are
stopped by a rule that also stops the others in its group, and the agent has no
code for the product. Which methods it watches is in
[HOOK-TARGETS.md](../../java-agent/docs/HOOK-TARGETS.md).

Update this file in the same patch as a new Vulhub script.

## Vulhub scripts by rule

Each script proves the exploit without the agent, attaches the agent, and fails
unless one of the rules named here stops the same exploit. A script under two
rules accepts either.

- **`start_program`.** A program is started that the request chose, by an
  expression, a script or a command text.
  - `acceptance/vulhub/aj-report/java8.sh`,
    `acceptance/vulhub/apache-druid/java8.sh`,
    `acceptance/vulhub/elasticsearch/1427-java8.sh`,
    `acceptance/vulhub/elasticsearch/3120-java8.sh`,
    `acceptance/vulhub/geoserver/java17.sh`,
    `acceptance/vulhub/h2database/10054-java8.sh`,
    `acceptance/vulhub/hugegraph/java11.sh`,
    `acceptance/vulhub/jenkins/1000861-java8.sh`,
    `acceptance/vulhub/jimureport/java17.sh`,
    `acceptance/vulhub/liferay-portal/7961-java8.sh`,
    `acceptance/vulhub/ofbiz/38856-java8.sh`,
    `acceptance/vulhub/ofbiz/45507-java8.sh`,
    `acceptance/vulhub/ofbiz/51467-java8.sh`,
    `acceptance/vulhub/solr/dataimport-java8.sh`,
    `acceptance/vulhub/solr/velocity-java8.sh`,
    `acceptance/vulhub/spring/security-oauth-java8.sh` and
    `acceptance/vulhub/weblogic/14883-java8.sh`.
  - Required, but the script fails now
    ([why](vulhub-coverage.md#not-blocked-yet)):
    `acceptance/vulhub/teamcity/42793-java17.sh` and
    `acceptance/vulhub/nexus/7238-java8.sh`.

- **`run_script`.** A script or a command from the request is run whole.
  - `acceptance/vulhub/metersphere/plugin-java8.sh`,
    `acceptance/vulhub/rocketmq/java8.sh`,
    `acceptance/vulhub/solr/runexec-java8.sh` and
    `acceptance/vulhub/xxl-job/java8.sh`.

- **`load_code`.** Code or a whole object comes from a place that the request
  chose: a directory, a class path, a JDBC URL that carries a script.
  - `acceptance/vulhub/activemq/java17.sh`,
    `acceptance/vulhub/apache-druid/25194-java8.sh`,
    `acceptance/vulhub/coldfusion/29300-java11.sh`,
    `acceptance/vulhub/fastjson/1283-java8.sh`,
    `acceptance/vulhub/h2database/42392-java8.sh`,
    `acceptance/vulhub/log4j/solr-java8.sh`,
    `acceptance/vulhub/metabase/38646-java11.sh`,
    `acceptance/vulhub/nacos/java8.sh` and
    `acceptance/vulhub/weblogic/21839-java8.sh`.
  - Required, but the script fails now
    ([why](vulhub-coverage.md#not-blocked-yet)):
    `acceptance/vulhub/h2database/23221-java8.sh` and
    `acceptance/vulhub/java/rmi-codebase-java8.sh`.

- **`create_type`.** Data names a class that only attacks use, in an object
  stream or in JSON, XML, YAML and other documents.
  - `acceptance/vulhub/activemq/46604-java11.sh`,
    `acceptance/vulhub/apereo-cas/415-java8.sh`,
    `acceptance/vulhub/coldfusion/3066-java8.sh`,
    `acceptance/vulhub/dubbo/java8.sh`, `acceptance/vulhub/fastjson/java8.sh`,
    `acceptance/vulhub/hertzbeat/java11.sh`,
    `acceptance/vulhub/java/rmi-registry-bypass-java8.sh`,
    `acceptance/vulhub/java/rmi-registry-direct-java8.sh`,
    `acceptance/vulhub/jenkins/1000353-java8.sh`,
    `acceptance/vulhub/jmeter/1297-java8.sh`,
    `acceptance/vulhub/log4j/5645-java8.sh`,
    `acceptance/vulhub/neo4j/34371-java8.sh`,
    `acceptance/vulhub/ofbiz/9496-java8.sh`,
    `acceptance/vulhub/shiro/4437-java8.sh`,
    `acceptance/vulhub/struts2/s2052-java8.sh`,
    `acceptance/vulhub/tomcat/24813-java8.sh`,
    `acceptance/vulhub/tomcat/34486-java8.sh`,
    `acceptance/vulhub/xstream/21351-java8.sh` and
    `acceptance/vulhub/xstream/29505-java8.sh`.
  - Required, but the script fails now
    ([why](vulhub-coverage.md#not-blocked-yet)):
    `acceptance/vulhub/ofbiz/49070-java8.sh`.

- **`write_runnable`.** A file is written that this server will run.
  - `acceptance/vulhub/activemq/java11.sh`,
    `acceptance/vulhub/elasticsearch/110216-java8.sh`,
    `acceptance/vulhub/ofbiz/45195-java8.sh`,
    `acceptance/vulhub/struts2/upload-java17.sh`,
    `acceptance/vulhub/tomcat/12615-java8.sh` and
    `acceptance/vulhub/weblogic/2894-java8.sh`.

- **`write_elsewhere`.** A file is written, moved or unpacked outside the
  directory that the program chose.
  - `acceptance/vulhub/flink/java8.sh`, `acceptance/vulhub/kkfileview/java8.sh`
    and `acceptance/vulhub/rocketmq/37582-java8.sh`.

- **`change_settings`.** The request changes a setting of the framework or of a
  driver.
  - `acceptance/vulhub/spring/java11.sh`.
  - Required, but the script fails now
    ([why](vulhub-coverage.md#not-blocked-yet)):
    `acceptance/vulhub/linkis/44645-java8.sh`.

- **`read_private`.** A file of the operating system or one that keeps secrets
  is read.
  - `acceptance/vulhub/apache-cxf/java8.sh`,
    `acceptance/vulhub/apache-druid/java8.sh`,
    `acceptance/vulhub/coldfusion/26360-java11.sh`,
    `acceptance/vulhub/elasticsearch/5531-java8.sh`,
    `acceptance/vulhub/flink/17519-java8.sh`,
    `acceptance/vulhub/jenkins/23897-java17.sh`,
    `acceptance/vulhub/metabase/41277-java11.sh`,
    `acceptance/vulhub/solr/remotestreaming-java8.sh`,
    `acceptance/vulhub/solr/xxe-java8.sh` and
    `acceptance/vulhub/spring/boot-jetty-java17.sh`.

- **`read_elsewhere`.** A file outside the directory that the program chose is
  read.
  - `acceptance/vulhub/elasticsearch/3337-java8.sh`.

- **`connect_private`.** A client from outside makes the program connect into
  the private network.
  - Required, but the script fails now
    ([why](vulhub-coverage.md#not-blocked-yet)):
    `acceptance/vulhub/geoserver/40822-java17.sh`.

- **`write_code`.** The request becomes part of what a piece of code does: an
  expression, a template, a generated script.
  - `acceptance/vulhub/geoserver/24816-java17.sh`,
    `acceptance/vulhub/nexus/10199-java8.sh`,
    `acceptance/vulhub/nexus/10204-java8.sh`,
    `acceptance/vulhub/ofbiz/45195-java8.sh`,
    `acceptance/vulhub/opentsdb/java8.sh`,
    `acceptance/vulhub/spring/data-commons-java8.sh`,
    `acceptance/vulhub/spring/data-rest-java8.sh`,
    `acceptance/vulhub/spring/function-java8.sh`,
    `acceptance/vulhub/spring/gateway-java8.sh`,
    `acceptance/vulhub/spring/messaging-java8.sh`,
    `acceptance/vulhub/struts2/s2001-java8.sh`,
    `acceptance/vulhub/struts2/s2005-java8.sh`,
    `acceptance/vulhub/struts2/s2007-java8.sh`,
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
    `acceptance/vulhub/struts2/s2053-java8.sh`,
    `acceptance/vulhub/struts2/s2057-java8.sh`,
    `acceptance/vulhub/struts2/s2059-java8.sh`,
    `acceptance/vulhub/struts2/s2061-java8.sh` and
    `acceptance/vulhub/unomi/java8.sh`.

- **`query_grammar`.** The request is more than a value in a query.
  - `acceptance/vulhub/geoserver/25157-java17.sh`,
    `acceptance/vulhub/metersphere/45788-java8.sh` and
    `acceptance/vulhub/skywalking/java8.sh`.

- **`known_attack`.** Something that only attackers do.
  - `acceptance/vulhub/tomcat/1938-java8.sh`.

- **`mislead_check`.** The path is written so that a login and the server read
  it differently.
  - `acceptance/vulhub/dataease/56511-java21.sh`,
    `acceptance/vulhub/glassfish/1000028-java8.sh`,
    `acceptance/vulhub/jetty/28164-java8.sh`,
    `acceptance/vulhub/jetty/28169-java8.sh`,
    `acceptance/vulhub/jetty/34429-java8.sh`,
    `acceptance/vulhub/nexus/4956-java8.sh`,
    `acceptance/vulhub/openfire/java17.sh`, `acceptance/vulhub/shiro/java8.sh`,
    `acceptance/vulhub/spring/security-22978-java8.sh`,
    `acceptance/vulhub/teamcity/27198-java17.sh` and
    `acceptance/vulhub/weblogic/14883-java8.sh`.

- **`request_default_jwt_secret`.** A token was signed with a secret that a
  product was published with.
  - `acceptance/vulhub/hugegraph/43441-java11.sh`.

- **`request_internal_identity`.** A client poses as a Nacos server.
  - `acceptance/vulhub/nacos/29441-java8.sh`.

- **`request_jwt_verification_failure`.** DataEase passes a request on after
  its token was refused.
  - `acceptance/vulhub/dataease/32966-java21.sh` and
    `acceptance/vulhub/dataease/49001-java21.sh`.

- **`request_remote_job_submission`.** Spark or YARN takes a job from somebody
  without the role for it.
  - `acceptance/vulhub/hadoop/yarn-java8.sh` and
    `acceptance/vulhub/spark/java8.sh`.

Rules that no Vulhub script needs, such as `deploy` or `command_grammar`, are
shown by the [rule cases](../../java-agent/rules/cases/). Some of those cases
are attacks that the agent only records, each with the reason.

## Tomcat suites

`acceptance/runtime/java<N>.sh` runs a playground on every Tomcat line of its
JDK, without the agent and with it. It requires that each attack work without
the agent, that a named rule block it with the agent, and that ordinary traffic
stay quiet. The playground is `playgrounds/java8`, `playgrounds/java11` or
`playgrounds/java17` for `javax.servlet`, with a `-jakarta` twin for
`jakarta.servlet`. The JDK 21 suite uses the Java 17 pair, and the JDK 25 suite
`playgrounds/javax` and `playgrounds/jakarta`. The
[Vulhub ledger](vulhub-coverage.md#java-runtimes) lists the Tomcat lines per
JDK.

The suites still look for the rule names of the earlier agent in the events, so
they fail with the present one.
