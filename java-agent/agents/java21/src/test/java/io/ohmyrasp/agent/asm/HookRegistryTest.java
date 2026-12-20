package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

final class HookRegistryTest {
  private final HookRegistry registry = HookRegistry.defaults();

  @Test
  void recognizesJvmAndMiddlewareHookTargets() {
    assertTrue(registry.isDirectTarget(io.ohmyrasp.agent.process.ProcessLaunchVisitor.platformHandoff()
        ? "java/lang/ProcessImpl" : "java/lang/ProcessBuilder"));
    assertTrue(registry.isDirectTarget("java/lang/Runtime"));
    assertTrue(registry.isDirectTarget("java/util/Base64$Decoder"));
    assertTrue(registry.isDirectTarget("java.nio.file.Files"));
    assertTrue(registry.isDirectTarget("java/util/zip/ZipInputStream"));
    assertTrue(registry.isDirectTarget("java.util.zip.ZipFile"));
    assertTrue(registry.isDirectTarget("java/sql/DriverManager"));
    assertTrue(registry.isDirectTarget("javax/servlet/http/HttpServlet"));
    assertTrue(registry.isDirectTarget("jakarta.servlet.http.HttpServlet"));
    assertTrue(registry.isDirectTarget("javax/servlet/http/Part"));
    assertTrue(registry.isDirectTarget("jakarta.servlet.http.Part"));
    assertTrue(registry.isDirectTarget("org/apache/catalina/core/ApplicationPart"));
    assertTrue(registry.isDirectTarget("org/apache/commons/fileupload/disk/DiskFileItem"));
    assertTrue(registry.isDirectTarget("com.sun.jndi.toolkit.url.GenericURLContext"));
    assertTrue(registry.isDirectTarget("java/net/URLClassLoader"));
    assertFalse(registry.isDirectTarget("java/rmi/server/RMIClassLoader"));
    assertTrue(registry.isDirectTarget("sun/rmi/server/LoaderHandler"));
    assertFalse(registry.isDirectTarget("javax/security/auth/login/AppConfigurationEntry"));
    assertTrue(registry.isDirectTarget("com/sun/security/auth/module/JndiLoginModule"));
    assertTrue(registry.isDirectTarget("org/springframework/context/support/ClassPathXmlApplicationContext"));
    assertTrue(registry.isDirectTarget("org/springframework/beans/factory/xml/XmlBeanDefinitionReader"));
    assertTrue(registry.isDirectTarget("org/apache/xbean/spring/context/ResourceXmlApplicationContext"));
    assertTrue(registry.isDirectTarget("com/sun/jmx/interceptor/DefaultMBeanServerInterceptor"));
    assertTrue(registry.isDirectTarget("org/kohsuke/args4j/CmdLineParser"));
    assertTrue(registry.isDirectTarget("org/springframework/expression/spel/standard/SpelExpression"));
    assertTrue(registry.isDirectTarget("ognl/Ognl"));
    assertTrue(registry.isDirectTarget("org/apache/velocity/app/VelocityEngine"));
    assertTrue(registry.isDirectTarget("org/apache/commons/jexl/ExpressionFactory"));
    assertTrue(registry.isDirectTarget("org/apache/commons/jexl2/JexlEngine"));
    assertTrue(registry.isDirectTarget("org/apache/commons/jexl3/internal/Engine"));
    assertTrue(registry.isDirectTarget("javax/el/ExpressionFactory"));
    assertTrue(registry.isDirectTarget("jakarta/el/ExpressionFactory"));
    assertTrue(registry.isDirectTarget("javax/el/ELProcessor"));
    assertTrue(registry.isDirectTarget("org/apache/el/ExpressionFactoryImpl"));
    assertTrue(registry.isDirectTarget("com/sun/org/apache/xpath/internal/jaxp/XPathImpl"));
    assertTrue(registry.isDirectTarget("org/apache/xpath/jaxp/XPathImpl"));
    assertTrue(registry.isDirectTarget("org/jaxen/BaseXPath"));
    assertTrue(registry.isDirectTarget("org/apache/commons/jxpath/JXPathContext"));
    assertTrue(registry.isDirectTarget("org/apache/commons/jxpath/ri/JXPathContextReferenceImpl"));
    assertTrue(registry.isDirectTarget("io/ohmyrasp/playground/PlaygroundScriptEngineImpl"));
    assertTrue(registry.isDirectTarget("org/codehaus/groovy/jsr223/GroovyScriptEngineImpl"));
    assertTrue(registry.isDirectTarget("groovy/lang/GroovyShell"));
    assertTrue(registry.isDirectTarget("org/mozilla/javascript/Context"));
    assertTrue(registry.isDirectTarget("org/mvel2/MVEL"));
    assertTrue(registry.isDirectTarget("it/geosolutions/jaiext/jiffle/Jiffle"));
    assertTrue(registry.isDirectTarget("it/geosolutions/jaiext/jiffle/JiffleBuilder"));
    assertTrue(registry.isDirectTarget("com/sun/tools/javac/api/JavacTool"));
    assertTrue(registry.isDirectTarget("com/sun/tools/javac/file/PathFileObject"));
    assertTrue(registry.isDirectTarget("org/codehaus/commons/compiler/Cookable"));
    // janino's compilers carry no source text in cook(String fileName, Reader); Cookable does.
    assertFalse(registry.isDirectTarget("org/codehaus/janino/SimpleCompiler"));
    assertTrue(registry.isDirectTarget("sun/rmi/registry/RegistryImpl"));
    assertTrue(registry.isDirectTarget("java/beans/Expression"));
    assertTrue(registry.isDirectTarget("java/beans/Statement"));
    assertTrue(registry.isDirectTarget("com/sun/beans/decoder/DocumentHandler"));
    assertTrue(registry.isDirectTarget("org/apache/catalina/session/FileStore"));
    assertTrue(registry.isDirectTarget("org/apache/catalina/session/PersistentManagerBase"));
    assertTrue(registry.isDirectTarget("com/alibaba/fastjson/parser/ParserConfig"));
    assertTrue(
        registry.isDirectTarget(
            "com/fasterxml/jackson/databind/jsontype/impl/ClassNameIdResolver"));
    assertTrue(registry.isDirectTarget("com/thoughtworks/xstream/mapper/DefaultMapper"));
    assertTrue(registry.isDirectTarget("org/yaml/snakeyaml/constructor/Constructor"));
    // SnakeYAML Engine (2.0 to 3.2) never turns a tag into a Java class: a tag without a registered
    // ConstructNode is an error, so there is no class name to hand the detector.
    assertFalse(registry.isDirectTarget("org/snakeyaml/engine/v2/constructor/StandardConstructor"));
    assertTrue(registry.isDirectTarget("java/io/ObjectInputStream"));
    assertTrue(registry.isDirectTarget("org/apache/activemq/openwire/v12/BaseDataStreamMarshaller"));
    assertTrue(registry.isDirectTarget("org/springframework/remoting/rmi/RemoteInvocationSerializingExporter"));
    assertFalse(registry.isDirectTarget("com/caucho/hessian/io/SerializerFactory"));
    assertTrue(registry.isDirectTarget("com/caucho/hessian/io/UnsafeDeserializer"));
    assertTrue(registry.isDirectTarget("com/alibaba/com/caucho/hessian/io/JavaDeserializer"));
    assertFalse(registry.isDirectTarget("com/alibaba/com/caucho/hessian/io/UnsafeDeserializer"));
    assertTrue(registry.isDirectTarget("org/apache/xmlrpc/parser/SerializableParser"));
    assertTrue(registry.isDirectTarget("org/h2/jdbc/JdbcStatement"));
    assertTrue(registry.isDirectTarget("com/mysql/cj/jdbc/StatementImpl"));
    assertTrue(registry.isDirectTarget("org/postgresql/jdbc/PgStatement"));
    assertTrue(registry.isDirectTarget("javax/activation/URLDataSource"));
    assertTrue(registry.isDirectTarget("jakarta/activation/URLDataSource"));
    assertTrue(registry.isDirectTarget("io/dataease/auth/filter/CommunityTokenFilter"));
    assertTrue(registry.isDirectTarget("java/sql/SQLException"));
    assertTrue(registry.isDirectTarget("org/apache/catalina/core/ApplicationDispatcher"));
    assertTrue(registry.isDirectTarget("org/eclipse/jetty/server/Dispatcher"));
    assertTrue(registry.isDirectTarget("org/eclipse/jetty/ee10/servlet/Dispatcher"));
    assertTrue(registry.isDirectTarget("io/undertow/servlet/spec/RequestDispatcherImpl"));
    assertTrue(registry.isDirectTarget("org/apache/taglibs/standard/tag/common/core/ImportSupport"));
    assertTrue(registry.isDirectTarget("org/apache/catalina/connector/OutputBuffer"));
    assertTrue(registry.isDirectTarget("org/eclipse/jetty/server/HttpOutput"));
    assertTrue(registry.isDirectTarget("io/undertow/servlet/spec/ServletOutputStreamImpl"));
    assertTrue(registry.isDirectTarget("com/googlecode/aviator/AviatorEvaluator"));
    assertTrue(registry.isDirectTarget("bsh/Interpreter"));
    assertTrue(registry.isDirectTarget("com/ql/util/express/ExpressRunner"));
  }

  @Test
  void leavesUnrelatedJdkClassesAlone() {
    assertFalse(registry.isDirectTarget("java/lang/String"));
    assertFalse(registry.isRetransformTarget("java.util.ArrayList"));
  }
}
