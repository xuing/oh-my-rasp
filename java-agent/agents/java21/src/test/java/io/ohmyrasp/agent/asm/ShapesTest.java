package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/** Which methods of which classes tell the agent something, by what they look like. */
class ShapesTest {
  private static final String SERVLET = "service(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V";

  private static List<String> added(byte[] file, String name, String method) {
    return ClassFiles.calls(ClassFiles.changed(ClassFiles.PROGRAM, name, file)).getOrDefault(method, List.of()).stream()
        .map(call -> call.substring(call.indexOf('.') + 1, call.indexOf('('))).toList();
  }

  /** When the agent comes into a running program, or comes back, it has to find the classes that it would change while they load. */
  @ParameterizedTest
  @CsvSource({"shop/Upload,javax/servlet/http/Part", "shop/Upload,jakarta/servlet/http/Part", "shop/Filter,javax/servlet/Filter",
      "shop/Logins,org/springframework/security/web/server/context/ServerSecurityContextRepository",
      "org/apache/catalina/core/StandardHostValve,java/io/Serializable", "org/apache/catalina/connector/CoyoteReader,java/io/Serializable"})
  void findsAClassThatIsLoadedAlready(String name, String implemented) throws ClassNotFoundException {
    var loader = new ClassLoader(null) {
      @Override
      protected Class<?> findClass(String wanted) {
        boolean isInterface = !wanted.replace('.', '/').equals(name);
        var file = new ClassWriter(0);
        file.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | (isInterface ? Opcodes.ACC_INTERFACE : 0), wanted.replace('.', '/'), null,
            "java/lang/Object", isInterface ? null : new String[] {implemented});
        file.visitEnd();
        return defineClass(wanted, file.toByteArray(), 0, file.toByteArray().length);
      }
    };
    assertTrue(HookRegistry.defaults().mayConcern(loader.loadClass(name.replace('/', '.'))));
  }

  /** A class of some program or library: its name, what it extends and implements, one method, and what the agent is told there. */
  @ParameterizedTest
  @CsvSource(delimiter = '|', nullValues = "-", textBlock = """
      shop/Entities | java/lang/Object | -                    | createQuery(Ljava/lang/String;)Ljavax/persistence/Query;                                                | beforeQuery
      shop/Entities | java/lang/Object | -                    | createQuery(Ljava/lang/String;)Ljakarta/persistence/Query;                                              | beforeQuery
      shop/Entities | java/lang/Object | -                    | createQuery(Ljava/lang/String;)Lshop/Query;                                                             | -
      shop/Page     | java/lang/Object | -                    | service(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V                                 | enterRequest isRefused beforeServlet exitRequest exitRequest
      shop/Page     | java/lang/Object | -                    | service(Ljakarta/servlet/ServletRequest;Ljakarta/servlet/ServletResponse;)V                             | enterRequest isRefused beforeServlet exitRequest exitRequest
      shop/Page     | java/lang/Object | -                    | service(Ljava/lang/Object;Ljava/lang/Object;)V                                                          | -
      shop/Filter   | java/lang/Object | -                    | doFilter(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;Ljavax/servlet/FilterChain;)V     | enterRequest isRefused exitRequest exitRequest
      shop/Filter   | java/lang/Object | -                    | doFilter(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;)V                                | -
      com/sun/proxy/$Proxy7 | java/lang/reflect/Proxy | javax/servlet/Filter | doFilter(Ljavax/servlet/ServletRequest;Ljavax/servlet/ServletResponse;Ljavax/servlet/FilterChain;)V | -
      shop/Request  | java/lang/Object | javax/servlet/http/HttpServletRequest | getParameter(Ljava/lang/String;)Ljava/lang/String;                                     | afterParameterAccess
      shop/Request  | jakarta/servlet/http/HttpServletRequestWrapper | -  | getParameterMap()Lshop/Parameters;                                                          | afterParameterAccess
      shop/Request  | java/lang/Object | -                    | getParameter(Ljava/lang/String;)Ljava/lang/String;                                                      | -
      shop/Body     | javax/servlet/ServletInputStream | -    | read()I                                                                                                 | enterBodyRead exitBodyRead
      shop/Body     | java/io/InputStream | -                 | read()I                                                                                                 | -
      shop/Context  | java/lang/Object | -                    | getRequestDispatcher(Ljava/lang/String;)Ljavax/servlet/RequestDispatcher;                               | beforeForward
      shop/Context  | java/lang/Object | -                    | getRequestDispatcher(Ljava/lang/String;)Ljava/lang/Object;                                              | -
      db/Statement  | java/lang/Object | java/sql/Statement   | execute(Ljava/lang/String;)Z                                                                            | beforeSql
      db/Statement  | db/Base          | -                    | executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;                                                    | beforeSql
      db/Job        | java/lang/Object | -                    | execute(Ljava/lang/String;)Z                                                                            | -
      db/Statement  | java/lang/Object | java/sql/Statement   | setCursorName(Ljava/lang/String;)V                                                                      | -
      db/Driver     | java/lang/Object | java/sql/Driver      | connect(Ljava/lang/String;Ljava/util/Properties;)Ljava/sql/Connection;                                  | beforeDatabase
      org/apache/struts2/ognl/OgnlUtil | java/lang/Object | - | getValue(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;                         | beforeEvaluate
      org/apache/struts2/ognl/OgnlUtil | java/lang/Object | - | getValue(Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;                                           | -
      org/apache/struts2/ognl/OgnlUtil | java/lang/Object | - | clearCache(Ljava/lang/String;)V                                                                         | -
      shop/ognl/OgnlUtil               | java/lang/Object | - | getValue(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;                         | -
      org/mvel2/MVEL                   | java/lang/Object | - | evalToBoolean(Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/Boolean;                                  | beforeEvaluate
      shaded/com/alibaba/fastjson/util/TypeUtils | java/lang/Object | - | loadClass(Ljava/lang/String;Ljava/lang/ClassLoader;)Ljava/lang/Class;                         | beforeCreate
      shaded/org/springframework/beans/factory/xml/XmlBeanDefinitionReader | java/lang/Object | - | loadBeanDefinitions(Lshaded/org/springframework/core/io/Resource;)I | beforeConfiguration
      """)
  void aMethodTellsTheAgentWhenItLooksLikeOneOfItsKind(String name, String parent, String implemented, String method, String told) {
    byte[] file = ClassFiles.of(name, parent, implemented == null ? List.of() : List.of(implemented), method);
    assertEquals(told == null ? List.of() : List.of(told.split(" ")), added(file, name, method));
  }

  @Test
  void aMethodWithoutCodeOrWithoutAnObjectIsNoEntrance() {
    byte[] promised = ClassFiles.of(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT, "shop/Base", "java/lang/Object", List.of(), SERVLET);
    assertNull(ClassFiles.changed(ClassFiles.PROGRAM, "shop/Base", promised));
    byte[] helper = ClassFiles.of(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "shop/Helper", "java/lang/Object", List.of(), SERVLET);
    assertNull(ClassFiles.changed(ClassFiles.PROGRAM, "shop/Helper", helper));
  }

  @Test
  void aClassWithNothingToTellStaysAsItIs() {
    assertNull(ClassFiles.changed(ClassFiles.PROGRAM, "shop/Order", ClassFiles.ofObject("shop/Order", "getName()Ljava/lang/String;", "total(I)J")));
  }

  @Test
  void aLoaderThatDoesNotFindTheAgentGetsNoCallsToIt() {
    var alone = new ClassLoader(ClassLoader.getPlatformClassLoader()) {
      @Override
      protected Class<?> findClass(String name) throws ClassNotFoundException {
        throw new ClassNotFoundException(name);
      }
    };
    byte[] page = ClassFiles.ofObject("shop/Page", SERVLET);
    assertNull(ClassFiles.changed(alone, "shop/Page", page));
    assertNotNull(ClassFiles.changed(ClassFiles.PROGRAM, "shop/Page", page));
  }

  /**
   * Every class of this platform and of the libraries of these tests that a table names is changed, and calls only methods
   * that the agent has. A misspelled one would end the program with an error that it cannot understand.
   */
  @Test
  void theAgentHasEveryMethodThatItAdds() throws Exception {
    var missing = new TreeSet<String>();
    var told = new TreeSet<String>();
    int changed = 0;
    try (Stream<Path> files = Files.walk(FileSystems.getFileSystem(URI.create("jrt:/")).getPath("/modules"), 40)) {
      for (Path file : (Iterable<Path>) files::iterator) {
        String path = file.toString();
        if (!path.endsWith(".class") || path.endsWith("module-info.class")) continue;
        String name = path.substring(path.indexOf('/', 9) + 1, path.length() - 6);
        if (!HookRegistry.defaults().names(name)) continue;
        byte[] now = ClassFiles.changed(null, name, Files.readAllBytes(file));
        if (now != null) changed++;
        collect(now, told, missing);
      }
    }
    assertTrue(changed > 20, "only " + changed + " classes of the platform were changed");
    for (String name : List.of("groovy/lang/GroovyShell", "groovy/lang/GroovyClassLoader", "com/alibaba/fastjson/parser/ParserConfig", "com/alibaba/fastjson/util/TypeUtils",
        "org/codehaus/commons/compiler/Cookable")) {
      byte[] now = ClassFiles.changed(ClassFiles.PROGRAM, name, ClassFiles.read(name));
      assertNotNull(now, name);
      collect(now, told, missing);
    }
    assertEquals(new TreeSet<String>(), missing);
    for (String each : List.of("beforeStart", "beforeRead", "beforeWrite", "beforeDelete", "beforeMove", "afterList", "beforeContent", "beforeConnect", "beforeUrlOpen", "afterAccept", "afterReceive",
        "beforeLookup", "beforeClassLoader", "beforeLibrary", "beforeEntity", "beforeManage", "beforeBase64Decode", "beforeEvaluate", "beforeCompile")) {
      assertTrue(told.contains(each), each + " is not called from anywhere in this platform, only " + told);
    }
  }

  private static void collect(byte[] file, TreeSet<String> told, TreeSet<String> missing) throws Exception {
    for (Map.Entry<String, List<String>> method : ClassFiles.calls(file).entrySet()) {
      for (String call : method.getValue()) {
        String name = call.substring(call.indexOf('.') + 1, call.indexOf('('));
        told.add(name);
        if (call.startsWith("OhMyRaspHooks.") && !has(name, call.substring(call.indexOf('(')))) missing.add(call + " in " + method.getKey());
      }
    }
  }

  private static boolean has(String name, String types) {
    for (Method each : OhMyRaspHooks.class.getMethods()) {
      if (each.getName().equals(name) && Modifier.isStatic(each.getModifiers()) && org.objectweb.asm.Type.getMethodDescriptor(each).equals(types)) return true;
    }
    return false;
  }
}
