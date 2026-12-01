package io.ohmyrasp.agent.java8;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.rules.product.hessian.HessianAllocationVisitor;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** The names the backport lines hook in third-party libraries, kept to the classes real releases have. */
final class Java8LibraryHookTargetsTest {
  @Test
  void hessianLiteHooksTheDeserializersItShipsAndNotAnUnsafeOne() {
    assertTrue(HessianAllocationVisitor.matches("com/alibaba/com/caucho/hessian/io/JavaDeserializer"));
    assertTrue(HessianAllocationVisitor.matches("com/alibaba/com/caucho/hessian/io/BeanDeserializer"));
    assertFalse(HessianAllocationVisitor.matches("com/alibaba/com/caucho/hessian/io/UnsafeDeserializer"));
    assertTrue(HessianAllocationVisitor.matches("com/caucho/hessian/io/UnsafeDeserializer"));
  }

  @Test
  void jexl2HooksItsExpressionClassAndNamesNoScriptImpl() throws Exception {
    // JEXL 2.0.1 to 2.1.1 evaluate scripts and expressions in ExpressionImpl; only JEXL 1.x has a ScriptImpl.
    byte[] expression = classBytes("org/apache/commons/jexl2/ExpressionImpl");
    Java8JexlTransformer transformer = new Java8JexlTransformer();

    byte[] hooked = transformer.transform(null, "org/apache/commons/jexl2/ExpressionImpl", null, null, expression);

    assertNotNull(hooked);
    assertTrue(new String(hooked, StandardCharsets.ISO_8859_1).contains("beforeJexlExpression"));
    assertNull(transformer.transform(null, "org/apache/commons/jexl2/ScriptImpl", null, null, expression));
  }

  /**
   * commons-jexl3's Script is a class file with stack map frames (version 52): the hook at the start of execute
   * gives its own branches frames, and a frame of the method's own at its first instruction stays where it was.
   * Before, the rewritten class failed verification ("Expecting a stackmap frame at branch target").
   */
  @Test
  void aJexl3ScriptWithStackMapFramesStillVerifiesAfterTheHook() throws Exception {
    final String name = "org/apache/commons/jexl3/internal/Script";
    org.objectweb.asm.ClassWriter writer = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
      @Override protected String getCommonSuperClass(String left, String right) {
        return "java/lang/Object";
      }
    };
    writer.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_SUPER,
        name, null, "java/lang/Object", null);
    org.objectweb.asm.MethodVisitor init = writer.visitMethod(org.objectweb.asm.Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
    init.visitCode();
    init.visitVarInsn(org.objectweb.asm.Opcodes.ALOAD, 0);
    init.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
    init.visitInsn(org.objectweb.asm.Opcodes.RETURN);
    init.visitMaxs(0, 0);
    init.visitEnd();
    // execute(Object context): while (context == null) context = "none"; return context; -- a frame at offset 0.
    org.objectweb.asm.MethodVisitor execute = writer.visitMethod(org.objectweb.asm.Opcodes.ACC_PUBLIC, "execute",
        "(Ljava/lang/Object;)Ljava/lang/Object;", null, null);
    execute.visitCode();
    org.objectweb.asm.Label top = new org.objectweb.asm.Label();
    org.objectweb.asm.Label done = new org.objectweb.asm.Label();
    execute.visitLabel(top);
    execute.visitVarInsn(org.objectweb.asm.Opcodes.ALOAD, 1);
    execute.visitJumpInsn(org.objectweb.asm.Opcodes.IFNONNULL, done);
    execute.visitLdcInsn("none");
    execute.visitVarInsn(org.objectweb.asm.Opcodes.ASTORE, 1);
    execute.visitJumpInsn(org.objectweb.asm.Opcodes.GOTO, top);
    execute.visitLabel(done);
    execute.visitVarInsn(org.objectweb.asm.Opcodes.ALOAD, 1);
    execute.visitInsn(org.objectweb.asm.Opcodes.ARETURN);
    execute.visitMaxs(0, 0);
    execute.visitEnd();
    writer.visitEnd();

    final byte[] hooked = new Java8JexlTransformer().transform(
        Java8LibraryHookTargetsTest.class.getClassLoader(), name, null, null, writer.toByteArray());
    assertNotNull(hooked);
    Class<?> script = new ClassLoader(Java8LibraryHookTargetsTest.class.getClassLoader()) {
      Class<?> define() {
        return defineClass(name.replace('/', '.'), hooked, 0, hooked.length);
      }
    }.define();
    script.getDeclaredConstructors(); // links the class: a VerifyError is thrown here
    Object instance = script.getConstructor().newInstance();
    java.lang.reflect.Method run = script.getMethod("execute", Object.class);
    assertEquals("x", run.invoke(instance, "x"));
    assertEquals("none", run.invoke(instance, (Object) null));
  }

  @Test
  void janinoCookableHooksOnlyTheTwoStringMethodAndAtItsSourceArgument() throws Exception {
    // Cookable is org.codehaus.commons.compiler.Cookable (commons-compiler), not org.codehaus.janino.Cookable.
    String name = "org/codehaus/commons/compiler/Cookable";
    byte[] hooked = new Java8JavaCompilationTransformer().transform(null, name, null, null, classBytes(name));

    assertNotNull(hooked);
    String hook = "io/ohmyrasp/agent/java8/Java8RaspHooks";
    // cook(String source) calls cook(String fileName, String source): one hook, there, so one report per
    // compilation. The source is the second argument, local 2; the first is the file name.
    assertEquals(new ArrayList<String>(), hookCalls(hooked, "cook", "(Ljava/lang/String;)V", hook));
    assertEquals(
        java.util.Arrays.asList("ldc=janino load=2 beforeJavaCompilationSource"),
        hookCalls(hooked, "cook", "(Ljava/lang/String;Ljava/lang/String;)V", hook));
    // The Reader and stream overloads hold no text, and their String is a file name.
    assertEquals(new ArrayList<String>(), hookCalls(hooked, "cook", "(Ljava/lang/String;Ljava/io/InputStream;)V", hook));
    assertEquals(new ArrayList<String>(), hookCalls(hooked, "cook", "(Ljava/io/Reader;)V", hook));
    // The janino compilers' own cook(String fileName, Reader) is not hooked: it has no text either.
    for (String compiler :
        new String[] {
          "org/codehaus/janino/SimpleCompiler",
          "org/codehaus/janino/ScriptEvaluator",
          "org/codehaus/janino/ExpressionEvaluator",
          "org/codehaus/janino/ClassBodyEvaluator"
        }) {
      assertNull(new Java8JavaCompilationTransformer().transform(null, compiler, null, null, classBytes(compiler)), compiler);
    }
  }

  @Test
  void skyWalking9LogQueryPassesTheTableNameToTheSqlIdentifierCheck() throws Exception {
    // SkyWalking 9 replaced h2.dao.H2LogQueryDAO.queryLogs(String metricName, ...) with this common DAO,
    // which writes the table name into the statement in buildSQL(..., String table).
    String name = "org/apache/skywalking/oap/server/storage/plugin/jdbc/common/dao/JDBCLogQueryDAO";
    byte[] original = classBytes(name);
    String buildSql = "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
        + "Lorg/apache/skywalking/oap/server/core/query/input/TraceScopeCondition;"
        + "Lorg/apache/skywalking/oap/server/core/query/enumeration/Order;IILorg/apache/skywalking/oap/server/core/query/input/Duration;"
        + "Ljava/util/List;Ljava/util/List;Ljava/util/List;Ljava/lang/String;)"
        + "Lorg/apache/skywalking/oap/server/storage/plugin/jdbc/common/SQLAndParameters;";

    byte[] hooked = new Java8JdbcTransformer().transform(null, name, null, null, original);

    assertNotNull(hooked);
    String hook = "io/ohmyrasp/agent/java8/Java8RaspHooks";
    assertEquals(new ArrayList<String>(), hookCalls(original, "buildSQL", buildSql, hook));
    // The table is the twelfth argument: local 12 of the instance method.
    assertEquals(
        java.util.Arrays.asList("ldc=table load=12 beforeSqlIdentifier"), hookCalls(hooked, "buildSQL", buildSql, hook));
  }

  @Test
  void sqlIdentifierCheckNamesTheSourceAndParameterItWasGiven() throws Exception {
    java.nio.file.Path log = java.nio.file.Files.createTempFile("ohmyrasp-java8-sql-identifier-source", ".jsonl");
    java.nio.file.Files.delete(log);
    System.setProperty("ohmyrasp.java8.log", log.toString());
    try {
      Java8RaspHooks.beforeSqlIdentifier("log;drop/**/table/**/x", "SkyWalking.JDBCLogQueryDAO.buildSQL", "table");

      String text = new String(java.nio.file.Files.readAllBytes(log), StandardCharsets.UTF_8);
      assertTrue(text.contains("\"algorithm\":\"java8_sql_identifier_injection\""));
      assertTrue(text.contains("source=SkyWalking.JDBCLogQueryDAO.buildSQL"));
      assertTrue(text.contains("parameter=table"));
    } finally {
      System.clearProperty("ohmyrasp.java8.log");
      java.nio.file.Files.deleteIfExists(log);
    }
  }

  @Test
  void jetty12PartsGetTheFullFilenameCheckNotOnlyTheArchiveCheck() throws Exception {
    // Jetty 12 has no MultiPartFormInputStream in jetty-server; its servlet layers carry the part classes.
    String[] parts = {
        "org/eclipse/jetty/ee10/servlet/ServletMultiPartFormData$ServletPart",
        "org/eclipse/jetty/ee9/nested/MultiPartFormInputStream$MultiPart"};
    for (String name : parts) {
      byte[] hooked = new Java8MultipartUploadTransformer().transform(null, name, null, null, classBytes(name));

      assertNotNull(hooked, name);
      // One call, with archiveOnly false (ICONST_0): the same inspection Jetty 10 and 11 parts get.
      assertEquals(
          java.util.Arrays.asList(String.valueOf(Opcodes.ICONST_0)),
          archiveOnlyFlags(hooked, "getSubmittedFileName", "()Ljava/lang/String;"),
          name);
    }
  }

  /** For each call to inspectMultipartFilename in the method, the ICONST just before it (its archiveOnly argument). */
  private static List<String> archiveOnlyFlags(byte[] classBytes, final String method, final String descriptor) {
    final List<String> flags = new ArrayList<String>();
    new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
        if (!name.equals(method) || !desc.equals(descriptor)) {
          return null;
        }
        return new MethodVisitor(Opcodes.ASM9) {
          private int constant = -1;

          @Override public void visitInsn(int opcode) {
            constant = opcode;
          }

          @Override public void visitMethodInsn(int opcode, String target, String callee, String calleeDescriptor, boolean itf) {
            if (target.equals("io/ohmyrasp/agent/java8/Java8RaspHooks") && callee.equals("inspectMultipartFilename")) {
              flags.add(String.valueOf(constant));
            }
            constant = -1;
          }
        };
      }
    }, 0);
    return flags;
  }

  @Test
  void pageHelper42DialectsAreTracedThroughTheirFourArgumentGetPageSql() throws Exception {
    // PageHelper 4.2.x takes (String, Page, RowBounds, CacheKey); 5.x takes (String, Page, CacheKey).
    String name = "com/github/pagehelper/dialect/MySqlDialect";
    String descriptor =
        "(Ljava/lang/String;Lcom/github/pagehelper/Page;Lorg/apache/ibatis/session/RowBounds;Lorg/apache/ibatis/cache/CacheKey;)Ljava/lang/String;";
    byte[] original = classBytes(name);

    byte[] hooked = new Java8JdbcTransformer().transform(null, name, null, null, original);

    assertNotNull(hooked);
    assertEquals(new ArrayList<String>(), calls(original, "getPageSql", descriptor, "io/ohmyrasp/agent/sql/MyBatisSqlTrace"));
    List<String> after = calls(hooked, "getPageSql", descriptor, "io/ohmyrasp/agent/sql/MyBatisSqlTrace");
    assertTrue(after.contains("appendPiece"), after.toString());
    assertTrue(after.contains("built"), after.toString());
  }

  @Test
  void cxfCoreAttachmentUtilGetAttachmentDataSourceIsHookedForJavaxAndJakarta() {
    String owner = "org/apache/cxf/attachment/AttachmentUtil";
    String[] descriptors = {
        "(Ljava/lang/String;Ljava/util/Collection;)Ljavax/activation/DataSource;",
        "(Ljava/lang/String;Ljava/util/Collection;)Ljakarta/activation/DataSource;"};
    for (String descriptor : descriptors) {
      org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
      cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, owner, null, "java/lang/Object", null);
      MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "getAttachmentDataSource", descriptor, null, null);
      mv.visitCode();
      mv.visitInsn(Opcodes.ACONST_NULL);
      mv.visitInsn(Opcodes.ARETURN);
      mv.visitMaxs(1, 2);
      mv.visitEnd();
      cw.visitEnd();

      byte[] hooked = new Java8XxeTransformer().transform(null, owner, null, null, cw.toByteArray());
      assertNotNull(hooked, descriptor);
      assertEquals(
          java.util.Collections.singletonList("beginAttachmentReference"),
          calls(hooked, "getAttachmentDataSource", descriptor, "io/ohmyrasp/agent/java8/Java8RaspHooks"),
          descriptor);
      assertTrue(
          calls(hooked, "getAttachmentDataSource", descriptor, "io/ohmyrasp/agent/xml/AttachmentFileRead")
              .contains("endReference"),
          descriptor);
    }
  }

  /** Each static call from the method into one agent class, with the constant and local loaded just before it. */
  private static List<String> hookCalls(byte[] classBytes, final String method, final String descriptor, final String owner) {
    final List<String> calls = new ArrayList<String>();
    new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
        if (!name.equals(method) || !desc.equals(descriptor)) {
          return null;
        }
        return new MethodVisitor(Opcodes.ASM9) {
          private Object constant;
          private int local = -1;

          @Override public void visitLdcInsn(Object value) {
            constant = value;
          }

          @Override public void visitVarInsn(int opcode, int varIndex) {
            if (opcode == Opcodes.ALOAD) {
              local = varIndex;
            }
          }

          @Override public void visitMethodInsn(int opcode, String target, String callee, String calleeDescriptor, boolean itf) {
            if (opcode == Opcodes.INVOKESTATIC && target.equals(owner)) {
              calls.add("ldc=" + constant + " load=" + local + " " + callee);
            }
          }
        };
      }
    }, 0);
    return calls;
  }

  /** The names of the static methods of one agent class that the method calls, in order. */
  private static List<String> calls(byte[] classBytes, final String method, final String descriptor, final String owner) {
    final List<String> calls = new ArrayList<String>();
    new ClassReader(classBytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
        if (!name.equals(method) || !desc.equals(descriptor)) {
          return null;
        }
        return new MethodVisitor(Opcodes.ASM9) {
          @Override public void visitMethodInsn(int opcode, String target, String callee, String calleeDescriptor, boolean itf) {
            if (opcode == Opcodes.INVOKESTATIC && target.equals(owner)) {
              calls.add(callee);
            }
          }
        };
      }
    }, 0);
    return calls;
  }

  @Test
  void multipartJdbcAndWrappedDirectTransformersSkipOsgiBundleClassLoaders() throws Exception {
    // Equinox/Felix OSGi bundle loaders (including out-of-package subclasses and BundleReference
    // implementations) do not delegate io.ohmyrasp.* to the bootstrap classloader; injecting direct
    // INVOKESTATIC hooks into bundle classes causes NoClassDefFoundError at runtime.
    ClassLoader osgiLoader = defineOsgiBundleClassLoader("org/eclipse/osgi/internal/loader/FakeEquinoxLoader", "java/lang/ClassLoader", null);
    ClassLoader osgiSubclass = defineSubclassLoader("com/example/custom/CustomBundleLoader", osgiLoader.getClass());
    assertTrue(io.ohmyrasp.agent.http.RequestBodyVisitor.isOsgiLoader(osgiLoader));
    assertTrue(io.ohmyrasp.agent.http.RequestBodyVisitor.isOsgiLoader(osgiSubclass));

    byte[] multipartLike = syntheticMultipartMentioningClass("com/example/osgi/BundleBridge");
    Java8MultipartUploadTransformer multipart = new Java8MultipartUploadTransformer();
    assertFalse(multipart.inScope(osgiLoader, "com/example/osgi/BundleBridge"));
    assertNull(multipart.transform(osgiLoader, "com/example/osgi/BundleBridge", null, null, multipartLike));
    assertNull(multipart.transform(osgiSubclass, "com/example/osgi/BundleBridge", null, null, multipartLike));
    assertNotNull(
        multipart.transform(
            Java8LibraryHookTargetsTest.class.getClassLoader(),
            "com/example/osgi/BundleBridge",
            null,
            null,
            multipartLike));

    byte[] jdbcLike = syntheticJdbcClass("com/example/osgi/BundleStatement");
    Java8JdbcTransformer jdbc = new Java8JdbcTransformer();
    assertFalse(jdbc.inScope(osgiLoader, "com/example/osgi/BundleStatement"));
    assertNull(jdbc.transform(osgiLoader, "com/example/osgi/BundleStatement", null, null, jdbcLike));

    Java8FastjsonTransformer fastjson = new Java8FastjsonTransformer();
    assertNull(fastjson.transform(osgiSubclass, "com/alibaba/fastjson/parser/ParserConfig", null, null, multipartLike));
  }

  private static ClassLoader defineOsgiBundleClassLoader(String internalName, String superName, String[] interfaces) throws Exception {
    org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, superName, interfaces);
    MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
    init.visitCode();
    init.visitVarInsn(Opcodes.ALOAD, 0);
    init.visitMethodInsn(Opcodes.INVOKESPECIAL, superName, "<init>", "()V", false);
    init.visitInsn(Opcodes.RETURN);
    init.visitMaxs(1, 1);
    init.visitEnd();
    cw.visitEnd();
    final byte[] bytes = cw.toByteArray();
    Class<?> loaderClass = new ClassLoader(Java8LibraryHookTargetsTest.class.getClassLoader()) {
      Class<?> loadGenerated() {
        return defineClass(internalName.replace('/', '.'), bytes, 0, bytes.length);
      }
    }.loadGenerated();
    return (ClassLoader) loaderClass.getDeclaredConstructor().newInstance();
  }

  private static ClassLoader defineSubclassLoader(String internalName, Class<?> superClass) throws Exception {
    String superInternal = superClass.getName().replace('.', '/');
    org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, superInternal, null);
    MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
    init.visitCode();
    init.visitVarInsn(Opcodes.ALOAD, 0);
    init.visitMethodInsn(Opcodes.INVOKESPECIAL, superInternal, "<init>", "()V", false);
    init.visitInsn(Opcodes.RETURN);
    init.visitMaxs(1, 1);
    init.visitEnd();
    cw.visitEnd();
    final byte[] bytes = cw.toByteArray();
    Class<?> subClass = new ClassLoader(superClass.getClassLoader()) {
      Class<?> loadGenerated() {
        return defineClass(internalName.replace('/', '.'), bytes, 0, bytes.length);
      }
    }.loadGenerated();
    return (ClassLoader) subClass.getDeclaredConstructor().newInstance();
  }

  private static byte[] syntheticMultipartMentioningClass(String internalName) {
    org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", null);
    MethodVisitor getter = cw.visitMethod(Opcodes.ACC_PUBLIC, "getSubmittedFileName", "()Ljava/lang/String;", null, null);
    getter.visitCode();
    getter.visitLdcInsn("example.txt");
    getter.visitInsn(Opcodes.ARETURN);
    getter.visitMaxs(1, 1);
    getter.visitEnd();
    cw.visitEnd();
    return cw.toByteArray();
  }

  private static byte[] syntheticJdbcClass(String internalName) {
    org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, internalName, null, "java/lang/Object", new String[] {"java/sql/Statement"});
    MethodVisitor exec = cw.visitMethod(Opcodes.ACC_PUBLIC, "execute", "(Ljava/lang/String;)Z", null, null);
    exec.visitCode();
    exec.visitInsn(Opcodes.ICONST_0);
    exec.visitInsn(Opcodes.IRETURN);
    exec.visitMaxs(1, 2);
    exec.visitEnd();
    cw.visitEnd();
    return cw.toByteArray();
  }

  private static byte[] classBytes(String internalName) throws IOException {
    try (InputStream input = Java8LibraryHookTargetsTest.class.getClassLoader().getResourceAsStream(internalName + ".class")) {
      if (input == null) {
        throw new IOException("missing class resource " + internalName);
      }
      java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      int count;
      while ((count = input.read(buffer)) >= 0) {
        output.write(buffer, 0, count);
      }
      return output.toByteArray();
    }
  }
}
