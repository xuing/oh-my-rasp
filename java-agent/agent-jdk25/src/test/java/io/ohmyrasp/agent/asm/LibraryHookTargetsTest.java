package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Transforms real classes of the library releases that probes/hook-targets records and checks what the
 * hook passes the agent. The recorded map shows which methods are hooked; these tests show the call
 * carries the value the detector needs.
 */
final class LibraryHookTargetsTest {
  private static final String HOOKS = "io/ohmyrasp/agent/hook/OhMyRaspHooks";
  private static final String TRACE = "io/ohmyrasp/agent/sql/MyBatisSqlTrace";

  @Test
  void struts7OgnlUtilPassesTheExpressionToTheExpressionDetector() throws Exception {
    // Struts 7 moved OgnlUtil from com.opensymphony.xwork2.ognl to org.apache.struts2.ognl.
    String name = "org/apache/struts2/ognl/OgnlUtil";
    byte[] transformed = transform(name);

    String entry = "ldc=ognl load=1 beforeExpressionEvaluation(Ljava/lang/String;Ljava/lang/Object;)V";
    assertEquals(List.of(entry), hookCalls(transformed, "getValue", "(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;)Ljava/lang/Object;"));
    assertEquals(
        List.of(entry),
        hookCalls(transformed, "getValue", "(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;Ljava/lang/Class;)Ljava/lang/Object;"));
    assertEquals(
        List.of(entry),
        hookCalls(transformed, "setValue", "(Ljava/lang/String;Ljava/util/Map;Ljava/lang/Object;Ljava/lang/Object;)V"));
  }

  @Test
  void janinoCookableHooksOnlyTheTwoStringMethodAndAtItsSourceArgument() throws Exception {
    // Cookable is org.codehaus.commons.compiler.Cookable (commons-compiler), not org.codehaus.janino.Cookable.
    byte[] transformed = transform("org/codehaus/commons/compiler/Cookable");

    // cook(String source) calls cook(String fileName, String source): one hook, there, so one report per
    // compilation. The source is the second argument, local 2; the first is the file name.
    assertEquals(List.of(), hookCalls(transformed, "cook", "(Ljava/lang/String;)V"));
    assertEquals(
        List.of("ldc=janino load=2 beforeJavaCompilationSource(Ljava/lang/String;Ljava/lang/Object;)V"),
        hookCalls(transformed, "cook", "(Ljava/lang/String;Ljava/lang/String;)V"));
    // The Reader and stream overloads hold no text, and their String is a file name.
    assertEquals(List.of(), hookCalls(transformed, "cook", "(Ljava/lang/String;Ljava/io/InputStream;)V"));
    assertEquals(List.of(), hookCalls(transformed, "cook", "(Ljava/io/Reader;)V"));
    // The janino compilers' own cook(String fileName, Reader) is not hooked: it has no text either.
    for (String name :
        List.of(
            "org/codehaus/janino/SimpleCompiler",
            "org/codehaus/janino/ScriptEvaluator",
            "org/codehaus/janino/ExpressionEvaluator",
            "org/codehaus/janino/ClassBodyEvaluator")) {
      byte[] compiler = transformOrNull(name);
      if (compiler != null) {
        assertEquals(List.of(), hookCalls(compiler, "cook", "(Ljava/lang/String;Ljava/io/Reader;)V"), name);
      }
    }
    String scriptCook =
        "(Ljava/lang/String;[Lorg/codehaus/janino/Java$AbstractCompilationUnit$ImportDeclaration;"
            + "[[Lorg/codehaus/janino/Java$BlockStatement;[[Lorg/codehaus/janino/Java$MethodDeclarator;)V";
    byte[] scriptEvaluator = transformOrNull("org/codehaus/janino/ScriptEvaluator");
    if (scriptEvaluator != null) {
      assertEquals(List.of(), hookCalls(scriptEvaluator, "cook", scriptCook));
    }
  }

  @Test
  void jetty12PartsGetTheFullFilenameCheckNotOnlyTheArchiveCheck() throws Exception {
    // Jetty 12 has no MultiPartFormInputStream in jetty-server; its servlet layers carry the part classes.
    for (String name :
        List.of(
            "org/eclipse/jetty/ee10/servlet/ServletMultiPartFormData$ServletPart",
            "org/eclipse/jetty/ee9/nested/MultiPartFormInputStream$MultiPart")) {
      List<String> flags = archiveOnlyFlags(transform(name), "getSubmittedFileName", "()Ljava/lang/String;");

      // One call, with archiveOnly false (ICONST_0): the same inspection Jetty 10 and 11 parts get.
      assertEquals(List.of(Opcodes.ICONST_0), flags.stream().map(Integer::valueOf).toList(), name);
    }
  }

  @Test
  void pageHelper42DialectsAreTracedThroughTheirFourArgumentGetPageSql() throws Exception {
    // PageHelper 4.2.x takes (String, Page, RowBounds, CacheKey); 5.x takes (String, Page, CacheKey).
    String name = "com/github/pagehelper/dialect/MySqlDialect";
    String descriptor =
        "(Ljava/lang/String;Lcom/github/pagehelper/Page;Lorg/apache/ibatis/session/RowBounds;Lorg/apache/ibatis/cache/CacheKey;)Ljava/lang/String;";

    List<String> before = calls(classBytes(name), "getPageSql", descriptor, TRACE);
    List<String> after = calls(transform(name), "getPageSql", descriptor, TRACE);

    assertEquals(List.of(), before);
    assertTrue(after.contains("appendPiece"), after.toString());
    assertTrue(after.contains("built"), after.toString());
  }

  @Test
  void pageHelperCountSqlParserTracesSimpleCountFallback() throws Exception {
    // PageHelper falls back to getSimpleCountSql(sql[, name]) when JSqlParser cannot parse
    // a query containing raw mapper SQL control (e.g. MeterSphere CVE-2021-45788).
    String name = "com/github/pagehelper/parser/CountSqlParser";
    String desc = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_FRAMES);
    cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
    MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PUBLIC, "getSimpleCountSql", desc, null, null);
    mv.visitCode();
    mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
    mv.visitInsn(Opcodes.DUP);
    mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
    mv.visitLdcInsn("select count(0) from (");
    mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
    mv.visitVarInsn(Opcodes.ALOAD, 1);
    mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
    mv.visitLdcInsn(") tmp_count");
    mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
    mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
    mv.visitInsn(Opcodes.ARETURN);
    mv.visitMaxs(0, 0);
    mv.visitEnd();
    cw.visitEnd();

    byte[] raw = cw.toByteArray();
    byte[] transformed = new OhMyRaspTransformer().transform(null, null, name, null, null, raw);
    assertNotNull(transformed);
    List<String> after = calls(transformed, "getSimpleCountSql", desc, TRACE);
    assertTrue(after.contains("appendPiece"), after.toString());
    assertTrue(after.contains("built"), after.toString());
  }

  /** Runs the primary agent's transformer over the class as the library ships it. */
  private static byte[] transform(String internalName) throws IOException {
    byte[] transformed = transformOrNull(internalName);
    assertNotNull(transformed, internalName + " is not hooked");
    return transformed;
  }

  private static byte[] transformOrNull(String internalName) throws IOException {
    return new OhMyRaspTransformer().transform(null, null, internalName, null, null, classBytes(internalName));
  }

  /** One entry per call into the agent's hook class in the method, with the constant and local loaded just before it. */
  private static List<String> hookCalls(byte[] classBytes, String method, String descriptor) {
    return invocations(classBytes, method, descriptor, HOOKS, true);
  }

  /** The names of the static methods of one agent class that the method calls, in order. */
  private static List<String> calls(byte[] classBytes, String method, String descriptor, String owner) {
    return invocations(classBytes, method, descriptor, owner, false);
  }

  private static List<String> invocations(byte[] classBytes, String method, String descriptor, String hookOwner, boolean detailed) {
    List<String> calls = new ArrayList<>();
    new ClassReader(classBytes)
        .accept(
            new ClassVisitor(Opcodes.ASM9) {
              @Override
              public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
                if (!name.equals(method) || !desc.equals(descriptor)) {
                  return null;
                }
                return new MethodVisitor(Opcodes.ASM9) {
                  private Object constant;
                  private int local = -1;

                  @Override
                  public void visitLdcInsn(Object value) {
                    constant = value;
                  }

                  @Override
                  public void visitVarInsn(int opcode, int varIndex) {
                    if (opcode == Opcodes.ALOAD) {
                      local = varIndex;
                    }
                  }

                  @Override
                  public void visitMethodInsn(int opcode, String owner, String callee, String calleeDescriptor, boolean itf) {
                    if (opcode == Opcodes.INVOKESTATIC && owner.equals(hookOwner)) {
                      calls.add(detailed ? "ldc=" + constant + " load=" + local + " " + callee + calleeDescriptor : callee);
                    }
                  }
                };
              }
            },
            0);
    return calls;
  }

  /** For each call to inspectMultipartFilename in the method, the ICONST just before it (its archiveOnly argument). */
  private static List<String> archiveOnlyFlags(byte[] classBytes, String method, String descriptor) {
    List<String> flags = new ArrayList<>();
    new ClassReader(classBytes)
        .accept(
            new ClassVisitor(Opcodes.ASM9) {
              @Override
              public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
                if (!name.equals(method) || !desc.equals(descriptor)) {
                  return null;
                }
                return new MethodVisitor(Opcodes.ASM9) {
                  private int constant = -1;

                  @Override
                  public void visitInsn(int opcode) {
                    constant = opcode;
                  }

                  @Override
                  public void visitMethodInsn(int opcode, String owner, String callee, String calleeDescriptor, boolean itf) {
                    if (owner.equals(HOOKS) && callee.equals("inspectMultipartFilename")) {
                      flags.add(String.valueOf(constant));
                    }
                    constant = -1;
                  }
                };
              }
            },
            0);
    return flags;
  }

  private static byte[] classBytes(String internalName) throws IOException {
    try (InputStream input = LibraryHookTargetsTest.class.getClassLoader().getResourceAsStream(internalName + ".class")) {
      if (input == null) {
        throw new IOException("missing class resource " + internalName);
      }
      return input.readAllBytes();
    }
  }
}
