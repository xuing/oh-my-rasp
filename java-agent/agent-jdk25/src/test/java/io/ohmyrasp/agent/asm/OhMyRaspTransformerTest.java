package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Verifies dirty-flag tracking and unmodified-class skip in {@link OhMyRaspTransformer}. */
final class OhMyRaspTransformerTest {
  private final OhMyRaspTransformer transformer = new OhMyRaspTransformer();

  @Test
  void returnsNullForUnmodifiedPlainPojo() {
    String pojo = "com/example/PlainPojo";
    byte[] input = HookMissReportTest.classWith(pojo, "getName()Ljava/lang/String;", "getCount()I");
    byte[] out =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), pojo, null, null, input);
    assertNull(out, "plain POJO with no matching hooks or callsites must return null");
  }

  @Test
  void returnsModifiedBytecodeForDirectHookTarget() {
    String handler = "org/apache/ibatis/executor/statement/BaseStatementHandler";
    byte[] input =
        HookMissReportTest.classWith(
            handler, "prepare(Ljava/sql/Connection;Ljava/lang/Integer;)Ljava/sql/Statement;");

    byte[] out =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), handler, null, null, input);

    assertNotNull(out, "direct hook target must return non-null modified bytecode");
    assertTrue(countAgentCalls(out) > 0, "expected injected agent calls");
  }

  @Test
  void returnsModifiedBytecodeForRequestBodyStreamSubclassOnlyWhenLoaderSeesAgent() {
    String stream = "com/example/CustomServletInputStream";
    byte[] input = HookMissReportTest.classWithSuper(stream, "javax/servlet/ServletInputStream", "read()I");

    byte[] hidden = transformer.transform(null, null, stream, null, null, input);
    assertNull(hidden, "loader that cannot see agent must not modify request-body stream");

    byte[] visible =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), stream, null, null, input);
    assertNotNull(visible, "request-body stream on visible loader must return modified bytecode");
    assertTrue(countAgentCalls(visible) > 0, "expected request-body hook calls");
  }

  @Test
  void returnsModifiedBytecodeForJdbcImplementationAndSqlCallsiteClass() {
    String jdbcImpl = "com/example/CustomStatement";
    byte[] jdbcInput =
        HookMissReportTest.classWith(
            jdbcImpl, new String[] {"java/sql/Statement"}, "executeQuery(Ljava/lang/String;)Ljava/sql/ResultSet;");
    byte[] jdbcOut =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), jdbcImpl, null, null, jdbcInput);
    assertNotNull(jdbcOut, "JDBC Statement implementation must return modified bytecode");
    assertTrue(countAgentCalls(jdbcOut) > 0, "expected SQL hook calls on JDBC implementation");

    String sqlCaller = "com/example/SqlCaller";
    byte[] callsiteInput = sqlCallerClass(sqlCaller);
    byte[] callsiteOut =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), sqlCaller, null, null, callsiteInput);
    assertNotNull(callsiteOut, "SQL callsite class must return modified bytecode");
    assertTrue(countAgentCalls(callsiteOut) > 0, "expected beforeSql callsite injection");
  }

  @Test
  void returnsModifiedBytecodeForMultipartGetterAndMultipartCollectionCaller() {
    String part = "com/example/CustomPart";
    byte[] partInput = HookMissReportTest.classWith(part, "getSubmittedFileName()Ljava/lang/String;");
    byte[] partOut =
        transformer.transform(
            null, OhMyRaspTransformerTest.class.getClassLoader(), part, null, null, partInput);
    assertNotNull(partOut, "multipart specific getter class must return modified bytecode");
    assertTrue(countAgentCalls(partOut) > 0, "expected multipart filename hook calls");

    String controller = "com/example/MultipartController";
    byte[] controllerInput = multipartCallerClass(controller);
    byte[] controllerOut =
        transformer.transform(
            null,
            OhMyRaspTransformerTest.class.getClassLoader(),
            controller,
            null,
            null,
            controllerInput);
    assertNotNull(controllerOut, "multipart collection caller must return modified bytecode");
    assertTrue(countAgentCalls(controllerOut) > 0, "expected afterMultipartAccess hook calls");
  }

  private static byte[] sqlCallerClass(String internalName) {
    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, internalName, null, "java/lang/Object", null);
    MethodVisitor mv =
        writer.visitMethod(
            Opcodes.ACC_PUBLIC,
            "run",
            "(Ljava/sql/Statement;Ljava/lang/String;)Ljava/sql/ResultSet;",
            null,
            null);
    mv.visitCode();
    mv.visitVarInsn(Opcodes.ALOAD, 1);
    mv.visitVarInsn(Opcodes.ALOAD, 2);
    mv.visitMethodInsn(
        Opcodes.INVOKEINTERFACE,
        "java/sql/Statement",
        "executeQuery",
        "(Ljava/lang/String;)Ljava/sql/ResultSet;",
        true);
    mv.visitInsn(Opcodes.ARETURN);
    mv.visitMaxs(0, 0);
    mv.visitEnd();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static byte[] multipartCallerClass(String internalName) {
    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, internalName, null, "java/lang/Object", null);
    MethodVisitor mv =
        writer.visitMethod(
            Opcodes.ACC_PUBLIC,
            "handle",
            "(Ljavax/servlet/http/HttpServletRequest;)Ljava/lang/Object;",
            null,
            null);
    mv.visitCode();
    mv.visitVarInsn(Opcodes.ALOAD, 1);
    mv.visitMethodInsn(
        Opcodes.INVOKEINTERFACE,
        "javax/servlet/http/HttpServletRequest",
        "getParts",
        "()Ljava/util/Collection;",
        true);
    mv.visitMethodInsn(
        Opcodes.INVOKEINTERFACE,
        "java/util/Collection",
        "iterator",
        "()Ljava/util/Iterator;",
        true);
    mv.visitMethodInsn(
        Opcodes.INVOKEINTERFACE,
        "java/util/Iterator",
        "next",
        "()Ljava/lang/Object;",
        true);
    mv.visitInsn(Opcodes.ARETURN);
    mv.visitMaxs(0, 0);
    mv.visitEnd();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static int countAgentCalls(byte[] bytecode) {
    AtomicInteger count = new AtomicInteger();
    new ClassReader(bytecode)
        .accept(
            new ClassVisitor(OhMyRaspTransformer.api()) {
              @Override
              public MethodVisitor visitMethod(
                  int access, String name, String descriptor, String signature, String[] exceptions) {
                return new MethodVisitor(OhMyRaspTransformer.api()) {
                  @Override
                  public void visitMethodInsn(
                      int opcode, String owner, String methodName, String methodDescriptor, boolean isInterface) {
                    if (owner.startsWith("io/ohmyrasp/agent/") && !owner.startsWith("io/ohmyrasp/agent/shaded/")) {
                      count.incrementAndGet();
                    }
                  }
                };
              }
            },
            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    return count.get();
  }
}
