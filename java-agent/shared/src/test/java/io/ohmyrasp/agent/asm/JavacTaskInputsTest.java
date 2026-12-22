package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

final class JavacTaskInputsTest {
  private static final String SIX = "(Ljava/io/Writer;Ljavax/tools/JavaFileManager;Ljavax/tools/DiagnosticListener;"
      + "Ljava/lang/Iterable;Ljava/lang/Iterable;Ljava/lang/Iterable;)";
  private static final String API = SIX + "Ljavax/tools/JavaCompiler$CompilationTask;";
  private static final String CONCRETE = SIX + "Lcom/sun/source/util/JavacTask;";
  private static final String WRAPPER = "com/sun/tools/javac/api/ClientCodeWrapper";

  @Test void skipsOnlyAForwarderToAProvenUnitHandoff() {
    assertEquals(Arrays.asList("forWrapper", "finishedWrapper"), emitted(false, false, false));
    assertEquals(Arrays.asList("beforeJavaCompilationUnits", "forWrapper", "finishedWrapper"), emitted(true, false, false));
  }

  @Test void anAlternativeReturnForSuppliedUnitsKeepsBothEntryChecks() {
    assertEquals(Arrays.asList("beforeJavaCompilationUnits", "beforeJavaCompilationUnits"), emitted(false, true, false));
  }

  @Test void anAdditionalUseOfTheOriginalIterableKeepsItsEntryCheck() {
    assertEquals(Arrays.asList("beforeJavaCompilationUnits", "beforeJavaCompilationUnits"), emitted(false, false, true));
  }

  private static List<String> emitted(boolean otherCall, boolean alternateReturn, boolean otherUse) {
    ClassWriter writer = new ClassWriter(0);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL, JavacTaskInputs.TOOL, null, "java/lang/Object", null);
    MethodVisitor bridge = writer.visitMethod(Opcodes.ACC_PUBLIC, "getTask", API, null, null);
    bridge.visitCode();
    if (otherCall) bridge.visitMethodInsn(Opcodes.INVOKESTATIC, "example/Report", "prepare", "()V", false);
    for (int i = 0; i <= 6; i++) bridge.visitVarInsn(Opcodes.ALOAD, i);
    bridge.visitMethodInsn(Opcodes.INVOKEVIRTUAL, JavacTaskInputs.TOOL, "getTask", CONCRETE, false);
    bridge.visitInsn(Opcodes.ARETURN);
    bridge.visitMaxs(7, 7);
    bridge.visitEnd();

    MethodVisitor method = writer.visitMethod(Opcodes.ACC_PUBLIC, "getTask", CONCRETE, null, null);
    method.visitCode();
    Label end = new Label();
    if (otherUse) {
      method.visitVarInsn(Opcodes.ALOAD, 6);
      method.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/lang/Iterable", "iterator", "()Ljava/util/Iterator;", true);
      method.visitInsn(Opcodes.POP);
    }
    if (alternateReturn) {
      method.visitVarInsn(Opcodes.ALOAD, 1);
      method.visitJumpInsn(Opcodes.IFNONNULL, end);
    }
    method.visitVarInsn(Opcodes.ALOAD, 6);
    method.visitJumpInsn(Opcodes.IFNULL, end);
    method.visitInsn(Opcodes.ACONST_NULL);
    method.visitVarInsn(Opcodes.ALOAD, 6);
    method.visitMethodInsn(Opcodes.INVOKEVIRTUAL, WRAPPER, "wrapJavaFileObjects",
        "(Ljava/lang/Iterable;)Ljava/lang/Iterable;", false);
    method.visitVarInsn(Opcodes.ASTORE, 6);
    method.visitLabel(end);
    method.visitInsn(Opcodes.ACONST_NULL);
    method.visitInsn(Opcodes.ARETURN);
    method.visitMaxs(2, 7);
    method.visitEnd();
    writer.visitEnd();

    ClassReader reader = new ClassReader(writer.toByteArray());
    final JavacTaskInputs plan = new JavacTaskInputs(reader);
    final List<String> calls = new ArrayList<String>();
    reader.accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] exceptions) {
        MethodVisitor sink = new MethodVisitor(Opcodes.ASM9) {
          @Override public void visitMethodInsn(int op, String owner, String method, String descriptor, boolean itf) {
            if ("test/Hooks".equals(owner)) calls.add(method);
          }
        };
        Type hooks = Type.getObjectType("test/Hooks");
        return plan.wrap(sink, access, desc, hooks, hooks);
      }
    }, ClassReader.EXPAND_FRAMES);
    return calls;
  }
}
