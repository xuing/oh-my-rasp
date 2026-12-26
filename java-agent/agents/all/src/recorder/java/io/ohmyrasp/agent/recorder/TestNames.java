package io.ohmyrasp.agent.recorder;

import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.ClassVisitor;
import io.ohmyrasp.agent.shaded.asm.ClassWriter;
import io.ohmyrasp.agent.shaded.asm.MethodVisitor;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

/**
 * Tells the recorder which test class is running. JUnit 4 reports every test that starts to its {@code RunNotifier}, and
 * the JUnit Platform to a listener of its launcher, whatever engine runs the test. One call is added to each. TestNG
 * outside the JUnit Platform has no such place here yet: its operations carry no test class.
 */
final class TestNames implements ClassFileTransformer {
  private static final String NOTIFIER = "org/junit/runner/notification/RunNotifier";
  private static final String LAUNCHER = "org/junit/platform/launcher/core/";

  @Override
  public byte[] transform(ClassLoader loader, String type, Class<?> loaded, ProtectionDomain domain, byte[] file) {
    if (type == null || !type.equals(NOTIFIER) && !type.startsWith(LAUNCHER)) return null;
    try {
      final boolean[] changed = {false};
      ClassReader reader = new ClassReader(file);
      ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
      reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
          MethodVisitor method = super.visitMethod(access, name, descriptor, signature, exceptions);
          boolean starts = name.equals("fireTestStarted") && descriptor.startsWith("(Lorg/junit/runner/Description;")
              || name.equals("executionStarted") && descriptor.startsWith("(Lorg/junit/platform/engine/TestDescriptor;");
          if (!starts || (access & Opcodes.ACC_STATIC) != 0) return method;
          changed[0] = true;
          return new MethodVisitor(Opcodes.ASM9, method) {
            @Override
            public void visitCode() {
              super.visitCode();
              visitVarInsn(Opcodes.ALOAD, 1);
              visitMethodInsn(Opcodes.INVOKESTATIC, "io/ohmyrasp/agent/recorder/Recorder", "testStarted", "(Ljava/lang/Object;)V", false);
            }
          };
        }
      }, 0);
      return changed[0] ? writer.toByteArray() : null;
    } catch (RuntimeException unreadable) {
      return null;
    }
  }
}
