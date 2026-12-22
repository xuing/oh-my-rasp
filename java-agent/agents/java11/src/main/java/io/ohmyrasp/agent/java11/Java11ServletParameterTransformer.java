package io.ohmyrasp.agent.java11;

import io.ohmyrasp.agent.hookmiss.HookMissScope;
import io.ohmyrasp.agent.http.RequestBodyVisitor;
import io.ohmyrasp.agent.http.ServletParameterVisitor;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/** Advises servlet parameter accessors of direct HttpServletRequest implementations; see ServletParameterVisitor. */
public final class Java11ServletParameterTransformer implements ClassFileTransformer, HookMissScope {
  private static final Type HOOKS = Type.getType(Java11RaspHooks.class);

  @Override
  public boolean inScope(ClassLoader loader, String className) {
    return RequestBodyVisitor.loaderSeesAgent(loader);
  }

  @Override
  public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
      ProtectionDomain protectionDomain, byte[] classfileBuffer) {
    if (className == null || classfileBuffer == null || className.startsWith("io/ohmyrasp/agent/")
        || !RequestBodyVisitor.loaderSeesAgent(loader)) {
      return null;
    }
    try {
      ClassReader reader = new ClassReader(classfileBuffer);
      if (!ServletParameterVisitor.matches(reader.getSuperName(), reader.getInterfaces())) return null;
      ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
      final java.util.Set<String> covariant = ServletParameterVisitor.covariantAccessors(reader);
      final boolean[] changed = {false};
      reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
            String[] exceptions) {
          MethodVisitor original = super.visitMethod(access, name, descriptor, signature, exceptions);
          if (original == null) return null;
          MethodVisitor result = ServletParameterVisitor.wrap(original, access, name, descriptor, HOOKS, covariant);
          if (result != original) changed[0] = true;
          return result;
        }
      }, ClassReader.EXPAND_FRAMES);
      return changed[0] ? writer.toByteArray() : null;
    } catch (Throwable failure) {
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println("[OHMYRASP-JAVA11] servlet parameter transform failed for " + className + ": " + failure);
      }
      return null;
    }
  }
}
