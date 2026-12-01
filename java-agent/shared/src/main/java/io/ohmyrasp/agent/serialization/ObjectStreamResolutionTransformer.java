package io.ohmyrasp.agent.serialization;

import io.ohmyrasp.agent.jmx.JmxAttributeReadVisitor;
import io.ohmyrasp.agent.rules.product.activemq.OpenWireThrowableVisitor;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Backport transformer for JDK stream resolution, JMX attribute reads and OpenWire exception construction. */
public abstract class ObjectStreamResolutionTransformer implements ClassFileTransformer {
  private static final String STREAM = "java/io/ObjectInputStream";
  private final String hooks;

  protected ObjectStreamResolutionTransformer(Class<?> hooks) { this.hooks = org.objectweb.asm.Type.getInternalName(hooks); }

  @Override public final byte[] transform(ClassLoader loader, String name, Class<?> redefined,
      ProtectionDomain domain, byte[] bytes) {
    boolean openWire = OpenWireThrowableVisitor.matches(name);
    boolean jmxAttribute = JmxAttributeReadVisitor.OWNER.equals(name);
    if (bytes == null || io.ohmyrasp.agent.http.RequestBodyVisitor.isOsgiLoader(loader)
        || (!STREAM.equals(name) && !openWire && !jmxAttribute)) return null;
    try {
      return weave(bytes, openWire, jmxAttribute);
    } catch (RuntimeException error) {
      if (Boolean.getBoolean("ohmyrasp.debug")) System.err.println("[OHMYRASP] deserialization transform failed for " + name + ": " + error);
      return null;
    }
  }

  private byte[] weave(byte[] bytes, final boolean openWire, final boolean jmxAttribute) {
    ClassReader reader = new ClassReader(bytes);
    ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
    reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
      @Override public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
        MethodVisitor original = super.visitMethod(access, name, desc, signature, exceptions);
        if (jmxAttribute) return JmxAttributeReadVisitor.wrap(original, access, name, desc, hooks);
        if (openWire) return OpenWireThrowableVisitor.wrap(original, access, name, desc, hooks);
        if (!"readNonProxyDesc".equals(name) && !"readProxyDesc".equals(name)
            && !"readOrdinaryObject".equals(name) && !"checkResolve".equals(name)) {
          return original;
        }
        return new MethodVisitor(Opcodes.ASM9, original) {
          @Override public void visitMethodInsn(int op, String owner, String method, String descriptor, boolean itf) {
            super.visitMethodInsn(op, owner, method, descriptor, itf);
            if (op != Opcodes.INVOKEVIRTUAL) return;
            if (STREAM.equals(owner) && "resolveClass".equals(method)
                && "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;".equals(descriptor)) {
              mv.visitInsn(Opcodes.DUP);
              mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "afterObjectStreamClassResolve", "(Ljava/lang/Class;)V", false);
            } else if (STREAM.equals(owner) && "resolveProxyClass".equals(method)
                && "([Ljava/lang/String;)Ljava/lang/Class;".equals(descriptor)) {
              mv.visitInsn(Opcodes.DUP);
              mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "afterObjectStreamProxyResolve", "(Ljava/lang/Class;)V", false);
            } else if (("java/io/ObjectStreamClass".equals(owner) && "invokeReadResolve".equals(method)
                    && "(Ljava/lang/Object;)Ljava/lang/Object;".equals(descriptor))
                || (STREAM.equals(owner) && "resolveObject".equals(method)
                    && "(Ljava/lang/Object;)Ljava/lang/Object;".equals(descriptor))) {
              mv.visitInsn(Opcodes.DUP);
              mv.visitMethodInsn(Opcodes.INVOKESTATIC, hooks, "afterObjectStreamObjectReplace", "(Ljava/lang/Object;)V", false);
            }
          }
        };
      }
    }, 0);
    return writer.toByteArray();
  }
}
