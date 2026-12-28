package io.ohmyrasp.lowering;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Lets only our own packages call what JvmDowngrader adds. Classes within one another may use what is private in each of them, but
 * Java 8 does not know that. So the tool gives them methods for it, and makes those public. The agent is on the bootstrap search,
 * where code of the program can call whatever is public, and one of these methods sets a field without which the agent sees nothing.
 */
final class Nest {
  private static final String ADDED = "jvmdowngrader$nest$";

  private Nest() {}

  static byte[] closed(byte[] type) {
    var reader = new ClassReader(type);
    // Every method of an interface is public or private on Java 8.
    if ((reader.getAccess() & Opcodes.ACC_INTERFACE) != 0) return type;
    var closed = new ClassWriter(0);
    reader.accept(new ClassVisitor(Opcodes.ASM9, closed) {
      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        return super.visitMethod(name.startsWith(ADDED) ? access & ~Opcodes.ACC_PUBLIC : access, name, descriptor, signature, exceptions);
      }
    }, 0);
    return closed.toByteArray();
  }
}
