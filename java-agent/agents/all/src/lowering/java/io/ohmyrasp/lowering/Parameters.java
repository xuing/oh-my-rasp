package io.ohmyrasp.lowering;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * Takes the attribute {@code MethodParameters} out of a class. The compiler writes it for enumerations, records and classes within
 * others, and nothing of ours reads it. But older releases of Tomcat 7 do: they read every class on the class path when an
 * application starts, the agent's as well, and lose their place at this attribute. What they take for a length then may be more than
 * the memory holds, and the application does not start.
 */
final class Parameters {
  private Parameters() {}

  static byte[] without(byte[] type) {
    var plain = new ClassWriter(0);
    new ClassReader(type).accept(new ClassVisitor(Opcodes.ASM9, plain) {
      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9, super.visitMethod(access, name, descriptor, signature, exceptions)) {
          @Override
          public void visitParameter(String parameter, int flags) {}
        };
      }
    }, 0);
    return plain.toByteArray();
  }
}
