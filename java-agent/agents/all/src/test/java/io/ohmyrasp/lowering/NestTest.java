package io.ohmyrasp.lowering;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** What only the classes within one another call, code of the program must not find public. */
class NestTest {
  private static final int PUBLIC = Opcodes.ACC_PUBLIC;
  private static final String OF_THE_TOOL = "jvmdowngrader$nest$shop_Cart$";

  private static Map<String, Integer> closed(int access) {
    var type = new ClassWriter(0);
    type.visit(Opcodes.V1_8, access, "shop/Cart", null, "java/lang/Object", null);
    for (String each : new String[] {"add", OF_THE_TOOL + "set$sum", OF_THE_TOOL + "clear"}) {
      int isStatic = each.endsWith("clear") ? Opcodes.ACC_STATIC : 0;
      type.visitMethod(PUBLIC | Opcodes.ACC_ABSTRACT | isStatic, each, "()V", null, null).visitEnd();
    }
    var found = new TreeMap<String, Integer>();
    new ClassReader(Nest.closed(type.toByteArray())).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        found.put(name.replace(OF_THE_TOOL, ""), access & PUBLIC);
        return null;
      }
    }, 0);
    return found;
  }

  @Test
  void onlyThePackageCallsWhatTheToolAdded() {
    assertEquals(Map.of("add", PUBLIC, "set$sum", 0, "clear", 0), closed(PUBLIC | Opcodes.ACC_ABSTRACT));
  }

  /** Java 8 takes no interface with a method like that. */
  @Test
  void anInterfaceStaysAsItIs() {
    assertEquals(Map.of("add", PUBLIC, "set$sum", PUBLIC, "clear", PUBLIC), closed(PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE));
  }
}
