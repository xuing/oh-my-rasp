package io.ohmyrasp.lowering;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

/**
 * Java 8 lacks some library methods that the agent calls. JvmDowngrader has sent each such call to a class of its own library, which
 * it names after the release, the module and the class that has the method. We send it on to a class of ours that does the same
 * (src/standins), so nothing of that library gets into the JAR. A method that we have not written stops the build.
 */
final class StandIns {
  private static final String TOOL = "xyz/wagyourtail/jvmdg/";
  static final String OURS = "io/ohmyrasp/agent/lowered/";
  private static final Map<String, String> NAMES = Map.of("J_U_List", "Lists", "J_U_Set", "Sets", "J_U_Map", "Maps", "J_L_String", "Strings",
      "J_N_F_Path", "Paths", "J_N_URLEncoder", "Urls", "J_L_Record", "Record", "J_L_MatchException", "MatchException");

  private StandIns() {}

  /** @return the classes of the agent, with their calls sent to ours, and ours */
  static Map<String, byte[]> use(Map<String, byte[]> agent, Map<String, byte[]> ours) {
    Set<String> written = new HashSet<>();
    ours.forEach((name, type) -> new ClassReader(type).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String descriptor, String signature, String[] exceptions) {
        if ((access & Opcodes.ACC_PRIVATE) == 0) written.add(name + '.' + method + descriptor);
        return null;
      }
    }, ClassReader.SKIP_CODE));
    Set<String> missing = new TreeSet<>();
    Map<String, byte[]> all = new LinkedHashMap<>();
    agent.forEach((name, type) -> all.put(name, send(name, type, written, missing)));
    if (!missing.isEmpty()) {
      throw new IllegalStateException("Java 8 lacks what the agent calls here, and src/standins has nothing in its place:\n  " + String.join("\n  ", missing));
    }
    all.putAll(ours);
    return all;
  }

  private static byte[] send(String name, byte[] type, Set<String> written, Set<String> missing) {
    var writer = new ClassWriter(0);
    var checked = new ClassVisitor(Opcodes.ASM9, writer) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String descriptor, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9, super.visitMethod(access, method, descriptor, signature, exceptions)) {
          @Override
          public void visitMethodInsn(int opcode, String owner, String called, String types, boolean isInterface) {
            if (owner.startsWith(OURS) && !written.contains(owner + '.' + called + types)) missing.add(name + '.' + method + " calls " + owner + '.' + called + types);
            super.visitMethodInsn(opcode, owner, called, types, isInterface);
          }
        };
      }
    };
    var renamed = new ClassRemapper(checked, new Remapper(Opcodes.ASM9) {
      @Override
      public String map(String internalName) {
        if (!internalName.startsWith(TOOL)) return internalName;
        String ours = NAMES.get(internalName.substring(internalName.lastIndexOf('/') + 1));
        if (ours == null) missing.add(name + " uses " + internalName);
        return ours == null ? internalName : OURS + ours;
      }
    });
    // It also notes on a class what Java 8 has no place for, such as the components of a record. Nobody reads that here.
    new ClassReader(type).accept(new ClassVisitor(Opcodes.ASM9, renamed) {
      @Override
      public AnnotationVisitor visitAnnotation(String descriptor, boolean isVisible) {
        return descriptor.startsWith('L' + TOOL) ? null : super.visitAnnotation(descriptor, isVisible);
      }
    }, 0);
    return writer.toByteArray();
  }
}
