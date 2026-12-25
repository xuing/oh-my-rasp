package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * The JVM does not verify the classes of the platform and hands them out without the frames of the verifier. What the
 * agent makes of such a class is not verified either, and a method that says it needs less room than it does breaks the
 * JVM when it collects garbage.
 */
final class RoomTest {
  /** How many values a method has on the stack at most, and in variables. */
  private record Room(int stack, int variables) {}

  @Test
  void aMethodOfThePlatformSaysHowMuchRoomItNeeds() throws IOException {
    var tooSmall = new ArrayList<String>();
    int changed = 0;
    for (String name : HookRegistry.defaults().ofThePlatform()) {
      byte[] file = asTheJvmHandsItOut(name.replace('.', '/'));
      if (file == null) continue;
      byte[] ours = ClassFiles.changed(null, name.replace('.', '/'), file);
      if (ours == null) continue;
      changed++;
      Map<String, Room> said = rooms(ours);
      needed(ours).forEach((method, need) -> {
        Room room = said.get(method);
        if (room.stack < need.stack || room.variables < need.variables) tooSmall.add(name + '.' + method + " says " + room + " and needs " + need);
      });
    }

    assertEquals(List.of(), tooSmall);
    assertTrue(changed > 30, "classes changed: " + changed);
  }

  /** @return the class without the frames, or null when this JDK does not have it */
  private static byte[] asTheJvmHandsItOut(String name) {
    var writer = new ClassWriter(0);
    try {
      new ClassReader(ClassFiles.read(name)).accept(writer, ClassReader.SKIP_FRAMES);
    } catch (IOException absent) {
      return null;
    }
    return writer.toByteArray();
  }

  /** What ASM finds when it follows the code from jump to jump, as it does for the classes of an old Java. */
  private static Map<String, Room> needed(byte[] file) {
    byte[] old = file.clone();
    old[7] = Opcodes.V1_6;
    var writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    new ClassReader(old).accept(writer, ClassReader.SKIP_FRAMES);
    return rooms(writer.toByteArray());
  }

  private static Map<String, Room> rooms(byte[] file) {
    var rooms = new TreeMap<String, Room>();
    new ClassReader(file).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String types, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9) {
          @Override
          public void visitMaxs(int stack, int locals) {
            rooms.put(method + types, new Room(stack, locals));
          }
        };
      }
    }, ClassReader.SKIP_FRAMES);
    return rooms;
  }
}
