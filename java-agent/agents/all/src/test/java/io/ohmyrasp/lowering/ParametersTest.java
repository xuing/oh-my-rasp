package io.ohmyrasp.lowering;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Old releases of Tomcat 7 read every class on the class path, and one attribute of a method makes them lose their place. */
class ParametersTest {
  /** The compiler gives the constructor of an enumeration parameters that nobody wrote, and says so in the class. */
  enum Size { SMALL, LARGE }

  private static byte[] compiled() throws IOException {
    try (InputStream in = ParametersTest.class.getResourceAsStream("ParametersTest$Size.class")) {
      return in.readAllBytes();
    }
  }

  private static List<String> parameters(byte[] type) {
    var named = new ArrayList<String>();
    new ClassReader(type).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String descriptor, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9) {
          @Override
          public void visitParameter(String name, int flags) {
            named.add(method);
          }
        };
      }
    }, 0);
    return named;
  }

  @Test
  void aMethodSaysNothingAboutItsParameters() throws IOException {
    assertTrue(parameters(compiled()).contains("<init>"), "the compiler no longer writes them, so nobody has to take them out");
    assertEquals(List.of(), parameters(Parameters.without(compiled())));
  }

  @Test
  void theClassDoesWhatItDid() throws Exception {
    var plain = new ClassLoader(null) {
      Class<?> define(byte[] type) {
        return defineClass(null, type, 0, type.length);
      }
    }.define(Parameters.without(compiled()));
    assertEquals("[SMALL, LARGE]", List.of(plain.getEnumConstants()).toString());
  }
}
