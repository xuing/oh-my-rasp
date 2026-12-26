package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.InputStream;
import java.net.URL;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

/** What the agent reads in the class file of a class. */
class CodeTest {
  /**
   * Every program with Spring has classes on its stack that were made while it ran. Each question for one of them goes
   * through all of its loaders. In a program with forty modules that took more time than all else that the agent does.
   */
  @Test
  void aClassWithoutAFileIsLookedForOnce() {
    var loader = new Maker();
    Code code = Code.of(loader.make());
    assertEquals(List.of(), code.literals());
    int asked = loader.asked;
    for (int i = 0; i < 3; i++) {
      assertEquals(List.of(), code.literals());
      assertEquals(List.of(), code.literals("run"));
    }
    assertEquals(asked, loader.asked);
  }

  private static final class Maker extends ClassLoader {
    int asked;

    Class<?> make() {
      var made = new ClassWriter(0);
      made.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "shop/Orders$$Proxy", null, "java/lang/Object", null);
      made.visitEnd();
      byte[] file = made.toByteArray();
      return defineClass("shop.Orders$$Proxy", file, 0, file.length);
    }

    @Override
    public URL getResource(String name) {
      asked++;
      return null;
    }

    @Override
    public InputStream getResourceAsStream(String name) {
      asked++;
      return null;
    }
  }
}
