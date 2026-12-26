package io.ohmyrasp.agent.observe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Frame;
import java.io.InputStream;
import java.net.URL;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.codehaus.groovy.runtime.callsite.CallSiteClassLoader;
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
    Code code = Code.of(loader.make("shop/Orders$$Proxy", "java/lang/Object"));
    assertEquals(List.of(), code.literals());
    int asked = loader.asked;
    for (int i = 0; i < 3; i++) {
      assertEquals(List.of(), code.literals());
      assertEquals(List.of(), code.literals("run"));
    }
    assertEquals(asked, loader.asked);
  }

  /** A program may be written in Groovy, too. What wraps one of its classes is none of its scripts. */
  @Test
  void whatExtendsAClassOfTheProgramIsNoScriptByThat() {
    var program = new Maker();
    program.has("shop/Orders", "java/lang/Object", "groovy/lang/GroovyObject");
    program.has("shop/Recipe", "groovy/lang/Script");
    assertFalse(Code.of(program.make("shop/Orders$$Proxy", "shop/Orders")).isScript());
    assertTrue(Code.of(program.make("Script1", "shop/Recipe")).isScript());
    assertTrue(Code.of(program.make("Script1$Tea", "java/lang/Object", "groovy/lang/GroovyObject")).isScript());
    assertTrue(Code.of(program.make("Script1$_run_closure1", "groovy/lang/Closure")).isScript());
  }

  /** Until version 3 Groovy makes a small class for each call in its code. A script may put a class of its own beside those. */
  @Test
  void onlyACallOfGroovyIsAPieceOfItsLibrary() {
    var calls = new CallSiteClassLoader(ProcessBuilder.class);
    String call = "org/codehaus/groovy/runtime/callsite/PojoMetaMethodSite";
    assertEquals(Frame.Kind.PLATFORM, Code.of(calls.define("java_lang_ProcessBuilder$start", file("java_lang_ProcessBuilder$start", call))).kind);
    assertEquals(Frame.Kind.GENERATED, Code.of(calls.define("Later", file("Later", call, "java/lang/Runnable"))).kind);
    assertEquals(Frame.Kind.GENERATED, Code.of(calls.define("Worker", file("Worker", "java/lang/Thread"))).kind);
    assertEquals(Frame.Kind.GENERATED, Code.of(new Maker().make("Elsewhere", call)).kind);
  }

  private static byte[] file(String name, String parent, String... interfaces) {
    var made = new ClassWriter(0);
    made.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT, name, null, parent, interfaces);
    made.visitEnd();
    return made.toByteArray();
  }

  private static final class Maker extends ClassLoader {
    private final Set<String> files = new HashSet<>();
    int asked;

    /** A class that the program makes while it runs. */
    Class<?> make(String name, String parent, String... interfaces) {
      byte[] file = file(name, parent, interfaces);
      return defineClass(name.replace('/', '.'), file, 0, file.length);
    }

    /** A class that a file of the program holds. */
    void has(String name, String parent, String... interfaces) {
      files.add(name + ".class");
      make(name, parent, interfaces);
    }

    @Override
    public URL getResource(String name) {
      asked++;
      return files.contains(name) ? CodeTest.class.getResource("CodeTest.class") : null;
    }

    @Override
    public InputStream getResourceAsStream(String name) {
      asked++;
      return null;
    }
  }
}
