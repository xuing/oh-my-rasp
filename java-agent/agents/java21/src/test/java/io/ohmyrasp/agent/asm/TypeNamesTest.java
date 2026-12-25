package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import example.Order;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;

/**
 * Formats that name types tell the agent each name before they make an object of it. The agent judges only names that it
 * has reason to ask about, so this looks at what its hook is told.
 */
class TypeNamesTest {
  private static final String HOOKS = "io/ohmyrasp/agent/hook/OhMyRaspHooks";

  public interface Format {
    byte[] write(Object object) throws Exception;

    Object read(byte[] data) throws Exception;
  }

  /** Stands for the hooks. */
  public static final class Told {
    static final List<String> NAMES = new CopyOnWriteArrayList<>();

    private Told() {}

    public static void beforeCreate(String type) {
      NAMES.add(type);
    }

    public static void beforeClassFile(String path) {}
  }

  private static byte[] telling(byte[] file) {
    var writer = new ClassWriter(0);
    new ClassReader(file).accept(new ClassRemapper(writer, new Remapper(org.objectweb.asm.Opcodes.ASM9) {
      @Override
      public String map(String name) {
        return name.equals(HOOKS) ? Told.class.getName().replace('.', '/') : name;
      }
    }), 0);
    return writer.toByteArray();
  }

  /** The library anew, so that it does not know a type from having written it. */
  private static Format format(String name) throws ReflectiveOperationException {
    var library = ClassFiles.library(TypeNamesTest::telling, "io.ohmyrasp.agent.asm.TypeNames$", "com.esotericsoftware.", "com.caucho.", "org.apache.dubbo.",
        "org.exolab.", "org.castor.", "com.cedarsoftware.", "org.jboss.marshalling.", "org.apache.fory.", "io.protostuff.", "com.owlike.",
        "com.fasterxml.jackson.databind.", "com.thoughtworks.xstream.", "org.yaml.", "com.alibaba.fastjson.");
    var constructor = library.loadClass("io.ohmyrasp.agent.asm.TypeNames$" + name).getDeclaredConstructor();
    constructor.setAccessible(true);
    Thread.currentThread().setContextClassLoader(library);
    return (Format) constructor.newInstance();
  }

  @AfterEach
  void leaves() {
    Thread.currentThread().setContextClassLoader(getClass().getClassLoader());
  }

  @ParameterizedTest
  @ValueSource(strings = {"Kryo", "Hessian", "Dubbo", "DubboBean", "Castor", "JsonOfCedar", "YamlBeans", "JBoss", "Fory", "Protostuff", "Genson",
      "Jackson", "XStream", "SnakeYaml", "SnakeYamlOfALoader", "Fastjson"})
  void theNameOfATypeIsTold(String name) throws Exception {
    var order = new Order();
    order.setName("tea");
    byte[] data = format(name).write(order);
    Told.NAMES.clear();
    var read = (Order) format(name).read(data);
    assertEquals("tea", read.getName());
    assertTrue(Told.NAMES.contains(Order.class.getName()), () -> "told " + Told.NAMES);
  }

  /** It works only when the platform is opened for it, so this looks at the method that is given the name. */
  @Test
  void fstTellsTheNameAsWell() throws Exception {
    String registry = "org/nustaq/serialization/FSTClazzNameRegistry";
    var calls = ClassFiles.calls(ClassFiles.changed(ClassFiles.PROGRAM, registry, ClassFiles.read(registry)));
    assertEquals(List.of("OhMyRaspHooks.beforeCreate(Ljava/lang/String;)V"),
        calls.get("classForName(Ljava/lang/String;Lorg/nustaq/serialization/FSTConfiguration;)Ljava/lang/Class;"));
  }
}
