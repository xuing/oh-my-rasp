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

  /** Looks up a class in each way that there is. */
  public static final class Finder {
    private Finder() {}

    public static Class<?> alone(String name) throws ClassNotFoundException {
      return Class.forName(name);
    }

    public static Class<?> withItsLoader(String name) throws ClassNotFoundException {
      return forName(name, Finder.class.getClassLoader());
    }

    public static Class<?> withAll(String name) throws ClassNotFoundException {
      return Class.forName(name, false, Finder.class.getClassLoader());
    }

    private static Class<?> forName(String name, ClassLoader loader) throws ClassNotFoundException {
      return loader.loadClass(name);
    }
  }

  @Test
  void howeverAClassIsLookedUpItsNameIsTold() throws Exception {
    String library = "com/cedarsoftware/io/JsonParser";
    var renamed = new ClassWriter(0);
    new ClassReader(ClassFiles.read(Finder.class.getName().replace('.', '/'))).accept(new ClassRemapper(renamed, new Remapper(org.objectweb.asm.Opcodes.ASM9) {
      @Override
      public String map(String name) {
        return name.equals(Finder.class.getName().replace('.', '/')) ? library : name;
      }
    }), 0);
    byte[] file = telling(ClassFiles.changed(ClassFiles.PROGRAM, library, renamed.toByteArray()));
    Class<?> finder = new ClassLoader(getClass().getClassLoader()) {
      Class<?> define() {
        return defineClass(library.replace('/', '.'), file, 0, file.length);
      }
    }.define();
    for (String way : List.of("alone", "withItsLoader", "withAll")) {
      Told.NAMES.clear();
      assertEquals(Order.class, finder.getMethod(way, String.class).invoke(null, Order.class.getName()));
      assertEquals(List.of(Order.class.getName()), Told.NAMES, way);
    }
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
