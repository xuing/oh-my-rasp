package io.ohmyrasp.lowering;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.IntBinaryOperator;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToLongFunction;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** The lowered classes do what the lambdas did, and hold no invokedynamic. */
class LambdaLoweringTest {
  /** Every shape of lambda and method reference the agent may use; {@link #results} runs them all. */
  public static class Samples {
    private final String prefix;

    public Samples(String prefix) {
      this.prefix = prefix;
    }

    private String tag(String text) {
      return prefix + text;
    }

    private static int twice(int value) {
      return 2 * value;
    }

    public List<Object> results() throws Exception {
      List<Object> out = new ArrayList<>();
      String local = "captured";
      long wide = 5_000_000_000L;
      Supplier<String> constant = () -> "constant";
      Supplier<String> capturing = () -> local + wide;
      Function<String, String> instance = text -> tag(text);
      Function<String, String> privateReference = this::tag;
      Function<String, Integer> boxing = String::length;
      ToLongFunction<Integer> unboxingAndWidening = Integer::intValue;
      IntBinaryOperator primitives = (a, b) -> a * 10 + b;
      Function<Integer, Integer> privateStatic = Samples::twice;
      Supplier<List<String>> constructor = ArrayList::new;
      Function<String, StringBuilder> constructorWithArgument = StringBuilder::new;
      BiFunction<String, Integer, Character> unbound = String::charAt;
      Predicate<CharSequence> interfaceMethod = "abc"::contentEquals;
      Runnable discardsResult = out::size;
      Callable<String> throwing = () -> {
        if (prefix.isEmpty()) {
          throw new IOException("empty");
        }
        return prefix;
      };
      Function<Object[], Integer> arrays = items -> items.length;
      Supplier<Supplier<String>> nested = () -> () -> local;
      out.add(constant.get());
      out.add(capturing.get());
      out.add(instance.apply("x"));
      out.add(privateReference.apply("y"));
      out.add(boxing.apply("four"));
      out.add(unboxingAndWidening.applyAsLong(7));
      out.add(primitives.applyAsInt(4, 2));
      out.add(privateStatic.apply(21));
      out.add(constructor.get());
      out.add(constructorWithArgument.apply("built").toString());
      out.add(unbound.apply("hello", 1));
      out.add(interfaceMethod.test("abc"));
      discardsResult.run();
      out.add(throwing.call());
      out.add(arrays.apply(new Object[3]));
      out.add(nested.get().get());
      out.add(constant == sameSite() ? "other site" : "other site");
      return out;
    }

    public static Supplier<String> sameSite() {
      return () -> "shared";
    }

    public Supplier<String> capturingSite() {
      return () -> prefix;
    }
  }

  /** A same-named private method in a subclass must not take over the lambda of its superclass. */
  public static class Base {
    private String name() {
      return "base";
    }

    public Supplier<String> named() {
      return this::name;
    }
  }

  public static class Derived extends Base {
    private String name() {
      return "derived";
    }

    public Supplier<String> derivedNamed() {
      return this::name;
    }
  }

  public static class SerializableSample {
    public Object lambda() {
      return (Supplier<String> & Serializable) () -> "serializable";
    }
  }

  private static byte[] bytes(Class<?> type) throws IOException {
    try (InputStream in = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
      return in.readAllBytes();
    }
  }

  private static Map<String, byte[]> classes(Class<?>... types) throws IOException {
    Map<String, byte[]> classes = new LinkedHashMap<>();
    for (Class<?> type : types) {
      classes.put(type.getName().replace('.', '/'), bytes(type));
    }
    return classes;
  }

  /** Defines the lowered classes; everything else comes from the test's own loader. */
  private static ClassLoader define(Map<String, byte[]> lowered) {
    return new ClassLoader(LambdaLoweringTest.class.getClassLoader()) {
      @Override
      protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        byte[] bytes = lowered.get(name.replace('.', '/'));
        if (bytes == null) {
          return super.loadClass(name, resolve);
        }
        synchronized (getClassLoadingLock(name)) {
          Class<?> loaded = findLoadedClass(name);
          return loaded != null ? loaded : defineClass(name, bytes, 0, bytes.length);
        }
      }
    };
  }

  private static int dynamicSites(byte[] bytes) {
    int[] count = {0};
    new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9) {
          @Override
          public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... arguments) {
            count[0]++;
          }
        };
      }
    }, 0);
    return count[0];
  }

  @Test
  void everyShapeGivesTheSameResultAndNoCallSiteIsLeft() throws Exception {
    Map<String, byte[]> original = classes(Samples.class);
    assertTrue(dynamicSites(original.values().iterator().next()) >= 17, "the fixture is compiled with invokedynamic");
    Map<String, byte[]> lowered = LambdaLowering.lower(original);
    for (Map.Entry<String, byte[]> entry : lowered.entrySet()) {
      assertEquals(0, dynamicSites(entry.getValue()), entry.getKey());
      assertTrue(((entry.getValue()[6] & 0xff) << 8 | (entry.getValue()[7] & 0xff)) <= 52
          || entry.getKey().endsWith("Samples"), entry.getKey() + " is written as Java 8 bytecode");
    }
    assertTrue(lowered.size() > 17, "one class per call site");
    Class<?> samples = define(lowered).loadClass(Samples.class.getName());
    Object instance = samples.getConstructor(String.class).newInstance("p-");
    assertEquals(new Samples("p-").results().toString(), samples.getMethod("results").invoke(instance).toString());
  }

  @Test
  void aLambdaThatCapturesNothingIsOneInstanceAndACapturingOneIsNot() throws Exception {
    Class<?> samples = define(LambdaLowering.lower(classes(Samples.class))).loadClass(Samples.class.getName());
    assertSame(samples.getMethod("sameSite").invoke(null), samples.getMethod("sameSite").invoke(null));
    Object instance = samples.getConstructor(String.class).newInstance("p");
    Object first = samples.getMethod("capturingSite").invoke(instance);
    assertNotSame(first, samples.getMethod("capturingSite").invoke(instance));
    assertEquals("p", ((Supplier<?>) first).get());
    assertFalse(first.getClass().getName().contains("/"), "an ordinary named class, not a hidden one");
    assertTrue(first.getClass().getName().startsWith(Samples.class.getName() + "$$L"), first.getClass().getName());
  }

  @Test
  void aPrivateMethodOfASubclassDoesNotReplaceTheSuperclassLambda() throws Exception {
    ClassLoader loader = define(LambdaLowering.lower(classes(Base.class, Derived.class)));
    Object derived = loader.loadClass(Derived.class.getName()).getConstructor().newInstance();
    assertEquals("base", ((Supplier<?>) loader.loadClass(Base.class.getName()).getMethod("named").invoke(derived)).get());
    assertEquals("derived", ((Supplier<?>) derived.getClass().getMethod("derivedNamed").invoke(derived)).get());
  }

  @Test
  void aSerializableLambdaFailsTheBuildAndNamesItsMethod() throws Exception {
    IllegalStateException refused =
        assertThrows(IllegalStateException.class, () -> LambdaLowering.lower(classes(SerializableSample.class)));
    assertTrue(refused.getMessage().contains("SerializableSample.lambda()"), refused.getMessage());
    assertTrue(refused.getMessage().contains("altMetafactory"), refused.getMessage());
  }
}
