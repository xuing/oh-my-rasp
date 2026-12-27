package io.ohmyrasp.lowering;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.lowered.Lists;
import io.ohmyrasp.agent.lowered.Maps;
import io.ohmyrasp.agent.lowered.Paths;
import io.ohmyrasp.agent.lowered.Sets;
import io.ohmyrasp.agent.lowered.Strings;
import io.ohmyrasp.agent.lowered.Urls;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** On Java 8 the agent calls our classes where the source calls methods that came later. They have to do the same. */
class StandInsTest {
  private static final String TOOL = "xyz/wagyourtail/jvmdg/j9/stub/java_base/";

  @Test
  void theyDoWhatTheLibraryDoes() {
    for (int n = 0; n <= 12; n++) {
      Integer[] some = IntStream.range(0, n).boxed().toArray(Integer[]::new);
      assertEquals(List.of(some), Lists.of(some));
      assertEquals(Set.of(some), Sets.of(some));
    }
    assertEquals(List.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), Lists.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
    assertEquals(Set.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), Sets.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
    assertEquals(Map.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), Maps.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10));
    assertEquals(Map.of(), Maps.of());
    for (String text : List.of("", " ", "\t\n\u2003", " a ", "\u00a0", "\u3000", "\uD83D\uDE00")) {
      assertEquals(text.isBlank(), Strings.isBlank(text));
      assertEquals(text.repeat(3), Strings.repeat(text, 3));
      assertEquals(URLEncoder.encode(text, StandardCharsets.UTF_8), Urls.encode(text, StandardCharsets.UTF_8));
    }
    assertEquals("", Strings.repeat("a", 0));
    assertEquals(Path.of("/a", "b", "c"), Paths.of("/a", "b", "c"));
  }

  @Test
  void theyRefuseWhatTheLibraryRefuses() {
    assertThrows(NullPointerException.class, () -> Lists.of(1, null));
    assertThrows(NullPointerException.class, () -> Lists.copyOf(Arrays.asList(1, null)));
    assertThrows(NullPointerException.class, () -> Sets.of((Object) null));
    assertThrows(NullPointerException.class, () -> Maps.of(1, null));
    assertThrows(NullPointerException.class, () -> Maps.copyOf(new HashMap<>(java.util.Collections.singletonMap(1, null))));
    assertThrows(IllegalArgumentException.class, () -> Sets.of(1, 1));
    assertThrows(IllegalArgumentException.class, () -> Maps.of(1, 2, 1, 3));
    assertThrows(IllegalArgumentException.class, () -> Strings.repeat("a", -1));
    assertThrows(UnsupportedOperationException.class, () -> Lists.of(1).add(2));
    assertThrows(UnsupportedOperationException.class, () -> Sets.of(1).add(2));
    assertThrows(UnsupportedOperationException.class, () -> Maps.of(1, 2).put(3, 4));
  }

  /** Whoever changes the collection later does not change the copy. */
  @Test
  void aCopyStaysAsItIs() {
    List<Integer> list = new ArrayList<>(List.of(1));
    Map<Integer, Integer> map = new HashMap<>(Map.of(1, 2));
    Integer[] some = {1};
    List<Integer> of = Lists.of(some);
    List<Integer> copy = Lists.copyOf(list);
    Map<Integer, Integer> copied = Maps.copyOf(map);
    list.add(2);
    map.put(3, 4);
    some[0] = 5;
    assertEquals(List.of(List.of(1), List.of(1)), List.of(of, copy));
    assertEquals(Map.of(1, 2), copied);
  }

  @Test
  void aCallGoesToOurClass() throws IOException {
    Map<String, byte[]> done = StandIns.use(Map.of("A", calls(TOOL + "J_U_List", "of", "(Ljava/lang/Object;)Ljava/util/List;")), ours("Lists"));
    assertEquals(List.of("io/ohmyrasp/agent/lowered/Lists.of(Ljava/lang/Object;)Ljava/util/List;"), called(done.get("A")));
    assertTrue(done.containsKey("io/ohmyrasp/agent/lowered/Lists"));
  }

  /** The build stops, or the agent would fail on Java 8 when it comes to that line. */
  @Test
  void aMethodThatNobodyHasWrittenStopsTheBuild() throws IOException {
    for (byte[] type : List.of(calls(TOOL + "J_U_List", "reversed", "(Ljava/util/List;)Ljava/util/List;"), calls(TOOL + "J_L_Math", "clamp", "(JII)I"))) {
      Map<String, byte[]> ours = ours("Lists");
      String said = assertThrows(IllegalStateException.class, () -> StandIns.use(Map.of("A", type), ours)).getMessage();
      assertTrue(said.contains("A") && (said.contains("reversed") || said.contains("J_L_Math")), said);
    }
  }

  private static Map<String, byte[]> ours(String name) throws IOException {
    String type = "io/ohmyrasp/agent/lowered/" + name;
    try (InputStream in = Lists.class.getResourceAsStream('/' + type + ".class")) {
      return Map.of(type, in.readAllBytes());
    }
  }

  /** A class with a method that makes this call and drops what it gets. */
  private static byte[] calls(String owner, String name, String descriptor) {
    var writer = new ClassWriter(0);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "A", null, "java/lang/Object", null);
    MethodVisitor method = writer.visitMethod(Opcodes.ACC_STATIC, "a", "()V", null, null);
    method.visitMethodInsn(Opcodes.INVOKESTATIC, owner, name, descriptor, false);
    method.visitEnd();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static List<String> called(byte[] type) {
    var calls = new ArrayList<String>();
    new ClassReader(type).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String types, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9) {
          @Override
          public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            calls.add(owner + '.' + name + descriptor);
          }
        };
      }
    }, 0);
    return calls;
  }
}
