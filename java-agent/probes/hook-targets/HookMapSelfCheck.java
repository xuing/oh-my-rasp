import io.ohmyrasp.agent.shaded.asm.ClassWriter;
import io.ohmyrasp.agent.shaded.asm.MethodVisitor;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * What HookMap counts, on classes made here: the rules the recorded map rests on, checked before the
 * real run so that a change to them fails by name and not as a silent change of the map.
 *
 * <pre>java -cp &lt;this class&gt;:&lt;HookMap&gt;:&lt;agent jar&gt; HookMapSelfCheck</pre>
 */
public final class HookMapSelfCheck {
  private static final String HOOKS = "io/ohmyrasp/agent/Hooks";

  private interface Body { void emit(MethodVisitor m); }

  /** A class whose static method m()V has the given body. */
  private static byte[] classWith(String name, Body body) {
    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, name, null, "java/lang/Object", null);
    MethodVisitor m = writer.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "m", "()V", null, null);
    m.visitCode();
    body.emit(m);
    m.visitInsn(Opcodes.RETURN);
    m.visitMaxs(0, 0);
    m.visitEnd();
    return writer.toByteArray();
  }

  private static Body calls(final int times, final String method) {
    return new Body() {
      public void emit(MethodVisitor m) {
        for (int i = 0; i < times; i++) m.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, method, "()V", false);
      }
    };
  }

  /** The sequence the EL, JEXL and OSGi servlet hooks emit; `without` names the call to leave out. */
  private static Body reflective(final String without, final int times) {
    return new Body() {
      public void emit(MethodVisitor m) {
        for (int i = 0; i < times; i++) {
          m.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/ClassLoader", "getSystemClassLoader", "()Ljava/lang/ClassLoader;", false);
          m.visitLdcInsn("io.ohmyrasp.agent.Hooks");
          if (!"loadClass".equals(without)) {
            m.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/ClassLoader", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;", false);
          }
          m.visitLdcInsn("beforeHook");
          m.visitInsn(Opcodes.ICONST_0);
          m.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Class");
          if (!"getMethod".equals(without)) {
            m.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Class", "getMethod", "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", false);
          }
          m.visitInsn(Opcodes.ACONST_NULL);
          m.visitInsn(Opcodes.ICONST_0);
          m.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
          if (!"invoke".equals(without)) {
            m.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/reflect/Method", "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
          }
          m.visitInsn(Opcodes.POP);
        }
      }
    };
  }

  private static void check(boolean condition, String what) {
    if (!condition) throw new AssertionError("HookMap self-check failed: " + what);
  }

  private static int total(Map<String, Map<String, Integer>> gained) {
    int sum = 0;
    for (Map<String, Integer> method : gained.values()) for (int n : method.values()) sum += n;
    return sum;
  }

  private static void counts() {
    byte[] none = classWith("C", calls(0, "x"));
    check(total(HookMap.gains(none, classWith("C", calls(1, "x")))) == 1, "one call is one");
    check(total(HookMap.gains(none, classWith("C", calls(2, "x")))) == 2, "two calls to the same agent method are two");
    check(total(HookMap.gains(classWith("C", calls(2, "x")), classWith("C", calls(1, "x")))) == 0, "losing a call is not a gain");
    check(total(HookMap.gains(classWith("C", calls(1, "x")), classWith("C", calls(2, "x")))) == 1, "a hook added to a method that already called the agent counts");
    check(!HookMap.gains(none, classWith("C", calls(1, "x"))).equals(HookMap.gains(none, classWith("C", calls(2, "x")))),
        "one call and two calls must differ in the map");
  }

  private static void reflection() {
    byte[] none = classWith("C", calls(0, "x"));
    check(total(HookMap.gains(none, classWith("C", reflective("", 1)))) == 1, "the reflective sequence is one call");
    check(total(HookMap.gains(none, classWith("C", reflective("", 2)))) == 2, "two reflective sequences are two calls");
    for (String missing : new String[] {"loadClass", "getMethod", "invoke"}) {
      check(total(HookMap.gains(none, classWith("C", reflective(missing, 1)))) == 0,
          "the class and method constants without " + missing + " are not a hook");
    }
    Map<String, Map<String, Integer>> gained = HookMap.gains(none, classWith("C", reflective("", 1)));
    check(gained.get("m ()V").containsKey("io/ohmyrasp/agent/Hooks.beforeHook (reflective)"), "the reflective hook names its method");
  }

  private static Map<String, Map<String, Integer>> gained(String callee, int calls) {
    Map<String, Integer> callees = new TreeMap<String, Integer>();
    callees.put(callee, calls);
    Map<String, Map<String, Integer>> method = new TreeMap<String, Map<String, Integer>>();
    method.put("m ()V", callees);
    return method;
  }

  private static void attribution() {
    Map<String, Map<String, Map<String, Integer>>> alone = new TreeMap<String, Map<String, Map<String, Integer>>>();
    alone.put("(shared visitors)", gained("A.c", 1));
    alone.put("Module", gained("A.c", 2));      // alone it makes one call more than the empty registry does
    alone.put("Other", gained("A.d", 1));
    TreeSet<String> rows = new TreeSet<String>();
    HookMap.attribute(rows, "lib 1 C ", "m ()V", "A.c", 2, alone);
    check(rows.size() == 2 && rows.contains("lib 1 C m ()V -> A.c @ (shared visitors)") && rows.contains("lib 1 C m ()V -> A.c @ Module"),
        "a module call with the callee of a shared call is its own row: " + rows);
  }

  public static void main(String[] args) throws Exception {
    counts();
    reflection();
    attribution();
    System.out.println("HookMap self-check ok");
  }
}
