import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.SimpleVerifier;

/**
 * Verifies the classes that RewrittenClasses wrote. It follows the code from jump to jump and does not read the frames,
 * which the JVM leaves out where it does not verify. Run it on the JDK that the classes come from. Java 8 source.
 *
 * <pre>VerifyRewritten NAMES DIRECTORY...</pre>
 */
public final class VerifyRewritten {
  private static final String AGENT = "io/ohmyrasp/agent/";

  /** What is wrong, and the directories where it is. */
  private static final Map<String, Set<String>> wrong = new TreeMap<String, Set<String>>();

  public static void main(String[] arguments) throws IOException {
    List<String> names = Files.readAllLines(Paths.get(arguments[0]), StandardCharsets.UTF_8);
    Map<String, Set<String>> callers = new TreeMap<String, Set<String>>();
    Map<String, Set<String>> checked = new TreeMap<String, Set<String>>();
    int directories = arguments.length - 1;
    int methods = 0;
    for (int i = 1; i <= directories; i++) {
      Path directory = Paths.get(arguments[i]);
      String way = directory.getFileName().toString();
      List<String> refused = Files.readAllLines(directory.resolve("refused.txt"), StandardCharsets.UTF_8);
      for (String each : refused) add(wrong, "the JVM refuses " + each, way);
      for (String name : names) {
        Path file = directory.resolve(name + ".class");
        if (!Files.exists(file)) {
          if (refused.isEmpty()) add(wrong, name + " was not checked", way);
          continue;
        }
        add(checked, name, way);
        ClassNode type = new ClassNode();
        new ClassReader(Files.readAllBytes(file)).accept(type, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        for (MethodNode method : type.methods) {
          methods++;
          String signature = name + '.' + method.name + method.desc;
          if (callsTheAgent(method)) add(callers, signature, way);
          String mistake = mistake(type, method);
          if (mistake != null) add(wrong, signature + " " + mistake, way);
        }
      }
    }

    Set<String> rewritten = new TreeSet<String>();
    for (Map.Entry<String, Set<String>> caller : callers.entrySet()) {
      String signature = caller.getKey();
      String name = signature.substring(0, signature.lastIndexOf('.', signature.indexOf('(')));
      rewritten.add(name);
      Set<String> without = new TreeSet<String>(checked.get(name));
      without.removeAll(caller.getValue());
      for (String way : without) add(wrong, signature + " calls the agent in another JVM and not here", way);
    }
    Set<String> untouched = new TreeSet<String>(names);
    untouched.removeAll(rewritten);
    System.out.println(rewritten.size() + " rewritten classes verified in " + directories + " JVMs, " + methods + " methods. Named and left as they are: " + untouched);
    for (Map.Entry<String, Set<String>> each : wrong.entrySet()) System.out.println("WRONG " + each.getKey() + "  <- " + each.getValue());
    if (untouched.size() * 3 > names.size()) {
      System.out.println("WRONG only " + rewritten.size() + " of " + names.size() + " classes call the agent: this check has too little to look at");
      System.exit(1);
    }
    System.exit(wrong.isEmpty() ? 0 : 1);
  }

  private static void add(Map<String, Set<String>> map, String key, String value) {
    Set<String> values = map.get(key);
    if (values == null) map.put(key, values = new TreeSet<String>());
    values.add(value);
  }

  private static boolean callsTheAgent(MethodNode method) {
    for (AbstractInsnNode each : method.instructions) if (each instanceof MethodInsnNode && ((MethodInsnNode) each).owner.startsWith(AGENT)) return true;
    return false;
  }

  /** @return what is wrong with the method, or null */
  private static String mistake(ClassNode type, MethodNode method) {
    if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return null;
    int stack = method.maxStack;
    int variables = method.maxLocals;
    try {
      new Analyzer<BasicValue>(new Types(type)).analyzeAndComputeMaxs(type.name, method);
    } catch (AnalyzerException mistake) {
      String at = mistake.node instanceof MethodInsnNode ? " (a call of " + ((MethodInsnNode) mistake.node).name + ")" : "";
      return mistake.getMessage().replaceAll("\\s+", " ") + at;
    }
    if (stack >= method.maxStack && variables >= method.maxLocals) return null;
    return "says that it needs " + stack + " places on the stack and " + variables + " for variables, and needs " + method.maxStack + " and " + method.maxLocals;
  }

  /** Knows the types of the JDK that this runs on. */
  private static final class Types extends SimpleVerifier {
    Types(ClassNode type) {
      super(Opcodes.ASM9, Type.getObjectType(type.name), type.superName == null ? null : Type.getObjectType(type.superName),
          interfaces(type), (type.access & Opcodes.ACC_INTERFACE) != 0);
    }

    private static List<Type> interfaces(ClassNode type) {
      List<Type> all = new ArrayList<Type>();
      for (String each : type.interfaces) all.add(Type.getObjectType(each));
      return all;
    }

    /** ASM looks for a class named int when a number stands where an object belongs. */
    @Override
    protected boolean isSubTypeOf(BasicValue value, BasicValue expected) {
      return value.isReference() == expected.isReference() && super.isSubTypeOf(value, expected);
    }
  }
}
