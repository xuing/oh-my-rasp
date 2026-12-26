package io.ohmyrasp.agent.asm;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * A module that is a list of methods. A line names a method, the hook to call and what to tell it. A star stands for any
 * letters at one end of a name, so that a copy of a library under another package is found as well. A line that names no
 * types is about every method of that name.
 */
abstract class HookTable implements HookModule {
  /** Something that a hook is told. */
  interface Operand {
    /** Whether it is what the method returns, which nobody knows before the end. */
    default boolean isResult() {
      return false;
    }

    /** Whether the method has it. The line does not count for a method that has not. */
    default boolean isIn(Target method) {
      return true;
    }

    void push(Target method, EntryAdvice code);
  }

  /** The object whose method it is. */
  static final Operand THIS = new Operand() {
    @Override
    public boolean isIn(Target method) {
      return !method.isStatic();
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.loadThis();
    }
  };

  /** What the method returns. It has to be told first. */
  static final Operand RESULT = new Operand() {
    @Override
    public boolean isResult() {
      return true;
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.dup();
    }
  };

  /** The same, and the method then returns what the hook gives back. It has to be told first. */
  static final Operand CHANGED = new Operand() {
    @Override
    public boolean isResult() {
      return true;
    }

    @Override
    public void push(Target method, EntryAdvice code) {}
  };

  /** The same for a line that does not say what the method returns. It is about those that return an object. */
  static final Operand OBJECT = new Operand() {
    @Override
    public boolean isResult() {
      return true;
    }

    @Override
    public boolean isIn(Target method) {
      return Type.getReturnType(method.descriptor()).getSort() >= Type.ARRAY;
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.dup();
    }
  };

  /** A field of the object. */
  record Field(String name, String descriptor) implements Operand {
    @Override
    public boolean isIn(Target method) {
      return method.type().declares(name + ' ' + descriptor);
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.loadThis();
      code.visitFieldInsn(Opcodes.GETFIELD, method.type().name(), name, descriptor);
    }
  }

  /** An argument by its type, which is written without the package. */
  record Argument(String type, boolean last) implements Operand {
    @Override
    public boolean isIn(Target method) {
      return place(method) >= 0;
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      code.loadArg(place(method));
    }

    /** The whole name of the type. */
    String typeIn(Target method) {
      return Type.getArgumentTypes(method.descriptor())[place(method)].getInternalName();
    }

    private int place(Target method) {
      Type[] arguments = Type.getArgumentTypes(method.descriptor());
      int found = -1;
      for (int i = 0; i < arguments.length && (last || found < 0); i++) {
        String name = arguments[i].getClassName();
        if (name.substring(name.lastIndexOf('.') + 1).equals(type)) found = i;
      }
      return found;
    }
  }

  /** The first or the last string among the arguments. One beside a reader, a stream or a file is only a name for that. */
  private record Text(Argument string) implements Operand {
    private static final Set<String> SOURCES = Set.of("Reader", "InputStream", "File", "Path", "PathType", "URI", "URL");

    @Override
    public boolean isIn(Target method) {
      for (String source : SOURCES) if (new Argument(source, false).isIn(method)) return false;
      return string.isIn(method);
    }

    @Override
    public void push(Target method, EntryAdvice code) {
      string.push(method, code);
    }
  }

  private record Line(String type, String method, boolean atEnd, String hook, List<Operand> told) {
    boolean isAbout(Target target) {
      if (!matches(type, target.type().name()) || !(method.indexOf('(') < 0 ? matches(method, target.name()) : method.equals(target.signature()))) return false;
      for (Operand each : told) if (!each.isIn(target)) return false;
      return true;
    }
  }

  private final Map<String, List<Line>> lines = new HashMap<>();
  private final List<Line> starred = new ArrayList<>();

  /**
   * Calls the hook before the method does anything. A constructor has called the one of its parent by then.
   *
   * @param told a number is an argument of the method, and a text is told as it stands
   */
  protected final void before(String method, String hook, Object... told) {
    line(method, false, hook, told);
  }

  /** Calls the hook when the method returns. It is not called when the method throws. */
  protected final void after(String method, String hook, Object... told) {
    line(method, true, hook, told);
  }

  private void line(String method, boolean atEnd, String hook, Object... told) {
    var operands = new ArrayList<Operand>();
    for (Object each : told) operands.add(operand(each));
    int name = method.indexOf('.');
    var line = new Line(method.substring(0, name), method.substring(name + 1), atEnd, hook, operands);
    if (line.type.indexOf('*') < 0) lines.computeIfAbsent(line.type, none -> new ArrayList<>()).add(line);
    else starred.add(line);
  }

  private static Operand operand(Object told) {
    if (told instanceof Integer argument) return (method, code) -> code.loadArg(argument);
    if (told instanceof String text) return (method, code) -> code.push(text);
    return (Operand) told;
  }

  /**
   * Methods of libraries that are given something to work with. Each line has the class, where the methods have it, and the
   * methods. It is {@code THIS}, the {@code FIRST} or the {@code LAST} string among the arguments, or an argument by its type.
   *
   * @param hook when it takes two values, a line starts with the first of them
   */
  protected final void given(String hook, String block) {
    boolean labelled = hook.endsWith("(Ljava/lang/String;Ljava/lang/Object;)V");
    for (String line : block.split("\n")) {
      List<String> words = List.of(line.trim().split(" +"));
      int type = labelled ? 1 : 0;
      Operand place = switch (words.get(type + 1)) {
        case "THIS" -> THIS;
        case "FIRST" -> new Text(new Argument("String", false));
        case "LAST" -> new Text(new Argument("String", true));
        default -> new Argument(words.get(type + 1), false);
      };
      for (String method : words.subList(type + 2, words.size())) {
        String target = words.get(type) + '.' + method;
        if (labelled) before(target, hook, words.get(0), place);
        else before(target, hook, place);
      }
    }
  }

  @Override
  public Set<String> types() {
    return lines.keySet();
  }

  @Override
  public boolean names(String className) {
    if (lines.containsKey(className)) return true;
    for (Line line : starred) if (matches(line.type, className)) return true;
    return false;
  }

  static boolean matches(String pattern, String name) {
    if (pattern.startsWith("*")) return name.endsWith(pattern.substring(1));
    return pattern.endsWith("*") ? name.startsWith(pattern.substring(0, pattern.length() - 1)) : name.equals(pattern);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!method.hasCode()) return visitor;
    for (Line line : lines.getOrDefault(method.type().name(), List.of())) if (line.isAbout(method)) visitor = call(line, method, visitor);
    for (Line line : starred) if (line.isAbout(method)) visitor = call(line, method, visitor);
    return visitor;
  }

  private static MethodVisitor call(Line line, Target method, MethodVisitor visitor) {
    List<Operand> told = line.told;
    if (!line.atEnd) {
      return new EntryAdvice(method, visitor) {
        @Override
        protected void onMethodEnter() {
          for (Operand each : told) each.push(method, this);
          invokeHook(line.hook);
        }
      };
    }
    Type[] types = Type.getArgumentTypes(line.hook.substring(line.hook.indexOf('(')));
    return new EntryAdvice(method, visitor) {
      private final int[] kept = new int[types.length];

      @Override
      protected void onMethodEnter() {
        for (int i = 0; i < types.length; i++) {
          if (told.get(i).isResult()) continue;
          told.get(i).push(method, this);
          kept[i] = keep(types[i]);
        }
      }

      @Override
      protected void onReturn() {
        for (int i = 0; i < types.length; i++) {
          if (told.get(i).isResult()) told.get(i).push(method, this);
          else loadLocal(kept[i]);
        }
        invokeHook(line.hook);
      }
    };
  }
}
