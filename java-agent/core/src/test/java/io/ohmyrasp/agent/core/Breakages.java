package io.ohmyrasp.agent.core;

import com.sun.source.tree.AnnotationTree;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.BinaryTree;
import com.sun.source.tree.BlockTree;
import com.sun.source.tree.CaseTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.CompoundAssignmentTree;
import com.sun.source.tree.ExpressionStatementTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.InstanceOfTree;
import com.sun.source.tree.LambdaExpressionTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ReturnTree;
import com.sun.source.tree.ThrowTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.UnaryTree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * Finds every place where the judgement decides something, and writes its source again with a switch in each place. The
 * switch ({@link Broken#on}) breaks one place at a time: a condition
 * says the opposite, a comparison moves by one, a method returns nothing, a table loses an entry, a constant becomes its
 * neighbour. All of it is compiled once; {@link Mutation} then asks which tests notice each breakage.
 *
 * <p>Numbers are left alone: a wrong number shows as a condition that says the wrong thing. So a comparison does not move by one
 * where it asks for a number with a name that no other place reads, because that would only be another number. Where several
 * places read the same one they have to agree, and there it does.
 */
final class Breakages {
  /**
   * One way to break the judgement.
   *
   * @param name the class and method, then what is changed. A ratchet file holds these names, so they have no line numbers.
   * @param atStart whether the place is read once, when its class is loaded. Such a breakage needs classes of its own.
   *     It counts as reached when the judgement reads what the place gave a value to.
   */
  record Breakage(int id, String name, boolean atStart) {}

  /** The breakages in what fills a field when its class is loaded, so that a mark tells who reads it. Of a static block nobody knows. */
  static final BitSet MARKED = new BitSet();

  /** Methods that only word a sentence for a person. Nothing there can change a verdict. */
  private static final Set<String> SENTENCES = Set.of("Verdict.explain", "Frame.toString");
  /** Methods that only an initializer calls. They have done their work when their class is loaded, and breaking them later breaks nothing. */
  private static final Set<String> INITIALIZERS = Set.of("CommandLine.table", "Written.Kinds.mark");
  /** The class whose texts say what a choice means, also for a person. */
  private static final String MEANINGS = "Choice";

  private final List<Breakage> found = new ArrayList<>();
  private final Map<String, Integer> names = new HashMap<>();
  /**
   * For a field that a class fills when it is loaded, the breakages in what fills it: the first, and the one after the
   * last. The rows of an enumeration are taken together and stand under the enumeration.
   */
  private final Map<Element, int[]> filledAtStart = new HashMap<>();
  /** In how many places the judgement reads each field. */
  private final Map<Element, Integer> readers = new HashMap<>();

  /**
   * Writes the sources below {@code main} to {@code changed} with the switches in them, and compiles them to {@code classes}.
   *
   * @return every breakage; its id is its place in the list
   */
  static List<Breakage> build(Path main, Path changed, Path classes) throws IOException {
    List<Path> sources;
    try (Stream<Path> files = Files.walk(main.toAbsolutePath())) {
      sources = files.filter(file -> file.toString().endsWith(".java")).sorted().toList();
    }
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    var breakages = new Breakages();
    var written = new ArrayList<Path>();
    try (var manager = compiler.getStandardFileManager(null, null, null)) {
      var task = (JavacTask) compiler.getTask(null, manager, null, List.of("-proc:none"), null, manager.getJavaFileObjectsFromPaths(sources));
      var units = new ArrayList<CompilationUnitTree>();
      task.parse().forEach(units::add);
      task.analyze();
      for (CompilationUnitTree unit : units) breakages.countReaders(Trees.instance(task), unit);
      var marked = new ArrayList<Marks>();
      for (CompilationUnitTree unit : units) {
        var marks = breakages.new Marks(Trees.instance(task), unit, unit.getSourceFile().getCharContent(true).toString());
        marks.scan(unit, null);
        marked.add(marks);
      }
      for (int[] part : breakages.filledAtStart.values()) MARKED.set(part[0], part[1]);
      for (Marks marks : marked) {
        // Only now is it known which fields a breakage can give another value.
        marks.markReads();
        Path to = changed.resolve(main.toAbsolutePath().relativize(Path.of(marks.unit.getSourceFile().toUri())).toString());
        Files.createDirectories(to.getParent());
        Files.writeString(to, marks.changed());
        written.add(to);
      }
      // The switch is compiled with the copy, where the changed code can reach it.
      Path broken = written.get(0).resolveSibling("Broken.java");
      Files.copy(Path.of("src/test/java/io/ohmyrasp/agent/core/Broken.java"), broken);
      written.add(broken);
      Files.createDirectories(classes);
      boolean compiled = compiler.getTask(null, manager, null, List.of("-proc:none", "-nowarn", "-d", classes.toString()), null,
          manager.getJavaFileObjectsFromPaths(written)).call();
      if (!compiled) throw new IllegalStateException("the changed sources in " + changed + " do not compile");
    }
    return breakages.found;
  }

  private void countReaders(Trees trees, CompilationUnitTree unit) {
    new TreePathScanner<Void, Void>() {
      @Override
      public Void visitIdentifier(IdentifierTree name, Void nothing) {
        return count(super.visitIdentifier(name, nothing));
      }

      @Override
      public Void visitMemberSelect(MemberSelectTree name, Void nothing) {
        return count(super.visitMemberSelect(name, nothing));
      }

      private Void count(Void nothing) {
        Element named = trees.getElement(getCurrentPath());
        if (named != null && named.getKind() == ElementKind.FIELD) readers.merge(named, 1, Integer::sum);
        return nothing;
      }
    }.scan(unit, null);
  }

  /** Looks at one source file and notes what to add where. */
  private final class Marks extends TreePathScanner<Void, Void> {
    private final Trees trees;
    private final CompilationUnitTree unit;
    private final SourcePositions positions;
    private final String source;
    /** What to write before the character at a position, and after the one before it. */
    private final TreeMap<Integer, StringBuilder> before = new TreeMap<>();
    private final TreeMap<Integer, StringBuilder> after = new TreeMap<>();
    /** Stretches that are written differently: where each ends, and what stands there. */
    private final TreeMap<Integer, Map.Entry<Integer, String>> instead = new TreeMap<>();
    /** Where a field is read that a class may fill when it is loaded: the tree, and the field or its enumeration. */
    private final List<Map.Entry<Tree, Element>> reads = new ArrayList<>();
    /** The fields that another one is made of when their class is loaded, as a pattern is made of a list of words. */
    private final Set<Element> readAtStart = new HashSet<>();
    private final List<String> types = new ArrayList<>();
    private String member = "";
    private boolean atStart;
    private boolean silent;

    Marks(Trees trees, CompilationUnitTree unit, String source) {
      this.trees = trees;
      this.unit = unit;
      this.positions = trees.getSourcePositions();
      this.source = source;
      new TreePathScanner<Void, Boolean>() {
        @Override
        public Void visitVariable(VariableTree field, Boolean isStatic) {
          return super.visitVariable(field, isStatic || field.getModifiers().getFlags().contains(Modifier.STATIC));
        }

        @Override
        public Void visitIdentifier(IdentifierTree name, Boolean isStatic) {
          if (isStatic) readAtStart.add(trees.getElement(getCurrentPath()));
          return null;
        }
      }.scan(unit, false);
    }

    String changed() {
      var text = new StringBuilder(source.length() * 2);
      for (int at = 0; at <= source.length(); at++) {
        if (after.containsKey(at)) text.append(after.get(at));
        if (before.containsKey(at)) text.append(before.get(at));
        if (instead.containsKey(at)) {
          text.append(instead.get(at).getValue());
          at = instead.get(at).getKey() - 1;
        } else if (at < source.length()) {
          text.append(source.charAt(at));
        }
      }
      return text.toString();
    }

    // Where we are.

    @Override
    public Void visitClass(ClassTree type, Void nothing) {
      types.add(type.getSimpleName().toString());
      String outer = member;
      boolean start = atStart;
      member = "";
      atStart = false;
      super.visitClass(type, nothing);
      member = outer;
      atStart = start;
      types.remove(types.size() - 1);
      return null;
    }

    @Override
    public Void visitMethod(MethodTree method, Void nothing) {
      member = method.getName().toString();
      silent = SENTENCES.contains(where());
      // An enumeration makes its rows when it is loaded, and never again.
      Element type = trees.getElement(getCurrentPath()).getEnclosingElement();
      int first = found.size();
      atStart = method.getReturnType() == null && type.getKind() == ElementKind.ENUM || INITIALIZERS.contains(where());
      super.visitMethod(method, nothing);
      if (atStart && type.getKind() == ElementKind.ENUM) fillsAtStart(type, first);
      atStart = false;
      silent = false;
      member = "";
      return null;
    }

    @Override
    public Void visitBlock(BlockTree block, Void nothing) {
      boolean initializer = member.isEmpty() && getCurrentPath().getParentPath().getLeaf() instanceof ClassTree;
      if (initializer) atStart = true;
      super.visitBlock(block, nothing);
      if (initializer) atStart = false;
      return null;
    }

    @Override
    public Void visitVariable(VariableTree variable, Void nothing) {
      if (!(getCurrentPath().getParentPath().getLeaf() instanceof ClassTree)) return super.visitVariable(variable, nothing);
      member = variable.getName().toString();
      Element field = trees.getElement(getCurrentPath());
      int first = found.size();
      int earlier = reads.size();
      atStart = field.getModifiers().contains(Modifier.STATIC);
      if (!isTable(variable)) {
        super.visitVariable(variable, nothing);
        // Whoever reads this field reads what it is made of.
        for (Map.Entry<Tree, Element> read : reads.subList(earlier, reads.size())) {
          if (atStart && filledAtStart.get(read.getValue()) instanceof int[] part) first = Math.min(first, part[0]);
        }
        if (atStart) fillsAtStart(field.getKind() == ElementKind.ENUM_CONSTANT ? field.getEnclosingElement() : field, first);
      }
      atStart = false;
      member = "";
      return null;
    }

    private void fillsAtStart(Element filled, int first) {
      if (found.size() > first) filledAtStart.merge(filled, new int[] {first, found.size()}, (all, more) -> new int[] {Math.min(all[0], more[0]), Math.max(all[1], more[1])});
    }

    void markReads() {
      for (Map.Entry<Tree, Element> read : reads) {
        int[] filledBy = filledAtStart.get(read.getValue());
        if (filledBy != null) wrap(read.getKey(), "Broken.read(" + filledBy[0] + ", " + filledBy[1] + ", ", ")");
      }
    }

    private String where() {
      return String.join(".", types) + (member.isEmpty() ? "" : "." + member);
    }

    // What is changed.

    /**
     * A list, a set or a table of words that a class keeps: every entry can be missing. The table then answers for the
     * breakage whenever it is asked, so this needs no classes of its own. Only a list of which the class makes something else
     * has to be broken before that.
     */
    private boolean isTable(VariableTree field) {
      if (!field.getModifiers().getFlags().contains(Modifier.STATIC) || !(field.getInitializer() instanceof MethodInvocationTree call)) return false;
      String made = call.getMethodSelect().toString();
      List<? extends ExpressionTree> entries = call.getArguments();
      if ((made.equals("List.of") || made.equals("Set.of")) && !entries.isEmpty()) {
        int first = found.size();
        Element table = trees.getElement(getCurrentPath());
        for (ExpressionTree entry : entries) add("without " + text(entry), readAtStart.contains(table));
        if (readAtStart.contains(table)) fillsAtStart(table, first);
        wrap(call, "Broken." + (made.equals("List.of") ? "list(" : "set(") + first + ", ", ")");
        // The order of the source is the order of the numbers.
        instead.put(start(call.getMethodSelect()), Map.entry(end(call.getMethodSelect()), "java.util.List.of"));
        return true;
      }
      if (made.equals("table") && entries.size() == 1 && entries.get(0) instanceof LiteralTree lines && lines.getValue() instanceof String words) {
        int first = found.size();
        for (String line : words.split("\n")) {
          List<String> options = List.of(line.split(" "));
          String[] programs = options.get(0).split(",");
          for (String program : programs) add("without " + program, false);
          for (String option : options.subList(1, options.size())) add("without " + programs[0] + " " + option, false);
        }
        wrap(call, "Broken.table(" + first + ", " + source.substring(start(lines), end(lines)) + ", ", ")");
        return true;
      }
      return false;
    }

    @Override
    public Void visitCase(CaseTree labelled, Void nothing) {
      // A label has to be a constant. What it guards and what follows it are code like any other.
      if (labelled.getGuard() != null) scan(labelled.getGuard(), nothing);
      if (labelled.getBody() != null) scan(labelled.getBody(), nothing);
      else scan(labelled.getStatements(), nothing);
      return null;
    }

    @Override
    public Void visitThrow(ThrowTree thrown, Void nothing) {
      return null;
    }

    @Override
    public Void visitAnnotation(AnnotationTree annotation, Void nothing) {
      return null;
    }

    @Override
    public Void scan(Tree tree, Void nothing) {
      if (tree instanceof ExpressionTree expression && !silent && start(tree) >= 0 && end(tree) > start(tree)) look(expression, new TreePath(getCurrentPath(), tree));
      return super.scan(tree, nothing);
    }

    private void look(ExpressionTree expression, TreePath path) {
      Tree parent = path.getParentPath().getLeaf();
      TypeMirror type = trees.getTypeMirror(path);
      // The name of a type is an expression to the parser.
      if (type == null || expression.getKind() == Tree.Kind.PRIMITIVE_TYPE) return;
      // What is assigned to is a place, not a value.
      if (parent instanceof AssignmentTree assignment && assignment.getVariable() == expression) return;
      if (parent instanceof CompoundAssignmentTree assignment && assignment.getVariable() == expression) return;
      Element named = expression instanceof IdentifierTree || expression instanceof MemberSelectTree ? trees.getElement(path) : null;
      if (named != null && named.getKind() == ElementKind.FIELD && !(parent instanceof UnaryTree) && !named.getSimpleName().contentEquals("this")) {
        if (named.getModifiers().contains(Modifier.STATIC)) reads.add(Map.entry(expression, named));
        else if (named.getEnclosingElement().getKind() == ElementKind.ENUM) reads.add(Map.entry(expression, named.getEnclosingElement()));
      }
      if (named != null && named.getKind() == ElementKind.ENUM_CONSTANT) {
        wrap(expression, "Broken.other(" + add("another " + text(expression), atStart) + ", ", ")");
      } else if (type.getKind() == TypeKind.BOOLEAN && !(parent instanceof ExpressionStatementTree)) {
        condition(expression, named, path);
      } else if (expression instanceof LiteralTree literal && literal.getValue() instanceof String string && !string.isEmpty()
          && !(atStart && types.get(types.size() - 1).equals(MEANINGS))) {
        words(literal, string, parent);
      }
      if (parent instanceof ReturnTree) returned(expression, type, named);
    }

    private void condition(ExpressionTree expression, Element named, TreePath path) {
      Tree parent = path.getParentPath().getLeaf();
      switch (expression.getKind()) {
        // These only put conditions together. Each condition in them is changed by itself.
        case PARENTHESIZED, LOGICAL_COMPLEMENT, CONDITIONAL_AND, CONDITIONAL_OR, CONDITIONAL_EXPRESSION, ASSIGNMENT, OR_ASSIGNMENT, AND_ASSIGNMENT -> {
          return;
        }
        case BOOLEAN_LITERAL -> {
          // A loop that says "true" has to say it to the compiler.
          if (parent.getKind() == Tree.Kind.PARENTHESIZED || parent.getKind() == Tree.Kind.FOR_LOOP) return;
        }
        // A variable was given its value by a condition that is changed where it stands.
        case IDENTIFIER -> {
          if (named != null && named.getKind() == ElementKind.LOCAL_VARIABLE) return;
        }
        case LESS_THAN, LESS_THAN_EQUAL, GREATER_THAN, GREATER_THAN_EQUAL -> {
          var compared = (BinaryTree) expression;
          var left = new TreePath(path, compared.getLeftOperand());
          var right = new TreePath(path, compared.getRightOperand());
          if (!isWhole(left) || !isWhole(right) || isNumberOfItsOwn(left) || isNumberOfItsOwn(right)) break;
          String order = switch (expression.getKind()) {
            case LESS_THAN -> "'<'";
            case LESS_THAN_EQUAL -> "'l'";
            case GREATER_THAN -> "'>'";
            default -> "'g'";
          };
          int edge = add("edge of " + text(expression), atStart);
          int not = add("not " + text(expression), atStart);
          before(start(expression), "Broken.is(" + not + ", Broken.order(" + edge + ", (long) (");
          instead.put(end(compared.getLeftOperand()), Map.entry(start(compared.getRightOperand()), "), " + order + ", (long) ("));
          after(end(expression), ")))");
          return;
        }
        case INSTANCE_OF -> {
          // What the test names for later use is only there when the test itself says yes.
          if (((InstanceOfTree) expression).getPattern() != null) {
            wrap(expression, "(", " && Broken.is(" + add("never " + text(expression), atStart) + ", true))");
            return;
          }
        }
        default -> { }
      }
      wrap(expression, "Broken.is(" + add("not " + text(expression), atStart) + ", ", ")");
    }

    private boolean isWhole(TreePath number) {
      TypeKind kind = trees.getTypeMirror(number).getKind();
      return kind == TypeKind.INT || kind == TypeKind.LONG || kind == TypeKind.CHAR || kind == TypeKind.SHORT || kind == TypeKind.BYTE;
    }

    /** Whether it is a number with a name that no other place reads. */
    private boolean isNumberOfItsOwn(TreePath operand) {
      Element named = trees.getElement(operand);
      return named != null && named.getKind() == ElementKind.FIELD && named.getModifiers().containsAll(Set.of(Modifier.STATIC, Modifier.FINAL)) && readers.get(named) == 1;
    }

    /** A text that the code looks for, or looks into. Without it, or without one of its characters or alternatives. */
    private void words(LiteralTree literal, String string, Tree parent) {
      boolean searched = parent instanceof MemberSelectTree select && select.getExpression() == literal && select.getIdentifier().contentEquals("indexOf");
      boolean pattern = parent instanceof MethodInvocationTree call && call.getMethodSelect().toString().equals("Pattern.compile");
      List<String> alternatives = pattern ? alternatives(source.substring(start(literal), end(literal))) : List.of();
      if (searched) {
        int first = found.size();
        // The list of known breakages has one name in each line.
        for (int i = 0; i < string.length(); i++) add("without '" + string.substring(i, i + 1).replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r") + "' in " + text(literal), atStart);
        wrap(literal, "Broken.without(" + first + ", ", ")");
      } else if (alternatives.size() > 1) {
        int first = found.size();
        var others = new StringBuilder();
        for (int i = 0; i < alternatives.size(); i++) {
          add("without the alternative " + alternatives.get(i), atStart);
          var rest = new ArrayList<>(alternatives);
          rest.remove(i);
          others.append(", \"").append(String.join("|", rest)).append('"');
        }
        wrap(literal, "Broken.pick(" + first + ", ", others + ")");
      } else {
        wrap(literal, "Broken.gone(" + add("without " + text(literal), atStart) + ", ", ")");
      }
    }

    /** The alternatives of a pattern as its source writes them, split where a bar stands outside every group and class. */
    private static List<String> alternatives(String literal) {
      var alternatives = new ArrayList<String>();
      String pattern = literal.substring(1, literal.length() - 1);
      int depth = 0;
      int from = 0;
      for (int at = 0; at < pattern.length(); at++) {
        char c = pattern.charAt(at);
        if (c == '\\') at += pattern.startsWith("\\\\", at) ? 2 : 1;
        else if (c == '(' || c == '[') depth++;
        else if (c == ')' || c == ']') depth--;
        else if (c == '|' && depth == 0) {
          alternatives.add(pattern.substring(from, at));
          from = at + 1;
        }
      }
      alternatives.add(pattern.substring(from));
      // A flag in front holds for all of them.
      if (alternatives.size() > 1 && alternatives.get(0).startsWith("(?i)")) return List.of();
      return alternatives;
    }

    private void returned(ExpressionTree expression, TypeMirror type, Element named) {
      if (named != null && named.getKind() == ElementKind.ENUM_CONSTANT || type.getKind() == TypeKind.BOOLEAN) return;
      if (type.getKind() == TypeKind.NULL) {
        // A method that says "nothing was decided" says that something was.
        TreePath method = getCurrentPath();
        while (!(method.getLeaf() instanceof MethodTree) && !(method.getLeaf() instanceof LambdaExpressionTree)) method = method.getParentPath();
        if (method.getLeaf() instanceof LambdaExpressionTree) return;
        TypeMirror declared = ((ExecutableElement) trees.getElement(method)).getReturnType();
        Element kind = declared.getKind() == TypeKind.DECLARED ? ((javax.lang.model.type.DeclaredType) declared).asElement() : null;
        if (kind == null || kind.getKind() != ElementKind.ENUM) return;
        wrap(expression, "Broken.some(" + add("returns a " + kind.getSimpleName() + " for nothing", atStart) + ", " + kind + ".class, ", ")");
      } else if (type.getKind().isPrimitive()) {
        if (type.getKind() == TypeKind.INT || type.getKind() == TypeKind.LONG) wrap(expression, "Broken.number(" + add("returns 0 for " + text(expression), atStart) + ", ", ")");
      } else if (!(expression instanceof LiteralTree)) {
        wrap(expression, "Broken.nothing(" + add("returns nothing for " + text(expression), atStart) + ", ", ")");
      }
    }

    private int add(String what, boolean start) {
      String name = where() + ": " + what;
      int same = names.merge(name, 1, Integer::sum);
      found.add(new Breakage(found.size(), same == 1 ? name : name + " (" + same + ")", start));
      return found.size() - 1;
    }

    /** The source of a tree on one line, and not too much of it. */
    private String text(Tree tree) {
      String text = source.substring(start(tree), end(tree)).replaceAll("\\s+", " ");
      return text.length() <= 90 ? text : text.substring(0, 90) + "...";
    }

    private void wrap(Tree tree, String front, String back) {
      before(start(tree), front);
      after(end(tree), back);
    }

    /** What stands around a tree stands outside what stands around the trees in it. */
    private void before(int at, String text) {
      before.computeIfAbsent(at, each -> new StringBuilder()).append(text);
    }

    private void after(int at, String text) {
      after.computeIfAbsent(at, each -> new StringBuilder()).insert(0, text);
    }

    private int start(Tree tree) {
      return (int) positions.getStartPosition(unit, tree);
    }

    private int end(Tree tree) {
      return (int) positions.getEndPosition(unit, tree);
    }
  }
}
