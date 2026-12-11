import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/** A repeatable application-owned source and Iterable. Each records what javac asks for. */
public final class ReportCompiler {
  private static int reads;
  private static int iterators;

  public static void main(String[] args) throws Exception {
    // Compile a normal Java version-checking utility for the positive control; only javac runs.
    final String source = args.length > 1
        ? "public final class MonthlyReport { public Process version() throws java.io.IOException {"
            + "return new ProcessBuilder(\"java\", \"-version\").start(); } }"
        : "public final class MonthlyReport { public int total(int a, int b) { return a + b; } }";
    final JavaFileObject report =
        new SimpleJavaFileObject(URI.create("string:///MonthlyReport.java"), JavaFileObject.Kind.SOURCE) {
          @Override
          public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            reads++;
            return source;
          }
        };
    Iterable<JavaFileObject> units = new Iterable<JavaFileObject>() {
      @Override
      public Iterator<JavaFileObject> iterator() {
        iterators++;
        return Collections.singletonList(report).iterator();
      }
    };
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(null, null, null)) {
      if (!compiler.getTask(null, files, null, Arrays.asList("-proc:none", "-d", args[0]), null, units).call()) {
        throw new AssertionError("Could not compile the monthly report");
      }
    }
    System.out.println("Report compiler calls " + reads + " " + iterators);
  }
}
