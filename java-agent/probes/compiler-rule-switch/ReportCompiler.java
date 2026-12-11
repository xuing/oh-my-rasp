import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.stream.Stream;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/** A repeatable application-owned source and Iterable. Each records what javac asks for. */
public final class ReportCompiler {
  private static int reads;
  private static int iterators;

  public static final class ReportRequest {
    public String getMethod() { return "GET"; }
    public String getRequestURI() { return "/billing/compile"; }
    public String getQueryString() { return ""; }
    public java.util.Map<String, String[]> getParameterMap() { return Collections.emptyMap(); }
    public java.util.Enumeration<String> getHeaderNames() { return Collections.enumeration(Collections.<String>emptyList()); }
    public String getHeader(String key) { return null; }
  }

  public static void main(String[] args) throws Exception {
    // Compile a normal Java version-checking utility for the positive control; only javac runs.
    boolean checkVersion = Arrays.asList(args).contains("version");
    boolean expectDenial = Arrays.asList(args).contains("expect-denial");
    final String source = checkVersion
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
    final Stream<JavaFileObject> stream = Arrays.asList(args).contains("single") ? Stream.of(report) : null;
    Iterable<JavaFileObject> units = new Iterable<JavaFileObject>() {
      @Override
      public Iterator<JavaFileObject> iterator() {
        iterators++;
        return stream == null ? Collections.singletonList(report).iterator() : stream.iterator();
      }
    };
    Class<?> hooks = null;
    boolean primary = "primary".equals(System.getProperty("ohmyrasp.agent.line"));
    if (expectDenial) {
      String line = System.getProperty("ohmyrasp.agent.line");
      if (primary) {
        hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
        hooks.getMethod("enterHttpRequest", Object.class, Object.class).invoke(null, new ReportRequest(), null);
      } else {
        hooks = Class.forName("io.ohmyrasp.agent." + line + ".Java" + line.substring(4) + "RaspHooks");
        hooks.getMethod("beforeHttpRequest", Object.class).invoke(null, new ReportRequest());
      }
    }
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(null, null, null)) {
      if (!compiler.getTask(null, files, null, Arrays.asList("-proc:none", "-d", args[0]), null, units).call()) {
        throw new AssertionError("Could not compile the monthly report");
      }
      if (expectDenial) throw new AssertionError("The report compilation should have been denied");
    } catch (RuntimeException failure) {
      if (!expectDenial || !failure.getClass().getSimpleName().endsWith("RaspBlockException")) throw failure;
      System.out.println("Report compilation denied");
    } finally {
      if (hooks != null) hooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
      if (stream != null) stream.close();
    }
    System.out.println("Report compiler calls " + reads + " " + iterators);
  }
}
