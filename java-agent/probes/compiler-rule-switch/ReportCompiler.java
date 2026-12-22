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
    private final String route;
    ReportRequest(String route) { this.route = route; }
    public String getMethod() { return "GET"; }
    public String getRequestURI() { return route; }
    public String getQueryString() { return ""; }
    public java.util.Map<String, String[]> getParameterMap() { return Collections.emptyMap(); }
    public java.util.Enumeration<String> getHeaderNames() { return Collections.enumeration(Collections.<String>emptyList()); }
    public String getHeader(String key) { return null; }
  }

  public static void main(String[] args) throws Exception {
    // Compile a normal Java version-checking utility for the positive control; only javac runs.
    boolean checkVersion = Arrays.asList(args).contains("version");
    boolean expectDenial = Arrays.asList(args).contains("expect-denial");
    final boolean failedRead = Arrays.asList(args).contains("failed-read");
    final java.io.IOException unavailable = new java.io.IOException("Report template unavailable");
    final boolean revision = Arrays.asList(args).contains("revision");
    final String source = checkVersion
        ? "public final class MonthlyReport { public Process version() throws java.io.IOException {"
            + "return new ProcessBuilder(\"java\", \"-version\").start(); } }"
        : "public final class MonthlyReport { public int total(int a, int b) { return a + b; } }";
    final JavaFileObject report =
        new SimpleJavaFileObject(URI.create("string:///MonthlyReport.java"), JavaFileObject.Kind.SOURCE) {
          @Override
          public CharSequence getCharContent(boolean ignoreEncodingErrors) throws java.io.IOException {
            reads++;
            if (failedRead) throw unavailable;
            return revision ? "public final class MonthlyReport { public static final int REVISION = " + reads + "; }"
                : source;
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
    boolean fromRequest = Arrays.asList(args).contains("from-request");
    boolean detached = Arrays.asList(args).contains("after-request");
    if (expectDenial || fromRequest) hooks = enterRequest(primary);
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    try (StandardJavaFileManager files = compiler.getStandardFileManager(null, null, null)) {
      JavaCompiler.CompilationTask task = compiler.getTask(null, files, null, Arrays.asList("-proc:none", "-d", args[0]), null, units);
      if (detached) {
        if (reads != 0) throw new AssertionError("Submission read the report before detaching");
        System.out.println("Submitted before dispatch exit");
        hooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
        hooks = null;
      }
      if (Arrays.asList(args).contains("unused") || failedRead) {
        if (reads != 0) throw new AssertionError("Compiler submission read the template");
        if (failedRead && (task.call() || reads != 1)) throw new AssertionError("Expected one failed compiler read");
        System.out.println("Report task source reads " + reads);
        return;
      }
      if (Arrays.asList(args).contains("later-request")) hooks = enterRequest(primary);
      if (!(Arrays.asList(args).contains("worker-request") ? callOnWorker(task, primary) : task.call())) {
        throw new AssertionError("Could not compile the monthly report");
      }
      if (expectDenial) throw new AssertionError("The report compilation should have been denied");
    } catch (RuntimeException failure) {
      if (!expectDenial) throw failure;
      Throwable cause = failure;
      while (cause != null && !cause.getClass().getSimpleName().endsWith("RaspBlockException")) cause = cause.getCause();
      if (cause == null) throw failure;
      System.out.println("Report compilation denied");
    } finally {
      if (hooks != null) hooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
      if (stream != null) stream.close();
    }
    System.out.println("Report compiler calls " + reads + " " + iterators);
  }

  private static boolean callOnWorker(JavaCompiler.CompilationTask task, boolean primary) throws Exception {
    java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newSingleThreadExecutor();
    try {
      return pool.submit(() -> {
        Class<?> workerHooks = enterRequest(primary, "/inventory/unrelated");
        try {
          return task.call();
        } finally {
          workerHooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
        }
      }).get();
    } catch (java.util.concurrent.ExecutionException failed) {
      Throwable cause = failed.getCause();
      if (cause instanceof RuntimeException) throw (RuntimeException) cause;
      throw failed;
    } finally {
      pool.shutdownNow();
    }
  }

  private static Class<?> enterRequest(boolean primary) throws Exception {
    return enterRequest(primary, "/billing/compile");
  }

  private static Class<?> enterRequest(boolean primary, String route) throws Exception {
    String line = System.getProperty("ohmyrasp.agent.line");
    Class<?> hooks;
    if (primary) {
      hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
      hooks.getMethod("enterHttpRequest", Object.class, Object.class).invoke(null, new ReportRequest(route), null);
    } else {
      hooks = Class.forName("io.ohmyrasp.agent." + line + ".Java" + line.substring(4) + "RaspHooks");
      hooks.getMethod("beforeHttpRequest", Object.class).invoke(null, new ReportRequest(route));
    }
    return hooks;
  }
}
