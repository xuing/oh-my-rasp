import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/** An independent provider that inspects the identity and position of every JavaCompiler argument. */
public final class OtherReportCompiler {
  public static void main(String[] args) throws Exception {
    StringWriter output = new StringWriter();
    List<String> options = Arrays.asList("-proc:none", "-g");
    List<String> classes = Collections.emptyList();
    DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<JavaFileObject>();
    Iterable<JavaFileObject> units = Collections.<JavaFileObject>singletonList(
        new SimpleJavaFileObject(URI.create("string:///EnvironmentReport.java"), JavaFileObject.Kind.SOURCE) {
          @Override public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return "class EnvironmentReport { Process version() throws java.io.IOException {"
                + " return new ProcessBuilder(\"java\", \"-version\").start(); } }";
          }
        });
    try (StandardJavaFileManager files = ToolProvider.getSystemJavaCompiler().getStandardFileManager(null, null, null)) {
      final Object[] expected = {output, files, diagnostics, options, classes, units};
      final int[] received = {0};
      JavaCompiler compiler = (JavaCompiler) Proxy.newProxyInstance(OtherReportCompiler.class.getClassLoader(),
          new Class<?>[]{JavaCompiler.class}, (proxy, method, supplied) -> {
            if (!"getTask".equals(method.getName()) || supplied.length != expected.length) throw new AssertionError(method);
            for (int i = 0; i < expected.length; i++) {
              if (supplied[i] != expected[i]) throw new AssertionError("changed compiler argument " + i);
            }
            received[0]++;
            return null;
          });
      compiler.getTask(output, files, diagnostics, options, classes, units);
      if (received[0] != 1) throw new AssertionError("missing provider call");
    }
  }
}
