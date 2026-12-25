import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.lang.reflect.InvocationTargetException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.StringTokenizer;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;

/**
 * Hands one recorded operand at a time to a hook entry point of the agent this JVM runs with, inside a
 * request of its own, and prints what the agent did. Inputs are data, including class names and script text.
 */
public final class EvidenceProbe {
  /** What the agent reads of a servlet request. */
  public static final class RecordedRequest {
    private final String uri;

    private final String userAgent;

    private final Map<String, String[]> parameters;

    RecordedRequest(String uri, String userAgent, Map<String, String[]> parameters) {
      this.uri = uri;
      this.userAgent = userAgent;
      this.parameters = parameters;
    }

    public String getMethod() { return "GET"; }

    public String getRequestURI() { return uri; }

    public Map<String, String[]> getParameterMap() { return parameters; }

    public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(userAgent == null
          ? Collections.<String>emptyList() : Collections.singletonList("User-Agent"));
    }

    public String getHeader(String name) { return "User-Agent".equalsIgnoreCase(name) ? userAgent : null; }
  }

  private static Class<?> hooks;

  public static void main(String[] args) throws Exception {
    // The agent puts its own classes on the boot class path, where the hooked JDK classes find them.
    hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks", true, null);
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    try (RandomAccessFile log = new RandomAccessFile(args[0], "r")) {
      String line;
      while ((line = in.readLine()) != null) {
        String[] fields = line.split("\t", -1);
        String value = new String(Base64.getDecoder().decode(fields[1]), StandardCharsets.UTF_8);
        if ("streamTypeName".equals(fields[0])) {
          // Report only the name predicate. Never resolve a class named by a historical input.
          System.out.println(hooks.getMethod("isDangerousDeserialization", String.class).invoke(null, value) + "\t");
          continue;
        }
        log.seek(log.length());
        boolean blocked = false;
        try {
          replay(fields[0], value);
        } catch (InvocationTargetException failure) {
          String thrown = failure.getCause().getClass().getName();
          if (!thrown.equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) {
            throw new IllegalStateException("hook failed: " + thrown);
          }
          blocked = true;
        }
        System.out.println(blocked + "\t" + Base64.getEncoder().encodeToString(rest(log)));
      }
    }
  }

  private static byte[] rest(RandomAccessFile log) throws IOException {
    byte[] events = new byte[(int) (log.length() - log.getFilePointer())];
    log.readFully(events);
    return events;
  }

  private static void replay(String operation, String value) throws Exception {
    String uri = "/replay";
    String userAgent = null;
    Map<String, String[]> parameters = Collections.emptyMap();
    if ("requestPath".equals(operation)) {
      uri = value;
    } else if ("requestIdentity".equals(operation)) {
      String[] identity = pair(value, "\0");
      userAgent = identity[0];
      uri = identity[1];
    } else if ("requestParameter".equals(operation)) {
      String[] parameter = pair(value, "\t");
      parameters = Collections.singletonMap(parameter[0], new String[] {parameter[1]});
    }
    RecordedRequest request = new RecordedRequest(uri, userAgent, parameters);
    call("enterHttpRequest", new Class<?>[] {Object.class, Object.class}, request, null);
    try {
      operand(operation, value);
    } finally {
      call("exitHttpRequest", new Class<?>[0]);
    }
  }

  private static void operand(String operation, String value) throws Exception {
    switch (operation) {
      case "requestPath":
      case "requestIdentity":
      case "requestParameter":
        return;
      case "archiveWrite":
        String[] paths = pair(value, " -> ");
        call("afterZipEntryRead", new Class<?>[] {Object.class, Object.class}, new ZipEntry(paths[0]), EvidenceProbe.class);
        try {
          call("beforeFileWrite", new Class<?>[] {String.class}, paths[1]);
        } finally {
          call("clearArchiveEntry", new Class<?>[0]);
        }
        return;
      case "jndiRoute":
        String[] route = pair(value, "\0");
        call("onJndiRoute", new Class<?>[] {String.class, String.class}, route[1], route[0]);
        return;
      case "beforeExpressionEvaluation":
        String[] script = pair(value, "\0");
        call(operation, new Class<?>[] {String.class, Object.class}, script[0], script[1]);
        return;
      case "beforeXmlEntity":
        String[] entity = pair(value, " ");
        call(operation, new Class<?>[] {String.class, Object.class}, entity[0], entity[1]);
        return;
      case "runtimeExec":
        // Runtime.exec(String) splits its command into words and starts them.
        StringTokenizer words = new StringTokenizer(value);
        String[] arguments = new String[words.countTokens()];
        for (int i = 0; i < arguments.length; i++) arguments[i] = words.nextToken();
        call("beforeRuntimeExecString", new Class<?>[] {String.class}, value);
        call("beforeProcessLaunch", new Class<?>[] {String[].class}, (Object) arguments);
        return;
      case "processStack":
        // The calling classes of a recorded process start. Nothing is launched.
        call("beforeProcessBuilderStart", new Class<?>[] {ProcessBuilder.class, List.class},
            new ProcessBuilder("git", "--version"), Arrays.asList(value.split("\n")));
        return;
      case "beforeJavaCompilationSource":
        call(operation, new Class<?>[] {String.class, Object.class}, "javac", value);
        return;
      case "onClassDefinitionSource":
        call(operation, new Class<?>[] {String.class}, value.split(" ", 3)[2]);
        return;
      case "beforeRmiCodebaseLoader":
        // Reconstruct the retained URL components without opening a connection or consulting installed handlers.
        URL url = new URL(null, value.split(" ", 3)[2], new URLStreamHandler() {
          @Override protected URLConnection openConnection(URL ignored) {
            throw new AssertionError("offline codebase receipt");
          }
        });
        call(operation, new Class<?>[] {URL[].class}, (Object) new URL[] {url});
        return;
      case "beforeFileRead":
      case "beforeFileWrite":
      case "beforeFileUpload":
      case "beforeJdbcConnect":
      case "beforeSql":
        call(operation, new Class<?>[] {String.class}, value);
        return;
      default: throw new IllegalArgumentException("unknown hook entry point " + operation);
    }
  }

  private static String[] pair(String value, String separator) {
    String[] parts = value.split(Pattern.quote(separator), 2);
    if (parts.length != 2) throw new IllegalArgumentException("a recorded pair has only one part");
    return parts;
  }

  private static void call(String method, Class<?>[] parameters, Object... arguments) throws Exception {
    hooks.getMethod(method, parameters).invoke(null, arguments);
  }
}
