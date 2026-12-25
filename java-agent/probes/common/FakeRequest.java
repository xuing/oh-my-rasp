import java.net.URLEncoder;
import java.util.Collections;
import java.util.Enumeration;

/**
 * A request from outside that names files, on this thread until it is closed. For probes without a server. The names must
 * not be in the program's code or on its command line, because those are the program's own words.
 */
public final class FakeRequest implements AutoCloseable {
  public static final class Request {
    private final String query;
    Request(String query) { this.query = query; }
    public String getMethod() { return "GET"; }
    public String getRequestURI() { return "/reports"; }
    public String getQueryString() { return query; }
    public String getRemoteAddr() { return "203.0.113.9"; }
    public Enumeration<String> getHeaderNames() { return Collections.emptyEnumeration(); }
    public Enumeration<String> getHeaders(String name) { return Collections.emptyEnumeration(); }
  }

  private final Class<?> hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks");
  private final Object entered;

  FakeRequest(String... files) throws Exception {
    StringBuilder query = new StringBuilder("n=" + files.length);
    for (String file : files) query.append("&file=").append(URLEncoder.encode(file, "UTF-8"));
    entered = hooks.getMethod("enterRequest", Object.class, Object.class).invoke(null, new Request(query.toString()), null);
  }

  @Override public void close() throws ReflectiveOperationException {
    hooks.getMethod("exitRequest", Object.class).invoke(null, entered);
  }

  static boolean isRefusal(Throwable error) {
    for (Throwable each = error; each != null; each = each.getCause()) if (each.getClass().getSimpleName().equals("OhMyRaspBlockException")) return true;
    return false;
  }
}
