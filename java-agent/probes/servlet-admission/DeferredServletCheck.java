import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Map;
import javax.servlet.ServletRequest;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.Part;

/** A real servlet wrapper serving a form from its own map, without delegating parameter access. */
public final class DeferredServletCheck {
  // The error handler also uses part lookups on its ordinary report model.
  public static final class ReportSections {
    public String getPart(String name) { return name; }
    public Collection<String> getParts() { return Collections.singletonList("summary"); }
  }

  public static final class Reports extends HttpServletRequestWrapper {
    private final HttpServletRequest delegate;
    int lookups, mapReads, partReads;
    boolean nestedLookup;

    Reports(HttpServletRequest delegate) {
      super(delegate);
      this.delegate = delegate;
    }

    @Override public ServletRequest getRequest() {
      if (nestedLookup) {
        if (++lookups > 4) throw new AssertionError("re-entered wrapper connection check");
        delegate.getParameter("ordinary");
      }
      return delegate;
    }
    @Override public String getRequestURI() { return "/management/reports"; }
    @Override public String getMethod() { return "POST"; }
    @Override public String getContentType() { return "multipart/form-data; boundary=reports"; }
    @Override public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(java.util.Arrays.asList("Content-Type", "Authorization"));
    }
    @Override public String getHeader(String name) {
      if (name.equalsIgnoreCase("Content-Type")) return getContentType();
      return name.equalsIgnoreCase("Authorization") ? "Basic YWRtaW46YWRtaW4=" : null;
    }
    @Override public Map<String,String[]> getParameterMap() {
      mapReads++;
      return Collections.singletonMap("label", new String[]{"sample"});
    }
    @Override public String getParameter(String name) { return "label".equals(name) ? "sample" : null; }
    @Override public Collection<Part> getParts() { partReads++; return Collections.emptyList(); }
    @Override public Part getPart(String name) { partReads++; return null; }
  }

  private static HttpServletRequest emptyRequest() {
    return (HttpServletRequest) Proxy.newProxyInstance(DeferredServletCheck.class.getClassLoader(),
        new Class<?>[] {HttpServletRequest.class}, (proxy, method, args) -> {
          if (method.getReturnType() == int.class) return 0;
          if (method.getReturnType() == long.class) return 0L;
          if (method.getReturnType() == boolean.class) return false;
          return null;
        });
  }

  public static void main(String[] args) throws Exception {
    String line = System.getProperty("ohmyrasp.agent.line");
    boolean primary = "primary".equals(line);
    Class<?> hooks = Class.forName(primary ? "io.ohmyrasp.agent.hook.OhMyRaspHooks" :
        "io.ohmyrasp.agent." + line + ".Java" + line.substring(4) + "RaspHooks");
    boolean block = "block".equals(args[0]);
    for (boolean innerLookup : new boolean[] {false, true}) {
      Reports inner = new Reports(emptyRequest());
      Reports request = new Reports(inner);
      if (primary) hooks.getMethod("enterHttpRequest", Object.class, Object.class).invoke(null, request, null);
      else hooks.getMethod("beforeHttpRequest", Object.class).invoke(null, request);
      try {
        if (request.mapReads != 0) throw new AssertionError("read form on admission");
        request.nestedLookup = innerLookup;
        RuntimeException denial;
        try {
          (innerLookup ? inner : request).getParameter("label");
          if (block) throw new AssertionError("missed the form rule");
          denial = null;
        } catch (RuntimeException ex) {
          if (!block || !ex.getClass().getSimpleName().endsWith("RaspBlockException")) throw ex;
          denial = ex;
        }
        ReportSections sections = new ReportSections();
        try {
          if (!"summary".equals(sections.getPart("summary")) || !sections.getParts().contains("summary")) {
            throw new AssertionError("report lookup returned the wrong section");
          }
        } catch (RuntimeException failure) {
          throw new AssertionError("ordinary report lookup inherited a servlet denial", failure);
        }
        request.nestedLookup = false;
        if (innerLookup && request.lookups != 1) throw new AssertionError("wrapper lookups: " + request.lookups);
        if (request.mapReads != 1) throw new AssertionError("form reads: " + request.mapReads);
        for (int i = 0; i < 3; i++) {
          try {
            if (i == 0) request.getParts();
            else if (i == 1) request.getPart("report");
            else request.getParameter("label");
            if (block) throw new AssertionError("returned data after denial");
          } catch (RuntimeException ex) {
            if (denial != ex) throw new AssertionError("different denial", ex);
          }
        }
        if (request.partReads != (block ? 0 : 2)) throw new AssertionError("unexpected multipart calls");
      } finally {
        hooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
      }
      request.getParts();
      if (request.partReads != (block ? 1 : 3)) throw new AssertionError("denial leaked beyond request");
    }
  }
}
