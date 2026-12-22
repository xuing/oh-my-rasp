import java.lang.reflect.Proxy;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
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

  public static final class FormNames implements Enumeration<String> {
    private final Enumeration<String> keys = Collections.enumeration(Collections.singletonList("label"));
    public boolean hasMoreElements() { return keys.hasMoreElements(); }
    public String nextElement() { return keys.nextElement(); }
  }

  public static final class Reports extends HttpServletRequestWrapper {
    private final HttpServletRequest delegate;
    private final String label;
    int lookups, mapReads, partReads;
    boolean nestedLookup;
    boolean emptyFirst, nestedMap;
    RuntimeException firstFailure;
    String[] changing;

    Reports(HttpServletRequest delegate) {
      this(delegate, "sample");
    }

    Reports(HttpServletRequest delegate, String label) {
      super(delegate);
      this.delegate = delegate;
      this.label = label;
    }

    @Override public ServletRequest getRequest() {
      if (nestedLookup) {
        if (++lookups > 4) throw new AssertionError("re-entered wrapper connection check");
        delegate.getParameter("ordinary");
      }
      return super.getRequest();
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
    @Override public java.util.LinkedHashMap<String,String[]> getParameterMap() {
      mapReads++;
      if (mapReads == 1 && firstFailure != null) throw firstFailure;
      if (nestedMap) delegate.getParameterMap();
      if (mapReads == 1 && emptyFirst) return null;
      String[] value = changing == null ? new String[]{label} : changing;
      return new java.util.LinkedHashMap<String,String[]>(Collections.singletonMap("label", value));
    }
    @Override public FormNames getParameterNames() { return new FormNames(); }
    @Override public String getParameter(String name) { return "label".equals(name) ? label : null; }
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
    for (int route = 0; route < 12; route++) {
      boolean innerLookup = route == 1;
      Reports inner = new Reports(emptyRequest(), "ordinary");
      Reports request = new Reports(inner);
      if (primary) hooks.getMethod("enterHttpRequest", Object.class, Object.class).invoke(null, request, null);
      else hooks.getMethod(route == 2 ? "beforeContainerRequest" : "beforeHttpRequest", Object.class).invoke(null, request);
      try {
        if (request.mapReads != 0) throw new AssertionError("read form on admission");
        request.nestedLookup = innerLookup;
        if (route == 7) {
          request.changing = new String[]{"ordinary"};
          if (request.getParameterMap().get("label") != request.changing)
            throw new AssertionError("replaced application array");
          request.changing[0] = "sample";
        } else if (route == 8) {
          request.emptyFirst = true;
          if (request.getParameterMap() != null) throw new AssertionError("replaced null");
        } else if (route == 9) {
          request.firstFailure = new IllegalArgumentException("form unavailable");
          try {
            request.getParameterMap();
            throw new AssertionError("lost accessor failure");
          } catch (IllegalArgumentException ex) {
            if (ex != request.firstFailure) throw new AssertionError("accessor failure changed", ex);
          }
        } else if (route == 10) {
          request.nestedMap = true;
        }
        RuntimeException denial;
        try {
          switch (route) {
            case 0: request.getParameter("label"); break;
            case 1: inner.getParameter("label"); break;
            case 2: request.getParameterMap(); break;
            case 3: ((HttpServletRequest) request).getParameterMap(); break;
            case 4: request.getParameterNames(); break;
            case 5: ((HttpServletRequest) request).getParameterNames(); break;
            case 6: inner.getParameterMap(); break; // Entry wrapper still decides on its own map.
            case 11:
              // A later wrapper delegates to the entry request but returns no map itself.
              Reports wrapper = new Reports(request, "ordinary");
              wrapper.nestedMap = true;
              wrapper.emptyFirst = true;
              if (wrapper.getParameterMap() != null) throw new AssertionError("wrapper null changed");
              break;
            default: request.getParameterMap();
          }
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
        if (block) {
          Reports separate = new Reports(emptyRequest(), "ordinary");
          separate.getParts();
          if (!"ordinary".equals(separate.getParameter("label"))) throw new AssertionError("separate form changed");
          if (primary) hooks.getMethod("enterHttpRequest", Object.class, Object.class).invoke(null, separate, null);
          else hooks.getMethod(route == 2 ? "beforeContainerRequest" : "beforeHttpRequest", Object.class).invoke(null, separate);
          try {
            separate.getPart("summary");
            separate.getParameter("label");
            Object token = hooks.getMethod("enterBodyRead", Object.class).invoke(null, new Object());
            if (token != null) {
              hooks.getMethod("exitBodyRead", int.class, Object.class, byte[].class, int.class)
                  .invoke(null, -1, token, new byte[0], 0);
            }
            if (separate.partReads != 2) throw new AssertionError("nested request lost a part lookup");
          } finally {
            hooks.getMethod(primary ? "exitHttpRequest" : "afterHttpRequest").invoke(null);
          }
          Reports sibling = new Reports(inner);
          try {
            sibling.getParts();
            throw new AssertionError("a sibling wrapper on the denied request returned parts");
          } catch (RuntimeException ex) {
            if (denial != ex || sibling.partReads != 0) throw new AssertionError("wrapper denial changed", ex);
          }
          request.setRequest(separate);
          try {
            new Reports(separate, "ordinary").getParts();
            try {
              sibling.getPart("summary");
              throw new AssertionError("rebinding lost the original request's denial");
            } catch (RuntimeException ex) {
              if (denial != ex || sibling.partReads != 0) throw new AssertionError("rebind changed denial", ex);
            }
          } finally {
            request.setRequest(inner);
          }
        }
        request.nestedLookup = false;
        if (innerLookup && request.lookups != 1) throw new AssertionError("wrapper lookups: " + request.lookups);
        int expectedReads = route >= 7 && route <= 9 ? 2 : 1;
        if (request.mapReads != expectedReads || inner.mapReads != (route == 6 || route == 10 ? 1 : 0))
          throw new AssertionError("form reads on route " + route + ": " + request.mapReads + "/" + inner.mapReads);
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
