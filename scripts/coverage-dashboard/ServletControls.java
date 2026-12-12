import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Map;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;

/** Local, connection-free servlet controls. The same bytecode runs with and without the agent. */
public final class ServletControls extends HttpServlet {
    private int calls;
    private String result;
    private final RuntimeException sentinel = new IllegalStateException("report unavailable");

    private static <T> T empty(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            if (method.getReturnType() == int.class) return 0;
            if (method.getReturnType() == long.class) return 0L;
            if (method.getReturnType() == boolean.class) return false;
            return null;
        }));
    }

    public static final class Request extends HttpServletRequestWrapper {
        private final String method;
        private final String uri;
        private final String label;
        private final String[] values;
        private final RuntimeException unavailable = new IllegalArgumentException("temporary form error");
        private int uriReads;
        private int mapReads;

        Request(String method, String uri, String label) {
            super(empty(HttpServletRequest.class));
            this.method = method;
            this.uri = uri;
            this.label = label;
            this.values = new String[]{"wrapped-null".equals(label) ? "requires-review" : label};
        }

        @Override public String getMethod() { return method; }
        @Override public String getRequestURI() { uriReads++; return uri; }
        @Override public String getContentType() { return "application/x-www-form-urlencoded"; }
        @Override public String getHeader(String key) {
            return "Content-Type".equalsIgnoreCase(key) ? getContentType() : null;
        }
        @Override public Enumeration<String> getHeaderNames() {
            return Collections.enumeration(Collections.singletonList("Content-Type"));
        }
        @Override public Map<String, String[]> getParameterMap() {
            mapReads++;
            if (mapReads == 1 && "null-first".equals(label)) return null;
            if (mapReads == 1 && "retry".equals(label)) throw unavailable;
            if (mapReads == 2 && ("single".equals(label) || "changing".equals(label))) {
                values[0] = "requires-review";
            }
            return Collections.singletonMap("label", values);
        }
    }

    @Override protected void doHead(HttpServletRequest request, HttpServletResponse response) {
        calls++;
        result = "healthy";
    }

    @Override protected void doPost(HttpServletRequest request, HttpServletResponse response) {
        calls++;
        Request form = (Request) request;
        if ("wrapped-null".equals(form.label)) {
            HttpServletRequestWrapper wrapper = new HttpServletRequestWrapper(request) {
                @Override public Map<String, String[]> getParameterMap() {
                    super.getParameterMap();
                    return null;
                }
            };
            result = wrapper.getParameterMap() == null ? "wrapped-null" : "lost-null";
            return;
        }
        if ("null-first".equals(form.label) && request.getParameterMap() != null) {
            result = "lost-null";
            return;
        }
        if ("retry".equals(form.label)) {
            try {
                request.getParameterMap();
                result = "lost-error";
                return;
            } catch (RuntimeException failure) {
                if (failure != form.unavailable) throw failure;
            }
        }
        String label = request.getParameterMap().get("label")[0];
        if ("changing".equals(label)) label = request.getParameterMap().get("label")[0];
        if ("error".equals(label)) throw sentinel;
        result = label;
    }

    private void measure(String id, String uri, String label) throws Exception {
        boolean health = "health".equals(label);
        Request request = new Request(health ? "HEAD" : "POST", uri, label);
        int before = calls;
        result = "-";
        // The controller reads once before handing off to HttpServlet.service.
        if (health && !request.getRequestURI().equals(uri)) throw new AssertionError("URI changed");
        try {
            service((ServletRequest) request, (ServletResponse) empty(HttpServletResponse.class));
        } catch (RuntimeException ex) {
            if (ex == sentinel) result = "same-exception";
            else if (ex.getClass().getName().equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) result = "blocked";
            else result = "unexpected-exception";
        }
        System.out.println("CONTROL\t" + id + "\t" + (calls - before) + "\t"
            + (health ? request.uriReads : request.mapReads) + "\t" + result);
    }

    public static void main(String[] args) throws Exception {
        ServletControls servlet = new ServletControls();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String row; (row = in.readLine()) != null;) {
            String[] fields = row.split("\\t", -1);
            servlet.measure(fields[0], new String(Base64.getDecoder().decode(fields[1]), StandardCharsets.UTF_8), fields[2]);
        }
    }
}
