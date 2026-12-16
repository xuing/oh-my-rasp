import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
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
import javax.servlet.http.HttpServletResponseWrapper;

/** Local, connection-free servlet controls. The same bytecode runs with and without the agent. */
public final class ServletControls extends HttpServlet {
    private int calls;
    private String result;
    private Request routed;
    private final RuntimeException sentinel = new IllegalStateException("report unavailable");

    private static <T> T empty(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            if (method.getReturnType() == int.class) return 0;
            if (method.getReturnType() == long.class) return 0L;
            if (method.getReturnType() == boolean.class) return false;
            return null;
        }));
    }

    public static final class Response extends HttpServletResponseWrapper {
        private int redirects;

        Response() { super(empty(HttpServletResponse.class)); }

        @Override public void sendRedirect(String location) {
            if (location == null || location.isEmpty()) throw new IllegalArgumentException("missing redirect");
            redirects++;
        }
    }

    public static final class Request extends HttpServletRequestWrapper {
        private final String method;
        private String uri;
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
            return Collections.singletonMap(label.startsWith("encoding-") ? "dummy" : "label", values);
        }
    }

    @Override protected void doHead(HttpServletRequest request, HttpServletResponse response) {
        calls++;
        result = "healthy";
    }

    @Override protected void doPost(HttpServletRequest request, HttpServletResponse response) {
        calls++;
        Request form = (Request) request;
        if (form.label.startsWith("encoding-")) {
            String value = request.getParameterMap().get("dummy")[0];
            String encoded = "dummy=" + java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
            try {
                result = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(encoded.getBytes(StandardCharsets.UTF_8)));
            } catch (java.security.NoSuchAlgorithmException impossible) {
                throw new AssertionError(impossible);
            }
            return;
        }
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
        boolean route = label.startsWith("route-");
        boolean health = "health".equals(label) || route;
        Request request;
        if (label.startsWith("encoding-")) {
            // This row carries a recorded form value, never a URI.
            request = new Request("POST", "/reports", label);
            request.values[0] = uri;
        } else if (route) {
            if (routed == null) routed = new Request("HEAD", uri, "health");
            request = routed;
            request.uriReads = 0;
        } else {
            request = new Request(health ? "HEAD" : "POST", uri, label);
        }
        int before = calls;
        result = "-";
        // The controller reads once before handing off to HttpServlet.service.
        if (health && !request.getRequestURI().equals(uri)) throw new AssertionError("URI changed");
        // The controller can run application code between selecting the route and entering service.
        // Use the same request object for both directions of the change.
        if (route) request.uri = "route-denied".equals(label) ? "/reports/approval" : "/services";
        Response response = new Response();
        try {
            service((ServletRequest) request, (ServletResponse) response);
        } catch (RuntimeException ex) {
            if (ex == sentinel) result = "same-exception";
            else if (ex.getClass().getName().equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) result = "blocked";
            else result = "unexpected-exception";
        }
        if ("blocked".equals(result)) {
            // A deferred denial interrupts the active callback after sending the block response.
            if (response.redirects != 1) result = "wrong-redirect-count";
        } else if (response.redirects != 0) {
            result = response.redirects == 1 && "-".equals(result) ? "redirected" : "unexpected-redirect";
        }
        System.out.println("CONTROL\t" + id + "\t" + (calls - before) + "\t"
            + (health ? request.uriReads : request.mapReads) + "\t" + result);
    }

    public static void main(String[] args) throws Exception {
        // Check the packaged agent's own trust rules. A rejected test policy
        // cannot give evidence about which request the policy would deny.
        if (args.length == 1 && args[0].equals("check-policy")) {
            var trust = Class.forName("io.ohmyrasp.agent.util.TrustedControlFiles")
                .getMethod("isTrustedFile", Path.class, Integer.class);
            if (!Boolean.TRUE.equals(trust.invoke(null, Path.of(System.getProperty("ohmyrasp.control")), null))) {
                System.exit(78);
            }
        }
        ServletControls servlet = new ServletControls();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String row; (row = in.readLine()) != null;) {
            String[] fields = row.split("\\t", -1);
            servlet.measure(fields[0], new String(Base64.getDecoder().decode(fields[1]), StandardCharsets.UTF_8), fields[2]);
        }
    }
}
