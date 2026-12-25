import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Map;

/** Replay a benign servlet lifecycle and the agent's file-write hook without opening the target file. */
public class JettyFixtureWrites {
    public static final class Request {
        private final String root;

        Request(String root) {
            this.root = root;
        }

        public Request getServletContext() { return this; }
        public String getRealPath(String value) { return "/".equals(value) ? root : null; }
        public String getRequestURI() { return "/index.jsp"; }
        public String getMethod() { return "GET"; }
        public Map<String, String[]> getParameterMap() { return Collections.emptyMap(); }
        public Enumeration<String> getHeaderNames() { return Collections.emptyEnumeration(); }
        public String getHeader(String name) { return null; }
    }

    public static void main(String[] args) throws Exception {
        // The agent puts its own classes on the boot class path, where the hooked JDK classes find them.
        Class<?> hooks = Class.forName("io.ohmyrasp.agent.hook.OhMyRaspHooks", true, null);
        Method enter = hooks.getMethod("enterHttpRequest", Object.class, Object.class);
        Method exit = hooks.getMethod("exitHttpRequest");
        Method write = hooks.getMethod("beforeFileWrite", String.class);
        Method reason = Class.forName("io.ohmyrasp.agent.file.ScriptFileWrite", true, null)
            .getMethod("protectedWriteBasis", String.class);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String path = in.readLine();
        Request request = new Request(Path.of(path).getParent().toString());
        for (String operation; (operation = in.readLine()) != null;) {
            if ("dispatch".equals(operation)) {
                enter.invoke(null, request, null);
                exit.invoke(null);
            } else if ("write".equals(operation)) {
                Object basis = reason.invoke(null, path);
                String outcome = "allow";
                try {
                    write.invoke(null, path);
                } catch (InvocationTargetException failure) {
                    String thrown = failure.getCause().getClass().getName();
                    if (!thrown.equals("io.ohmyrasp.agent.hook.OhMyRaspBlockException")) throw failure;
                    outcome = "block";
                }
                System.out.println("FIXTURE\t" + outcome + "\t" + basis);
            } else {
                throw new IllegalArgumentException("Unknown fixture step");
            }
        }
    }
}
