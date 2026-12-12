import io.ohmyrasp.agent.file.ScriptFileWrite;
import io.ohmyrasp.agent.hook.HookActivation;
import io.ohmyrasp.agent.java17.Java17RaspBlockException;
import io.ohmyrasp.agent.java17.Java17RaspHooks;
import io.ohmyrasp.agent.java17.Java17RaspLine;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/** Replay a benign servlet lifecycle and the Java 17 file-write hook without opening the target file. */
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
    }

    public static void main(String[] args) throws Exception {
        if (!Path.of(Java17RaspHooks.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                .toRealPath().equals(Path.of(args[0]).toRealPath())) {
            throw new IllegalStateException("Unexpected hook implementation");
        }
        if (!Java17RaspLine.start()) throw new IllegalStateException("Runtime already started");
        HookActivation.activate();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String path = in.readLine();
        Request request = new Request(Path.of(path).getParent().toString());
        for (String operation; (operation = in.readLine()) != null;) {
            if ("dispatch".equals(operation)) {
                Java17RaspHooks.beforeHttpRequest(request);
                Java17RaspHooks.afterHttpRequest();
            } else if ("write".equals(operation)) {
                String basis = ScriptFileWrite.protectedWriteBasis(path);
                String outcome = "allow";
                try {
                    Java17RaspHooks.beforeFileWrite(path);
                } catch (Java17RaspBlockException blocked) {
                    outcome = "block";
                }
                System.out.println("FIXTURE\t" + outcome + "\t" + basis);
            } else {
                throw new IllegalArgumentException("Unknown fixture step");
            }
        }
    }
}
