import static org.junit.platform.engine.discovery.DiscoverySelectors.selectMethod;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.support.descriptor.MethodSource;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/** Execute repository request-classifier assertions on a packaged engine. No agent attachment or application. */
public final class RequestRuleControls implements TestExecutionListener {
    private static final String PKG = "io.ohmyrasp.agent.detect.";
    private final Set<String> pending = new HashSet<>();
    private boolean invalid;

    private static void requireOrigin(String name, Path expected) throws Exception {
        Class<?> type = Class.forName(name, false, RequestRuleControls.class.getClassLoader());
        Path actual = Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
        if (!expected.equals(actual)) {
            throw new IllegalStateException("Wrong code source");
        }
    }

    public static void main(String[] args) throws Exception {
        Path jar = Path.of(args[0]).toRealPath();
        requireOrigin(PKG + "DetectorEngine", jar);
        requireOrigin(PKG + "RequestExpressionDetector", jar);
        requireOrigin("io.ohmyrasp.agent.model.RequestContext", jar);
        Path classes = Path.of(args[1]).toRealPath();
        RequestRuleControls listener = new RequestRuleControls();
        LauncherDiscoveryRequestBuilder request = LauncherDiscoveryRequestBuilder.request();
        for (int i = 2; i < args.length; i++) {
            String[] parts = args[i].split("#", -1);
            requireOrigin(PKG + parts[0], classes);
            if (!listener.pending.add(args[i])) {
                throw new IllegalArgumentException("Duplicate request assertion");
            }
            request.selectors(selectMethod(PKG + parts[0], parts[1]));
        }
        if (listener.pending.isEmpty()) {
            throw new IllegalArgumentException("No request assertions");
        }
        LauncherFactory.create().execute(request.build(), listener);
        if (listener.invalid || !listener.pending.isEmpty()) {
            throw new IllegalStateException("Incomplete or unexpected JUnit selection");
        }
    }

    @Override
    public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (test.isTest() && test.getSource().orElse(null) instanceof MethodSource method) {
            String key = method.getClassName().substring(PKG.length()) + "#" + method.getMethodName();
            if (!pending.remove(key)) {
                invalid = true;
            }
            System.out.println(key + "\t" + result.getStatus());
        } else if (test.isTest() || result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) {
            invalid = true;
        }
    }
}
