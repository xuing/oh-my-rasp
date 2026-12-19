import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;

/** Read JVM launch metadata without exporting command lines, environment variables or JFR stacks. */
public class WorkerOptions {
    private static final Pattern GRADLE = Pattern.compile(
        "(?:worker\\.)?org\\.gradle\\.process\\.internal\\.worker\\.GradleWorkerMain ['\"]?Gradle Test Executor [0-9]+['\"]?");
    private static final Pattern SUREFIRE = Pattern.compile("(?:.*/)?surefirebooter(?:[0-9]+|-[^/ ]+)?\\.jar");
    private static final Pattern AGENT_OPTION = Pattern.compile("(?:^| )-javaagent:/ohmyrasp/agent\\.jar(?:=[^ ]*)?(?: |$)");
    private static final Set<String> ENTRY_POINTS = Set.of(
        "io.ohmyrasp.agent.hook.OhMyRaspHooks",
        "io.ohmyrasp.agent.java8.Java8RaspHooks",
        "io.ohmyrasp.agent.java11.Java11RaspHooks",
        "io.ohmyrasp.agent.java17.Java17RaspHooks");

    private static void sample(RecordedEvent event, Map<String, Integer> samples, Set<String> runners) {
        var stack = event.getStackTrace();
        if (stack == null) return;
        boolean sampledHook = false;
        boolean launcher = false;
        for (var frame : stack.getFrames()) {
            var method = frame.getMethod();
            if (method == null || method.getType() == null) {
                launcher = false;
                continue;
            }
            String owner = method.getType().getName();
            if (!sampledHook && ENTRY_POINTS.contains(owner)) {
                // One sample of the innermost hook, never a total invocation count.
                samples.merge(method.getName(), 1, Integer::sum);
                sampledHook = true;
            }
            // Custom test launchers have arbitrary names. Require the recorded
            // entry class's main method to have called JUnit directly.
            if (launcher && "main".equals(method.getName())) runners.add(owner);
            launcher = "execute".equals(method.getName()) && owner.startsWith("org.junit.platform.launcher.core.");
        }
    }

    static String role(String command, Set<String> runners) {
        if (command == null) return "unknown";
        if (GRADLE.matcher(command.trim()).matches()) return "gradle-test";
        if (command.trim().equals("org.apache.ofbiz.base.start.Start --test")) return "ofbiz-test";
        String entry = command.trim().split(" ", 2)[0];
        if (SUREFIRE.matcher(entry).matches() || entry.equals("org.apache.maven.surefire.booter.ForkedBooter")) {
            return "surefire-test";
        }
        if (entry.equals("org.apache.tools.ant.taskdefs.optional.junit.JUnitTestRunner")) return "ant-test";
        if (runners.contains(entry)) return "junit-platform";
        return "other";
    }

    private static String inspect(Path path) throws IOException {
        String[] identity = null;
        Set<String> runners = new HashSet<>();
        Map<String, Integer> samples = new TreeMap<>();
        try (RecordingFile input = new RecordingFile(path)) {
            while (input.hasMoreEvents()) {
                RecordedEvent event = input.readEvent();
                String kind = event.getEventType().getName();
                if (!kind.equals("jdk.JVMInformation")) {
                    if (kind.equals("jdk.ExecutionSample") || kind.equals("jdk.NativeMethodSample")
                        || kind.equals("jdk.JavaMonitorEnter") || kind.equals("jdk.ThreadPark")) {
                        sample(event, samples, runners);
                    }
                    continue;
                }
                String arguments = event.getString("jvmArguments");
                if (arguments == null) return "unknown";
                String options = " " + arguments + " ";
                String[] row = {Long.toString(event.getLong("pid")),
                    Long.toString(event.getInstant("jvmStartTime").toEpochMilli()), event.getString("javaArguments"),
                    Boolean.toString(AGENT_OPTION.matcher(arguments).find()),
                    Boolean.toString(options.contains(" -Dohmyrasp.corpus.arm=baseline ")),
                    Boolean.toString(options.contains(" -Dohmyrasp.corpus.arm=block "))};
                if (identity != null && !Arrays.equals(identity, row)) return "conflicting";
                identity = row;
            }
        }
        if (identity == null) return "unknown";
        identity[2] = role(identity[2], runners);
        StringBuilder result = new StringBuilder(String.join("\t", identity));
        for (var entry : samples.entrySet()) {
            result.append('\t').append(entry.getKey()).append('=').append(entry.getValue());
        }
        return result.toString();
    }

    public static void main(String[] files) {
        for (int i = 0; i < files.length; i++) {
            String row;
            try {
                row = inspect(Path.of(files[i]));
            } catch (IOException | IllegalArgumentException e) {
                row = "unreadable";
            }
            System.out.println(i + "\t" + row);
        }
    }
}
