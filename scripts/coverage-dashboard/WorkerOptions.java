import java.io.IOException;
import java.nio.file.Path;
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

    private static void sample(RecordedEvent event, Map<String, Integer> samples) {
        var stack = event.getStackTrace();
        if (stack == null) return;
        for (var frame : stack.getFrames()) {
            var method = frame.getMethod();
            if (method != null && method.getType() != null && ENTRY_POINTS.contains(method.getType().getName())) {
                // One sample of the innermost hook, never a total invocation count.
                samples.merge(method.getName(), 1, Integer::sum);
                return;
            }
        }
    }

    private static String role(String command) {
        if (command == null) return "unknown";
        if (GRADLE.matcher(command.trim()).matches()) return "gradle-test";
        if (command.trim().equals("org.apache.ofbiz.base.start.Start --test")) return "ofbiz-test";
        String entry = command.trim().split(" ", 2)[0];
        if (SUREFIRE.matcher(entry).matches() || entry.equals("org.apache.maven.surefire.booter.ForkedBooter")) {
            return "surefire-test";
        }
        return "other";
    }

    private static String inspect(Path path) throws IOException {
        String identity = null;
        Map<String, Integer> samples = new TreeMap<>();
        try (RecordingFile input = new RecordingFile(path)) {
            while (input.hasMoreEvents()) {
                RecordedEvent event = input.readEvent();
                String kind = event.getEventType().getName();
                if (!kind.equals("jdk.JVMInformation")) {
                    if (kind.equals("jdk.ExecutionSample") || kind.equals("jdk.NativeMethodSample")
                        || kind.equals("jdk.JavaMonitorEnter") || kind.equals("jdk.ThreadPark")) {
                        sample(event, samples);
                    }
                    continue;
                }
                String arguments = event.getString("jvmArguments");
                if (arguments == null) return "unknown";
                String options = " " + arguments + " ";
                String row = String.join("\t", Long.toString(event.getLong("pid")),
                    Long.toString(event.getInstant("jvmStartTime").toEpochMilli()), role(event.getString("javaArguments")),
                    Boolean.toString(AGENT_OPTION.matcher(arguments).find()),
                    Boolean.toString(options.contains(" -Dohmyrasp.corpus.arm=baseline ")),
                    Boolean.toString(options.contains(" -Dohmyrasp.corpus.arm=block ")));
                if (identity != null && !identity.equals(row)) return "conflicting";
                identity = row;
            }
        }
        if (identity == null) return "unknown";
        StringBuilder result = new StringBuilder(identity);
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
