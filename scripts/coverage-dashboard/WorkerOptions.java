import java.io.IOException;
import java.nio.file.Path;
import java.util.regex.Pattern;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;

/** Read JVM launch metadata without exporting command lines, environment variables or JFR stacks. */
public class WorkerOptions {
    private static final Pattern GRADLE = Pattern.compile(
        "(?:worker\\.)?org\\.gradle\\.process\\.internal\\.worker\\.GradleWorkerMain ['\"]?Gradle Test Executor [0-9]+['\"]?");
    private static final Pattern SUREFIRE = Pattern.compile("(?:.*/)?surefirebooter(?:[0-9]+|-[^/ ]+)?\\.jar");
    private static final Pattern AGENT_OPTION = Pattern.compile("(?:^| )-javaagent:/ohmyrasp/agent\\.jar(?:=[^ ]*)?(?: |$)");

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
        try (RecordingFile input = new RecordingFile(path)) {
            while (input.hasMoreEvents()) {
                RecordedEvent event = input.readEvent();
                if (!event.getEventType().getName().equals("jdk.JVMInformation")) continue;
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
        return identity == null ? "unknown" : identity;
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
