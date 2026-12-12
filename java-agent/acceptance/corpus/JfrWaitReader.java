import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.StringJoiner;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordedFrame;
import jdk.jfr.consumer.RecordedMethod;
import jdk.jfr.consumer.RecordedStackTrace;
import jdk.jfr.consumer.RecordedThread;
import jdk.jfr.consumer.RecordingFile;

/** Stream the requested wait frames and time references. Never export JVM arguments or event payloads. */
public final class JfrWaitReader {
    private static long nanos(Instant at) {
        return Math.addExact(Math.multiplyExact(at.getEpochSecond(), 1_000_000_000L), at.getNano());
    }

    private static String matchingFrames(RecordedStackTrace stack, String owner, String method) {
        if (stack == null) return null;
        boolean found = false;
        StringJoiner sites = new StringJoiner(",");
        for (RecordedFrame frame : stack.getFrames()) {
            RecordedMethod caller = frame.getMethod();
            if (caller == null || !owner.equals(caller.getType().getName())) continue;
            found |= method.equals(caller.getName());
            String name = Base64.getEncoder().encodeToString(caller.getName().getBytes(StandardCharsets.UTF_8));
            sites.add(name + ":" + frame.getLineNumber());
        }
        return found ? sites.toString() : null;
    }

    private static void read(Path path, int index, String owner, String method) throws IOException {
        try (RecordingFile input = new RecordingFile(path)) {
            while (input.hasMoreEvents()) {
                RecordedEvent event = input.readEvent();
                String type = event.getEventType().getName();
                switch (type) {
                    case "jdk.JVMInformation":
                        System.out.printf("jvm\t%d\t%s\t%s%n", index,
                                event.hasField("pid") ? Long.toString(event.getLong("pid")) : "-",
                                event.hasField("jvmStartTime") ? Long.toString(event.getInstant("jvmStartTime").toEpochMilli()) : "-");
                        break;
                    case "jdk.CPULoad":
                        System.out.printf("cpu\t%d\t%d\t%s\t%s%n", index, nanos(event.getStartTime()),
                                event.getFloat("jvmUser") + event.getFloat("jvmSystem"), event.getFloat("machineTotal"));
                        break;
                    case "jdk.GCPhasePause":
                        System.out.printf("gc\t%d\t%d\t%d%n", index, nanos(event.getStartTime()), nanos(event.getEndTime()));
                        break;
                    case "jdk.ThreadPark":
                    case "jdk.JavaMonitorEnter":
                    case "jdk.JavaMonitorWait":
                    case "jdk.SocketRead":
                    case "jdk.SocketWrite":
                        String sites = matchingFrames(event.getStackTrace(), owner, method);
                        if (sites != null) {
                            RecordedThread thread = event.getThread();
                            System.out.printf("wait\t%d\t%s\t%d\t%d\t%d\t%s", index, type,
                                    nanos(event.getStartTime()), nanos(event.getEndTime()),
                                    thread == null ? -1 : thread.getJavaThreadId(), sites);
                            if (type.equals("jdk.SocketRead") || type.equals("jdk.SocketWrite")) {
                                String bytes = type.equals("jdk.SocketRead") ? "bytesRead" : "bytesWritten";
                                System.out.printf("\t%s\t%s\t%s",
                                        event.hasField(bytes) ? Long.toString(event.getLong(bytes)) : "-",
                                        event.hasField("timeout") ? Long.toString(event.getDuration("timeout").toMillis()) : "-",
                                        event.hasField("endOfStream") ? Boolean.toString(event.getBoolean("endOfStream")) : "-");
                            }
                            System.out.println();
                        }
                        break;
                    default:
                        break;
                }
            }
        }
    }

    public static void main(String[] args) throws IOException {
        for (int i = 2; i < args.length; i++) read(Path.of(args[i]), i - 2, args[0], args[1]);
    }
}
