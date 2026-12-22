import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import org.gradle.api.internal.tasks.testing.junit.result.*;
import org.gradle.api.tasks.testing.TestOutputEvent;

/** Match complete, known event records to captured Gradle 8 test stderr.
 * Only content hashes, outcomes and test timing leave the isolated JVM. */
public class GradleOutput {
    static String hash(byte[] text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text));
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
    static String hash(String text) { return hash(text.getBytes(StandardCharsets.UTF_8)); }
    static void printMatches(String scope, String suite, String method, StringWriter output, Set<String> queries) {
        output.toString().lines().map(line -> {
            String text = line.strip();
            if (text.startsWith("[OHMYRASP] ")) text = text.substring("[OHMYRASP] ".length()).strip();
            return text.startsWith("{") && text.endsWith("}") ? hash(text) : "";
        }).filter(queries::contains)
              .forEach(k -> System.out.println(String.join("\t", scope, suite, method, k)));
    }
    public static void main(String[] args) throws Exception {
        Path library = Path.of(TestResultSerializer.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        if (!hash(Files.readAllBytes(library)).equals(args[0])) throw new IllegalStateException("Different test reader");
        Set<String> queries = new HashSet<>(Files.readAllLines(Path.of(args[1])));
        var stream = TestOutputEvent.Destination.StdErr;
        for (int index=2;index<args.length;index++) {
            var root = new File(args[index]);
            System.out.println("STORE\t" + (index - 2));
            try(var reader = new TestOutputStore(root).reader()) {
                new TestResultSerializer(root).read(suite -> {
                    String name=hash(suite.getClassName());
                    var all = new StringWriter();
                    reader.writeAllOutput(suite.getId(), stream, all);
                    printMatches("SUITE",name,"-",all,queries);
                    var loose=new StringWriter();
                    reader.writeNonTestOutput(suite.getId(), stream, loose);
                    printMatches("OUTSIDE",name,"-",loose,queries);
                    for(var test : suite.getResults()) {
                        String key=hash(test.getName());
                        String display=hash(test.getDisplayName());
                        System.out.println(String.join("\t","TEST",name,key,display,test.getResultType().name(),
                            Long.toString(test.getEndTime()-test.getDuration()),Long.toString(test.getEndTime())));
                        var buffer=new StringWriter();
                        reader.writeTestOutput(suite.getId(),test.getId(),stream,buffer);
                        printMatches("METHOD",name,key,buffer,queries);
                    }
                });
            }
        }
    }
}
