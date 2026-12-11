import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.Base64;
import org.gradle.api.internal.tasks.testing.results.serializable.SerializableTestResultStore;

public final class NativeGradleResults {
    private static String encode(String input) {
        return input == null ? "-" : Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        for (String path : args) {
            var results = new SerializableTestResultStore(Paths.get(path));
            System.out.println("STORE\t" + path);
            results.forEachResult((id, parent, test, ranges) ->
                System.out.println(id + "\t" + parent + "\t" + test.getResultType() + "\t" + encode(test.getClassName())
                        + "\t" + encode(test.getName()) + "\t" + encode(test.getDisplayName())));
        }
    }
}
