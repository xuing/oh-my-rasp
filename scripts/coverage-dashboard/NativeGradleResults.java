import java.nio.charset.StandardCharsets;
import java.io.EOFException;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import org.gradle.api.internal.tasks.testing.results.serializable.SerializableTestResultStore;
import org.gradle.util.GradleVersion;

public final class NativeGradleResults {
    private static String encode(String input) {
        return input == null ? "-" : Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
    }

    // Verify that Gradle needed the final byte. A valid prefix followed by ignored trailing data
    // would still decode after removing that byte.
    private static void verifyEnd(Path directory) throws Exception {
        Path temp = Files.createTempDirectory("gradle-end-");
        Path copy = temp.resolve("results-generic.bin");
        try {
            Files.copy(directory.resolve(copy.getFileName()), copy);
            try (RandomAccessFile file = new RandomAccessFile(copy.toFile(), "rw")) {
                file.setLength(file.length() - 1);
            }
            try {
                new SerializableTestResultStore(temp).forEachResult((id, parent, result, ranges) -> {});
            } catch (Exception error) {
                for (Throwable cause = error; cause != null; cause = cause.getCause()) {
                    if (cause instanceof EOFException) return;
                }
                throw error;
            }
            throw new IllegalStateException("Trailing data in Gradle result store");
        } finally {
            Files.deleteIfExists(copy);
            Files.delete(temp);
        }
    }

    public static void main(String[] args) throws Exception {
        var jar = Paths.get(SerializableTestResultStore.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        byte[] checksum = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(jar));
        System.out.println("READER\t" + GradleVersion.current().getVersion() + "\t" + HexFormat.of().formatHex(checksum));
        for (String path : args) {
            Path directory = Paths.get(path);
            var results = new SerializableTestResultStore(directory);
            System.out.println("STORE\t" + path);
            results.forEachResult((id, parent, test, ranges) ->
                System.out.println(id + "\t" + parent + "\t" + test.getResultType() + "\t" + encode(test.getClassName())
                        + "\t" + encode(test.getName()) + "\t" + encode(test.getDisplayName())));
            verifyEnd(directory);
        }
    }
}
