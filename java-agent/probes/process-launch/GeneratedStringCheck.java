import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;

/** The rows of GeneratedOutputCheck through Files.writeString, which is Java 11. */
public class GeneratedStringCheck {
  public static void main(String[] args) throws Exception {
    // Choose the charset overload to reach one content handoff.
    GeneratedOutputCheck.run(args, (file, content) ->
        Files.writeString(file, content, StandardCharsets.UTF_8, StandardOpenOption.TRUNCATE_EXISTING));
  }
}
