import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** The rows of RenderedWriteCheck for one text handed to Files.writeString, which is Java 11. */
public class RenderedStringCheck {
  public static void main(String[] args) throws Exception {
    RenderedWriteCheck.run(args, false, StandardCharsets.UTF_16LE, (file, text, lines) ->
        Files.writeString(file, text, StandardCharsets.UTF_16LE));
  }
}
