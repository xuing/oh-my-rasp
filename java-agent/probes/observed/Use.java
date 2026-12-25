import java.io.File;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * What the documentation of a library shows, with ordinary input. Beside each step stands what the agent should have
 * written down about it.
 */
public abstract class Use {
  /** An empty directory. */
  protected File here;

  protected abstract void run() throws Exception;

  /** Called by {@link Observed}, which has another copy of this class. */
  public static void of(String type, File here) throws Exception {
    Use use = (Use) Class.forName(type).getDeclaredConstructor().newInstance();
    use.here = here;
    use.run();
  }

  /**
   * @param detail how the recorder describes the operation, or the beginning of it
   * @param by the kind of the content that asked for it, or null
   * @param content the text of that content, or null
   */
  protected static void seen(String operation, String detail, String text, String by, String content) {
    StringBuilder line = new StringBuilder("seen");
    for (String each : new String[] {operation, detail, text, by, content}) line.append(' ').append(each == null ? "-" : encoded(each));
    System.out.println(line);
  }

  /** Nobody may take {@code text} for the text of this operation: it is only the name of something. */
  protected static void never(String operation, String text) {
    System.out.println("never " + encoded(operation) + ' ' + encoded(text));
  }

  private static String encoded(String text) {
    try {
      return '=' + URLEncoder.encode(text, "UTF-8");
    } catch (UnsupportedEncodingException impossible) {
      throw new IllegalStateException(impossible);
    }
  }

  protected final File file(String name, String text) throws IOException {
    File file = new File(here, name);
    Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8));
    return file;
  }

  protected static String text(File file) throws IOException {
    return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
  }

  /** That the library did its work shows that the agent did not get in its way. */
  protected static void same(Object expected, Object actual) {
    if (!expected.equals(actual)) throw new IllegalStateException("expected " + expected + " but got " + actual);
  }
}
