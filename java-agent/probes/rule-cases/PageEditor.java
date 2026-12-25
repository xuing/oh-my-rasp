import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** The part of a web site product that saves a page. Its code knows how pages end, and that of the driver does not. */
final class PageEditor {
  private PageEditor() {}

  static String save(String path, String content) throws IOException {
    if (!path.endsWith(".jsp")) throw new IllegalArgumentException(path);
    File page = new File(path);
    page.getParentFile().mkdirs();
    Files.write(page.toPath(), content.getBytes(StandardCharsets.UTF_8));
    return "saved";
  }
}
