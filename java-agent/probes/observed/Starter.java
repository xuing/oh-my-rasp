import java.io.File;
import java.util.Arrays;
import java.util.List;

/** Starts a program that makes a file, and waits for its end. */
abstract class Starter extends Use {
  /** @return the script that starts it, or null */
  abstract String start(List<String> command) throws Exception;

  @Override
  protected void run() throws Exception {
    File made = new File(here, "made");
    String script = start(Arrays.asList("/usr/bin/touch", made.getPath()));
    same(true, made.exists());
    seen("Start", null, "/usr/bin/touch", script == null ? null : "SCRIPT", script);
  }
}
