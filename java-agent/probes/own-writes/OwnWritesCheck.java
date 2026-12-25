import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Scanner;

/**
 * Writes a page where a request says. The request also names the file that the agent writes its events to, so the
 * agent's write of the event would match the rule that it reports. Only private temporary files are written.
 */
public final class OwnWritesCheck {
  public static void main(String[] args) throws Exception {
    Scanner input = new Scanner(System.in);
    String[] files = {input.nextLine(), input.nextLine()};
    Path target = Paths.get(files[0]);
    boolean denied = false;
    try (FakeRequest ignored = new FakeRequest(files)) {
      try (FileOutputStream out = new FileOutputStream(target.toFile())) {
        out.write(1);
      }
    } catch (Exception failure) {
      if (!FakeRequest.isRefusal(failure)) throw failure;
      denied = true;
    }
    System.out.println("row,denied," + denied + ",created," + Files.exists(target));
    System.out.println("done");
  }
}
