import java.util.List;

/** Libraries that start a program without the platform and need Java 11. */
public final class ProgramsSince11 {
  private ProgramsSince11() {}

  static final class Pty extends Starter {
    @Override
    String start(List<String> command) throws Exception {
      same(0, new com.pty4j.PtyProcessBuilder(command.toArray(new String[0])).start().waitFor());
      return null;
    }
  }
}
