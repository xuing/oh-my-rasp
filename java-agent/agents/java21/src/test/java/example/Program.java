package example;

/** Code of a program, for tests. The agent leaves its own classes out of the calls that it looks at, and tests are among them. */
public final class Program {
  private Program() {}

  public interface Work {
    void run() throws Throwable;
  }

  public static void does(Work work) throws Throwable {
    work.run();
  }
}
