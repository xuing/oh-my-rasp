package example;

import java.util.function.Consumer;

/** Starts programs, one that its code names and one that it is told. */
public final class Tools {
  /** What an administrator may ask for. */
  private static final String[] KNOWN = {"hostname", "netstat"};

  private Tools() {}

  public static void run(String program, Consumer<String[]> start) {
    start.accept(new String[] {program});
  }

  public static void hostname(Consumer<String[]> start) {
    start.accept(new String[] {"hostname"});
  }

  public static int count() {
    return KNOWN.length;
  }
}
