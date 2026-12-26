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

  /** What a report needs, for whoever asked for it. */
  public static void report(String name, Consumer<String> ask) {
    ask.accept("select total from orders where buyer = '" + name + "'");
  }

  /** Takes applications and nothing else, as the manager of a server does. */
  public static void deploy(String file, Consumer<String> write) {
    if (file.endsWith(".war")) write.accept(file);
  }

  /** Does what it is told, with words that it does not hold itself. */
  public static void ask(String statement, Consumer<String> ask) {
    ask.accept(statement);
  }
}
