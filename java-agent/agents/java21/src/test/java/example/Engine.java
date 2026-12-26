package example;

import java.util.function.Supplier;

/** Somebody else's script engine, for tests that ask what is on the stack. The agent leaves out its own classes there. */
public final class Engine {
  private Engine() {}

  public static <T> T compile(Supplier<T> work) {
    return work.get();
  }

  public static <T> T evaluate(Supplier<T> work) {
    return work.get();
  }
}
