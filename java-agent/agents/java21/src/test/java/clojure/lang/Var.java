package clojure.lang;

/** Stands for a variable of Clojure. Each thread may bind a value of its own to it, which may be nothing. */
public final class Var {
  /** The only namespace that the program has. There is one variable in it. */
  public static volatile String namespace = "metabase.api.common";

  /** What each thread bound to it. */
  private static final ThreadLocal<Box> BOUND = new ThreadLocal<>();

  public record Box(Object value) {}

  private Var() {}

  /** Does {@code work} with {@code value} bound to it, as Clojure's {@code binding} does. */
  public static void with(Object value, Runnable work) {
    BOUND.set(new Box(value));
    try {
      work.run();
    } finally {
      BOUND.remove();
    }
  }

  /** As the real one, it does not know every namespace, and says so. */
  public static Var find(Symbol symbol) {
    if (!symbol.namespace.equals(namespace)) throw new IllegalArgumentException("No such namespace: " + symbol.namespace);
    return symbol.name.equals("*current-user-id*") ? new Var() : null;
  }

  public Box getThreadBinding() {
    return BOUND.get();
  }

  public Object deref() {
    return BOUND.get() == null ? null : BOUND.get().value();
  }
}
