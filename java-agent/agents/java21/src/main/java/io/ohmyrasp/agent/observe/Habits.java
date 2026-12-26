package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Verdict;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * What this program has done without anybody asking, or because somebody who may had asked for it. A pool opens connections to
 * its database, a timer runs its command. Somebody who names these things later does not ask for them. Without this, he could
 * have them stopped.
 */
public final class Habits {
  /** For each kind of thing, the ones that came last. */
  private static final int KEPT = 1 << 10;
  /** Longer statements are not kept. */
  private static final int LONGEST = 1 << 12;
  static final Map<Class<?>, Latest> KNOWN = new ConcurrentHashMap<>();
  /** The shapes of statements. A program asks some again and again, and to take one apart takes longer than all the rest here. */
  private static final Latest SHAPES = new Latest();

  private Habits() {}

  static void add(Operation operation) {
    Object shape = shape(operation);
    if (shape == null) return;
    Latest known = of(operation.getClass());
    synchronized (known) {
      known.put(shape, true);
      // Where it goes, it may ask about anything.
      if (operation instanceof Connect to) known.put(to.place().shape(), true);
    }
  }

  /** Whether nobody was told of {@code what} before. */
  public static boolean isNews(Object what) {
    Latest told = of(Verdict.class);
    synchronized (told) {
      return told.put(what, true) == null;
    }
  }

  static boolean has(Operation operation) {
    Object shape = shape(operation);
    if (shape == null) return false;
    Latest known = of(operation.getClass());
    synchronized (known) {
      return known.get(shape) != null;
    }
  }

  /** What is the same whenever the program does that again, or null for a statement that is not kept. */
  private static Object shape(Operation operation) {
    if (!(operation instanceof Query query)) return operation.shape();
    if (query.text().length() > LONGEST) return null;
    Object shape;
    synchronized (SHAPES) {
      shape = SHAPES.get(query);
    }
    if (shape != null) return shape;
    shape = query.shape();
    synchronized (SHAPES) {
      SHAPES.put(query, shape);
    }
    return shape;
  }

  private static Latest of(Class<?> kind) {
    Latest known = KNOWN.get(kind);
    if (known == null) {
      KNOWN.putIfAbsent(kind, new Latest());
      known = KNOWN.get(kind);
    }
    return known;
  }

  static final class Latest extends LinkedHashMap<Object, Object> {
    private static final long serialVersionUID = 1;

    Latest() {
      super(16, 0.75f, true);
    }

    @Override
    protected boolean removeEldestEntry(Map.Entry<Object, Object> eldest) {
      return size() > KEPT;
    }
  }
}
