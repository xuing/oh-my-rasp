package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Operation;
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
  private static final Map<Class<?>, Latest> KNOWN = new ConcurrentHashMap<>();

  private Habits() {}

  static void add(Operation operation) {
    Latest known = of(operation.getClass());
    Object shape = operation.shape();
    synchronized (known) {
      known.put(shape, true);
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
    Latest known = of(operation.getClass());
    Object shape = operation.shape();
    synchronized (known) {
      return known.get(shape) != null;
    }
  }

  private static Latest of(Class<?> kind) {
    Latest known = KNOWN.get(kind);
    if (known == null) {
      KNOWN.putIfAbsent(kind, new Latest());
      known = KNOWN.get(kind);
    }
    return known;
  }

  private static final class Latest extends LinkedHashMap<Object, Boolean> {
    private static final long serialVersionUID = 1;

    Latest() {
      super(16, 0.75f, true);
    }

    @Override
    protected boolean removeEldestEntry(Map.Entry<Object, Boolean> eldest) {
      return size() > KEPT;
    }
  }
}
