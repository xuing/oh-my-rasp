package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Operation;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * What this program has done without anybody asking. A pool opens connections to its database, a timer runs its command.
 * Somebody who names these things later does not ask for them. Without this, he could have them stopped.
 */
final class Habits {
  /** For each kind of operation, the ones that were done last. */
  private static final int KEPT = 1 << 10;
  private static final Map<Class<?>, Map<Object, Boolean>> KNOWN = new ConcurrentHashMap<>();

  private Habits() {}

  static void add(Operation operation) {
    Map<Object, Boolean> known = of(operation);
    Object shape = operation.shape();
    synchronized (known) {
      known.put(shape, true);
    }
  }

  static boolean has(Operation operation) {
    Map<Object, Boolean> known = of(operation);
    Object shape = operation.shape();
    synchronized (known) {
      return known.get(shape) != null;
    }
  }

  private static Map<Object, Boolean> of(Operation operation) {
    return KNOWN.computeIfAbsent(operation.getClass(), kind -> new LinkedHashMap<Object, Boolean>(16, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<Object, Boolean> eldest) {
        return size() > KEPT;
      }
    });
  }
}
