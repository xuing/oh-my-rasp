package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Verdict;
import java.util.LinkedHashMap;
import java.util.List;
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
  /** And no more of them than have this many characters. Some templates are long. */
  private static final int ROOM = 1 << 22;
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
    known.put(shape, true);
    // Where it goes, it may ask about anything.
    if (operation instanceof Connect to) known.put(to.place().shape(), true);
  }

  /** The program did it, and nobody from outside had decided anything. */
  static void addRoutine(Operation operation) {
    if (shape(operation) instanceof Object shape) of(Observation.class).put(shape, true);
  }

  static boolean isRoutine(Operation operation) {
    return shape(operation) instanceof Object shape && of(Observation.class).get(shape) != null;
  }

  /** Whether nobody was told of {@code what} before. */
  public static boolean isNews(Object what) {
    return of(Verdict.class).put(what, true) == null;
  }

  static boolean has(Operation operation) {
    Object shape = shape(operation);
    return shape != null && of(operation.getClass()).get(shape) != null;
  }

  /** What is the same whenever the program does that again, or null for a statement that is not kept. */
  private static Object shape(Operation operation) {
    if (!(operation instanceof Query query)) return operation.shape();
    if (query.text().length() > LONGEST) return null;
    Object shape = SHAPES.get(query);
    if (shape == null) SHAPES.put(query, shape = query.shape());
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

  /** The things that came last, each with something that we know of it. */
  static final class Latest {
    private final Map<Object, Object> all = new LinkedHashMap<>(16, 0.75f, true);
    private int room = ROOM;

    synchronized Object get(Object thing) {
      return all.get(thing);
    }

    /** @return what was known of it before, or null */
    synchronized Object put(Object thing, Object known) {
      Object before = all.put(thing, known);
      if (before == null) room -= sizeOf(thing);
      while (all.size() > KEPT || room < 0) {
        Object eldest = all.keySet().iterator().next();
        all.remove(eldest);
        room += sizeOf(eldest);
      }
      return before;
    }

    private static int sizeOf(Object thing) {
      if (thing instanceof String text) return text.length();
      int size = 0;
      if (thing instanceof Operation operation) for (String text : operation.texts()) size += text.length();
      if (thing instanceof List<?> several) for (Object each : several) size += sizeOf(each);
      return size;
    }
  }
}
