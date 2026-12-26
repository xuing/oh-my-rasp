package io.ohmyrasp.agent.core;

import java.lang.ref.SoftReference;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.function.Function;

/**
 * What each thread made last out of a few things. Whoever looks at many parts of one text asks for the same again and again,
 * and between two parts for what a script inside of it says.
 */
final class Recent<K, V> {
  private static final int KEPT = 4;

  /** The one that somebody asked for last is the first. */
  final ThreadLocal<SoftReference<Deque<Made<K, V>>>> kept = new ThreadLocal<>();
  private final Function<K, V> make;

  record Made<K, V>(K from, V what) {}

  Recent(Function<K, V> make) {
    this.make = make;
  }

  V of(K from) {
    SoftReference<Deque<Made<K, V>>> last = kept.get();
    Deque<Made<K, V>> known = last == null ? null : last.get();
    if (known == null) kept.set(new SoftReference<>(known = new ArrayDeque<>()));
    Made<K, V> found = null;
    for (Iterator<Made<K, V>> each = known.iterator(); found == null && each.hasNext(); ) {
      Made<K, V> made = each.next();
      if (!made.from.equals(from)) continue;
      each.remove();
      found = made;
    }
    if (found == null) found = new Made<>(from, make.apply(from));
    if (known.size() == KEPT) known.removeLast();
    known.addFirst(found);
    return found.what;
  }
}
