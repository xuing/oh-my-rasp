package io.ohmyrasp.agent.lowered;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/** What {@link Set} has got since Java 8, as far as the agent uses it. */
public final class Sets {
  private Sets() {}

  public static <E> Set<E> of() {
    return all();
  }

  public static <E> Set<E> of(E e1) {
    return all(e1);
  }

  public static <E> Set<E> of(E e1, E e2) {
    return all(e1, e2);
  }

  public static <E> Set<E> of(E e1, E e2, E e3) {
    return all(e1, e2, e3);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4) {
    return all(e1, e2, e3, e4);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5) {
    return all(e1, e2, e3, e4, e5);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5, E e6) {
    return all(e1, e2, e3, e4, e5, e6);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7) {
    return all(e1, e2, e3, e4, e5, e6, e7);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8, E e9) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8, e9);
  }

  public static <E> Set<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8, E e9, E e10) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8, e9, e10);
  }

  @SafeVarargs
  public static <E> Set<E> of(E... elements) {
    return all(elements);
  }

  @SafeVarargs
  private static <E> Set<E> all(E... elements) {
    Set<E> set = new LinkedHashSet<E>(2 * elements.length);
    for (E each : elements) if (!set.add(Objects.requireNonNull(each))) throw new IllegalArgumentException("twice: " + each);
    return Collections.unmodifiableSet(set);
  }
}
