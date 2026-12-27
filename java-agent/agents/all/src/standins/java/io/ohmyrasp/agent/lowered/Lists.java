package io.ohmyrasp.agent.lowered;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/** What {@link List} has got since Java 8, as far as the agent uses it. The build sends the calls here ({@code StandIns}). */
public final class Lists {
  private Lists() {}

  public static <E> List<E> of() {
    return all();
  }

  public static <E> List<E> of(E e1) {
    return all(e1);
  }

  public static <E> List<E> of(E e1, E e2) {
    return all(e1, e2);
  }

  public static <E> List<E> of(E e1, E e2, E e3) {
    return all(e1, e2, e3);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4) {
    return all(e1, e2, e3, e4);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5) {
    return all(e1, e2, e3, e4, e5);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5, E e6) {
    return all(e1, e2, e3, e4, e5, e6);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7) {
    return all(e1, e2, e3, e4, e5, e6, e7);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8, E e9) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8, e9);
  }

  public static <E> List<E> of(E e1, E e2, E e3, E e4, E e5, E e6, E e7, E e8, E e9, E e10) {
    return all(e1, e2, e3, e4, e5, e6, e7, e8, e9, e10);
  }

  @SafeVarargs
  public static <E> List<E> of(E... elements) {
    return all(elements);
  }

  public static <E> List<E> copyOf(Collection<? extends E> elements) {
    List<E> copy = new ArrayList<E>(elements);
    for (E each : copy) Objects.requireNonNull(each);
    return Collections.unmodifiableList(copy);
  }

  @SafeVarargs
  private static <E> List<E> all(E... elements) {
    List<E> list = new ArrayList<E>(elements.length);
    for (E each : elements) list.add(Objects.requireNonNull(each));
    return Collections.unmodifiableList(list);
  }
}
