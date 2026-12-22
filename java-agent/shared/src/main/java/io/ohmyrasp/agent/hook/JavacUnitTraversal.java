package io.ohmyrasp.agent.hook;

import java.util.Iterator;

/** Inspects each file object when javac takes it from the supplied Iterable, then returns that same object. */
public final class JavacUnitTraversal implements Iterable<Object> {
  public interface Observer { void inspect(Object unit); }

  private final Iterable<?> input;
  private final Observer observer;

  private JavacUnitTraversal(Iterable<?> input, Observer observer) {
    this.input = input;
    this.observer = observer;
  }

  public static Iterable<?> checking(Iterable<?> units, Observer observer) {
    if (units == null || (units instanceof JavacUnitTraversal && ((JavacUnitTraversal) units).observer == observer)) {
      return units;
    }
    return new JavacUnitTraversal(units, observer);
  }

  static Iterable<?> original(Iterable<?> units, Observer observer) {
    if (units instanceof JavacUnitTraversal) {
      JavacUnitTraversal pending = (JavacUnitTraversal) units;
      if (pending.observer == observer) return pending.input;
    }
    return units;
  }

  @Override public Iterator<Object> iterator() {
    final Iterator<?> source = input.iterator();
    if (source == null) return null;
    return new Iterator<Object>() {
      @Override public boolean hasNext() { return source.hasNext(); }
      @Override public Object next() {
        Object unit = source.next();
        if (!HookActivation.inactive()) observer.inspect(unit);
        return unit;
      }
      @Override public void remove() { source.remove(); }
    };
  }
}
