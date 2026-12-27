package io.ohmyrasp.agent.lowered;

/** The superclass of a record. The compiler has written what is abstract here into each of them. */
public abstract class Record {
  protected Record() {}

  @Override
  public abstract boolean equals(Object other);

  @Override
  public abstract int hashCode();

  @Override
  public abstract String toString();
}
