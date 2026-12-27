package io.ohmyrasp.agent.core;

/** How much may still be done, or kept, for what somebody sent. Without an end to that, whoever sends much could keep us busy. */
final class Budget {
  private long left;

  Budget(long left) {
    this.left = left;
  }

  void add(long more) {
    left += more;
  }

  /** Whether {@code cost} is there. */
  boolean allows(long cost) {
    return cost <= left;
  }

  /** Takes {@code cost}, also when that is too much. @return whether it was there */
  boolean spend(long cost) {
    boolean isThere = allows(cost);
    left -= cost;
    return isThere;
  }
}
