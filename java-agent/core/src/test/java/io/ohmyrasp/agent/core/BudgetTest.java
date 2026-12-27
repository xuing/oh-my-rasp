package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Whoever sends much gets as much done as there is, and no more. */
class BudgetTest {

  @Test
  void allOfItCanBeSpentAndNoMore() {
    var budget = new Budget(3);
    assertTrue(budget.allows(3));
    assertFalse(budget.allows(4));
    assertTrue(budget.spend(1));
    assertTrue(budget.spend(2));
    assertFalse(budget.spend(1));
  }

  /** So nobody gets one more thing done again and again. */
  @Test
  void whatWasTooMuchIsOwed() {
    var budget = new Budget(3);
    assertFalse(budget.spend(4));
    budget.add(3);
    assertTrue(budget.allows(2));
    assertFalse(budget.allows(3));
  }
}
