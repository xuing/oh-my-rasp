package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Verdict;
import java.util.function.BiConsumer;

/** Where every operation passes before it happens. */
public final class Checkpoint {
  /** Told of every operation and what became of it. Tests set it to record what a program does; null otherwise. */
  public static volatile BiConsumer<Observation, Verdict> witness;

  private Checkpoint() {}

  static Verdict judge(Observation seen) {
    Verdict verdict = Judge.judge(seen);
    BiConsumer<Observation, Verdict> watching = witness;
    if (watching != null) watching.accept(seen, verdict);
    return verdict;
  }
}
