package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.model.RequestContext;
import java.lang.instrument.Instrumentation;
import java.util.function.BiConsumer;

/** Where every operation passes before it happens. */
public final class Checkpoint {
  /** Told of every operation and what became of it. Tests set it to record what a program does; null otherwise. */
  public static volatile BiConsumer<Observation, Verdict> witness;

  private Checkpoint() {}

  /** Prepares what the hooks need. Without it, only what the texts of an operation show is judged. */
  public static void open(Instrumentation instrumentation) {
    try {
      Code.open(instrumentation);
    } catch (ReflectiveOperationException | RuntimeException unavailable) {
      System.err.println("[OHMYRASP] this Java does not let us read class constants: " + unavailable);
    }
  }

  /** Judges {@code operation}, which the current thread is about to do while it serves {@code request}. */
  public static Verdict judge(Operation operation, RequestContext request) {
    Observation seen = new Live(operation, request);
    Verdict verdict = Judge.judge(seen);
    BiConsumer<Observation, Verdict> watching = witness;
    if (watching != null) watching.accept(seen, verdict);
    return verdict;
  }
}
