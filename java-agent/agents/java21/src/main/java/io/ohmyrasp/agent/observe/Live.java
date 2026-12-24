package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.List;

/** An operation about to happen in this thread. Each fact is worked out when the judgement asks for it, once. */
final class Live implements Observation {
  private final Operation operation;
  private final RequestContext context;
  private CallStack stack;
  private Request request;
  private List<String> literals;

  Live(Operation operation, RequestContext context) {
    this.operation = operation;
    this.context = context;
  }

  @Override
  public Operation operation() {
    return operation;
  }

  private CallStack callStack() {
    if (stack == null) stack = CallStack.walk();
    return stack;
  }

  @Override
  public List<Frame> stack() {
    return callStack().frames();
  }

  @Override
  public Request request() {
    if (request == null && context.active()) request = new Request(Inputs.of(context), null);
    return request;
  }

  @Override
  public Content content() {
    return Contents.on(callStack());
  }

  @Override
  public List<String> literals() {
    if (literals == null) {
      literals = new ArrayList<>();
      for (Code code : callStack().code()) literals.addAll(code.literals());
    }
    return literals;
  }
}
