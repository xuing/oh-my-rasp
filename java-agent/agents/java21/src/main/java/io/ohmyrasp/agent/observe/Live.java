package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;

/** An operation about to happen in this thread. Each fact is worked out when the judgement asks for it, once. */
final class Live implements Observation {
  private final Operation operation;
  private final RequestContext context;
  private final Content given;
  private CallStack stack;
  private Inputs request;
  private List<String> literals;

  /** @param given the content that asked for the operation when the caller knows it, or null */
  Live(Operation operation, RequestContext context, Content given) {
    this.operation = operation;
    this.context = context;
    this.given = given;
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
  public boolean holdsNameOf(Frame called, Frame caller) {
    return callStack().codeOf(caller).spells(called.type(), called.method());
  }

  @Override
  public Inputs request() {
    if (request == null && context.active()) request = Inputs.of(context);
    return request;
  }

  @Override
  public Content content() {
    return given != null ? given : Contents.on(callStack(), request());
  }

  @Override
  public List<String> literals() {
    if (literals == null) {
      literals = new ArrayList<>();
      for (Code code : new LinkedHashSet<>(callStack().code())) literals.addAll(code.literals());
      literals.addAll(Settings.places(ServedRequest.object()));
    }
    return literals;
  }
}
