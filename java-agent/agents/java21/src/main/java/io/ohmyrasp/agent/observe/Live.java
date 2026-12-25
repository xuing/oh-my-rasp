package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Author;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Language;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Part;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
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
  private Sent request;
  private boolean asked;
  /** The program did not do it before, and nobody who sent something lately named it. */
  private boolean isNew;
  /** The program did not do it before, and somebody who sent something lately named it. */
  private boolean isLate;
  private List<String> literals;
  /** What became of it, or null while it is not judged. */
  Verdict verdict;

  /**
   * @param context the request that a servlet container serves in this thread, or an empty one
   * @param given the content that asked for the operation when the caller knows it, or null
   */
  Live(Operation operation, RequestContext context, Content given) {
    this.operation = operation;
    this.context = context;
    this.given = given;
  }

  /** @param sender who is known to have asked for it */
  Live(Operation operation, Sent sender) {
    this(operation, RequestContext.empty(), null);
    request = sender;
    asked = true;
  }

  @Override
  public Operation operation() {
    return operation;
  }

  /**
   * Whether a class loader looks somewhere for a class. Where it looks was decided when it was made. And it holds locks. To
   * answer a question of ours, the program may need a class that another thread is loading, and that one may wait for us. So
   * nobody is asked anything here, not even who the client is.
   */
  boolean isLoaders() {
    boolean looks = operation instanceof Connect || operation instanceof UseFile file && (file.use() == UseFile.Use.READ || file.use() == UseFile.Use.LIST);
    if (!looks || Checkpoint.witness == null && operation.isHarmless(context.active() ? Inputs.of(context) : Arrivals.here())) return false;
    return CallStack.isLoading();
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

  /**
   * Who asked for the operation. A servlet container says whose request this thread serves. Where it does not, or where that
   * request says nothing about the operation, somebody may have asked for it lately and left the work to others.
   */
  @Override
  public Sent request() {
    if (asked) return request;
    asked = true;
    boolean serves = context.active();
    Sent here = serves ? Inputs.of(context) : Arrivals.here();
    request = serves ? here : null;
    boolean late = serves ? operation.isKept() : operation.isTelling();
    // A program uses files all the time.
    if (serves ? !late : operation instanceof UseFile && operation.isHarmless(null)) return request;
    if (here != null && Judge.asked(here, operation).choice() != null) return request = here;
    if (!late || Habits.has(operation)) return request;
    Arrival earlier = Arrivals.behind(operation);
    isNew = earlier == null;
    isLate = !isNew;
    return isNew ? request : (request = earlier);
  }

  /**
   * Whether {@code found} is about a piece of a statement that the program asks anyway. People write about databases, too, and
   * the words that both use do not make it another statement. Who sends all of it asks for it, and a star asks a directory
   * for everybody.
   */
  boolean isAskedAnyway(Verdict found) {
    if (found.author() != Author.OUTSIDE || !(operation instanceof Query query) || query.language() == Language.LDAP) return false;
    return !query.isAll(found.text(), new Part(found.author(), found.from(), found.to(), null, found.place())) && Habits.has(operation);
  }

  /**
   * Whether the file that {@code found} is about belongs to an application which the same message brought. Its pages can do no
   * more than the rest of it, and somebody who may bring that sent them.
   */
  boolean isUnpacked(Verdict found) {
    return found.choice() != null && request != null && operation instanceof UseFile file && request.brought(Keeping.path(file.path()));
  }

  /**
   * What the program does by itself, nobody can ask for later. The same is true once it did it for somebody who may ask: a
   * timer goes again and again where he once sent it. For others it is no habit, or they could ask for less first, and then
   * for more.
   */
  void remember(Verdict found) {
    if (found.action() != Action.BLOCK && request != null && operation instanceof UseFile file && file.kept() == UseFile.Kept.TO_RUN
        && UseFile.unpacked(file.path()) instanceof String directory && WebRoots.starts(directory) && request.caller() == Caller.LET_IN) request.brings(Keeping.path(directory));
    if (found.choice() != null && found.author() != Author.UNKNOWN) {
      if (isLate && (found.action() == Action.ALLOW || found.action() == Action.RECORD && request.caller() == Caller.LET_IN)) Habits.add(operation);
    } else if (found.action() != Action.BLOCK) {
      if (isNew || isLate || operation instanceof Query) Habits.add(operation);
      if (request != null && operation instanceof UseFile file && file.use() == UseFile.Use.WRITE) Keeping.put(file.path());
    }
  }

  /** Most pages are written by a template, and nobody asks who wrote that. */
  @Override
  public Content content() {
    return given != null || operation instanceof Show ? given : Contents.on(callStack(), request());
  }

  @Override
  public List<String> literals() {
    if (literals == null) {
      literals = new ArrayList<>();
      for (Code code : new LinkedHashSet<>(callStack().code())) literals.addAll(code.literals());
      literals.addAll(Settings.places());
    }
    return literals;
  }

  @Override
  public List<String> runningLiterals() {
    var literals = new ArrayList<String>();
    CallStack calls = callStack();
    for (int i = 0; i < calls.frames().size(); i++) literals.addAll(calls.code().get(i).literals(calls.frames().get(i).method()));
    return literals;
  }

  /**
   * Whether a person should hear of {@code found}, which is only noted. Of what nobody can explain, one finding for each
   * place in the program is enough, and none when its settings mention the first word.
   */
  boolean isNews(Verdict found) {
    if (found.author() != Author.UNKNOWN) return !isLate || Habits.isNews(List.of(found.choice(), operation.shape()));
    var place = new ArrayList<Object>(4);
    place.add(found.choice());
    for (Frame frame : stack()) if (frame.kind() != Frame.Kind.PLATFORM && place.size() < 4) place.add(frame);
    return Habits.isNews(place) && !Settings.mention(found.part().trim().split("[\\s'\"]", 2)[0]);
  }
}
