package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Author;
import io.ohmyrasp.agent.core.Choice;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.core.Request.Caller;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.regex.Pattern;

/** An operation about to happen in this thread. Each fact is worked out when the judgement asks for it, once. */
final class Live implements Observation {
  private static final Pattern END_OF_WORD = Pattern.compile("[\\s'\"]");
  private Operation operation;
  private final RequestContext context;
  private final Content given;
  /** The calls that led here, once somebody had to know them, and what is known of their code. */
  private CallStack.Walk walk;
  private CallStack stack;
  private Sent request;
  private boolean asked;
  /** The program did not do it before, and nobody who sent something lately named it. */
  private boolean isNew;
  /** The program did not do it before, and somebody who sent something lately named it. */
  private boolean isLate;
  /** It stands for all the files of an application that comes in an archive. */
  private boolean isApplication;
  /** Somebody whom the program let in had it put an application where the server starts it, and chose no part of its name. */
  private boolean isDeployed;
  private List<String> literals;
  private Boolean routine;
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
    walk = new CallStack.Walk();
    return walk.isLoading();
  }

  /**
   * A program may look a name up by itself and go on with the number, so that nobody can change the answer in between. Who asked
   * it to go there said the name, unless he said the number.
   */
  void callByName() {
    if (!(operation instanceof Connect to) || to.redirected()) return;
    String number = Address.host(to.url());
    Sent here = context.active() ? Inputs.of(context) : Arrivals.here();
    if (here == null || !Address.isNumeric(number) || !(Lookups.nameOf(Address.plain(number)) instanceof String name) || here.glance(Glance.For.WORDS).mayName(number) && here.index().holds(number, true)) return;
    int at = to.url().indexOf(number);
    operation = new Connect(to.url().substring(0, at) + name + to.url().substring(at + number.length()), Address.plain(number), false);
  }

  private CallStack callStack() {
    if (stack == null) stack = (walk == null ? new CallStack.Walk() : walk).stack();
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
    Unpacking archive = operation.isTelling() ? archive() : null;
    // A program uses files all the time, and the same templates for everybody.
    if (archive == null && (serves ? !late || Habits.has(operation) : operation instanceof UseFile && operation.isHarmless(null))) return request;
    if (here != null && Judge.asked(here, operation, true).choice() != null) return request = here;
    // What is in an archive is the word of whoever sent that. When nobody did, somebody put it there who needs no request, and
    // whoever sent something else lately only uses the same words.
    if (archive != null && archive.isKnown()) return archive.sender() instanceof Sent sender ? request = sender : request;
    // Of a connection alone nobody can tell for which page it is. Where the program goes by itself, no later page did that.
    if (!late || Habits.has(operation) || operation instanceof Connect to && to.page().isEmpty() && isUsual()) return request;
    Sent earlier = Arrivals.behind(this);
    isNew = earlier == null;
    isLate = !isNew;
    return isNew ? request : (request = earlier);
  }

  /** The archive out of which the file comes that is about to be written, or null. */
  private Unpacking archive() {
    return operation instanceof UseFile file && file.use() == UseFile.Use.WRITE ? Unpacking.into(file.path()) : null;
  }

  /**
   * The application to which the file belongs that {@code found} is about, when both come out of one archive and the program had
   * none there before. To bring that is one thing that somebody does, whatever files it has. Nothing may be found in the first
   * one, because every application has it and so the program knows its name. Null for any other file.
   */
  Live application(Verdict found) {
    if (!(archive() instanceof Unpacking archive) || ((UseFile) operation).kept() != UseFile.Kept.TO_RUN) return null;
    boolean isSent = found.author() == Author.OUTSIDE || archive.sender() != null && !isBrought();
    if (!isSent || !(archive.application(((UseFile) operation).path()) instanceof Path directory)) return null;
    String begins = directory.resolve("WEB-INF").toString();
    var application = new Live(new UseFile(begins, UseFile.Use.WRITE, UseFile.Kept.TO_RUN), new SentFile(request, "WEB-INF"));
    application.isApplication = true;
    return application;
  }

  @Override
  public boolean isUsual() {
    return operation instanceof Connect to ? Habits.has(to.place()) || Settings.name(to) : Habits.has(operation);
  }

  /** Programs ask the same questions and fill in the same templates all day. */
  @Override
  public boolean isRoutine() {
    if (routine == null) routine = isRepeated() && Habits.isRoutine(operation);
    return routine;
  }

  @Override
  public boolean isBrought() {
    String file = operation instanceof UseFile used ? used.path() : operation instanceof Load code && code.isSent() ? code.from() : null;
    return request != null && file != null && request.brought(Keeping.path(file));
  }

  /**
   * What the program does by itself, nobody can ask for later. The same is true once it did it for somebody who may ask: a
   * timer goes again and again where he once sent it. For others it is no habit, or they could ask for less first, and then
   * for more.
   */
  void remember(Verdict found) {
    boolean isWrite = operation instanceof UseFile file && file.use() == UseFile.Use.WRITE;
    if (!context.active()) Arrivals.learns();
    else if (ServedRequest.is(context) && (isWrite || operation instanceof Connect to && Address.isInside(Address.host(to.url())))) Arrivals.handsOver(context);
    if (found.action() != Action.BLOCK && request != null) rememberParts(found.author() == Author.OUTSIDE ? found.choice() : null);
    if (found.choice() == null && !isRoutine() && isLearnt()) Habits.addRoutine(operation);
    if (found.choice() != null && found.author() != Author.UNKNOWN) {
      if (isLate && (found.action() == Action.ALLOW || found.action() == Action.RECORD && request.caller() == Caller.LET_IN)) Habits.add(operation);
    } else if (found.action() != Action.BLOCK) {
      // It went where everybody can go, and somebody may have named the place.
      boolean isNobodys = operation instanceof Connect to && !to.isGuarded();
      if ((isNew || isLate || operation instanceof Query) && !isNobodys) Habits.add(operation);
      if (request != null && isWrite) Keeping.put(((UseFile) operation).path());
    }
  }

  /** Whether it may become routine. Behind very much else somebody may have hidden what he wrote. */
  private boolean isLearnt() {
    return isRepeated() && !(operation instanceof Query query && query.runsCode()) && (request == null || !request.isCut());
  }

  /** In a directory a star instead of a value is everybody. */
  private boolean isRepeated() {
    return operation instanceof Query query ? query.language().isSql() : operation instanceof Evaluate;
  }

  /** @param chosen what the client chose here, and was not refused, or null */
  private void rememberParts(Choice chosen) {
    boolean runs = operation instanceof Load && chosen != null;
    String directory = operation instanceof UseFile file && file.use() == UseFile.Use.WRITE && file.kept() == UseFile.Kept.TO_RUN ? UseFile.unpacked(file.path()) : null;
    boolean starts = directory != null && (isApplication || WebRoots.starts(directory));
    if (!runs && !starts || chosen != Choice.DEPLOY && request.caller() != Caller.LET_IN) return;
    isDeployed = chosen == null;
    request.brings(runs ? null : Keeping.path(directory));
  }

  /** What a person should hear of. A program that takes nothing but applications names them itself, and still somebody brought this one. */
  Verdict toTell(Verdict found) {
    if (!isDeployed) return found;
    String path = ((UseFile) operation).path();
    return new Verdict(Action.RECORD, Choice.DEPLOY, Author.OUTSIDE, path, 0, path.length(), null);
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
   * place in the program is enough, and none when its settings mention the first word. An extension may have a hundred
   * libraries, and an archive as many scripts, and each is still one thing that somebody sent.
   *
   * @param asking the request that asked for it
   */
  boolean isNews(Verdict found, RequestContext asking) {
    if (operation instanceof Load code && code.isSent() || request instanceof SentFile && operation instanceof Evaluate) return asking.isNew(found.choice());
    if (found.author() != Author.UNKNOWN) return !isLate || Habits.isNews(List.of(found.choice(), operation.shape()));
    var place = new ArrayList<Object>(4);
    place.add(found.choice());
    // A frame holds its class, and so all of its application.
    for (Frame frame : stack()) if (frame.kind() != Frame.Kind.PLATFORM && place.size() < 4) place.add(frame.toString());
    return Habits.isNews(place) && !Settings.mention(END_OF_WORD.split(found.part().trim(), 2)[0]);
  }
}
