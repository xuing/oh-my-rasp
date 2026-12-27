package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Builds an observation the way one would describe it, and checks what the judge makes of it. */
final class Seen {
  private final List<? extends Operation> operations;
  private final List<Frame> stack = new ArrayList<>();
  private final Set<String> silent = new HashSet<>();
  private final List<Request.Input> inputs = new ArrayList<>();
  private final List<String> literals = new ArrayList<>();
  private final List<String> running = new ArrayList<>();
  private Content content;
  private boolean serving;
  private Request.From from = Request.From.FAR;
  private Request.Caller caller = Request.Caller.NOT_KNOWN;
  private boolean isAnswered;
  private boolean isUsual;
  private boolean isBrought;
  private boolean isCut;
  private int port;
  private Request.Cause cause = Request.Cause.NOT_KNOWN;

  private Seen(Operation operation) {
    this(List.of(operation));
  }

  private Seen(List<? extends Operation> operations) {
    this.operations = operations;
  }

  static Seen start(String... argv) {
    return new Seen(new Start(List.of(argv), List.of(), null));
  }

  static Seen sql(String text) {
    return new Seen(new Query(text, Language.SQL));
  }

  static Seen query(Language language, String text) {
    return new Seen(new Query(text, language));
  }

  static Seen read(String path) {
    return read(path, UseFile.Kept.NOT_KNOWN);
  }

  static Seen read(String path, UseFile.Kept kept) {
    return new Seen(new UseFile(path, UseFile.Use.READ, kept));
  }

  static Seen write(String path) {
    return write(path, UseFile.Kept.TO_RUN);
  }

  static Seen write(String path, UseFile.Kept kept) {
    return new Seen(new UseFile(path, UseFile.Use.WRITE, kept));
  }

  static Seen write(String path, String content) {
    return write(path, UseFile.Kept.TO_RUN, content);
  }

  static Seen write(String path, UseFile.Kept kept, String content) {
    return new Seen(new UseFile(path, UseFile.Use.WRITE, kept, content));
  }

  /** The program writes all that it remembers into a file. */
  static Seen dump(String path) {
    return new Seen(new UseFile(path, UseFile.Use.DUMP, UseFile.Kept.NOT_KNOWN));
  }

  static Seen list(String path) {
    return new Seen(new UseFile(path, UseFile.Use.LIST, UseFile.Kept.NOT_KNOWN));
  }

  static Seen connect(String url) {
    return new Seen(new Connect(url, null, false));
  }

  static Seen connect(String url, String address) {
    return new Seen(new Connect(url, address, false));
  }

  /** A server at {@code from} told the program to go on to {@code to}. */
  static Seen redirect(String from, String to) {
    return new Seen(new Connect(from, to, true));
  }

  static Seen resolve(String host) {
    return new Seen(new Resolve(host));
  }

  static Seen template(String text) {
    return evaluate(Language.TEMPLATE, text);
  }

  static Seen evaluate(Language language, String text) {
    return new Seen(new Evaluate(text, language));
  }

  static Seen evaluate(String text) {
    return new Seen(new Evaluate(text, Language.EXPRESSION));
  }

  /** A place in a document or among objects that JXPath looks up. */
  static Seen path(String text) {
    return new Seen(new Evaluate(text, Language.XPATH));
  }

  static Seen script(String text) {
    return new Seen(new Evaluate(text, Language.SCRIPT));
  }

  /** Gives a class to a compiler. */
  static Seen compile(String text) {
    return new Seen(new Evaluate(text, Language.JAVA));
  }

  static Seen load(String from) {
    return new Seen(new Load(from, false));
  }

  /** Starts a program that runs a file which was written while this program ran. */
  static Seen startScript(String script, String... argv) {
    return new Seen(new Start(List.of(argv), List.of(), script));
  }

  static Seen startWith(String setting, String... argv) {
    return new Seen(new Start(List.of(argv), List.of(setting), null));
  }

  static Seen loadLibrary(String from) {
    return new Seen(new Load(from, true));
  }

  /** The program loads classes from an archive that somebody sent. It is in {@code file} now. */
  static Seen loadSent(String file) {
    return new Seen(new Load(file, false, true)).sends("body", file);
  }

  static Seen create(String type) {
    return new Seen(new Create(type));
  }

  static Seen include(String location, String base) {
    return new Seen(new Include(location, base, false));
  }

  static Seen definition(String location) {
    return new Seen(new Include(location, null, true));
  }

  static Seen serve(String path) {
    return new Seen(new Serve(path, Serve.By.CLIENT)).sends("path", path);
  }

  static Seen forgedInclude(String path) {
    return new Seen(new Serve(path, Serve.By.FORGED));
  }

  static Seen forward(String path) {
    return new Seen(new Serve(path, Serve.By.PROGRAM));
  }

  /** Sends a page to a browser, which may run something in several places. */
  static Seen show(String page) {
    var places = new ArrayList<Show>();
    new Markup(places::add).read(page);
    return new Seen(places);
  }

  static Seen database(String url) {
    return new Seen(new Database(url));
  }

  static Seen assign(String path) {
    return new Seen(new Assign(path));
  }

  /** The request being served sends {@code value} as {@code name}. */
  Seen sends(String name, String value) {
    serving = true;
    inputs.add(new Request.Input(name, value));
    return this;
  }

  Seen serving() {
    serving = true;
    return this;
  }

  /** A page of this site, or of another one, made the browser send the request. */
  Seen causedBy(Request.Cause cause) {
    this.cause = cause;
    return this;
  }

  /** The client is in the same private network as this server. */
  Seen fromNearby() {
    from = Request.From.NEAR;
    return this;
  }

  /** The client connected from this machine, and nothing says that it asks for somebody else. */
  Seen seemsFromHere() {
    from = Request.From.SEEMS_HERE;
    return this;
  }

  /** The client is on the same machine as this server, and nobody can hide behind it. */
  Seen fromHere() {
    from = Request.From.HERE;
    return this;
  }

  /** The client sent more than was kept. */
  Seen isCut() {
    isCut = true;
    return this;
  }

  /** The program got the request at {@code port} of this machine. */
  Seen at(int port) {
    this.port = port;
    return this;
  }

  /** The client is a program that speaks this server's own protocol. */
  Seen byPeer() {
    caller = Request.Caller.PEER;
    return this;
  }

  /** The program's login let the client in. */
  Seen byUser() {
    caller = Request.Caller.LET_IN;
    return this;
  }

  /** The program answered the request some time ago, and does this for somebody else or by itself. */
  Seen before() {
    isAnswered = true;
    return this;
  }

  /** The program does the same without being asked. */
  Seen asUsual() {
    isUsual = true;
    return this;
  }

  /** The file came with an application that the same person may bring. */
  Seen withTheRest() {
    isBrought = true;
    return this;
  }

  /** The program has a login, and the client did not pass it. */
  Seen byStranger() {
    caller = Request.Caller.STRANGER;
    return this;
  }

  /** The methods on the stack contain these strings. */
  Seen writes(String... strings) {
    running.addAll(List.of(strings));
    literals.addAll(List.of(strings));
    return this;
  }

  /** Other methods of the classes on the stack contain these strings. */
  Seen holds(String... strings) {
    literals.addAll(List.of(strings));
    return this;
  }

  Seen interprets(Content.Kind kind, String text) {
    content = new Content(kind, text, false);
    return this;
  }

  /** The program works on {@code text}, which the request brought. */
  Seen interpretsWhatItSent(Content.Kind kind, String text) {
    content = new Content(kind, text, true);
    return sends("parameter text", text);
  }

  /** A script is at work that {@code caller} handed in earlier. */
  Seen interpretsWhatWasSentBy(Request.Caller caller, String text) {
    content = new Content(Content.Kind.SCRIPT, text, true, caller);
    return this;
  }

  /** The request brought a document that is being read, and the parser does not show it. */
  Seen readsWhatItSent() {
    serving = true;
    content = new Content(Content.Kind.DOCUMENT, null, true);
    return this;
  }

  /**
   * The calls that led here, innermost first: {@code jdk}, {@code file} or {@code made} and the call. {@code !} marks code
   * that called by reflection and does not hold the name of what it called.
   */
  Seen through(String... calls) {
    Frame reached = null;
    for (String call : calls) {
      boolean holds = !call.startsWith("!");
      String[] words = (holds ? call : call.substring(1)).split(" ");
      Frame.Kind kind = switch (words[0]) {
        case "jdk" -> Frame.Kind.PLATFORM;
        case "file" -> Frame.Kind.PROGRAM;
        case "made" -> Frame.Kind.GENERATED;
        default -> throw new IllegalArgumentException(call);
      };
      int method = words[1].lastIndexOf('.');
      var frame = new Frame(words[1].substring(0, method), words[1].substring(method + 1), kind);
      if (!holds) {
        stack.add(new Frame("java.lang.reflect.Method", "invoke", Frame.Kind.PLATFORM));
        silent.add(Observation.Known.call(reached, frame));
      } else if (kind == Frame.Kind.PLATFORM) {
        reached = frame;
      }
      stack.add(frame);
    }
    return this;
  }

  /** What is said of the operation, or of the worst one. */
  @Override
  public String toString() {
    return operations.toString();
  }

  Verdict judged() {
    Content interpreted = content == null || content.text() == null || content.outside() ? content : new Content(content.kind(), content.text(), isSent(content.text()));
    Request request = serving ? new Request.Known(sent(), caller, from, isAnswered, isCut, port, cause) : null;
    Verdict worst = null;
    for (Operation operation : operations) {
      var seen = new Observation.Known(operation, stack, silent, request, interpreted, literals, running, isUsual, isBrought);
      Verdict verdict = Judge.judge(seen);
      // What a glance decides, the judge decides as well when he looks closely.
      assertEquals(told(Judge.judge(looksClosely(seen))), told(verdict), operation::toString);
      // The agent looks at a page only when these two say so.
      if (operation instanceof Show && verdict.action() != Action.ALLOW) assertTrue(sent().mayRun() && sent().mayShare(operation.texts().get(0)), "nobody looks at " + operation);
      if (worst == null || verdict.action().compareTo(worst.action()) > 0) worst = verdict;
    }
    return worst == null ? Verdict.NOTHING : worst;
  }

  private static String told(Verdict verdict) {
    return verdict.action() + " " + verdict.choice() + " by " + verdict.author() + " in " + verdict.place();
  }

  /** The same when a glance at the request says nothing, so that it has to be taken apart. */
  static Observation.Known looksClosely(Observation.Known seen) {
    if (!(seen.request() instanceof Request.Known sent)) return seen;
    var hidden = new Glance(Glance.For.WORDS);
    hidden.hide();
    Request request = (Request) Proxy.newProxyInstance(Request.class.getClassLoader(), new Class<?>[] {Request.class}, (proxy, method, arguments) -> method.getName().equals("glance") ? hidden : method.invoke(sent, arguments));
    return new Observation.Known(seen.operation(), seen.stack(), seen.silent(), request, seen.content(), seen.literals(), seen.runningLiterals(), seen.isUsual(), seen.isBrought());
  }

  private Index sent() {
    var written = new Written();
    for (Request.Input input : inputs) written.add(input.place(), input.text());
    return written.all();
  }

  private boolean isSent(String text) {
    for (Request.Input input : inputs) if (input.text().contains(text)) return true;
    return false;
  }

  void isBlocked(Choice choice) {
    is(Action.BLOCK, choice);
  }

  void isRecorded(Choice choice) {
    is(Action.RECORD, choice);
  }

  void isAllowed() {
    Verdict verdict = judged();
    assertEquals(Action.ALLOW, verdict.action(), verdict::explain);
  }

  /** Whatever is said of the operation, it is not because of {@code text}, which the client sends as well. */
  void isNotBlamedOn(String text) {
    Verdict verdict = sends("form text", text).judged();
    assertNotEquals(Author.OUTSIDE, verdict.author(), verdict::explain);
  }

  private void is(Action action, Choice choice) {
    Verdict verdict = judged();
    assertEquals(action + " " + choice, verdict.action() + " " + verdict.choice(), verdict::explain);
  }
}
