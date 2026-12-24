package io.ohmyrasp.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;

/** Builds an observation the way one would describe it, and checks what the judge makes of it. */
final class Seen {
  private final Operation operation;
  private final List<Frame> stack = new ArrayList<>();
  private final List<Request.Input> inputs = new ArrayList<>();
  private final List<String> literals = new ArrayList<>();
  private Content content;
  private boolean serving;
  private String user;

  private Seen(Operation operation) {
    this.operation = operation;
  }

  static Seen start(String... argv) {
    return new Seen(new Operation.Start(List.of(argv)));
  }

  static Seen sql(String text) {
    return new Seen(new Operation.Query(text, Language.SQL));
  }

  static Seen query(Language language, String text) {
    return new Seen(new Operation.Query(text, language));
  }

  static Seen read(String path) {
    return new Seen(new Operation.File(path, Operation.Use.READ));
  }

  static Seen write(String path) {
    return new Seen(new Operation.File(path, Operation.Use.WRITE));
  }

  static Seen connect(String url) {
    return new Seen(new Operation.Connect(url, null));
  }

  static Seen connect(String url, String address) {
    return new Seen(new Operation.Connect(url, address));
  }

  static Seen evaluate(String text) {
    return new Seen(new Operation.Evaluate(text, Language.EXPRESSION));
  }

  static Seen load(String from) {
    return new Seen(new Operation.Load(from));
  }

  static Seen assign(String path) {
    return new Seen(new Operation.Assign(path));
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

  Seen as(String user) {
    this.user = user;
    return this;
  }

  /** The code on the stack contains these strings. */
  Seen writes(String... strings) {
    literals.addAll(List.of(strings));
    return this;
  }

  Seen interprets(Content.Kind kind, String text) {
    content = new Content(kind, text);
    return this;
  }

  /** The calls that led here, innermost first: {@code jdk}, {@code file} or {@code made} and the call. {@code !} marks a class that does not name what it called. */
  Seen through(String... calls) {
    for (String call : calls) {
      String[] words = call.split(" ");
      boolean names = !words[0].startsWith("!");
      Frame.Kind kind = switch (names ? words[0] : words[0].substring(1)) {
        case "jdk" -> Frame.Kind.PLATFORM;
        case "file" -> Frame.Kind.PROGRAM;
        case "made" -> Frame.Kind.GENERATED;
        default -> throw new IllegalArgumentException(call);
      };
      int method = words[1].lastIndexOf('.');
      stack.add(new Frame(words[1].substring(0, method), words[1].substring(method + 1), kind, names));
    }
    return this;
  }

  Verdict judged() {
    return Judge.judge(new Observation.Known(operation, stack, serving ? new Request(inputs, user) : null, content, literals));
  }

  void isBlocked(Choice choice) {
    is(Action.BLOCK, choice);
  }

  void isRecorded(Choice choice) {
    is(Action.RECORD, choice);
  }

  void isAllowed() {
    is(Action.ALLOW, null);
  }

  private void is(Action action, Choice choice) {
    Verdict verdict = judged();
    assertEquals(action + " " + choice, verdict.action() + " " + verdict.choice(), verdict::explain);
  }
}
