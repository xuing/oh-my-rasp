package io.ohmyrasp.agent.recorder;

import io.ohmyrasp.agent.core.Action;
import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Evaluate;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Include;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Load;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Query;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Serve;
import io.ohmyrasp.agent.core.Show;
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.observe.Checkpoint;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.runtime.OwnRights;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.PrivilegedAction;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.zip.GZIPOutputStream;

/**
 * Writes down every operation a program does under the agent, with all the facts the judgement used, one JSON object a
 * line. The judgement can then be repeated without the program. The same operation from the same place with the same
 * verdict is written once, with the test class that was running. When a later test class does it again, a short line
 * says so: marked {@code "again"}, with the first text only and the stack only as far as the second caller. That tells
 * which test classes show which operations. It is Java 8, because many applications with known holes run on nothing newer.
 */
public final class Recorder implements BiConsumer<Observation, Verdict> {
  private static final int LONGEST = 1 << 16;
  /** The test class that JUnit started last in this process, or null. */
  private static volatile String test;
  private final OutputStream out;
  /** What was written, and by which test classes it was done. */
  private final Map<String, Set<String>> written = new ConcurrentHashMap<>();

  private Recorder(OutputStream out) {
    this.out = out;
  }

  /**
   * Records nothing when nothing can be written, because the program must run all the same.
   *
   * @param file where to write. {@code %p} becomes the number of the process, for programs that start others
   */
  public static void start(String file, Instrumentation instrumentation) {
    // With our own rights: Solr's tests run under a security manager that lets nobody write where the recording goes.
    Recorder recorder = OwnRights.run(new PrivilegedAction<Recorder>() {
      @Override
      public Recorder run() {
        return open(file);
      }
    });
    if (recorder == null) return;
    // Run every path once before it matters: classes that load inside a hook would be hooked themselves.
    Written written = new Written();
    written.add("a", "body");
    Observation.Known once = new Observation.Known(new Load("x", false), Collections.singletonList(new Frame("a", "b", Frame.Kind.PROGRAM)), Collections.emptySet(),
        new Request.Known(written.all(), Request.Caller.NOT_KNOWN, Request.From.FAR, false, false, 0, Request.Cause.THIS_SITE),
        new Content(Content.Kind.SCRIPT, "d", false), Collections.singletonList("e"), Collections.singletonList("e"), true);
    for (boolean again : new boolean[] {false, true}) recorder.line(once, new Verdict(Action.ALLOW, null, null, "", 0, 0, null), "f", again);
    instrumentation.addTransformer(new TestNames());
    Checkpoint.witness = recorder;
  }

  private static Recorder open(String file) {
    try {
      String process = new File("/proc/self").getCanonicalFile().getName();
      // Flushing keeps what a process that is killed has written so far. The buffer keeps what the file refuses until it
      // takes it: BlockHound, which some tests use, throws an error at whoever writes a file on an event loop, and a
      // compressed stream that lacks a piece is wrong from there on.
      OutputStream kept = new BufferedOutputStream(new FileOutputStream(file.replace("%p", process), true), 1 << 16);
      return new Recorder(new GZIPOutputStream(kept, 1 << 16, true));
    } catch (IOException | RuntimeException refused) {
      System.err.println("[OHMYRASP] no recording: " + refused);
      return null;
    }
  }

  /**
   * Called by JUnit's own classes when a test starts (see {@link TestNames}).
   *
   * @param described JUnit 4's description of the test, or the descriptor of the JUnit Platform
   */
  public static void testStarted(Object described) {
    try {
      Object source = described;
      if (!described.getClass().getName().equals("org.junit.runner.Description")) {
        Class<?> descriptor = Class.forName("org.junit.platform.engine.TestDescriptor", false, described.getClass().getClassLoader());
        // The class that a build tool can choose stands right below the engine. What is run inside it may be of another
        // class: a nested one, or a class of rules that the test class includes.
        Object chosen = described;
        for (Object parent = parentOf(descriptor, chosen); parent != null && parentOf(descriptor, parent) != null; parent = parentOf(descriptor, chosen)) {
          chosen = parent;
        }
        source = ((Optional<?>) descriptor.getMethod("getSource").invoke(chosen)).orElse(null);
        if (source == null) return;
      }
      // A description, a class source and a method source all say which class the test is of.
      String name = (String) source.getClass().getMethod("getClassName").invoke(source);
      if (name != null) test = name;
    } catch (ReflectiveOperationException | RuntimeException | LinkageError notATest) {
      // A container that is no class, or a JUnit we do not know: the last test class stays.
    }
  }

  private static Object parentOf(Class<?> descriptor, Object described) throws ReflectiveOperationException {
    return ((Optional<?>) descriptor.getMethod("getParent").invoke(described)).orElse(null);
  }

  @Override
  public void accept(Observation seen, Verdict verdict) {
    try {
      String key = seen.operation() + verdict.toString() + nearest(seen.stack());
      String running = test;
      Set<String> doneBy = written.get(key);
      boolean again = doneBy != null;
      if (again && (running == null || !doneBy.add(running))) return;
      if (!again) {
        doneBy = ConcurrentHashMap.newKeySet();
        if (running != null) doneBy.add(running);
        if (written.putIfAbsent(key, doneBy) != null) return;
      }
      // This asks the program who the client is, and what it does to find that out has to be judged.
      byte[] line = line(seen, verdict, running, again).getBytes(StandardCharsets.UTF_8);
      ThreadMark entered = AgentOwnIo.enter();
      try {
        synchronized (out) {
          out.write(line);
          out.flush();
        }
      } finally {
        AgentOwnIo.exit(entered);
      }
    } catch (IOException | RuntimeException failure) {
      failure.printStackTrace();
    }
  }

  private static Frame nearest(List<Frame> stack) {
    for (Frame frame : stack) if (frame.kind() != Frame.Kind.PLATFORM) return frame;
    return null;
  }

  private String line(Observation seen, Verdict verdict, String running, boolean again) {
    StringBuilder json = new StringBuilder(1024);
    Operation operation = seen.operation();
    json.append(again ? "{\"again\":true,\"operation\":" : "{\"operation\":");
    text(json, operation.getClass().getSimpleName());
    json.append(",\"detail\":");
    text(json, detail(operation));
    json.append(",\"texts\":");
    // The first text says which program or protocol it is, and that belongs to the kind of an operation.
    texts(json, again ? operation.texts().subList(0, Math.min(1, operation.texts().size())) : operation.texts());
    json.append(",\"stack\":[");
    int callers = 0;
    for (Frame frame : seen.stack()) {
      if (json.charAt(json.length() - 1) != '[') json.append(',');
      text(json, (frame.kind() == Frame.Kind.PLATFORM ? "jdk " : frame.kind() == Frame.Kind.PROGRAM ? "file " : "made ") + frame);
      if (frame.kind() != Frame.Kind.PLATFORM && ++callers == 2 && again) break;
    }
    Asked asked = new Asked(seen);
    if (!again) Judge.nobodyNames(asked);
    json.append("],\"holds\":");
    texts(json, asked.holds);
    json.append(",\"silent\":");
    texts(json, asked.silent);
    json.append(",\"request\":");
    Request request = seen.request();
    if (request != null) {
      json.append("{\"caller\":");
      text(json, request.caller().name());
      json.append(",\"from\":");
      text(json, request.from().name());
      if (request.isAnswered()) json.append(",\"answered\":true");
      if (request.isCut()) json.append(",\"cut\":true");
      if (request.port() > 0) json.append(",\"port\":").append(request.port());
      if (request.cause() != Request.Cause.NOT_KNOWN) json.append(",\"cause\":\"").append(request.cause()).append('"');
      json.append(",\"sent\":[");
      for (Request.Input input : again ? Collections.<Request.Input>emptyList() : request.index().sent()) {
        if (json.charAt(json.length() - 1) != '[') json.append(',');
        texts(json, Arrays.asList(input.place(), input.text()));
      }
      json.append("]}");
    } else {
      json.append("null");
    }
    json.append(",\"content\":");
    Content content = seen.content();
    if (content != null) {
      json.append("{\"kind\":");
      text(json, content.kind().name());
      json.append(",\"outside\":").append(content.outside()).append(",\"by\":");
      text(json, content.by() == null ? null : content.by().name());
      json.append(",\"text\":");
      text(json, again ? null : content.text());
      json.append('}');
    } else {
      json.append("null");
    }
    // Of the program's strings only those that have something to do with the operation.
    json.append(",\"literals\":[");
    for (String literal : again ? Collections.<String>emptyList() : seen.literals()) {
      for (String part : operation.texts()) {
        if (!part.contains(literal) && !literal.contains(part)) continue;
        if (json.charAt(json.length() - 1) != '[') json.append(',');
        text(json, literal);
        break;
      }
    }
    json.append(']');
    if (operation.isWord(0) || operation.isWord(operation.texts().size() - 1)) {
      json.append(",\"running\":");
      List<String> held = new ArrayList<>();
      for (String literal : seen.runningLiterals()) if (operation.texts().contains(literal)) held.add(literal);
      texts(json, held);
    }
    if (seen.isUsual()) json.append(",\"usual\":true");
    if (seen.isBrought()) json.append(",\"brought\":true");
    json.append(",\"verdict\":");
    text(json, verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " " + verdict.author() + " " + verdict.part()));
    if (running != null) {
      json.append(",\"test\":");
      text(json, running);
    }
    return json.append("}\n").toString();
  }

  /** Notes which names the rule asked for, so that it can ask again without the program. */
  private static final class Asked implements Observation {
    private final Observation seen;
    final List<String> holds = new ArrayList<>();
    final List<String> silent = new ArrayList<>();

    Asked(Observation seen) {
      this.seen = seen;
    }

    @Override
    public boolean holdsNameOf(Frame called, Frame caller) {
      boolean held = seen.holdsNameOf(called, caller);
      (held ? holds : silent).add(Known.call(called, caller));
      return held;
    }

    @Override
    public Operation operation() {
      return seen.operation();
    }

    @Override
    public List<Frame> stack() {
      return seen.stack();
    }

    @Override
    public Request request() {
      return seen.request();
    }

    @Override
    public Content content() {
      return seen.content();
    }

    @Override
    public boolean isUsual() {
      return seen.isUsual();
    }

    @Override
    public boolean isBrought() {
      return seen.isBrought();
    }

    @Override
    public Iterable<String> literals() {
      return seen.literals();
    }

    @Override
    public Iterable<String> runningLiterals() {
      return seen.runningLiterals();
    }
  }

  /** What an operation has besides its texts. */
  private static String detail(Operation operation) {
    if (operation instanceof UseFile) return ((UseFile) operation).use().name() + " " + ((UseFile) operation).kept().name();
    if (operation instanceof Query) return ((Query) operation).language().name();
    if (operation instanceof Evaluate) return ((Evaluate) operation).language().name();
    if (operation instanceof Connect) return (((Connect) operation).redirected() ? "REDIRECTED " : "") + ((Connect) operation).address();
    if (operation instanceof Serve) return ((Serve) operation).by().name();
    if (operation instanceof Load) return ((Load) operation).library() ? "LIBRARY" : ((Load) operation).isSent() ? "SENT" : null;
    if (operation instanceof Include) return (((Include) operation).definition() ? "DEFINITION " : "") + ((Include) operation).base();
    if (operation instanceof Start) return ((Start) operation).argv().size() + (((Start) operation).script() == null ? "" : " SCRIPT");
    if (operation instanceof Show) return ((Show) operation).from() + " " + ((Show) operation).to();
    return null;
  }

  private static void texts(StringBuilder json, List<String> texts) {
    json.append('[');
    for (int i = 0; i < texts.size(); i++) {
      if (i > 0) json.append(',');
      text(json, texts.get(i));
    }
    json.append(']');
  }

  private static void text(StringBuilder json, String text) {
    if (text == null) {
      json.append("null");
      return;
    }
    json.append('"');
    for (int i = 0; i < Math.min(text.length(), LONGEST); i++) {
      char c = text.charAt(i);
      if (c == '"' || c == '\\') json.append('\\').append(c);
      else if (c < ' ' || c > '~') {
        json.append("\\u");
        for (int shift = 12; shift >= 0; shift -= 4) json.append(Character.forDigit(c >> shift & 15, 16));
      } else json.append(c);
    }
    json.append('"');
  }
}
