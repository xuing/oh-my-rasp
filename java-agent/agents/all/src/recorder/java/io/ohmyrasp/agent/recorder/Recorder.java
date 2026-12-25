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
import io.ohmyrasp.agent.core.Start;
import io.ohmyrasp.agent.core.UseFile;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.observe.Checkpoint;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.zip.GZIPOutputStream;

/**
 * Writes down every operation a program does under the agent, with all the facts the judgement used, one JSON object a
 * line. The judgement can then be repeated without the program. The same operation from the same place with the same
 * verdict is written once. It is Java 8, because many applications with known holes run on nothing newer.
 */
public final class Recorder implements BiConsumer<Observation, Verdict> {
  private static final int LONGEST = 1 << 16;
  private final OutputStream out;
  private final Set<String> written = ConcurrentHashMap.newKeySet();

  private Recorder(OutputStream out) {
    this.out = out;
  }

  /**
   * Records nothing when nothing can be written, because the program must run all the same.
   *
   * @param file where to write. {@code %p} becomes the number of the process, for programs that start others
   */
  public static void start(String file) {
    Recorder recorder;
    try {
      String process = new File("/proc/self").getCanonicalFile().getName();
      // Flushing keeps what a process that is killed has written so far.
      recorder = new Recorder(new GZIPOutputStream(new FileOutputStream(file.replace("%p", process), true), 1 << 16, true));
    } catch (IOException | RuntimeException refused) {
      System.err.println("[OHMYRASP] no recording: " + refused);
      return;
    }
    // Run every path once before it matters: classes that load inside a hook would be hooked themselves.
    recorder.line(new Observation.Known(new Load("x", false), Collections.singletonList(new Frame("a", "b", Frame.Kind.PROGRAM)), Collections.emptySet(),
        new Request.Known(Collections.singletonList(new Request.Input("a", "b")), Request.Caller.NOT_KNOWN, Request.From.FAR),
        new Content(Content.Kind.SCRIPT, "d", false), Collections.singletonList("e"), Collections.singletonList("e")), new Verdict(Action.ALLOW, null, null, "", 0, 0, null));
    Checkpoint.witness = recorder;
  }

  @Override
  public void accept(Observation seen, Verdict verdict) {
    try {
      String key = seen.operation() + verdict.toString() + nearest(seen.stack());
      if (!written.add(key)) return;
      // This asks the program who the client is, and what it does to find that out has to be judged.
      byte[] line = line(seen, verdict).getBytes(StandardCharsets.UTF_8);
      boolean entered = AgentOwnIo.enter();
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

  private String line(Observation seen, Verdict verdict) {
    StringBuilder json = new StringBuilder(1024);
    Operation operation = seen.operation();
    json.append("{\"operation\":");
    text(json, operation.getClass().getSimpleName());
    json.append(",\"detail\":");
    text(json, detail(operation));
    json.append(",\"texts\":");
    texts(json, operation.texts());
    json.append(",\"stack\":[");
    for (Frame frame : seen.stack()) {
      if (json.charAt(json.length() - 1) != '[') json.append(',');
      text(json, (frame.kind() == Frame.Kind.PLATFORM ? "jdk " : frame.kind() == Frame.Kind.PROGRAM ? "file " : "made ") + frame);
    }
    Asked asked = new Asked(seen);
    Judge.nobodyNames(asked);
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
      if (request.port() > 0) json.append(",\"port\":").append(request.port());
      json.append(",\"inputs\":[");
      for (Request.Input input : request.index().inputs()) {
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
      text(json, content.text());
      json.append('}');
    } else {
      json.append("null");
    }
    // Of the program's strings only those that have something to do with the operation.
    json.append(",\"literals\":[");
    for (String literal : seen.literals()) {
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
      List<String> running = new ArrayList<>();
      for (String literal : seen.runningLiterals()) if (operation.texts().contains(literal)) running.add(literal);
      texts(json, running);
    }
    json.append(",\"verdict\":");
    text(json, verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " " + verdict.author() + " " + verdict.part()));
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
