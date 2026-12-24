import io.ohmyrasp.agent.core.Content;
import io.ohmyrasp.agent.core.Frame;
import io.ohmyrasp.agent.core.Judge;
import io.ohmyrasp.agent.core.Observation;
import io.ohmyrasp.agent.core.Operation;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Verdict;
import io.ohmyrasp.agent.observe.Checkpoint;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.zip.GZIPOutputStream;

/**
 * Writes down every operation a program does under the agent, with all the facts the judgement used, one JSON object a
 * line. The judgement can then be repeated without the program. A test tool, started as a second agent:
 *
 * <pre>java -javaagent:ohmyrasp-agent.jar -javaagent:recorder.jar=/tmp/seen.jsonl ...</pre>
 *
 * {@code %p} in the file's name becomes the process number, for programs that start others.
 * The same operation from the same place with the same verdict is written once.
 */
public final class Recorder implements BiConsumer<Observation, Verdict> {
  private static final int LONGEST = 1 << 16;
  private final OutputStream out;
  private final Set<String> written = ConcurrentHashMap.newKeySet();

  private Recorder(OutputStream out) {
    this.out = out;
  }

  public static void premain(String file) throws IOException {
    // Flushing keeps what a process that is killed has written so far.
    Recorder recorder = new Recorder(new GZIPOutputStream(
        new FileOutputStream(file.replace("%p", Long.toString(ProcessHandle.current().pid())), true), 1 << 16, true));
    // Run every path once before it matters: classes that load inside a hook would be hooked themselves.
    recorder.line(new Observation.Known(new io.ohmyrasp.agent.core.Load("x", false), List.of(new Frame("a", "b", Frame.Kind.PROGRAM)), Set.of(),
        new Request.Known(List.of(new Request.Input("a", "b")), Request.Caller.NOT_KNOWN, true), new Content(Content.Kind.SCRIPT, "d", false), List.of("e")),
        new Verdict(io.ohmyrasp.agent.core.Action.ALLOW, null, null, "", 0, 0, null));
    Checkpoint.witness = recorder;
  }

  @Override
  public void accept(Observation seen, Verdict verdict) {
    boolean entered = AgentOwnIo.enter();
    try {
      String key = seen.operation() + verdict.toString() + nearest(seen.stack());
      if (!written.add(key)) return;
      byte[] line = line(seen, verdict).getBytes(StandardCharsets.UTF_8);
      synchronized (out) {
        out.write(line);
        out.flush();
      }
    } catch (IOException | RuntimeException failure) {
      failure.printStackTrace();
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  private static Frame nearest(List<Frame> stack) {
    for (Frame frame : stack) if (frame.kind() != Frame.Kind.PLATFORM) return frame;
    return null;
  }

  private String line(Observation seen, Verdict verdict) {
    var json = new StringBuilder(1024);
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
    var asked = new Asked(seen);
    Judge.nobodyNames(asked);
    json.append("],\"holds\":");
    texts(json, asked.holds);
    json.append(",\"silent\":");
    texts(json, asked.silent);
    json.append(",\"request\":");
    if (seen.request() instanceof Request request) {
      json.append("{\"caller\":");
      text(json, request.caller().name());
      json.append(",\"distant\":").append(request.isDistant()).append(",\"inputs\":[");
      for (Request.Input input : request.inputs()) {
        if (json.charAt(json.length() - 1) != '[') json.append(',');
        texts(json, List.of(input.place(), input.text()));
      }
      json.append("]}");
    } else {
      json.append("null");
    }
    json.append(",\"content\":");
    if (seen.content() instanceof Content content) {
      json.append("{\"kind\":");
      text(json, content.kind().name());
      json.append(",\"outside\":").append(content.outside()).append(",\"text\":");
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
    json.append("],\"verdict\":");
    text(json, verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " " + verdict.author() + " " + verdict.part()));
    return json.append("}\n").toString();
  }

  /** Notes which names the rule asked for, so that it can ask again without the program. */
  private record Asked(Observation seen, List<String> holds, List<String> silent) implements Observation {
    Asked(Observation seen) {
      this(seen, new ArrayList<>(), new ArrayList<>());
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
  }

  /** What an operation has besides its texts. */
  private static String detail(Operation operation) {
    return switch (operation) {
      case io.ohmyrasp.agent.core.UseFile file -> file.use().name() + (file.served() ? "" : " UNSERVED");
      case io.ohmyrasp.agent.core.Query query -> query.language().name();
      case io.ohmyrasp.agent.core.Evaluate evaluate -> evaluate.language().name();
      case io.ohmyrasp.agent.core.Connect connect -> (connect.redirected() ? "REDIRECTED " : "") + connect.address();
      case io.ohmyrasp.agent.core.Serve serve -> serve.by().name();
      case io.ohmyrasp.agent.core.Load load -> load.library() ? "LIBRARY" : null;
      case io.ohmyrasp.agent.core.Include include -> (include.definition() ? "DEFINITION " : "") + include.base();
      case io.ohmyrasp.agent.core.Start start -> String.valueOf(start.argv().size());
      default -> null;
    };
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
