package io.ohmyrasp.agent.core;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipException;

/** What the recorder wrote while a program ran, one operation a line, read back as observations. */
final class Recording {
  private Recording() {}

  /**
   * One line of a recording.
   *
   * @param json the line as it was written, for whoever writes it again
   */
  record Line(Map<String, Object> json) {
    /** The operation with everything the judgement asks about it. */
    Observation.Known seen() {
      return observation(json);
    }

    /** The operation alone, for whoever only looks for those of one kind. */
    Operation operation() {
      return Recording.operation(json);
    }

    /** What the judgement said when the line was written: the action, then the choice, the author and the deciding part. */
    String verdict() {
      return (String) json.get("verdict");
    }

    /** The test class that was running, or null. */
    String test() {
      return (String) json.get("test");
    }

    /** Whether the line only says that another test class did what an earlier line holds. It is cut short and cannot be judged. */
    boolean again() {
      return json.containsKey("again");
    }
  }

  /** The verdict as a line holds it. */
  static String verdict(Verdict verdict) {
    return verdict.action() + (verdict.choice() == null ? "" : " " + verdict.choice() + " " + verdict.author() + " " + verdict.part());
  }

  /** The agent's own log of events lies beside the recordings and is none. */
  static boolean isRecording(Path file) {
    String name = file.getFileName().toString();
    return Files.isRegularFile(file) && (name.endsWith(".jsonl") || name.endsWith(".jsonl.gz")) && !name.startsWith("events");
  }

  /** Calls {@code each} for every line, up to where a process that was killed stopped writing. */
  static void read(Path file, Consumer<Line> each) throws IOException {
    read(file, each, false);
  }

  /** A finished corpus must not lose a tail in the way a live recorder can. */
  @SuppressWarnings("unchecked")
  static void read(Path file, Consumer<Line> each, boolean complete) throws IOException {
    try (var lines = new BufferedReader(new InputStreamReader(open(file, complete), StandardCharsets.UTF_8), 1 << 16)) {
      for (String line; (line = lines.readLine()) != null; ) {
        if (!line.endsWith("}")) {
          if (complete) throw new IOException("incomplete recording: " + file);
          return;
        }
        Map<String, Object> json = parse(line);
        if (json.get("request") instanceof Map<?, ?> request && request.containsKey("inputs")) keepWhatWasSent((Map<String, Object>) request);
        each.accept(new Line(json));
      }
    }
  }

  /** Older recordings hold every form of what was sent, the most telling one first. We only need what the others are made of. */
  private static void keepWhatWasSent(Map<String, Object> request) {
    var written = new Written();
    for (Object input : (List<?>) request.remove("inputs")) {
      if (!written.all().knows(texts(input).get(1))) written.add(texts(input).get(0), texts(input).get(1));
    }
    var sent = new ArrayList<List<String>>();
    for (Request.Input input : written.all().sent()) sent.add(List.of(input.place(), input.text()));
    request.put("sent", sent);
  }

  /**
   * A stream that ends where a compressed file breaks off. The last lines before that are the ones that count: a process
   * is often killed just after the operation that was blocked. A reader that got the failure instead would lose them with
   * everything else it had not handed on yet.
   */
  private static InputStream untilItBreaksOff(InputStream packed) {
    return new FilterInputStream(packed) {
      @Override
      public int read(byte[] bytes, int from, int length) throws IOException {
        try {
          return super.read(bytes, from, length);
        } catch (EOFException | ZipException killed) {
          return -1;
        }
      }
    };
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> parse(String line) {
    return (Map<String, Object>) new Json(line).value();
  }

  private static InputStream open(Path file, boolean complete) throws IOException {
    var in = new BufferedInputStream(Files.newInputStream(file), 1 << 16);
    in.mark(2);
    boolean packed = in.read() == 0x1f && in.read() == 0x8b;
    in.reset();
    if (!packed) return in;
    var stream = new GZIPInputStream(in, 1 << 16);
    return complete ? stream : untilItBreaksOff(stream);
  }

  /**
   * Each mutation worker holds the whole corpus. Keep one immutable frame per distinct call in this
   * batch, and discard the index after loading. Stack order and the calls marked silent belong to each line.
   */
  static List<Observation.Known> observations(List<Map<String, Object>> lines) {
    var frames = new HashMap<String, Frame>();
    Function<String, Frame> read = text -> frames.computeIfAbsent(text, Recording::frame);
    return lines.stream().map(line -> observation(line, read)).toList();
  }

  private static Frame frame(String text) {
    int space = text.indexOf(' ');
    int dot = text.lastIndexOf('.');
    Frame.Kind kind = switch (text.substring(text.startsWith("!") ? 1 : 0, space)) {
      case "jdk" -> Frame.Kind.PLATFORM;
      case "file" -> Frame.Kind.PROGRAM;
      default -> Frame.Kind.GENERATED;
    };
    return new Frame(text.substring(space + 1, dot), text.substring(dot + 1), kind);
  }

  static Observation.Known observation(Map<?, ?> json) {
    return observation(json, Recording::frame);
  }

  private static Observation.Known observation(Map<?, ?> json, Function<String, Frame> frames) {
    var stack = new ArrayList<Frame>();
    var silent = new HashSet<String>();
    Frame reached = null;
    for (Object call : (List<?>) json.get("stack")) {
      String text = (String) call;
      // Older recordings mark a class that does not hold the name, and leave out what stood between.
      boolean marked = text.startsWith("!");
      Frame frame = frames.apply(text);
      if (marked && reached != null) {
        stack.add(new Frame("java.lang.reflect.Method", "invoke", Frame.Kind.PLATFORM));
        silent.add(Observation.Known.call(reached, frame));
      } else if (frame.kind() == Frame.Kind.PLATFORM) {
        reached = frame;
      }
      stack.add(frame);
    }
    silent.addAll(texts(json.get("silent")));
    return new Observation.Known(operation(json), stack, silent, request((Map<?, ?>) json.get("request")),
        content((Map<?, ?>) json.get("content")), texts(json.get("literals")), texts(json.get(json.containsKey("running") ? "running" : "literals")),
        json.get("usual") != null, json.get("brought") != null);
  }

  private static Operation operation(Map<?, ?> json) {
    List<String> texts = texts(json.get("texts"));
    String text = texts.isEmpty() ? "" : texts.getFirst();
    String detail = (String) json.get("detail");
    return switch ((String) json.get("operation")) {
      case "Start" -> {
        boolean script = detail.endsWith(" SCRIPT");
        int arguments = Integer.parseInt(detail.split(" ")[0]);
        int settings = script ? texts.size() - 1 : texts.size();
        yield new Start(texts.subList(0, arguments), texts.subList(arguments, settings), script ? texts.getLast() : null);
      }
      case "UseFile" -> {
        var file = new UseFile(text, UseFile.Use.valueOf(detail.split(" ")[0]), kept(detail));
        // What was written to the file follows the path, and for a page the suffix.
        int content = file.texts().size();
        yield content < texts.size() ? new UseFile(file.path(), file.use(), file.kept(), texts.get(content)) : file;
      }
      case "Connect" -> {
        boolean redirected = detail != null && detail.startsWith("REDIRECTED ");
        String address = redirected ? detail.substring(11) : detail;
        yield text.startsWith("dns://") ? new Resolve(text.substring(6)) : new Connect(text, "null".equals(address) ? null : address, redirected);
      }
      case "Resolve" -> new Resolve(text);
      case "Show" -> {
        String[] places = detail.split(" ");
        yield new Show(text, Integer.parseInt(places[0]), Integer.parseInt(places[1]));
      }
      case "Serve" -> new Serve(text, detail == null ? Serve.By.CLIENT : Serve.By.valueOf(detail));
      case "Load" -> new Load(text, "LIBRARY".equals(detail), "SENT".equals(detail));
      case "Include" -> {
        boolean definition = detail.startsWith("DEFINITION ");
        String base = definition ? detail.substring(11) : detail;
        yield new Include(text, base.equals("null") ? null : base, definition);
      }
      case "Query" -> new Query(text, Language.valueOf(detail));
      case "Evaluate" -> new Evaluate(text, Language.valueOf(detail));
      case "Database" -> new Database(text);
      case "Create" -> new Create(text);
      case "Assign" -> new Assign(text);
      case String other -> throw new IllegalArgumentException(other);
    };
  }

  private static UseFile.Kept kept(String detail) {
    int space = detail.indexOf(' ');
    // Older recordings only say whether the server runs what is written there.
    if (space < 0) return detail.equals("WRITE") ? UseFile.Kept.TO_RUN : UseFile.Kept.NOT_KNOWN;
    return detail.endsWith(" UNSERVED") ? UseFile.Kept.NOT_KNOWN : UseFile.Kept.valueOf(detail.substring(space + 1));
  }

  /** What the last line of each thread was about. A program does many things for one request, and each line holds all of it. */
  private static final ThreadLocal<Map.Entry<Object, Index>> LAST = new ThreadLocal<>();

  private static Request request(Map<?, ?> json) {
    if (json == null) return null;
    var sent = (List<?>) json.get("sent");
    if (LAST.get() == null || !LAST.get().getKey().equals(sent)) {
      var written = new Written();
      for (Object input : sent) written.add(texts(input).get(0), texts(input).get(1));
      LAST.set(Map.entry(sent, written.all()));
    }
    Index index = LAST.get().getValue();
    var caller = (String) json.get("caller");
    if (json.get("distant") instanceof Boolean distant) { // recorded before anybody asked for more
      return caller.equals("ITSELF") ? new Request.Known(index, Request.Caller.NOT_KNOWN, Request.From.HERE, false, false, 0, Request.Cause.NOT_KNOWN)
          : new Request.Known(index, Request.Caller.valueOf(caller), distant ? Request.From.FAR : Request.From.NEAR, false, false, 0, Request.Cause.NOT_KNOWN);
    }
    return new Request.Known(index, Request.Caller.valueOf(caller), Request.From.valueOf((String) json.get("from")), json.get("answered") != null,
        json.get("cut") != null, json.get("port") instanceof Number port ? port.intValue() : 0,
        json.get("cause") instanceof String cause ? Request.Cause.valueOf(cause) : Request.Cause.NOT_KNOWN);
  }

  private static Content content(Map<?, ?> json) {
    if (json == null) return null;
    var by = (String) json.get("by");
    return new Content(Content.Kind.valueOf((String) json.get("kind")), (String) json.get("text"), (Boolean) json.get("outside"),
        by == null ? null : Request.Caller.valueOf(by));
  }

  private static List<String> texts(Object list) {
    if (list == null) return List.of();
    var texts = new ArrayList<String>();
    for (Object each : (List<?>) list) texts.add((String) each);
    return texts;
  }

  /** Writes a line the way the recorder does. */
  static String write(Map<String, Object> json) {
    var text = new StringBuilder(1024);
    write(text, json);
    return text.toString();
  }

  private static void write(StringBuilder text, Object value) {
    if (value instanceof Map<?, ?> map) {
      text.append('{');
      for (var each : map.entrySet()) {
        if (text.charAt(text.length() - 1) != '{') text.append(',');
        write(text, each.getKey());
        text.append(':');
        write(text, each.getValue());
      }
      text.append('}');
    } else if (value instanceof List<?> list) {
      text.append('[');
      for (Object each : list) {
        if (text.charAt(text.length() - 1) != '[') text.append(',');
        write(text, each);
      }
      text.append(']');
    } else if (value instanceof String string) {
      text.append('"');
      for (int i = 0; i < string.length(); i++) {
        char c = string.charAt(i);
        if (c == '"' || c == '\\') text.append('\\').append(c);
        else if (c < ' ' || c > '~') text.append(String.format("\\u%04x", (int) c));
        else text.append(c);
      }
      text.append('"');
    } else {
      text.append(value);
    }
  }

  /** As much of JSON as the recorder writes. */
  private static final class Json {
    private final String text;
    private int at;

    Json(String text) {
      this.text = text;
    }

    Object value() {
      char c = text.charAt(at);
      if (c == '"') return string();
      if (c == '{') {
        var map = new LinkedHashMap<String, Object>();
        for (at++; text.charAt(at) != '}'; ) {
          if (text.charAt(at) == ',') at++;
          String name = string();
          at++; // the colon
          map.put(name, value());
        }
        at++;
        return map;
      }
      if (c == '[') {
        var list = new ArrayList<>();
        for (at++; text.charAt(at) != ']'; ) {
          if (text.charAt(at) == ',') at++;
          list.add(value());
        }
        at++;
        return list;
      }
      int from = at;
      while (at < text.length() && (Character.isLetterOrDigit(text.charAt(at)) || text.charAt(at) == '-')) at++;
      String word = text.substring(from, at);
      if (word.equals("null")) return null;
      return word.equals("true") || word.equals("false") ? (Object) Boolean.valueOf(word) : Integer.valueOf(word);
    }

    private String string() {
      int from = ++at;
      while (text.charAt(at) != '"' && text.charAt(at) != '\\') at++;
      if (text.charAt(at) == '"') return text.substring(from, at++);
      var result = new StringBuilder(text.substring(from, at));
      for (; text.charAt(at) != '"'; at++) {
        char c = text.charAt(at);
        if (c != '\\') {
          result.append(c);
        } else if (text.charAt(++at) == 'u') {
          result.append((char) Integer.parseInt(text, at + 1, at + 5, 16));
          at += 4;
        } else {
          result.append(text.charAt(at));
        }
      }
      at++;
      return result.toString();
    }
  }
}
