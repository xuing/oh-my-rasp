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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipException;

/** What the recorder wrote while a program ran, one operation a line, read back as observations. */
final class Recording {
  private Recording() {}

  static boolean isRecording(Path file) {
    // The scenarios keep the agent's events beside what the program did.
    return Files.isRegularFile(file) && !file.endsWith("events.jsonl") && (file.toString().endsWith(".jsonl") || file.toString().endsWith(".jsonl.gz"));
  }

  /** Calls {@code each} for every operation with the verdict it got when it was recorded. */
  static void read(Path file, BiConsumer<Observation.Known, String> each) throws IOException {
    try (var lines = new BufferedReader(new InputStreamReader(open(file), StandardCharsets.UTF_8), 1 << 16)) {
      for (String line; (line = lines.readLine()) != null; ) {
        if (!line.endsWith("}")) return; // the process was killed while it wrote
        var json = (Map<?, ?>) new Json(line).value();
        each.accept(observation(json), (String) json.get("verdict"));
      }
    }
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

  private static InputStream open(Path file) throws IOException {
    var in = new BufferedInputStream(Files.newInputStream(file), 1 << 16);
    in.mark(2);
    boolean packed = in.read() == 0x1f && in.read() == 0x8b;
    in.reset();
    return packed ? untilItBreaksOff(new GZIPInputStream(in, 1 << 16)) : in;
  }

  private static Observation.Known observation(Map<?, ?> json) {
    var stack = new ArrayList<Frame>();
    var silent = new HashSet<String>();
    Frame reached = null;
    for (Object call : (List<?>) json.get("stack")) {
      String text = (String) call;
      // Older recordings mark a class that does not hold the name, and leave out what stood between.
      boolean marked = text.startsWith("!");
      int space = text.indexOf(' ');
      int dot = text.lastIndexOf('.');
      Frame.Kind kind = switch (text.substring(marked ? 1 : 0, space)) {
        case "jdk" -> Frame.Kind.PLATFORM;
        case "file" -> Frame.Kind.PROGRAM;
        default -> Frame.Kind.GENERATED;
      };
      var frame = new Frame(text.substring(space + 1, dot), text.substring(dot + 1), kind);
      if (marked && reached != null) {
        stack.add(new Frame("java.lang.reflect.Method", "invoke", Frame.Kind.PLATFORM));
        silent.add(Observation.Known.call(reached, frame));
      } else if (kind == Frame.Kind.PLATFORM) {
        reached = frame;
      }
      stack.add(frame);
    }
    silent.addAll(texts(json.get("silent")));
    return new Observation.Known(operation(json), stack, silent, request((Map<?, ?>) json.get("request")),
        content((Map<?, ?>) json.get("content")), texts(json.get("literals")), texts(json.get(json.containsKey("running") ? "running" : "literals")));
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
      case "UseFile" -> new UseFile(text, UseFile.Use.valueOf(detail.split(" ")[0]), kept(detail));
      case "Connect" -> {
        boolean redirected = detail != null && detail.startsWith("REDIRECTED ");
        String address = redirected ? detail.substring(11) : detail;
        yield text.startsWith("dns://") ? new Resolve(text.substring(6)) : new Connect(text, "null".equals(address) ? null : address, redirected);
      }
      case "Resolve" -> new Resolve(text);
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

  private static Request request(Map<?, ?> json) {
    if (json == null) return null;
    var inputs = new ArrayList<Request.Input>();
    for (Object input : (List<?>) json.get("inputs")) inputs.add(new Request.Input(texts(input).get(0), texts(input).get(1)));
    var caller = (String) json.get("caller");
    if (json.get("distant") instanceof Boolean distant) { // recorded before anybody asked for more
      return caller.equals("ITSELF") ? new Request.Known(inputs, Request.Caller.NOT_KNOWN, Request.From.HERE)
          : new Request.Known(inputs, Request.Caller.valueOf(caller), distant ? Request.From.FAR : Request.From.NEAR);
    }
    return new Request.Known(new Index(inputs), Request.Caller.valueOf(caller), Request.From.valueOf((String) json.get("from")), json.get("answered") != null,
        json.get("port") instanceof Number port ? port.intValue() : 0);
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
