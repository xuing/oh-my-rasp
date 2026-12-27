package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.model.RequestContext;
import java.lang.ref.WeakReference;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * What servers answered that the request named. Whoever names the server also writes its answer. A program that fetches a
 * document for a request, and runs a script it finds in there, runs what the request says.
 */
final class Answers {
  private static final int MOST = 1 << 18;
  /** So much comes again in front of what is new, because a word or a line may go on there. */
  private static final int AGAIN = 1 << 10;
  private static final ThreadLocal<Answers> CURRENT = new ThreadLocal<>();

  private final RequestContext request;
  private final List<Answer> answers = new ArrayList<>();
  private final List<Piece> pieces = new ArrayList<>();
  /** A connection that a named server sent on to another one. */
  private WeakReference<Object> sentOn;
  private int size;

  private Answers(RequestContext request) {
    this.request = request;
  }

  /** Something that the server {@code host} said. */
  record Piece(String host, String text) {}

  private static final class Answer {
    final String host;
    final WeakReference<Object> stream;
    private byte[] bytes = {};
    private int size;
    /** How much was told, and how much of it at once. */
    private int told;
    private int whole;
    /** Whether the program came to its end. */
    boolean isOver;

    Answer(String host, Object stream) {
      this.host = host;
      this.stream = new WeakReference<>(stream);
    }

    void add(byte[] buffer, int from, int count) {
      if (size + count > bytes.length) bytes = Arrays.copyOf(bytes, Math.max(size + count, 2 * bytes.length));
      System.arraycopy(buffer, from, bytes, size, count);
      size += count;
    }

    /**
     * What it says that was not told yet, or null. All of it is told again when it has grown by an eighth, and at its end. So a program
     * that reads it bit by bit has us keep about ten times as much, and not all of it for each bit.
     */
    String news() {
      if (size == (isOver ? whole : told)) return null;
      boolean isAll = isOver || size - whole >= whole / 8;
      int from = isAll ? 0 : Math.max(0, told - AGAIN);
      told = size;
      if (isAll) whole = size;
      return new String(bytes, from, size - from, StandardCharsets.UTF_8);
    }
  }

  private static Answers of(RequestContext request) {
    Answers own = CURRENT.get();
    if (own == null || own.request != request) CURRENT.set(own = new Answers(request));
    return own;
  }

  /** The request is answered. */
  static void forget() {
    CURRENT.remove();
  }

  static void sentOn(Object connection, URL from) {
    RequestContext context = OhMyRaspHooks.currentRequest();
    if (context.active() && Inputs.of(context).named(from.getAuthority())) of(context).sentOn = new WeakReference<>(connection);
  }

  /** The answer to {@code connection} is going to be read from {@code stream}. */
  static void begin(URLConnection connection, Object stream) {
    RequestContext context = OhMyRaspHooks.currentRequest();
    if (!context.active() || stream == null) return;
    Inputs inputs = Inputs.of(context);
    Answers own = of(context);
    String host = connection.getURL().getAuthority();
    if (!inputs.named(host) && (own.sentOn == null || own.sentOn.get() != connection)) return;
    for (Answer answer : own.answers) if (answer.stream.get() == stream) return;
    own.answers.add(new Answer(host, stream));
  }

  /** @param count how much the program got, or less than nothing at the end */
  static void read(Object stream, byte[] buffer, int from, int count) {
    Answers own = CURRENT.get();
    if (own == null) return;
    for (Answer answer : own.answers) {
      if (answer.stream.get() != stream) continue;
      int kept = Math.min(Math.max(count, 0), MOST - own.size);
      answer.add(buffer, from, kept);
      own.size += kept;
      answer.isOver |= count < 0;
    }
  }

  /** What they said so far for {@code request}. Whoever has heard the first pieces need not hear them again. */
  static List<Piece> pieces(RequestContext request) {
    Answers own = CURRENT.get();
    if (own == null) return List.of();
    if (own.request != request) {
      CURRENT.remove();
      return List.of();
    }
    for (Answer answer : own.answers) if (answer.news() instanceof String text) own.pieces.add(new Piece(answer.host, text));
    return own.pieces;
  }
}
