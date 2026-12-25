package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import io.ohmyrasp.agent.model.RequestContext;
import java.io.ByteArrayOutputStream;
import java.lang.ref.WeakReference;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * What servers answered that the request named. Whoever names the server also writes its answer. A program that fetches a
 * document for a request, and runs a script it finds in there, runs what the request says.
 */
final class Answers {
  private static final int MOST = 1 << 18;
  private static final ThreadLocal<Answers> CURRENT = new ThreadLocal<>();

  private final RequestContext request;
  private final List<Answer> answers = new ArrayList<>();
  /** A connection that a named server sent on to another one. */
  private WeakReference<Object> sentOn;
  private int size;

  private Answers(RequestContext request) {
    this.request = request;
  }

  private record Answer(String host, WeakReference<Object> stream, ByteArrayOutputStream text) {}

  private static Answers of(RequestContext request) {
    Answers own = CURRENT.get();
    if (own == null || own.request != request) CURRENT.set(own = new Answers(request));
    return own;
  }

  /** How much we have. */
  static int size() {
    Answers own = CURRENT.get();
    return own == null ? 0 : own.size;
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
    own.answers.add(new Answer(host, new WeakReference<>(stream), new ByteArrayOutputStream()));
  }

  static void read(Object stream, byte[] buffer, int from, int count) {
    Answers own = CURRENT.get();
    if (own == null || count <= 0) return;
    for (Answer answer : own.answers) {
      if (answer.stream.get() != stream) continue;
      int kept = Math.min(count, MOST - own.size);
      answer.text.write(buffer, from, kept);
      own.size += kept;
    }
  }

  static void addTo(Written written, RequestContext request) {
    Answers own = CURRENT.get();
    if (own == null) return;
    if (own.request != request) CURRENT.remove();
    else for (Answer answer : own.answers) written.add("answer of " + answer.host, new String(answer.text.toByteArray(), StandardCharsets.UTF_8));
  }
}
