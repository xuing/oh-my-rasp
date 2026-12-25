package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.Locale;

/** The request this thread serves, each fact worked out when somebody asks for it. */
final class Inputs extends Sent {
  /** The last request this thread asked for. It changes only when more of the body or of an answer was read. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();

  private final RequestContext context;
  /** What the program had read of the request by the time we made this. */
  private final Object state;
  private final int answers;

  private Inputs(RequestContext context) {
    this.context = context;
    this.state = context.state();
    this.answers = Answers.size();
  }

  static Inputs of(RequestContext context) {
    Inputs last = LAST.get();
    if (last == null || last.context != context || last.state != context.state() || last.answers != Answers.size()) {
      LAST.set(last = new Inputs(context));
    }
    return last;
  }

  /** The request is answered. What it said can take a lot of room, and nobody needs it any more. */
  static void forget() {
    LAST.remove();
  }

  /** Everything a client can write in a request, each text in every form in which the program may take it up. The most telling place comes first. */
  @Override
  Index read() {
    var written = new Written();
    add(written, context, asked("request_uri", context.uri()), asked("query_string", context.query()));
    Answers.addTo(written, context);
    return written.all();
  }

  /** What the client asked for, when another thread takes the request up again under an address that the program chose. */
  private String asked(String what, String known) {
    String type = context.dispatcherType();
    if (type == null || type.equals("REQUEST") || type.equals("INCLUDE")) return known;
    return attribute("servlet." + type.toLowerCase(Locale.ROOT) + '.' + what) instanceof String asked ? asked : known;
  }

  private static Object attribute(String name) {
    Object request = ServedRequest.object();
    Object value = Ask.with(request, "getAttribute", "jakarta." + name);
    return value != null ? value : Ask.with(request, "getAttribute", "javax." + name);
  }

  @Override
  public Caller caller() {
    return orBySecret(Login.caller(ServedRequest.object()));
  }

  @Override
  public int port() {
    return Ask.of(ServedRequest.object(), "getLocalPort") instanceof Integer port ? port : 0;
  }

  @Override
  public From from() {
    if (OwnConnections.brought(ServedRequest.object())) return From.HERE;
    return isDistant(context.remoteAddr(), context.headers()) ? From.FAR : From.NEAR;
  }
}
