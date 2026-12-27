package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Taker;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.hook.ServedRequest;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.lang.ref.SoftReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The request this thread serves, each fact worked out when somebody asks for it. A program reads it bit by bit, and may work
 * on the first ones before it reads the next. So what is new is added to what is there.
 */
final class Inputs extends Sent {
  /** The last request this thread asked for. */
  private static final ThreadLocal<Inputs> LAST = new ThreadLocal<>();

  private final RequestContext context;
  /** What the program found when it decrypted something in the request. */
  private final List<String> opened = new ArrayList<>();
  /** Those who take in what the program has read by now: those who only look at it, and last one who takes it apart. */
  private final SoftReference<?>[] listeners = new SoftReference<?>[Glance.For.values().length + 1];

  private Inputs(RequestContext context) {
    this.context = context;
  }

  /** Tells {@code taker} each thing once, however often the program comes back for more. */
  private final class Listener {
    final SoftReference<Listener> here = new SoftReference<>(this);
    private final Taker taker;
    private Map<String, List<String>> parameters = Map.of();
    private boolean hasBegun;
    private RequestBodySnapshot body;
    private int heard;
    private int openedBefore;

    Listener(Taker taker) {
      this.taker = taker;
    }

    void goOn() {
      Map<String, List<String>> before = parameters;
      parameters = context.parameters();
      for (Map.Entry<String, List<String>> each : (parameters == before ? Map.<String, List<String>>of() : parameters).entrySet()) {
        if (before.get(each.getKey()) != each.getValue()) taker.addParameter(each.getKey(), each.getValue());
      }
      if (!hasBegun) addHead(taker, context.headers(), asked("request_uri", context.uri()), asked("query_string", context.query()));
      hasBegun = true;
      List<RequestBodySnapshot> pieces = context.bodyPieces();
      for (int i = body == null ? 0 : pieces.lastIndexOf(body) + 1; i < pieces.size(); i++) addBody(taker, body = pieces.get(i), context.headers().get("content-type"));
      for (List<Answers.Piece> said = Answers.pieces(context); heard < said.size(); heard++) taker.add("answer of " + said.get(heard).host(), said.get(heard).text());
      while (openedBefore < opened.size()) taker.add("decrypted", opened.get(openedBefore++));
    }
  }

  static Inputs of(RequestContext context) {
    Inputs last = LAST.get();
    if (last == null || last.context != context) LAST.set(last = new Inputs(context));
    return last;
  }

  /** Another thread may unpack it later, and only knows what came in over the connection. */
  @Override
  void brings(Path directory) {
    super.brings(directory);
    if (Arrivals.served(ServedRequest.object()) instanceof Arrival message) message.brings(directory);
  }

  /** The same for what is in it. */
  @Override
  void unpacks(String file) {
    if (Arrivals.served(ServedRequest.object()) instanceof Arrival message) message.unpacks(file);
  }

  /** Another thread may have loaded it, while this one waited. */
  @Override
  boolean brought(Path file) {
    return super.brought(file) || Arrivals.served(ServedRequest.object()) instanceof Arrival message && message.brought(file);
  }

  /** The request is answered. What it said can take a lot of room, and nobody needs it any more. */
  static void forget() {
    LAST.remove();
  }

  /** Everything a client can write in a request, each text in every form in which the program may take it up. The most telling place comes first. */
  @Override
  void tell(Taker taker) {
    new Listener(taker).goOn();
  }

  @Override
  public Index index() {
    return ((Written) upToDate(Glance.For.values().length, Written::new)).all();
  }

  @Override
  public Glance glance(Glance.For sought) {
    return (Glance) upToDate(sought.ordinal(), () -> new Glance(sought));
  }

  /** What listener number {@code number} made of all that the program has read by now, or a new one when there is none any more. */
  private Taker upToDate(int number, Supplier<Taker> another) {
    SoftReference<?> kept = listeners[number];
    Listener listener = kept != null && kept.get() instanceof Listener known ? known : new Listener(another.get());
    // When this fails, a new one hears everything again.
    listeners[number] = null;
    listener.goOn();
    listeners[number] = listener.here;
    return listener.taker;
  }

  @Override
  void opened(String text) {
    opened.add(text);
  }

  @Override
  boolean holds(byte[] bytes) {
    String text = new String(bytes, StandardCharsets.ISO_8859_1);
    for (RequestBodySnapshot piece : context.bodyPieces()) if (!piece.isText() && piece.text().contains(text)) return true;
    return false;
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
    if (isForged(context.method(), context.headers())) return Caller.STRANGER;
    if (ServedRequest.is(context)) {
      context.setCaller(Login.caller(ServedRequest.object()));
      Arrivals.known(ServedRequest.object(), context.caller());
    }
    // A thread that helps may still know somebody for whom it worked before.
    return orBySecret(believed(context.caller() != Caller.NOT_KNOWN ? context.caller() : Login.caller(null)));
  }

  @Override
  Set<?> credentials() {
    return credentials(context.headers());
  }

  @Override
  public boolean isCut() {
    List<RequestBodySnapshot> pieces = context.bodyPieces();
    return !pieces.isEmpty() && pieces.get(pieces.size() - 1).isCut();
  }

  @Override
  public int port() {
    return context.ownPort();
  }

  @Override
  public Cause cause() {
    return cause(context.headers());
  }

  @Override
  public From from() {
    if (OwnConnections.has(context.remoteAddr(), context.remotePort(), port())) return From.HERE;
    return from(context.remoteAddr(), context.headers());
  }
}
