package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.lang.ref.SoftReference;
import java.util.List;
import java.util.Map;

/**
 * What somebody outside sent to this program, each fact worked out when somebody asks for it. What was taken apart can be
 * larger than the message, so it goes when memory is short.
 */
abstract class Sent implements Request {
  /** What a program was sent is kept up to a limit. A text of this length that turns up again was sent. */
  private static final int LONG = 1024;
  /** As much is kept of a message in a language that we do not know. */
  static final int MOST_UNKNOWN = 1 << 16;
  private static final SoftReference<Written> NOTHING = new SoftReference<>(null);

  private volatile SoftReference<Written> written = NOTHING;
  private volatile int changes;

  /**
   * Adds what a request says before its body, the most telling place first.
   *
   * @param path the path and the query as the client wrote them, which may not be those that the request has by now
   */
  static void addHead(Written written, RequestContext request, String path, String query) {
    written.addHeader("cookie", request.headers().get("cookie"));
    written.addPath(path);
    written.add("query", query);
    for (Map.Entry<String, String> header : request.headers().entrySet()) if (!header.getKey().equals("cookie")) written.addHeader(header.getKey(), header.getValue());
  }

  static void addParameters(Written written, Map<String, List<String>> parameters) {
    for (Map.Entry<String, List<String>> each : parameters.entrySet()) written.addParameter(each.getKey(), each.getValue());
  }

  static void addBody(Written written, RequestBodySnapshot body) {
    addParameters(written, body.values().parameters());
    if (body.isText()) written.add("body", body.text());
    byte[] bytes = body.bytes();
    for (String text : Strings.in(bytes, Math.min(bytes.length, MOST_UNKNOWN))) written.addMessage(text);
  }

  /** Takes the message apart, as far as it has come in. */
  abstract Written read();

  /** The message taken apart, as it was when somebody asked first. */
  final Written written() {
    Written known = written.get();
    if (known != null) return known;
    // The program may have to answer questions for this. No lock of ours may be held meanwhile, because it has its own.
    int before = changes;
    known = read();
    known.all();
    synchronized (this) {
      if (before == changes) written = new SoftReference<>(known);
    }
    return known;
  }

  @Override
  public Index index() {
    return written().all();
  }

  /** More came in. */
  final synchronized void changed() {
    changes++;
    written = NOTHING;
  }

  /** The program decrypted something that is in here, and it says {@code text}. */
  void opened(String text) {}

  /** Whether {@code bytes} that are no text are in it as they are. */
  boolean holds(byte[] bytes) {
    return false;
  }

  /** Whether the client sent {@code text}, alone or inside something longer. */
  final boolean brought(String text) {
    return index().holds(text, false) || text.length() >= LONG && index().isIn(text, LONG);
  }

  /** Whom the program let in, by its own {@code login} or because the client shows a secret of its configuration. */
  final Caller orBySecret(Caller login) {
    return login != Caller.LET_IN && Settings.areShownIn(index()) ? Caller.LET_IN : login;
  }

  /** Whether the client named the server {@code host}, other than as the one it is talking to. */
  final boolean named(String host) {
    return index().holds("://" + host, true);
  }

  /** Where somebody at {@code address} is, or somebody for whom that one asks. */
  static From from(String address, Map<String, String> headers) {
    if (!isNear(address)) return From.FAR;
    // A server in front of this one says for whom it asks.
    for (String name : List.of("x-forwarded-for", "x-real-ip", "forwarded")) {
      for (String each : headers.getOrDefault(name, "").split("[,;]")) {
        String client = each.trim();
        if (client.regionMatches(true, 0, "for=", 0, 4)) client = client.substring(4);
        else if (client.indexOf('=') >= 0) continue;
        client = client.replace("\"", "");
        if (!client.startsWith("[") && client.indexOf(':') == client.lastIndexOf(':') && client.indexOf(':') > 0) {
          client = client.substring(0, client.indexOf(':'));
        }
        if (!client.isEmpty() && !isNear(client)) return From.FAR;
      }
    }
    return Address.isInside(address) && isAskedDirectly(headers) ? From.SEEMS_HERE : From.NEAR;
  }

  /** Whether the client calls this machine by a name that only holds on it, and nothing looks as if another server passed that on. */
  private static boolean isAskedDirectly(Map<String, String> headers) {
    // Only somebody who writes his requests by hand leaves the name out. A server in front of this one never does.
    if (!Address.isInside(Address.host("http://" + headers.getOrDefault("host", "localhost")))) return false;
    for (String name : headers.keySet()) if (name.startsWith("x-forwarded") || name.equals("x-real-ip") || name.equals("forwarded") || name.equals("via")) return false;
    // A server that was told no more than where to pass requests on says nothing of all that, but closes the connection.
    return !"close".equalsIgnoreCase(headers.get("connection"));
  }

  private static boolean isNear(String address) {
    return address != null && (Address.isInside(address) || Address.isPrivate(address));
  }
}
