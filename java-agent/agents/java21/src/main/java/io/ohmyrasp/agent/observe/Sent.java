package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Glance;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.core.Taker;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.http.RequestBodySnapshot;
import io.ohmyrasp.agent.model.RequestContext;
import java.lang.ref.SoftReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * What somebody outside sent to this program, each fact worked out when somebody asks for it. What was taken apart can be
 * larger than the message, so it goes when memory is short.
 */
abstract class Sent implements Request {
  /** What a program was sent is kept up to a limit. A text of this length that turns up again was sent. */
  private static final int LONG = 1024;
  private static final Pattern BETWEEN_CLIENTS = Pattern.compile("[,;]");
  /** Headers with a login, a token, or the name of a user that a server in front of this one let in. */
  private static final Pattern SHOWS_WHO = Pattern.compile("auth|token|session|secret|(?<!websocket-)key|(?:remote|forwarded)-user");
  private static final Pattern COOKIES = Pattern.compile("; ?");
  /** As much is kept of a message in a language that we do not know. */
  static final int MOST_UNKNOWN = 1 << 16;
  private static final Set<String> FORM = Set.of("application/x-www-form-urlencoded", "multipart/form-data", "text/plain");
  private static final SoftReference<Written> NOTHING = new SoftReference<>(null);

  /** Where the applications are unpacked that came with this. */
  private volatile Set<Path> applications = Set.of();
  private volatile SoftReference<Written> written = NOTHING;
  private final SoftReference<?>[] glances = new SoftReference<?>[Glance.For.values().length];
  private volatile int changes;

  /**
   * Adds what a request says before its body, the most telling place first.
   *
   * @param path the path and the query as the client wrote them, which may not be those that the request has by now
   */
  static void addHead(Taker taker, Map<String, String> headers, String path, String query) {
    taker.addHeader("cookie", headers.get("cookie"));
    taker.addPath(path);
    taker.add("query", query);
    for (Map.Entry<String, String> header : headers.entrySet()) if (!header.getKey().equals("cookie")) taker.addHeader(header.getKey(), header.getValue());
  }

  /** @param type the type that the request names, by which a form can be told from a document that only a program sends */
  static void addBody(Taker taker, RequestBodySnapshot body, String type) {
    boolean isForm = isForm(type);
    String all = isForm ? "form" : "body";
    byte[] bytes = body.bytes();
    addTexts(taker, bytes);
    if (!body.isSaidToBeText() && isNoText(bytes)) return;
    // The parts of a form with files are no text that anybody could look into.
    boolean isEnough = body.isText() && taker.looksInside();
    for (Map.Entry<String, List<String>> each : isEnough ? Set.<Map.Entry<String, List<String>>>of() : body.values().parameters().entrySet()) {
      String name = each.getKey();
      if (isForm && !name.isEmpty()) taker.addParameter(name, body.isText() ? each.getValue() : texts(taker, each.getValue()));
      else addMember(taker, name, name.isEmpty() ? all : "member " + name, each.getValue());
    }
    if (body.isText()) taker.add(all, body.text());
  }

  /** Those of {@code values} that are texts. The others are files, and of these it adds the texts in them. */
  private static List<String> texts(Taker taker, List<String> values) {
    var texts = new ArrayList<String>();
    for (String value : values) {
      // This letter stands for bytes that are none.
      byte[] bytes = value.replace('\uFFFD', '\0').getBytes(StandardCharsets.UTF_8);
      if (isNoText(bytes)) addTexts(taker, bytes);
      else texts.add(value);
    }
    return texts;
  }

  /** Whether these are the bytes of a picture or a program, in which any two letters stand somewhere as if they were a word. */
  private static boolean isNoText(byte[] bytes) {
    return bytes.length > 1 && Written.textIn(bytes) == null;
  }

  /** The names in an archive stand in it as they are. They count for what is unpacked, and that is looked after where it is unpacked. */
  private static void addTexts(Taker taker, byte[] bytes) {
    if (Unpacking.isArchive(bytes, 0)) return;
    for (String text : Strings.in(bytes, Math.min(bytes.length, MOST_UNKNOWN))) taker.addMessage(text);
  }

  private static void addMember(Taker taker, String name, String place, List<String> values) {
    taker.add("member", name);
    for (String value : values) taker.add(place, value);
  }

  /** Whether a page can have a form that sends a body of this type. */
  static boolean isForm(String type) {
    return type != null && FORM.contains(type.split(";", 2)[0].trim().toLowerCase(Locale.ROOT));
  }

  /** Tells {@code taker} what the message says, as far as it has come in. */
  abstract void tell(Taker taker);

  /** Takes the message apart. */
  Written read() {
    var written = new Written();
    tell(written);
    return written;
  }

  @Override
  public Glance glance(Glance.For sought) {
    int before;
    synchronized (this) {
      if (glances[sought.ordinal()] instanceof SoftReference<?> kept && kept.get() instanceof Glance known) return known;
      before = changes;
    }
    var glance = new Glance(sought);
    tell(glance);
    synchronized (this) {
      if (before == changes) glances[sought.ordinal()] = new SoftReference<>(glance);
    }
    return glance;
  }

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
    Arrays.fill(glances, null);
  }

  /** The program decrypted something that is in here, and it says {@code text}. */
  void opened(String text) {}

  /** Whether {@code bytes} that are no text are in it as they are. */
  boolean holds(byte[] bytes) {
    return false;
  }

  /** The program took {@code file}, which can be code, out of an archive that came with this. */
  void unpacks(String file) {}

  /** Whether the client sent {@code text}, alone or inside something longer. */
  final boolean brought(String text) {
    return glance(Glance.For.WORDS).mayHold(text) && index().holds(text, false) || text.length() >= LONG && index().isIn(text, LONG);
  }

  /**
   * Somebody who may sent an application with this, which the server unpacks into {@code directory}, or code that runs here
   * and can write anywhere. Then that is null.
   */
  void brings(Path directory) {
    var all = new HashSet<Path>(applications);
    all.add(directory);
    applications = all;
  }

  /** Whether {@code file} belongs to one of the applications that came with this. */
  boolean brought(Path file) {
    for (Path application : applications) if (application == null || file != null && file.startsWith(application)) return true;
    return false;
  }

  /** By what a program could tell who sent this. */
  Set<?> credentials() {
    return Set.of();
  }

  /** By what a program could tell who sent a request with these headers: sessions, tokens and passwords. */
  static Set<String> credentials(Map<String, String> headers) {
    var shown = new HashSet<String>();
    headers.forEach((name, value) -> {
      if (name.equals("cookie")) {
        // The others are settings, such as the language.
        for (String each : COOKIES.split(value)) if (Settings.isMadeByAMachine(each.substring(each.indexOf('=') + 1))) shown.add(each);
      } else if (SHOWS_WHO.matcher(name).find()) {
        shown.add(value);
      }
    });
    return shown;
  }

  /**
   * Who sent this when the program's {@code login} says so. Where it may not be the only login, somebody whom it does not know can
   * be known to another one. But nobody knows whoever shows nothing.
   */
  final Caller believed(Caller login) {
    return login == Caller.STRANGER && Login.isInDoubt() && !credentials().isEmpty() ? Caller.NOT_KNOWN : login;
  }

  /** Whom the program let in, by its own {@code login} or because the client shows a secret of its configuration. */
  final Caller orBySecret(Caller login) {
    return login != Caller.LET_IN && Settings.areShownIn(index()) ? Caller.LET_IN : login;
  }

  /** Whether the client named the server {@code host}, other than as the one it is talking to. */
  final boolean named(String host) {
    return glance(Glance.For.WORDS).mayChoose(Address.host("tcp://" + host)) && index().holds("://" + host, true);
  }

  /** Where somebody at {@code address} is, or somebody for whom that one asks. */
  static From from(String address, Map<String, String> headers) {
    if (!isNear(address)) return From.FAR;
    // A server in front of this one says for whom it asks.
    for (String name : List.of("x-forwarded-for", "x-real-ip", "forwarded")) {
      for (String each : BETWEEN_CLIENTS.split(headers.getOrDefault(name, ""))) {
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

  /** Whose page made the browser send a request with these headers. */
  static Cause cause(Map<String, String> headers) {
    String site = headers.get("sec-fetch-site");
    if (site != null) return site.equals("same-origin") ? Cause.THIS_SITE : site.equals("cross-site") ? Cause.ANOTHER_SITE : Cause.NOT_KNOWN;
    // It says that only to a site with a certificate. Others are told the address of the page. When that is another one, a
    // server in front of this one may have changed the name by which the browser called us.
    String page = Address.host(headers.getOrDefault("origin", headers.getOrDefault("referer", "")));
    String names = headers.getOrDefault("host", "") + ',' + headers.getOrDefault("x-forwarded-host", "");
    for (String name : names.split(",")) if (!page.isEmpty() && page.equalsIgnoreCase(Address.host("http://" + name.trim()))) return Cause.THIS_SITE;
    return Cause.NOT_KNOWN;
  }

  /**
   * Whether a page of another site may have sent this in the name of somebody who knows nothing of it. The browser adds his
   * login to every form. What no form can send, or what holds a token that only a page of the program's own knows, it sends
   * for another site only when the program has allowed that.
   */
  static boolean isForged(String method, Map<String, String> headers) {
    String type = headers.getOrDefault("content-type", "");
    return method.equals("POST") && (type.isEmpty() || isForm(type)) && cause(headers) == Cause.ANOTHER_SITE
        && !headers.getOrDefault("authorization", "").regionMatches(true, 0, "bearer ", 0, 7);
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
