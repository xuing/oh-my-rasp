package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Connect;
import io.ohmyrasp.agent.core.Index;
import io.ohmyrasp.agent.core.Written;
import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import io.ohmyrasp.agent.util.ThreadMark;
import java.io.File;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What the program was told in its environment, its properties and its configuration files.
 *
 * <p>The places in there, web addresses and paths, are the program's own words, as much as the strings in its code. A login
 * through another server sends the address of that server along, and the program goes where its configuration says. Other
 * words do not count. A configuration is full of short ones such as {@code id}, and one of them must not take the blame for a
 * command that a request sent.
 *
 * <p>The secrets in there are what other programs show to be let in.
 */
final class Settings {
  private static final List<String> FILES = List.of(".properties", ".yml", ".yaml", ".xml", ".json", ".conf", ".toml", ".ini", ".env", ".cfg");
  private static final int LARGEST = 1 << 18;
  private static final int MOST_FILES = 256;
  private static final long FRESH = 60_000;
  private static final AtomicBoolean LOOKING = new AtomicBoolean();
  private static final long STARTED = System.currentTimeMillis();

  /** How a setting is called that is a secret. */
  private static final Pattern SECRET = Pattern.compile("(?i)(?:token|secret|passw(?:or)?d|(?:api|access|private|secret)[-_.]?key|credentials?|identity[-_.]value)$");
  /** The same in a file, whatever its language: {@code accessToken=x}, {@code "accessToken": "x"}, {@code name="accessToken" value="x"}. */
  private static final Pattern SECRET_IN_FILE = Pattern.compile(SECRET.pattern().replace("$", "")
      + "(?:[\"']?\\s{0,9}[:=>]|[\"']\\s{1,9}value\\s{0,9}=)\\s{0,9}[\"']?([^\\s\"'<>,;]{16,})");
  private static final int SHORTEST_SECRET = 16;
  /**
   * How Kubernetes and Docker name every service in the neighbourhood, whether the program uses it or not. Nobody chose it:
   * {@code REDIS_PORT_6379_TCP=tcp://10.96.0.7:6379}.
   */
  private static final Pattern NEIGHBOUR = Pattern.compile("_PORT(?:_\\d+_[A-Z]+)?$");
  /** A name or an address with a port, which nobody takes for the time of day. */
  private static final Pattern SERVER = Pattern.compile("(?=[^:]*[A-Za-z.])[\\w.-]+:\\d{2,5}");
  private static final Pattern BETWEEN_WORDS = Pattern.compile("[^\\w./-]+");
  /** So often letters and digits follow each other in what a machine made. */
  private static final int LEAST_CHANGES = 4;

  /** Configuration files that the program opened by itself, not for a request. */
  static final Set<Path> READ = ConcurrentHashMap.newKeySet();
  /** What Spring read from every kind of source, one for each application, with the references between them resolved. */
  static final List<WeakReference<Object>> ENVIRONMENTS = new CopyOnWriteArrayList<>();
  static volatile Settings last;
  /** How often the program was told more. Also the lock of whoever takes apart what it was told. */
  private static final AtomicInteger CHANGES = new AtomicInteger();

  /** One text that the program was told, and how it is called. A file is one text without a name. */
  private record Told(String name, String value) {}

  private final long at = System.currentTimeMillis();
  private final int changes;
  private final Set<String> places = new LinkedHashSet<>();
  /** Every server in there whose port is known, as a connection to it. */
  private final Set<Connect> servers = new HashSet<>();
  private final Set<String> secrets = new HashSet<>();

  private Settings(List<Told> told, int changes) {
    this.changes = changes;
    for (Told each : told) {
      String name = each.name;
      String value = each.value;
      if (name != null && NEIGHBOUR.matcher(name).find()) continue;
      addPlaces(value, places, servers);
      // The whole list of the directories with programs, too, as whoever starts another program hands it on.
      if (name != null && isPlace(value)) places.add(value);
      addSecrets(name, value, secrets);
    }
    // A program may start another of its own kind.
    places.add(System.getProperty("java.home") + "/bin/java");
    // Whoever says "/srv/shop/" says no more than the program does with "/srv/shop".
    for (String place : List.copyOf(places)) if (!place.endsWith("/")) places.add(place + '/');
  }

  private static Settings now() {
    int changes = CHANGES.get();
    Settings known = last;
    if (known != null && known.changes < changes) known = null;
    if (known != null && System.currentTimeMillis() - known.at <= FRESH) return known;
    // While one thread looks, the others go on with what was known.
    if (known != null && !LOOKING.compareAndSet(false, true)) return known;
    try {
      // This asks objects of the program, so nobody may hold a lock of ours.
      List<Told> told = new ArrayList<>();
      forEach((name, value) -> told.add(new Told(name, value)));
      // To take it apart is long work, and the first requests all need it at once. So one does it, and the others wait.
      synchronized (CHANGES) {
        Settings done = last;
        return done != null && done != known && done.changes >= changes ? done : (last = new Settings(told, changes));
      }
    } finally {
      LOOKING.set(false);
    }
  }

  /** @param told gets everything that the program was told, by its name. A file is one text without a name */
  private static void forEach(BiConsumer<String, String> told) {
    System.getenv().forEach(told);
    for (String name : Platform.propertyNames()) if (System.getProperty(name) instanceof String value) told.accept(name, value);
    for (Path file : READ) told.accept(null, textOf(file));
    for (WeakReference<Object> each : ENVIRONMENTS) {
      Object environment = each.get();
      if (!(Ask.of(environment, "getPropertySources") instanceof Iterable<?> sources)) continue;
      for (Object source : sources) {
        if (!(Ask.of(source, "getPropertyNames") instanceof String[] names)) continue;
        for (String name : names) if (Ask.with(environment, "getProperty", name) instanceof String value) told.accept(name, value);
      }
    }
  }

  /** Whether {@code word} stands anywhere in what the program was told. */
  static boolean mention(String word) {
    if (word.length() < 2) return false;
    boolean[] found = {false};
    forEach((name, value) -> found[0] |= value.contains(word));
    return found[0];
  }

  /** Spring has read all that it will read into {@code environment}. */
  static void complete(Object environment) {
    for (WeakReference<Object> each : ENVIRONMENTS) if (each.get() == environment) return;
    ENVIRONMENTS.removeIf(each -> each.get() == null);
    ENVIRONMENTS.add(new WeakReference<>(environment));
    CHANGES.incrementAndGet();
  }

  /** Adds {@code value} when its name says that it is a secret, or those in a whole file when {@code name} is null. */
  static void addSecrets(String name, String value, Set<String> secrets) {
    if (name == null) {
      for (Matcher secret = SECRET_IN_FILE.matcher(value); secret.find(); ) addSecrets("secret", secret.group(1), secrets);
    } else if (SECRET.matcher(name).find() && isMadeByAMachine(value) && !value.contains("${") // stands for the value
        && !Signatures.isPublished(value)) {
      secrets.add(value);
    }
  }

  /**
   * Whether nobody can guess {@code value}. There is room for a hundred thousand guesses in one request, and nobody would
   * notice them. So neither the password that a product is delivered with, nor a placeholder, nor a word that somebody
   * thought of shows who the client is.
   */
  static boolean isMadeByAMachine(String value) {
    int changes = 0;
    char last = 0;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (!Character.isLetterOrDigit(c)) continue;
      if (last != 0 && Character.isDigit(c) != Character.isDigit(last)) changes++;
      last = c;
    }
    return value.length() >= SHORTEST_SECRET && changes >= LEAST_CHANGES;
  }

  /**
   * Whether the client shows a secret that the program was told. Somebody told it to the client too, as a scheduler is told
   * the token of the machines on which it starts its jobs. Whoever set both up wanted them to work together.
   */
  static boolean areShownIn(Index sent) {
    for (String secret : now().secrets) if (sent.knows(secret)) return true;
    return false;
  }

  /** The program opens {@code file}, and no request asked for it. */
  static void opened(String file) {
    if (READ.size() < MOST_FILES && isConfiguration(file) && Keeping.path(file) instanceof Path path && READ.add(path)) CHANGES.incrementAndGet();
  }

  static boolean hasRead(Path file) {
    return READ.contains(file);
  }

  static Set<String> places() {
    return now().places;
  }

  /** Whether the program was told of the server that {@code to} leads to. */
  static boolean name(Connect to) {
    return now().servers.contains(to.place());
  }

  /**
   * Whether {@code script} stands in a file that the program read by itself and that nobody changed since it started, as Jenkins keeps
   * its jobs. Then nobody wrote it lately, whatever others say.
   */
  static boolean hold(String script) {
    String lines = script.trim();
    // A word that every kind of file writes as it is tells quickly which files do not have it.
    String word = "";
    for (String each : BETWEEN_WORDS.split(lines)) if (each.length() > word.length()) word = each;
    if (word.length() < 4) return false;
    for (Path file : READ) {
      String text = textOf(file);
      if (!text.contains(word)) continue;
      var written = new Written();
      written.add("file", text);
      if (written.all().holds(lines, false)) return true;
    }
    return false;
  }

  private static boolean isConfiguration(String file) {
    String name = file.toLowerCase(Locale.ROOT);
    for (String suffix : FILES) if (name.endsWith(suffix)) return true;
    return false;
  }

  /** What the file says, or nothing when somebody may have changed it since the program started. */
  private static String textOf(Path path) {
    File file = path.toFile();
    return file.length() > LARGEST || file.lastModified() > STARTED ? "" : contentOf(file);
  }

  /**
   * What the first of the scripts says that somebody wrote while the program ran. Null when all of them were there before,
   * because nobody from outside can have a part in those.
   */
  static String newScript(List<String> names) {
    for (String name : names) {
      File file = new File(name);
      String text = file.length() > LARGEST || !isNew(file) ? "" : contentOf(file).trim();
      if (!text.isEmpty() && text.indexOf('\0') < 0) return text;
    }
    return null;
  }

  /** Whether somebody wrote the file after this program started. Some disks only keep the second. */
  static boolean isNew(File file) {
    return file.lastModified() >= STARTED - 1000;
  }

  /** What is no ordinary file may keep us waiting for somebody who writes there after the program has gone on. */
  private static String contentOf(File file) {
    if (!file.isFile()) return "";
    ThreadMark entered = AgentOwnIo.enter();
    try {
      return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    } catch (IOException | RuntimeException unreadable) {
      return "";
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** Adds each web address in {@code text}, each path that goes from the root through more than one directory, and each server. */
  static void addPlaces(String written, Set<String> places, Set<Connect> servers) {
    // Some kinds of files write a colon or a slash with a backslash in front.
    String text = written.replace("\\:", ":").replace("\\/", "/");
    int from = 0;
    for (int at = 0; at <= text.length(); at++) {
      if (at < text.length() && !isBetweenValues(text, at)) continue;
      String value = text.substring(from, at);
      if (isPlace(value)) places.add(value);
      boolean isServer = SERVER.matcher(value).matches();
      if (isServer || value.indexOf("://") > 0) servers.add(new Connect(isServer ? "tcp://" + value : value, null, false).place());
      from = at + 1;
    }
  }

  private static boolean isPlace(String value) {
    return value.indexOf("://") > 0 || value.startsWith("/") && value.indexOf('/', 1) > 0;
  }

  private static boolean isBetweenValues(String text, int at) {
    char c = text.charAt(at);
    // A colon stands between two paths, and inside a web address.
    if (c == ':') return text.startsWith("/", at + 1) && !text.startsWith("//", at + 1);
    return c <= ' ' || "\"'<>=,;[]{}()|".indexOf(c) >= 0;
  }
}
