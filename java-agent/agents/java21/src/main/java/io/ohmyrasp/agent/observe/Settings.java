package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.runtime.AgentOwnIo;
import java.io.File;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The places that the program was told to use: web addresses and paths in its environment, its properties and its
 * configuration files. They are the program's own words, as much as the strings in its code. A login through another
 * server sends the address of that server along, and the program goes where its configuration says.
 *
 * <p>Only places count. A configuration is full of short words such as {@code id}, and one of them must not take the
 * blame for a command that a request sent.
 */
final class Settings {
  private static final List<String> FILES = List.of(".properties", ".yml", ".yaml", ".xml", ".json", ".conf", ".toml", ".ini", ".env", ".cfg");
  private static final int LARGEST = 1 << 18;
  private static final int MOST_FILES = 256;
  private static final long FRESH = 60_000;
  private static final long STARTED = System.currentTimeMillis();

  /** Configuration files that the program opened by itself, not for a request. */
  private static final Set<Path> READ = ConcurrentHashMap.newKeySet();
  private static volatile Settings last;

  private final WeakReference<Object> application;
  private final long at = System.currentTimeMillis();
  private final Set<String> places = new LinkedHashSet<>();

  private Settings(Object application) {
    this.application = new WeakReference<>(application);
    for (String value : values(application)) addPlaces(value, places);
    // A program may start another of its own kind.
    places.add(System.getProperty("java.home") + "/bin/java");
  }

  /** Everything that the program was told. A file is one text. */
  private static List<String> values(Object application) {
    var values = new ArrayList<>(System.getenv().values());
    for (String name : Platform.propertyNames()) if (System.getProperty(name) instanceof String value) values.add(value);
    for (Path file : READ) values.add(textOf(file));
    addSpring(application, values);
    return values;
  }

  /** Whether {@code word} stands anywhere in what the program was told. */
  static boolean mention(String word, Object request) {
    if (word.length() < 2) return false;
    for (String value : values(Ask.of(request, "getServletContext"))) if (value.contains(word)) return true;
    return false;
  }

  /** The program opens {@code file}, and no request asked for it. */
  static void opened(String file) {
    if (READ.size() < MOST_FILES && isConfiguration(file) && Keeping.path(file) instanceof Path path) READ.add(path);
  }

  static boolean hasRead(Path file) {
    return READ.contains(file);
  }

  /** @param request the servlet request that is being served, or null */
  static Set<String> places(Object request) {
    Object application = Ask.of(request, "getServletContext");
    Settings known = last;
    if (known == null || known.application.get() != application || System.currentTimeMillis() - known.at > FRESH) last = known = new Settings(application);
    return known.places;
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
   * What the script says that somebody wrote while the program ran. Null for one that was there before, because nobody
   * from outside can have a part in it.
   */
  static String newScript(String name) {
    if (name == null) return null;
    File file = new File(name);
    if (file.length() > LARGEST || !isNew(file)) return null;
    String text = contentOf(file).trim();
    return text.isEmpty() || text.indexOf('\0') >= 0 ? null : text;
  }

  /** Whether somebody wrote the file after this program started. Some disks only keep the second. */
  static boolean isNew(File file) {
    return file.lastModified() >= STARTED - 1000;
  }

  private static String contentOf(File file) {
    boolean entered = AgentOwnIo.enter();
    try {
      return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    } catch (IOException | RuntimeException unreadable) {
      return "";
    } finally {
      AgentOwnIo.exit(entered);
    }
  }

  /** Spring keeps what it read from every kind of source in one object, with the references between them resolved. */
  private static void addSpring(Object application, List<String> values) {
    Object environment = Ask.of(Ask.with(application, "getAttribute", "org.springframework.web.context.WebApplicationContext.ROOT"), "getEnvironment");
    if (!(Ask.of(environment, "getPropertySources") instanceof Iterable<?> sources)) return;
    for (Object source : sources) {
      if (!(Ask.of(source, "getPropertyNames") instanceof String[] names)) continue;
      for (String name : names) if (Ask.with(environment, "getProperty", name) instanceof String value) values.add(value);
    }
  }

  /** Adds each web address in {@code text}, and each path that goes from the root through more than one directory. */
  static void addPlaces(String written, Set<String> places) {
    // Some kinds of files write a colon or a slash with a backslash in front.
    String text = written.replace("\\:", ":").replace("\\/", "/");
    int from = 0;
    for (int at = 0; at <= text.length(); at++) {
      if (at < text.length() && !isBetweenValues(text, at)) continue;
      String value = text.substring(from, at);
      if (isPlace(value)) places.add(value);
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
