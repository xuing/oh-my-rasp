package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** What the place of a file says about it. */
final class Places {
  /** Files that a Java server compiles and runs when somebody asks for them. */
  private static final List<String> SERVER_SCRIPTS = List.of(
      ".jsp", ".jspx", ".jspf", ".jspa", ".jspws", ".jsw", ".jsv", ".jws", ".jtml", ".jhtml", ".cfm", ".cfml", ".cfc", ".php", ".gsp", ".groovy");

  /** Files that a Java server unpacks and runs. */
  private static final List<String> APPLICATIONS = List.of(".war", ".ear");

  /** Scripts for programs that applications start: shells, interpreters, and tools that draw charts. */
  private static final List<String> SCRIPTS = List.of(
      ".sh", ".bash", ".ksh", ".bat", ".cmd", ".ps1", ".py", ".pl", ".rb", ".php", ".js", ".lua", ".r", ".gnuplot", ".gp", ".plt", ".plot");

  /** Code for a machine or for a Java program. */
  private static final List<String> CODE = List.of(".jar", ".class", ".so", ".dll", ".dylib", ".exe", ".jmod");

  /**
   * Files that the operating system runs, or that let somebody in. A directory ends with a slash. Two stars stand for any
   * place; everything else counts from the root of the disk.
   */
  private static final List<String> SYSTEM_SCRIPTS = List.of(
      "/etc/crontab", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
      "/etc/init.d/", "/etc/rc.d/", "/etc/rc.local", "/etc/profile", "/etc/profile.d/", "/etc/ld.so.preload", "/etc/systemd/",
      "**/.ssh/authorized_keys", "**/.bashrc", "**/.bash_profile", "**/.profile", "**/.zshrc", "**/start menu/programs/startup/");

  /** Places that belong to the operating system or keep somebody's keys. A program that serves files does not mean these. */
  private static final List<String> MACHINES = List.of(
      "/etc/", "/proc/", "/sys/", "/dev/", "/root/", "/boot/", "/var/spool/", "/var/run/secrets/", "/windows/", "/winnt/", "/users/administrator/");
  private static final List<String> KEYS = List.of("**/.ssh/", "**/.aws/", "**/.kube/", "**/.docker/");

  /** Those of them where a program may live itself, and where it reads how its machine is doing. */
  private static final List<String> COMMON = List.of("/proc/", "/sys/", "/dev/", "/root/", "/users/administrator/");

  /** Where a web application keeps what its clients may not see. The application itself reads there all the time. */
  private static final List<String> HIDDEN = List.of("**/web-inf/", "**/meta-inf/", "**/boot-inf/");

  private Places() {}

  static boolean isPrivate(String path) {
    return isMachines(path) || isIn(HIDDEN, path);
  }

  static boolean isMachines(String path) {
    return isIn(MACHINES, path) || isIn(KEYS, path);
  }

  static boolean isCommon(String path) {
    return isIn(COMMON, path) && !isIn(KEYS, path);
  }

  static boolean isHiddenFromClients(String path) {
    return isIn(HIDDEN, path);
  }

  /**
   * Whether the part names a private file: it writes the path from the name of the private directory into the name of the
   * file. Whoever put the steps in front of it, this says which file it is.
   */
  static boolean namesPrivate(String path, Part part) {
    int name = path.length() - name(path).length();
    if (part.from() >= name || part.to() <= name) return false;
    String directory = '/' + path.substring(part.from(), name);
    return isIn(HIDDEN, directory) || isIn(KEYS, directory) || isIn(MACHINES, directory) && resolve(path.substring(0, name)).equals(resolve(directory));
  }

  static boolean isSystemScript(String path) {
    return isIn(SYSTEM_SCRIPTS, path);
  }

  /** The suffix, as the path has it, that makes a Java server run the file, or null. */
  static String runnableSuffix(String path) {
    String suffix = suffix(SERVER_SCRIPTS, path);
    return suffix != null ? suffix : suffix(APPLICATIONS, path);
  }

  static boolean isScript(String path) {
    return suffix(SCRIPTS, path) != null;
  }

  /** Whether the file is made to be run, by whatever program. */
  static boolean isCode(String path) {
    return isScript(path) || suffix(CODE, path) != null || runnableSuffix(path) != null;
  }

  static boolean isApplication(String path) {
    return suffix(APPLICATIONS, path) != null;
  }

  private static String suffix(List<String> suffixes, String path) {
    String clean = clean(path);
    // On Windows a colon after the name opens a stream of the same file, as in a.jsp::$DATA.
    int stream = clean.indexOf(':', Math.max(2, clean.lastIndexOf('/')));
    if (stream > 0) clean = clean.substring(0, stream);
    for (String suffix : suffixes) {
      if (!clean.endsWith(suffix)) continue;
      int at = path.toLowerCase(Locale.ROOT).lastIndexOf(suffix);
      return at < 0 ? suffix : path.substring(at, at + suffix.length());
    }
    return null;
  }

  static boolean isAbsolute(String path) {
    return path.startsWith("/") || path.startsWith("\\") || path.startsWith("file:") || path.length() > 2 && path.charAt(1) == ':';
  }

  /** Whether the text holds a path that goes from the root of a disk through a directory. */
  static boolean holdsPath(String text) {
    for (int at = 0; at + 2 < text.length(); at++) {
      if (!isSeparator(text.charAt(at)) || at > 0 && !beginsPath(text, at)) continue;
      int name = at + 1;
      while (name < text.length() && text.charAt(name) > ' ' && "\"'<>|".indexOf(text.charAt(name)) < 0 && !isSeparator(text.charAt(name))) name++;
      if (name > at + 1 && name < text.length() && isSeparator(text.charAt(name))) return true;
      at = name - 1;
    }
    return false;
  }

  private static boolean beginsPath(String text, int at) {
    char before = text.charAt(at - 1);
    // On Windows the letter of a disk stands before it.
    if (before == ':') return at > 1 && Character.isLetter(text.charAt(at - 2)) && (at == 2 || !Part.isWordCharacter(text.charAt(at - 3)));
    return !Part.isWordCharacter(before) && !isSeparator(before) && ".-~)}".indexOf(before) < 0;
  }

  static boolean isSeparator(char c) {
    return c == '/' || c == '\\';
  }

  /** Whether the text may hold a path that goes above the place it starts from. */
  static boolean holdsClimb(String text) {
    for (int at = text.indexOf(".."); at >= 0; at = text.indexOf("..", at + 1)) {
      if (endsName(text, at - 1) && endsName(text, at + 2)) return true;
    }
    return false;
  }

  private static boolean endsName(String text, int at) {
    return at < 0 || at >= text.length() || text.charAt(at) != '.' && !Part.isWordCharacter(text.charAt(at));
  }

  /** Whether a stretch of a path goes above the place it starts from. Two dots may be the end of a longer name. */
  static boolean climbs(String path, int from, int to) {
    boolean isInName = from > 0 && !isSeparator(path.charAt(from));
    boolean endsInName = to < path.length() && !isSeparator(path.charAt(to - 1));
    return climbs(path.substring(isInName ? from - 1 : from, endsInName ? to + 1 : to));
  }

  /** Whether a path goes above the place it starts from. */
  static boolean climbs(String path) {
    if (path.indexOf("..") < 0) return false;
    int depth = 0;
    int from = 0;
    for (int at = 0; at <= path.length(); at++) {
      if (at < path.length() && path.charAt(at) != '/' && path.charAt(at) != '\\') continue;
      int size = at - from;
      if (size == 2 && path.startsWith("..", from)) depth--;
      else if (size > 0 && !(size == 1 && path.charAt(from) == '.')) depth++;
      if (depth < 0) return true;
      from = at + 1;
    }
    return false;
  }

  /**
   * Whether the part decides which file the path leads to. It is the whole path, writes it from the root through more than
   * one directory, or gives the file its name.
   */
  static boolean choosesFile(String path, Part part) {
    if (part.covers(0, path.length())) return true;
    if (part.isWordOf(path)) return false;
    int name = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1;
    if (part.covers(name, path.length())) return true;
    String piece = path.substring(part.from(), part.to());
    return part.from() == 0 && isAbsolute(piece) && hasDirectories(piece) && !part.isOfAnotherPath(path);
  }

  /** The last name of the path. */
  static String name(String path) {
    return path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);
  }

  /** Whether the path goes through more than one directory. */
  static boolean hasDirectories(String path) {
    return resolve(path).indexOf('/', 1) > 0;
  }

  private static boolean isIn(List<String> places, String path) {
    String clean = resolve(path);
    for (String place : places) {
      boolean anywhere = place.startsWith("**");
      String name = anywhere ? place.substring(2) : place;
      boolean directory = name.endsWith("/");
      String here = directory ? clean + '/' : clean;
      if (anywhere ? directory ? here.contains(name) : here.endsWith(name) : directory ? here.startsWith(name) : here.equals(name)) return true;
    }
    return false;
  }

  /**
   * Where the path leads: without the steps up and down. A path that climbs out of where it starts is taken to reach the
   * root, because that is what the climbing is for. Another relative path keeps a dot in front, so it is under no root.
   */
  private static String resolve(String path) {
    String clean = clean(path);
    if (clean.startsWith("file:")) clean = clean.substring(5);
    if (clean.startsWith("//")) clean = clean.substring(1);
    if (clean.length() > 1 && clean.charAt(1) == ':') clean = clean.substring(2);
    else if (clean.length() > 2 && clean.charAt(0) == '/' && clean.charAt(2) == ':') clean = clean.substring(3);
    boolean root = clean.startsWith("/");
    var names = new ArrayList<String>();
    for (String name : clean.split("/")) {
      if (name.isEmpty() || name.equals(".")) continue;
      if (!name.equals("..")) names.add(name);
      else if (names.isEmpty()) root = true;
      else names.remove(names.size() - 1);
    }
    return (root ? "/" : "./") + String.join("/", names);
  }

  /** The path as the operating system reads it: one kind of separator, one case, and without what it ignores. */
  private static String clean(String path) {
    String clean = path.replace('\\', '/').toLowerCase(Locale.ROOT);
    while (clean.contains("//")) clean = clean.replace("//", "/");
    int end = clean.length();
    while (end > 0 && (clean.charAt(end - 1) == '.' || clean.charAt(end - 1) == ' ' || clean.charAt(end - 1) == '/')) end--;
    return clean.substring(0, end);
  }
}
