package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;

/** What the place of a file says about it. */
final class Places {
  /** Files that a Java server compiles and runs when somebody asks for them. */
  private static final List<String> SERVER_SCRIPTS = List.of(
      ".jsp", ".jspx", ".jspf", ".jspa", ".jspws", ".jsw", ".jsv", ".jws", ".jtml", ".jhtml", ".cfm", ".cfml", ".cfc", ".php", ".gsp", ".groovy");

  /** Files that a Java server unpacks and runs. */
  private static final List<String> APPLICATIONS = List.of(".war", ".ear");

  /** Code for a machine or for a Java program. */
  private static final List<String> CODE = List.of(".jar", ".class", ".so", ".dll", ".dylib", ".exe", ".jmod");

  /**
   * Files that the operating system runs, or that let somebody in. A file ends with a slash as a directory does, because
   * nothing is below it. Two stars stand for any place; everything else counts from the root of the disk.
   */
  private static final List<String> SYSTEM_SCRIPTS = List.of(
      "/etc/crontab/", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
      "/etc/init.d/", "/etc/rc.d/", "/etc/rc.local/", "/etc/profile/", "/etc/profile.d/", "/etc/ld.so.preload/", "/etc/systemd/",
      "**/.ssh/authorized_keys/", "**/.bashrc/", "**/.bash_profile/", "**/.profile/", "**/.zshrc/", "**/start menu/programs/startup/");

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

  /** The suffix that makes a Java server run the file, as the path has it up to its end, or null. */
  static String runnableSuffix(String path) {
    if (beginsApplication(path)) return name(path);
    String suffix = suffix(path);
    boolean isRunnable = SERVER_SCRIPTS.contains(suffix) || APPLICATIONS.contains(suffix);
    return isRunnable ? path.substring(Index.fold(path).lastIndexOf(suffix)) : null;
  }

  static boolean isApplication(String path) {
    return APPLICATIONS.contains(suffix(path)) || beginsApplication(path);
  }

  /** Whether it is the directory by which a server knows that an application lies beside it, whatever that is called. */
  static boolean beginsApplication(String path) {
    return name(path).equalsIgnoreCase("web-inf");
  }

  /** What a script is written in that a program runs which applications start, such as a shell or a tool that draws charts. Null for another file. */
  static Language scriptLanguage(String path) {
    return switch (suffix(path)) {
      case ".sh", ".bash", ".ksh" -> Language.SHELL;
      case ".bat", ".cmd" -> Language.WINDOWS_SHELL;
      case ".ps1" -> Language.POWERSHELL;
      case ".py", ".pl", ".rb", ".r", ".gnuplot", ".gp", ".plt", ".plot" -> Language.SCRIPT_HASH;
      case ".php", ".js", ".lua" -> Language.SCRIPT;
      default -> null;
    };
  }

  /** Whether the file is made to be run, by whatever program. */
  static boolean isCode(String path) {
    return scriptLanguage(path) != null || CODE.contains(suffix(path)) || runnableSuffix(path) != null;
  }

  /** How the name of the file ends, as the operating system reads it. */
  private static String suffix(String path) {
    String clean = clean(path);
    // On Windows a colon after the name opens a stream of the same file, as in a.jsp::$DATA.
    int stream = clean.indexOf(':', Math.max(2, clean.lastIndexOf('/')));
    if (stream > 0) clean = clean.substring(0, stream);
    return clean.substring(Math.max(0, clean.lastIndexOf('.')));
  }

  static boolean isAbsolute(String path) {
    return path.startsWith("/") || path.startsWith("\\") || path.regionMatches(true, 0, "file:", 0, 5) || path.length() > 2 && path.charAt(1) == ':';
  }

  /** Whether a text in one case may hold a path that goes from the root of a disk through a directory. */
  static boolean holdsPath(String text) {
    for (int at = 0; at + 2 < text.length(); at++) {
      if (!isSeparator(text.charAt(at))) continue;
      int name = at;
      while (name < text.length() && isSeparator(text.charAt(name))) name++;
      int end = name;
      // A name may have a blank in it, and none in front.
      while (end < text.length() && text.charAt(end) >= (end > name ? ' ' : '!') && "<>|:".indexOf(text.charAt(end)) < 0 && !isSeparator(text.charAt(end))) end++;
      if (end < text.length() && isSeparator(text.charAt(end)) && beginsPath(text, at)) return true;
      at = end - 1;
    }
    return false;
  }

  /** Whether a path begins with the slash at {@code at}, and it is no relative one that goes on there. */
  private static boolean beginsPath(String text, int at) {
    if (at == 0) return true;
    char before = text.charAt(at - 1);
    if (before == ':') return at > 1 && Character.isLetter(text.charAt(at - 2)) && !isWeb(text, at);
    return !Part.isWordCharacter(before) && ".-~)}".indexOf(before) < 0;
  }

  /** Whether the address of a page or of a service begins in front of {@code at}, however many slashes follow. */
  private static boolean isWeb(String text, int at) {
    for (String scheme : new String[] {"http:", "https:", "ws:", "wss:"}) if (text.startsWith(scheme, at - scheme.length())) return true;
    return false;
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

  /** Whether what ends at {@code to} in a path is a directory, and more follows. */
  static boolean isDirectory(String path, int to) {
    return to < path.length() && (isSeparator(path.charAt(to)) || isSeparator(path.charAt(to - 1)));
  }

  /** Whether a stretch of a path only leads from the root to a directory above the file or into the middle of a name, or only climbs. */
  static boolean isAbove(String path, int from, int to) {
    boolean goesOn = isDirectory(path, to) || to < path.length() && Part.isWordCharacter(path.charAt(to));
    return goesOn && Address.host(path).isEmpty() && (isAbsolute(path.substring(from, to)) || Written.countWords(path, from, to) == 0);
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
   * one directory, leads out of the one it stands in, or gives the file its name.
   */
  static boolean choosesFile(String path, Part part) {
    return choosesDirectory(path, part) || part.covers(path.length() - name(path).length(), path.length()) && !part.isWordOf(path);
  }

  /** Whether the part decides where the file lies. In a directory that the program wrote, a name only says which of the files there it is. */
  static boolean choosesDirectory(String path, Part part) {
    String piece = path.substring(part.from(), part.to());
    return part.covers(0, path.length()) || climbs(path, part.from(), part.to())
        || part.from() == 0 && isAbsolute(piece) && hasDirectories(piece) && !part.isOfAnotherPath(path);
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
    String here = resolve(path) + '/';
    for (String place : places) if (place.startsWith("**") ? here.contains(place.substring(2)) : here.startsWith(place)) return true;
    return false;
  }

  /**
   * Where the path leads: without the steps up and down. A path that climbs out of where it starts is taken to reach the
   * root, because that is what the climbing is for. Another relative path keeps a dot in front, so it is under no root.
   */
  private static String resolve(String path) {
    String clean = clean(path);
    if (clean.startsWith("file:")) clean = clean.substring(5);
    if (clean.length() > 1 && clean.charAt(1) == ':') clean = clean.substring(2);
    else if (clean.length() > 2 && clean.charAt(0) == '/' && clean.charAt(2) == ':') clean = clean.substring(3);
    String straight = straight(clean);
    int above = 0;
    while (straight.startsWith("../", above)) above += 3;
    return above > 0 ? straight.substring(above - 1) : straight.startsWith("/") ? straight : "./" + straight;
  }

  /** The path without its detours: {@code /a//b/./c/../d} is {@code /a/b/d}. Steps up at its beginning stay. */
  static String straight(String path) {
    var names = new ArrayList<String>();
    String[] all = Index.fold(path).split("/");
    for (int i = 0; i < all.length; i++) {
      if (all[i].equals(".") || all[i].isEmpty() && i > 0) continue;
      String last = names.isEmpty() ? ".." : names.get(names.size() - 1);
      if (!all[i].equals("..") || last.equals("..")) names.add(all[i]);
      // Nothing is above the root.
      else if (!last.isEmpty()) names.remove(names.size() - 1);
    }
    return String.join("/", names);
  }

  /** The path as {@code java.io.File} makes it: with a single slash wherever there are several, and none at the end. */
  static String withSingleSlashes(String path) {
    String single = Index.fold(path);
    while (single.contains("//")) single = single.replace("//", "/");
    return single.endsWith("/") ? single.substring(0, single.length() - 1) : single;
  }

  /** The path as the operating system reads it: one kind of separator, one case, and without what it ignores. */
  private static String clean(String path) {
    String clean = withSingleSlashes(path);
    int end = clean.length();
    while (end > 0 && (clean.charAt(end - 1) == '.' || clean.charAt(end - 1) == ' ' || clean.charAt(end - 1) == '/')) end--;
    return clean.substring(0, end);
  }
}
