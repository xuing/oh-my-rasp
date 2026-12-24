package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;

/** What the place of a file says about it. */
final class Places {
  /** Files that a Java server compiles and runs when somebody asks for them. */
  private static final List<String> SERVER_SCRIPTS = List.of(".jsp", ".jspx", ".jspf", ".jspa", ".jsw", ".jsv", ".jtml");

  /** Files that a Java server unpacks and runs. */
  private static final List<String> APPLICATIONS = List.of(".war", ".ear");

  /** Scripts for programs that applications start: shells, interpreters, and tools that draw charts. */
  private static final List<String> SCRIPTS = List.of(
      ".sh", ".bash", ".ksh", ".bat", ".cmd", ".ps1", ".py", ".pl", ".rb", ".php", ".js", ".lua", ".r", ".gnuplot", ".gp", ".plt", ".plot");

  /** Files that the operating system runs, or that let somebody in: names, and directories, which end with a slash. */
  private static final List<String> SYSTEM_SCRIPTS = List.of(
      "/etc/crontab", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
      "/etc/init.d/", "/etc/rc.d/", "/etc/rc.local", "/etc/profile", "/etc/profile.d/", "/etc/ld.so.preload", "/etc/systemd/",
      "/.ssh/authorized_keys", "/.bashrc", "/.bash_profile", "/.profile", "/.zshrc", "/start menu/programs/startup/");

  /** Places that belong to the operating system or keep an application's secrets. A program that serves files does not mean these. */
  private static final List<String> PRIVATE = List.of(
      "/etc/", "/proc/", "/sys/", "/dev/", "/root/", "/boot/", "/var/spool/", "/var/run/secrets/", "/.ssh/", "/.aws/", "/.kube/", "/.docker/",
      "/windows/", "/winnt/", "/users/administrator/", "/web-inf/", "/meta-inf/", "/boot-inf/");

  private Places() {}

  static boolean isPrivate(String path) {
    return holds(PRIVATE, path);
  }

  static boolean isSystemScript(String path) {
    return holds(SYSTEM_SCRIPTS, path);
  }

  /** The suffix, as the path has it, that makes a Java server run the file, or null. */
  static String runnableSuffix(String path) {
    String suffix = suffix(SERVER_SCRIPTS, path);
    return suffix != null ? suffix : suffix(APPLICATIONS, path);
  }

  static boolean isScript(String path) {
    return suffix(SCRIPTS, path) != null;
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

  /** Whether a path goes above the place it starts from. */
  static boolean climbs(String path) {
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

  private static boolean holds(List<String> places, String path) {
    String clean = clean(path);
    for (String place : places) if (place.endsWith("/") ? (clean + '/').contains(place) : clean.endsWith(place)) return true;
    return false;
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
