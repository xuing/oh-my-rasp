package io.ohmyrasp.core;

import java.util.List;
import java.util.Locale;

/**
 * Uses a file.
 *
 * @param path what the program passed, before anything normalised it
 */
public record UseFile(String path, Use use) implements Operation {
  public enum Use { READ, LIST, WRITE, DELETE }

  /** Files that a Java server compiles and runs when somebody asks for them. */
  private static final List<String> SERVER_SCRIPTS = List.of(".jsp", ".jspx", ".jspf", ".jspa", ".jsw", ".jsv", ".jtml", ".war", ".ear");

  /** Files that the operating system runs, or that let somebody in: names, and directories, which end with a slash. */
  private static final List<String> SYSTEM_SCRIPTS = List.of(
      "/etc/crontab", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
      "/etc/init.d/", "/etc/rc.d/", "/etc/rc.local", "/etc/profile", "/etc/profile.d/", "/etc/ld.so.preload", "/etc/systemd/",
      "/.ssh/authorized_keys", "/.bashrc", "/.bash_profile", "/.profile", "/.zshrc", "/start menu/programs/startup/");

  /** Places that belong to the operating system or keep an application's secrets. A program that serves files does not mean these. */
  private static final List<String> PRIVATE = List.of(
      "/etc/", "/proc/", "/sys/", "/dev/", "/root/", "/boot/", "/var/spool/", "/var/run/secrets/", "/.ssh/", "/.aws/", "/.kube/", "/.docker/",
      "/windows/", "/winnt/", "/users/administrator/", "/web-inf/", "/meta-inf/", "/boot-inf/");

  /** The path, and once more its suffix when that makes a server run the file: a program often gives an upload a new name and keeps the suffix. */
  @Override
  public List<String> texts() {
    String suffix = use == Use.WRITE ? scriptSuffix() : null;
    return suffix == null ? List.of(path) : List.of(path, suffix);
  }

  @Override
  public Choice whole() {
    return changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_ELSEWHERE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (index == 1) return Choice.WRITE_RUNNABLE;
    if (use == Use.WRITE && part.to() == path.length() && holds(SYSTEM_SCRIPTS)) return Choice.WRITE_RUNNABLE;
    return leavesBy(part) ? whole() : null;
  }

  @Override
  public boolean isRare() {
    return false;
  }

  private boolean changes() {
    return use == Use.WRITE || use == Use.DELETE;
  }

  /** The suffix, as the path has it, that makes a Java server run the file, or null. */
  private String scriptSuffix() {
    String clean = clean(path);
    for (String suffix : SERVER_SCRIPTS) {
      if (!clean.endsWith(suffix)) continue;
      int at = path.toLowerCase(Locale.ROOT).lastIndexOf(suffix);
      return at < 0 ? suffix : path.substring(at, at + suffix.length());
    }
    return null;
  }

  /** Whether {@code part} makes the path leave the directory that the rest of the path gives. */
  private boolean leavesBy(Part part) {
    String piece = path.substring(part.from(), part.to());
    if (climbs(piece) || part.known() != null && climbs(around(part.known(), piece))) return true;
    // Whoever writes a path from its root chooses the directory too. Programs do pass whole paths back and forth, so
    // this counts only where no file of the program can be.
    return part.from() == 0 && isAbsolute(piece) && holds(PRIVATE);
  }

  /** Whether a path goes above the place it starts from. */
  private static boolean climbs(String path) {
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

  /** The whole path that {@code piece} is a piece of, in the text it was found in. */
  private static String around(String known, String piece) {
    int from = known.indexOf(piece);
    if (from < 0) return "";
    int to = from + piece.length();
    while (from > 0 && inPath(known.charAt(from - 1))) from--;
    while (to < known.length() && inPath(known.charAt(to))) to++;
    return known.substring(from, to);
  }

  private static boolean inPath(char c) {
    return !Character.isWhitespace(c) && "\"'<>|,;&?=()#".indexOf(c) < 0;
  }

  private static boolean isAbsolute(String path) {
    return path.startsWith("/") || path.startsWith("\\") || path.startsWith("file:") || path.length() > 2 && path.charAt(1) == ':';
  }

  private boolean holds(List<String> places) {
    String clean = clean(path);
    for (String place : places) if (place.endsWith("/") ? clean.contains(place) : clean.endsWith(place)) return true;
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
