package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Uses a file.
 *
 * @param path what the program passed, before anything normalised it
 * @param served false when the servers in this process are known not to serve the place, so that nobody can ask for the file
 * @param content what is written to a page that the server runs or to a script for another program, or null when it was not seen
 */
public record UseFile(String path, Use use, boolean served, String content) implements Operation {
  public UseFile(String path, Use use, boolean served) {
    this(path, use, served, null);
  }

  public enum Use { READ, LIST, WRITE, DELETE }

  /** Whether a Java server that serves the file runs it. */
  public static boolean isRunnable(String path) {
    return Places.runnableSuffix(path) != null;
  }

  /** Whether the file is a script that another program is going to run. */
  public static boolean isScript(String path) {
    return Places.isScript(path);
  }

  /**
   * The path. For a page that the server runs, once more its suffix, because a program often gives an upload a new name
   * and keeps the suffix. Then the code.
   */
  @Override
  public List<String> texts() {
    var texts = new ArrayList<String>(3);
    texts.add(path);
    if (isPage()) texts.add(Places.runnableSuffix(path));
    if (content != null) texts.add(content);
    return texts;
  }

  /** Whether the server runs the file when somebody asks for it. */
  boolean isPage() {
    return use == Use.WRITE && served && isRunnable(path);
  }

  @Override
  public Choice whole() {
    if (isPage() || use == Use.WRITE && Places.isSystemScript(path)) return Choice.WRITE_RUNNABLE;
    return changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_ELSEWHERE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (index == 1 && isPage()) {
      // The page that the request asked for may end the same way. It counts only when it names the file, for which a
      // program may have put something before the name.
      if (("path".equals(part.place()) || part.isReturnAddress()) && !isNamedIn(part.known())) return null;
      return Places.isApplication(path) ? Choice.DEPLOY : Choice.WRITE_RUNNABLE;
    }
    if (index > 0) return decidedInCode(part);
    if (use == Use.WRITE && Places.isSystemScript(path) && Places.choosesFile(path, part) || namesPage(part)) return Choice.WRITE_RUNNABLE;
    if (choosesPrivate(part)) return changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_PRIVATE;
    // The address that somebody asks for may read like a path of this disk, because a disk can be laid out like a site.
    if (isCodeInPlace() && part.covers(0, path.length()) && !"path".equals(part.place())) return Choice.WRITE_ELSEWHERE;
    String piece = path.substring(part.from(), part.to());
    if (!Places.climbs(piece) && (part.known() == null || !Places.climbs(around(part.known(), piece)))) return null;
    return changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_ELSEWHERE;
  }

  private boolean isNamedIn(String request) {
    String name = Places.name(path);
    String last = Places.name(request);
    return request.contains(name) || !last.isEmpty() && name.endsWith(last);
  }

  /** Whether something that can be run is put where the path says from the root of the disk on. No program lets its clients choose that. */
  private boolean isCodeInPlace() {
    return use == Use.WRITE && Places.isAbsolute(path) && Places.isCode(path);
  }

  private Choice decidedInCode(Part part) {
    boolean whole = part.covers(0, content.length());
    if (isPage()) return !isCode(content.substring(part.from(), part.to())) ? null : whole ? Choice.RUN_SCRIPT : Choice.WRITE_CODE;
    // Anybody may hand in a script to keep. That matters when it is started. Nobody may add to the program's own.
    return whole ? null : new Evaluate(content, Language.SCRIPT).decidedBy(0, part);
  }

  /** Whether the part is the end of the page's name, with more than its suffix. A page that is asked for may only have to be made again. */
  private boolean namesPage(Part part) {
    return isPage() && !Places.isApplication(path) && !"path".equals(part.place()) && !part.isReturnAddress()
        && part.to() == path.length() && part.from() < path.length() - Places.runnableSuffix(path).length();
  }

  /**
   * The code of a program that writes pages holds the end of the file's name. Every server for pages has words such as
   * {@code org.apache.jsp} and {@code *.jsp} in its code, and they say nothing about this file.
   */
  @Override
  public boolean mayComeFrom(int index, String literal) {
    return index != 1 || Places.name(path).endsWith(Places.name(literal));
  }

  /**
   * Whether the part decides on something private. What an application hides from its clients is open to its own scripts.
   */
  private boolean choosesPrivate(Part part) {
    String piece = path.substring(part.from(), part.to());
    // A page called /sys is no reason not to look into /sys.
    if ("path".equals(part.place()) && !Places.hasDirectories(piece)) return false;
    if (part.author() == Author.CONTENT && !Places.isMachines(path)) return false;
    // Whoever writes a path from its root chooses the directory too. Programs do pass whole paths back and forth, so
    // this counts only where no file of the program can be.
    return Places.namesPrivate(path, part) || part.from() == 0 && Places.isAbsolute(piece) && Places.isPrivate(piece);
  }

  /** A program reads files all the time. Only one that is private, or a path that climbs, can be somebody else's choice. */
  @Override
  public boolean isHarmless(Request request) {
    if (changes() || Places.isPrivate(path) || Places.climbs(path)) return false;
    return request == null || !request.index().climbs();
  }

  @Override
  public boolean isKnownAttack() {
    return content != null && KnownAttack.isChartThatStartsAProgram(content);
  }

  @Override
  public boolean isRare() {
    return content != null || Places.isMachines(path) || Places.climbs(path);
  }

  @Override
  public boolean isKept() {
    return isRare();
  }

  @Override
  public boolean isTelling() {
    return isRare() || isPage() || isCodeInPlace() || changes() && (Places.isPrivate(path) || Places.isSystemScript(path));
  }

  /** Whether the server runs something in this stretch of a page instead of sending it to the client. */
  private static boolean isCode(String page) {
    return page.contains("<%") || page.contains("<jsp:") || page.contains("${") || page.contains("#{");
  }

  private boolean changes() {
    return use == Use.WRITE || use == Use.DELETE;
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
}
