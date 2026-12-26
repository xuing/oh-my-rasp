package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Uses a file.
 *
 * @param path what the program passed, before anything normalised it
 * @param kept for whom the program keeps files in that place
 * @param content what is written to a page that the server runs or to a script for another program, or null when it was not seen
 */
public record UseFile(String path, Use use, Kept kept, String content) implements Operation {
  public UseFile(String path, Use use, Kept kept) {
    this(path, use, kept, null);
  }

  public enum Use {
    READ, LIST, WRITE, DELETE,
    /** Writes into it all that the program remembers, with its passwords and the sessions of its users. */
    DUMP
  }

  public enum Kept {
    /** For the server, which runs what lies there when somebody asks for it, or sets an application up as the file says. */
    TO_RUN,
    /** For the clients. The program has put files there while it served them, or everybody leaves files there for a while. */
    FOR_CLIENTS,
    /** For nobody but the program, which read the file when no client had asked for anything. */
    FOR_ITSELF,
    /** We have seen nothing that tells. */
    NOT_KNOWN
  }

  /** Whether a Java server that serves the file runs it. */
  public static boolean isRunnable(String path) {
    return Places.runnableSuffix(path) != null;
  }

  /** Whether an application keeps such a file from its clients. */
  public static boolean isHidden(String path) {
    return Places.isHiddenFromClients(path);
  }

  /** Where a server unpacks the application that the file is, or null when it is none. */
  public static String unpacked(String path) {
    return Places.isApplication(path) ? path.substring(0, path.length() - Places.runnableSuffix(path).length()) : null;
  }

  /** Whether the file is a script that another program is going to run. */
  public static boolean isScript(String path) {
    return Places.scriptLanguage(path) != null;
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

  @Override
  public boolean isCode(int index) {
    return index > 1 || index == 1 && !isPage();
  }

  /** Whether the server runs the file when somebody asks for it. */
  boolean isPage() {
    return use == Use.WRITE && kept == Kept.TO_RUN && isRunnable(path);
  }

  @Override
  public Choice whole() {
    if (isPage() || use == Use.WRITE && Places.isSystemScript(path)) return Choice.WRITE_RUNNABLE;
    return changes() ? Choice.WRITE_ELSEWHERE : Places.isMachines(path) && !Places.isCommon(path) ? Choice.READ_PRIVATE : Choice.READ_ELSEWHERE;
  }

  @Override
  public Choice given() {
    return use == Use.DUMP ? Choice.READ_MEMORY : null;
  }

  @Override
  public boolean isGrave() {
    return Operation.super.isGrave() || Places.climbs(path);
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (index == 1 && isPage()) {
      // The page that the request asked for may end the same way. It counts only when it names the file, for which a
      // program may have put something before the name.
      if (("path".equals(part.place()) || part.isReturnAddress()) && !isNamedIn(part)) return null;
      // Whoever wrote only the beginning wrote another suffix, such as .js.
      if (part.from() > 1 || part.to() < texts().get(1).length()) return null;
      return Places.isApplication(path) ? Choice.DEPLOY : Choice.WRITE_RUNNABLE;
    }
    if (index > 0) return decidedInCode(part);
    if (use == Use.WRITE && Places.choosesFile(path, part) && Places.isSystemScript(path) || namesPage(part)) return Choice.WRITE_RUNNABLE;
    if (choosesPrivate(part)) return changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_PRIVATE;
    // The address that somebody asks for may read like a path of this disk, because a disk can be laid out like a site.
    boolean isWhole = part.covers(0, path.length()) && !"path".equals(part.place());
    if (isWhole && isCodeInPlace()) return Choice.WRITE_ELSEWHERE;
    // Whoever says the whole path chooses among all files of the machine, unless the program keeps files for its clients there.
    if (isWhole && part.author() == Author.OUTSIDE && kept != Kept.FOR_CLIENTS && Places.isAbsolute(path) && Places.hasDirectories(path)) {
      return changes() ? Choice.WRITE_ELSEWHERE : kept == Kept.FOR_ITSELF ? Choice.READ_PRIVATE : Choice.READ_ELSEWHERE;
    }
    return !leadsOut(part) ? null : changes() ? Choice.WRITE_ELSEWHERE : Choice.READ_ELSEWHERE;
  }

  /**
   * Whoever looks at a page names it, and so does everybody who writes about it. To change a file, somebody has to send one that
   * is called so, or say what is in it or where on the disk it is. Nobody sends one to have it deleted. An application the
   * program may also fetch by its name. All pages end alike.
   */
  @Override
  public Choice decidedElsewhere(int index, Part part, boolean bringsFile) {
    boolean isNamed = index == 0 ? bringsFile && use != Use.DELETE || part.from() == 0 || leadsOut(part)
        : (bringsFile || Places.isApplication(path) && !"path".equals(part.place())) && isNamedIn(part);
    return isNamed || isCode(index) || !changes() || Places.isMachines(path) ? decidedBy(index, part) : null;
  }

  /** Whether the part goes above the place it starts from, or its author climbed before it and the program worked out where that leads. */
  private boolean leadsOut(Part part) {
    boolean climbs = Places.climbs(path, part.from(), part.to());
    boolean isName = part.from() == 0 || Places.isSeparator(path.charAt(part.from() - 1)) || Places.isSeparator(path.charAt(part.from()));
    if (part.known() == null || !climbs && !isName) return climbs;
    boolean isDirectory = part.to() < path.length() && Places.isSeparator(path.charAt(part.to() - 1));
    return part.isAnywhere(path, end -> {
      // Two files in one directory begin alike.
      boolean isAnother = isDirectory && end < part.known().length() && Part.isWordCharacter(part.known().charAt(end));
      return !isAnother && (climbs || climbsTo(part.known(), end - part.to() + part.from()));
    });
  }

  private boolean isNamedIn(Part request) {
    String name = Places.name(path);
    String last = Places.name(request.known());
    return request.inKnown(name, 0) >= 0 || !last.isEmpty() && name.regionMatches(true, name.length() - last.length(), last, 0, last.length());
  }

  /** Whether something that can be run is put where the path says from the root of the disk on. No program lets its clients choose that. */
  boolean isCodeInPlace() {
    return use == Use.WRITE && Places.isAbsolute(path) && Places.isCode(path);
  }

  private Choice decidedInCode(Part part) {
    boolean isWhole = part.covers(0, content.length());
    // Anybody may hand in a script to keep. That matters when it is started. Nobody may add to the program's own.
    if (isWhole && !isPage()) return null;
    if (language() instanceof Language language) return new Evaluate(content, language).decidedBy(0, part);
    return !isCode(content.substring(part.from(), part.to())) ? null : isWhole ? Choice.RUN_SCRIPT : Choice.WRITE_CODE;
  }

  /** What the script is written in that the file holds, or null when it is a page. */
  private Language language() {
    return isPage() ? null : Places.scriptLanguage(path);
  }

  /** People who write scripts type them, and the program puts lines of its own around that. A page is the program's as a whole. */
  @Override
  public boolean isAll(String text, Part part) {
    return isPage() ? part.covers(0, text.length()) : Commands.isWhole(text, language(), part);
  }

  /** Whether the part is the end of the page's name, with more than its suffix. A page that is asked for may only have to be made again. */
  private boolean namesPage(Part part) {
    return part.to() == path.length() && isPage() && !Places.isApplication(path) && !"path".equals(part.place()) && !part.isReturnAddress()
        && part.from() < path.length() - Places.runnableSuffix(path).length();
  }

  /**
   * The code of a program that writes pages holds the end of the file's name. Every server for pages has words such as
   * {@code org.apache.jsp} and {@code *.jsp} in its code, and they say nothing about this file.
   */
  @Override
  public boolean mayComeFrom(int index, String literal) {
    if (index != 1) return true;
    String name = Places.name(literal);
    // Every server knows the name of the directory with which an application begins. That there is one, the archive says.
    return !name.isEmpty() && !Places.beginsApplication(path) && Places.name(path).endsWith(name);
  }

  /**
   * Whether the place belongs to the machine, or to an application that keeps it from its clients. An archive has such a
   * directory too, and to unpack it matters only where a server runs an application.
   */
  boolean isPrivate() {
    return Places.isMachines(path) || isHidden(path) && (!changes() || kept == Kept.TO_RUN);
  }

  /** Whether the part decides on something private. What an application hides from its clients is open to its own scripts. */
  private boolean choosesPrivate(Part part) {
    String piece = path.substring(part.from(), part.to());
    // Whoever writes no slash says nothing about the directory.
    if (Places.name(piece).equals(piece)) return false;
    // Whoever writes a path from its root chooses the directory too. Programs do pass whole paths back and forth, so
    // this counts only where no file of the program can be.
    boolean isNamed = Places.namesPrivate(path, part) || part.from() == 0 && Places.isAbsolute(piece) && Places.isPrivate(piece);
    if (!isNamed || !isPrivate()) return false;
    // A page called /sys is no reason not to look into /sys.
    if ("path".equals(part.place()) && !Places.hasDirectories(piece)) return false;
    if (part.author() == Author.UNKNOWN && Places.isCommon(path)) return false;
    return part.author() != Author.CONTENT || Places.isMachines(path);
  }

  /** A program reads files all the time. Only one that is private, or that the client may have named, can be somebody else's choice. */
  @Override
  public boolean isHarmless(Request request) {
    if (changes() || Places.isPrivate(path) || Places.climbs(path)) return false;
    return request == null || !request.index().goesUp() && !request.index().namesFiles();
  }

  @Override
  public boolean isKnownAttack() {
    return content != null && KnownAttack.isChartThatStartsAProgram(content);
  }

  /** Who writes about a script in a sentence did not write it. */
  @Override
  public boolean mayBePicked(int index, String text, Part part) {
    return !(isCode(index) && !isPage() && part.isMentioned(text, "")) && Operation.super.mayBePicked(index, text, part);
  }

  @Override
  public Look look(int index) {
    return isCode(index) ? Look.VALUES : isKept() ? Look.STRETCHES : Look.PIECES;
  }

  /** Many programs write a script into a file with a new name each time. What is in there says what it does, unless the place does. */
  @Override
  public Object shape() {
    boolean isAnywhere = content != null && !isPage() && !Places.isMachines(path) && !Places.isSystemScript(path) && !Places.climbs(path);
    return isAnywhere ? new UseFile("", use, kept, content) : this;
  }

  @Override
  public boolean isKept() {
    return content != null || Places.isMachines(path) || Places.climbs(path);
  }

  @Override
  public boolean isTelling() {
    return isKept() || isPage() || isCodeInPlace() || changes() && (isPrivate() || Places.isSystemScript(path));
  }

  /** Whether the server runs something in this stretch of a page instead of sending it to the client. */
  private static boolean isCode(String page) {
    return page.contains("<%") || page.contains("<jsp:") || page.contains("${") || page.contains("#{");
  }

  private boolean changes() {
    return use != Use.READ && use != Use.LIST;
  }

  /** Whether the path that goes on at {@code at} has climbed before. */
  private static boolean climbsTo(String text, int at) {
    int from = at;
    while (from > 0 && inPath(text.charAt(from - 1))) from--;
    return Places.climbs(text.substring(from, at));
  }

  static boolean inPath(char c) {
    return !Character.isWhitespace(c) && "\"'<>|,;&?=()#".indexOf(c) < 0;
  }
}
