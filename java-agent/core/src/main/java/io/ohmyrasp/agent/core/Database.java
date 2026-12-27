package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Opens a database by its URL. A driver reads options from the URL, and some of them name code or open files. */
public record Database(String url) implements Operation {
  /** Options that make a driver rebuild objects a server sends, send it local files, or load native code. */
  private static final List<String> SWITCHES = List.of(
      "autodeserialize", "allowloadlocalinfile", "allowurlinlocalinfile", "allowlocalinfile", "enable_load_extension", "startmaster", "startslave");

  /** Options whose value is a script, a command or a file that names code. */
  private static final List<String> SCRIPTS = List.of("init", "model", "browser", "openbrowsercommand", "krbjaasfile", "initfile", "derby.database.classpath");

  private static final Pattern ELSEWHERE = Pattern.compile("(?:https?|ftp)://");
  /**
   * The full name of a class, and the last word of it. A class within another one belongs to that. People have a dot in their names too, as
   * in {@code Jane.Doe}, but no two packages in front.
   */
  private static final Pattern TYPE = Pattern.compile("[a-z_$][\\w$]*+\\.[\\w$.]+\\.(?=[A-Z])\\w*([A-Z][a-z\\d_]*)(?:\\$.*)?");
  /** In these a program says how it is called itself. */
  private static final List<String> NAMES = List.of("applicationname", "clientprogramname");

  /** The URL, and what a driver makes of it that takes {@code %61} for a letter and leaves out a backslash. */
  @Override
  public List<String> texts() {
    String read = read();
    return read.equals(url) ? List.of(url) : List.of(url, read);
  }

  private String read() {
    return Decoded.percent(url).replace("\\", "");
  }

  @Override
  public Choice whole() {
    return decides(read(), new Part(Author.CONTENT, 0, read().length(), null, null));
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return decides(texts().get(index), part);
  }

  private static Choice decides(String url, Part part) {
    String lower = Index.fold(url);
    // A driver may take the database itself from another place.
    int remote = lower.indexOf(":resource:");
    if (remote != -1 && Address.isRemote(url.substring(remote + 10)) && part.touches(remote + 10, url.length()) && !part.isWordOf(url)) return Choice.LOAD_CODE;
    for (int equals = url.indexOf('='), to = 0; equals != -1; equals = url.indexOf('=', equals + 1)) {
      int end = equals;
      while (end > 0 && url.charAt(end - 1) <= ' ') end--;
      int from = end;
      while (from > 0 && isName(url.charAt(from - 1))) from--;

      to = Math.max(to, equals + 1);
      while (to < url.length() && "&;,)".indexOf(url.charAt(to)) < 0) to++;
      String name = lower.substring(from, end);
      // Who writes an option gives it its name. The program may only put the names and the values together that it was sent,
      // and nobody says the name of a switch by chance. Where the program chose the name, the whole value counts, but not a
      // word such as "true".
      boolean isNamed = part.covers(from, equals + 1) || SWITCHES.contains(name) && part.covers(from, end);
      if (!isNamed && (!part.covers(equals + 1, to) || part.isWordOf(url))) continue;
      Choice choice = optionDecides(name, url.substring(equals + 1, to).trim());
      if (choice != null) return choice;
    }
    return null;
  }

  /** Whether a driver runs code or opens files for {@code option}. It takes options from a list of properties too. */
  public static boolean isDangerous(String option, String value) {
    return optionDecides(option.toLowerCase(Locale.ROOT), value) != null;
  }

  private static Choice optionDecides(String name, String value) {
    if (SWITCHES.contains(name) && !value.equalsIgnoreCase("false")) return Choice.CHANGE_SETTINGS;
    boolean code = SCRIPTS.contains(name) && !value.isEmpty() || namesAnUnexpectedType(name, value) || name.contains("jndi") && value.contains(":");
    return code ? Choice.LOAD_CODE : null;
  }

  /** Programs keep the addresses of their databases in all kinds of places. */
  @Override
  public boolean isGrave() {
    return false;
  }

  @Override
  public boolean isKept() {
    return true;
  }

  /** A driver is told to rebuild objects and to run the query whose answer it rebuilds, or to run a script from elsewhere. */
  @Override
  public boolean isKnownAttack() {
    String lower = read().toLowerCase(Locale.ROOT);
    if (lower.contains("autodeserialize=true") && (lower.contains("statusdiffinterceptor") || lower.contains("detectcustomcollations=true"))) return true;
    int script = lower.indexOf("runscript");
    return script != -1 && ELSEWHERE.matcher(lower).find(script) || KnownAttack.isCallback(Address.host(url));
  }

  /**
   * Whether the value is the name of a class that is not of the kind the option asks for. A socket factory is called a
   * factory; an application context in its place is an attack.
   */
  private static boolean namesAnUnexpectedType(String option, String value) {
    Matcher type = TYPE.matcher(value);
    return !NAMES.contains(option) && type.matches() && !option.contains(type.group(1).toLowerCase(Locale.ROOT));
  }

  private static boolean isName(char c) {
    return Part.isWordCharacter(c) || c == '.' || c == '-';
  }
}
