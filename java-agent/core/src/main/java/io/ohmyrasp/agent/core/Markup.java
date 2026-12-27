package io.ohmyrasp.agent.core;

import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads a page as a browser does, in the pieces in which the program writes it, and names every place where the browser runs
 * something. It names a place when that is complete, because a browser does nothing before that either.
 */
public final class Markup {
  /** Between tags, behind {@code <}, in a comment, in a tag, or in a text in which a browser finds no tags. */
  private enum State { TEXT, OPEN, COMMENT, TAG, VERBATIM }

  /** What a tag loads into the page, or instead of it. */
  private static final Set<String> LOADED = Set.of("script src", "script href", "script xlink:href", "iframe src", "iframe srcdoc", "frame src", "object data", "embed src", "base href");
  /** Attributes with an address that a browser opens. With the last three a drawing changes one, and the last holds a list. */
  private static final Set<String> ADDRESSES = Set.of("href", "src", "srcdoc", "data", "action", "formaction", "from", "to", "values");
  /** Between these tags a browser looks for nothing but the end. */
  private static final Set<String> VERBATIM = Set.of("script", "title", "textarea", "style", "xmp", "iframe", "noembed", "noframes", "noscript");
  /** What ends the name of a tag. */
  private static final String ENDS = " \t\n\f\r/>";
  /** An attribute: its name, and its value in one of three forms or the quote that is still open. */
  private static final Pattern ATTRIBUTE = Pattern.compile("[ \t\n\f\r/]*+([^ \t\n\f\r/>][^ \t\n\f\r/>=]*+)"
      + "(?:[ \t\n\f\r]*+=[ \t\n\f\r]*+(?:\"([^\"]*+)\"|'([^']*+)'|([^ \t\n\f\r>\"'][^ \t\n\f\r>]*+)|([\"'])))?+");
  private static final Pattern CODE = Pattern.compile("(?i)(?:^[\\x00- ]*+)?(?:j\\s*a\\s*v\\s*a\\s*s\\s*c\\s*r\\s*i\\s*p\\s*t\\s*:|data:text/html)");
  /** An address with a host of its own, or with none. Without slashes it may have one, too. */
  private static final Pattern ELSEWHERE = Pattern.compile("(?i)(?:https?|data):|[/\\\\]{2}");
  /** A browser leaves these out of an address. */
  private static final Pattern BREAKS = Pattern.compile("[\t\n\r]");
  /** Code that does nothing or only leaves the page. Programs hand such addresses around, as {@code javascript:void(0)}. */
  private static final Pattern IDLE = Pattern.compile("(?:void|return|undefined|null|true|false|(?:window\\.|self\\.)?(?:history\\.(?:back|go)|close|print)|[-\\s\\d;()/#])*+");
  /** We know no more of what was sent either. */
  private static final int MOST = 1 << 22;

  private final Consumer<Show> places;
  private State state = State.TEXT;
  /** What we are in, as far as it is written. */
  private final StringBuilder held = new StringBuilder();
  /** The name of the tag. One that ends something begins with a slash. */
  private String tag;
  private String type;
  /** Up to where we have looked at the tag, and the quote in which the next attribute stands. */
  private int done;
  private char quote;
  /** The tag before a text without tags, until we have named it. */
  private String opening;
  private boolean isRun;
  /** Whether there was a drawing. In there a browser finds tags in everything. */
  private boolean draws;
  private boolean hidesTag;

  public Markup(Consumer<Show> places) {
    this.places = places;
  }

  /** @param piece what the program writes next */
  public void read(String piece) {
    for (int at = 0; at < piece.length(); at++) {
      if (held.length() == MOST) begin(State.TEXT);
      if (state == State.TEXT && (at = piece.indexOf('<', at)) < 0) return;
      char c = piece.charAt(at);
      held.append(c);
      switch (state) {
        case TEXT -> state = State.OPEN;
        case OPEN -> open(c);
        case COMMENT -> readComment(c);
        case TAG -> readTag(c);
        case VERBATIM -> readVerbatim(c);
      }
    }
  }

  private void begin(State next) {
    state = next;
    held.setLength(0);
    done = quote = 0;
  }

  /** Whether the name of a tag may begin with it. */
  private static boolean beginsName(char c) {
    return InBase64.isLetter(c) && Character.isLetter(c);
  }

  /** Decides what {@code <} or {@code </} begins. */
  private void open(char c) {
    if (beginsName(c)) state = State.TAG;
    else if (c == '!' || c == '?' || held.length() == 3 && c != '>') state = State.COMMENT;
    else if (c == '<') held.setLength(1);
    else if (c != '/') begin(State.TEXT);
  }

  private void readComment(char c) {
    if (c != '>') return;
    String end = held.substring(Math.max(0, held.length() - 4));
    if (held.indexOf("<!--") == 0 && !end.endsWith("-->") && !end.equals("--!>")) return;
    // In a drawing this may end later, and what follows is no comment then.
    if (draws && held.indexOf("<![") == 0) places.accept(new Show(held.toString(), 1, 4));
    begin(State.TEXT);
  }

  private void readTag(char c) {
    if (c != (quote == 0 ? '>' : quote)) return;
    quote = 0;
    if (done == 0) {
      for (done = 2; ENDS.indexOf(held.charAt(done)) < 0; done++) {}
      tag = held.substring(1, done).toLowerCase(Locale.ROOT);
      type = "";
    }
    for (Matcher next = ATTRIBUTE.matcher(held); next.region(done, held.length()).lookingAt(); done = next.end()) {
      if (next.group(5) != null) {
        quote = next.group(5).charAt(0);
        return;
      }
      int value = next.group(2) != null ? 2 : next.group(3) != null ? 3 : 4;
      if (next.group(value) != null) lookAt(next.group(1).toLowerCase(Locale.ROOT), next.start(value), next.end(value));
    }
    if (c == '>') endTag();
  }

  /** Looks at the attribute that has its value from {@code from} to {@code to}. */
  private void lookAt(String name, int from, int to) {
    while (from < to && held.charAt(from) <= ' ') from++;
    String says = Decoded.entities(held.substring(from, to));
    if (name.equals("type")) type = says.toLowerCase(Locale.ROOT);
    boolean isHandler = name.startsWith("on") && name.length() > 4 && !name.equals("online");
    if (from == to || !isHandler && !ADDRESSES.contains(name.substring(name.indexOf(':') + 1))) return;

    Matcher code = CODE.matcher(says);
    String script = isHandler ? says : code.lookingAt() || name.equals("values") && code.find() ? Decoded.percent(says.substring(code.end())) : "";
    if (!IDLE.matcher(script).matches()) {
      places.accept(isHandler ? new Show(held.toString(), from - 1, from + 1) : new Show(says, code.end() - 1, code.end() + 1));
      places.accept(new Show(script + held.charAt(to), 0, 0));
    }
    if (LOADED.contains(tag + ' ' + name)) places.accept(new Show(held.toString(), 1, from + 1));
    if (tag.equals("script") && ELSEWHERE.matcher(BREAKS.matcher(says).replaceAll("")).lookingAt()) places.accept(new Show(says, 0, says.length()));
    if (name.equals("srcdoc")) new Markup(places).read(says);
  }

  private void endTag() {
    draws |= tag.equals("svg") || tag.equals("math");
    boolean isClosed = draws && held.charAt(held.length() - 2) == '/';
    boolean isVerbatim = VERBATIM.contains(tag);
    // In a page that is XML a script may have a prefix.
    if (isClosed && isVerbatim || tag.endsWith(":script")) places.accept(new Show(held.toString(), 0, tag.length() + 1));
    isRun = tag.equals("script") && (type.isEmpty() || type.contains("script") || type.equals("module") || type.equals("importmap"));
    opening = held.toString();
    hidesTag = false;
    begin(isVerbatim && !isClosed ? State.VERBATIM : State.TEXT);
  }

  private void readVerbatim(char c) {
    int end = held.length() - 3 - tag.length();
    boolean ends = ENDS.indexOf(c) >= 0 && end >= 0 && held.charAt(end) == '<' && held.substring(end + 1).equalsIgnoreCase('/' + tag + c);
    hidesTag |= draws && beginsName(c) && held.length() > 1 && held.charAt(held.length() - 2) == '<';
    if (opening != null && (ends && isRun || hidesTag && c == '>')) {
      int first = 0;
      while (held.charAt(first) <= ' ') first++;
      if (!ends || first < end) places.accept(new Show(opening + held, opening.length() - 1, opening.length() + first + 1));
      opening = null;
    }
    if (!ends) return;
    if (isRun && end > 0) places.accept(new Show(held.toString(), 0, 0));
    held.delete(0, end);
    state = State.TAG;
    readTag(c);
  }
}
