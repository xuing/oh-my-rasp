package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Request.Input;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What the client wrote, each text in every form in which the program may take it up: as it is, decoded, changed as
 * programs change a value before they use it, and taken apart. A parameter may hold a document, the document an
 * expression, and the expression a value in quotes. The program sees only that value, so it has to be here by itself.
 *
 * <p>Everything is there as it was sent before anything is decoded, and everything is decoded once before anything is
 * decoded twice. So nobody can hide one text behind many others.
 */
public final class Written {
  /** What was sent may be kept in other forms that take this many times the room. */
  private static final int FORMS = 8;
  private static final int ROOM = 1 << 16;
  /** How often a text is taken apart: the document, the expression and the value. */
  private static final int DEEPEST = 3;
  /** How often it is decoded. */
  private static final int DECODED = 3;
  /** How JSON begins. A name may stand there without quotes, and many readers take single ones. */
  private static final Pattern JSON = Pattern.compile("(?:\\[\\s*+)*+\\{\\s*+(?:[\"'}]|[\\w$-]++\\s*+:[\\s\"'{\\[\\d-])"
      + "|\\[[\\[\\s]*+(?:[\"'\\]\\d-]|(?:true|false|null)\\b)|\"(?:[^\"\\\\]++|\\\\.|\"\")*+\"\\s*+(?:$|[,;:])", Pattern.DOTALL);
  /** A line of YAML with the name of a setting at the left, or an item, a comment or something that belongs to the line above. */
  private static final Pattern LINE = Pattern.compile("(?:(?:-[ \\t]++)*+([\\w.\"'/$-]++[ \\t]*+:)(?=\\s|$)|-[ \\t]|-{3}|\\.{3}|#|[ \\t]|(?=\\r?\\n)).*+(?:\\n|$)|-(?:\\n|$)");
  /** What stands in such a line in front of the value: the distance, dashes and a name. */
  private static final Pattern SETTING = Pattern.compile("([ \\t]*+)(?:-[ \\t]++)*+(?:[\\w.\"'/$-]++[ \\t]*+:(?:[ \\t]++|$))?+");
  /** With this the query of an address begins, and a form as a browser sends it. */
  private static final Pattern FIELD = Pattern.compile("[^\\s=&]++=");
  private static final String VERBATIM = "<![CDATA[";
  /** What a program writes as one blank when it puts a text into one line. */
  private static final Pattern BLANKS = Pattern.compile("[\\t\\r\\n]\\s*|\\s{2,}");
  /** What may stand between the items of a list. A program looks for one of them, or for any. */
  private static final List<String> LISTS = List.of(",", ";", "|", ",;|");
  /** A longer text is taken apart, but nobody changes it as a whole. */
  private static final int CHANGED = 1 << 16;

  private final Index index = new Index();
  private final Deque<Piece> waiting = new ArrayDeque<>();
  private long room = ROOM;

  public Written() {}

  /** @param text all that was sent */
  Written(String text) {
    add("", text);
  }

  /** Whether it is all that an address or a form says, as it was sent. Each blank in there is written in another way. */
  private static boolean isForm(Piece piece) {
    return piece.depth == 0 && isQuery(piece.place) && !piece.has(Kinds.SPACE) && FIELD.matcher(piece.text).region(piece.from, piece.to).lookingAt();
  }

  /** Whether a plus sign is a blank there. */
  private static boolean isQuery(String place) {
    return place.equals("query") || place.equals("form");
  }

  /** Whether the text is written in a language for data, so that somebody put each value in it where it is. */
  static boolean isDocument(String text) {
    String trimmed = text.trim();
    return isMarkup(trimmed, 0) || isJson(trimmed, 0, trimmed.length()) || isYaml(trimmed, 0, trimmed.length());
  }

  /** Whether a tag begins at {@code at}, and nobody only compares two numbers there. */
  private static boolean isMarkup(String text, int at) {
    return text.startsWith("<", at) && at + 1 < text.length() && (Character.isLetter(text.charAt(at + 1)) || "/!?_".indexOf(text.charAt(at + 1)) >= 0);
  }

  /** Whether it is JSON, or a list of texts in quotes. A script may begin with a list too, and a page of a wiki with a brace. */
  private static boolean isJson(String text, int from, int to) {
    int kind = from < to ? "{[\"".indexOf(text.charAt(from)) : -1;
    return kind >= 0 && text.charAt(to - 1) == "}]\"".charAt(kind) && JSON.matcher(text).region(from, to).lookingAt();
  }

  /** Whether every line that begins at the left sets something, or is an item or a comment beside those that do. */
  private static boolean isYaml(String text, int from, int to) {
    Matcher line = LINE.matcher(text);
    boolean isSet = false;
    int end = from;
    for (; end != to && line.region(end, to).lookingAt(); end = line.end()) isSet |= line.group(1) != null;
    return end == to && isSet;
  }

  /**
   * A stretch of a text that somebody has yet to look into.
   *
   * @param number the number of the text in the index
   * @param kinds what kinds of characters there are in it
   * @param depth how many texts it stood in
   * @param decoded how often it was decoded
   * @param isOwn whether the client sent it as such, and we did not cut it out of a longer one
   */
  private record Piece(String place, int number, String text, int from, int to, int kinds, int depth, int decoded, boolean isOwn) {

    boolean has(int kind) {
      return (kinds & kind) != 0;
    }

    String value() {
      return text.substring(from, to);
    }

    /** Where {@code c} stands next, or the end of the piece. */
    int next(char c, int at) {
      while (at < to && text.charAt(at) != c) at++;
      return at;
    }
  }

  /** Whether there are words between the two places: 0 for signs alone, 1 for one word or name with signs around it, and 2 for more. */
  static int countWords(String text, int from, int to) {
    while (from < to && !Part.isWordCharacter(text.charAt(from))) from++;
    while (from < to && !Part.isWordCharacter(text.charAt(to - 1))) to--;
    return from == to ? 0 : Kinds.isPlain(Kinds.in(text, from, to)) ? 1 : 2;
  }

  /** Everything that was added so far, in all its forms. */
  public Index all() {
    while (!waiting.isEmpty()) takeApart(waiting.remove());
    return index.ready();
  }

  /** Each step of a path may be a value of its own, as the number in {@code /user/7}. */
  public void addPath(String path) {
    add("path", path);
  }

  public void addParameter(String name, List<String> values) {
    // Text without a name is a body that is neither a form nor a document with names in it.
    String place = name.isEmpty() ? "body" : "parameter " + name;
    add("name", name);
    for (String value : values) add(place, value);
  }

  public void addHeader(String name, String value) {
    if (value == null) return;
    if (name.equalsIgnoreCase("cookie")) {
      for (String cookie : value.split(";")) {
        int equals = cookie.indexOf('=');
        add("cookie " + cookie.substring(0, Math.max(0, equals)).trim(), cookie.substring(equals + 1).trim());
      }
      return;
    }
    add("header " + name, value);
    if (!name.equalsIgnoreCase("authorization")) return;
    String credentials = value.substring(value.indexOf(' ') + 1);
    add("header " + name, credentials);
    // They may be a name and a password.
    String login = Decoded.base64(credentials);
    if (login != null) for (String each : login.split(":", 2)) add("header " + name, each);
  }

  /** Adds a text that was found among bytes that mean something else. */
  public void addMessage(String text) {
    add(Input.MESSAGE, text);
  }

  /** The text that {@code bytes} are, or null when they are something else. */
  public static String textIn(byte[] bytes) {
    return Decoded.text(bytes);
  }

  public void add(String place, String text) {
    if (text == null) return;
    if (place.equals(Input.MESSAGE) && isByChance(text, 0, text.length())) return;
    int number = index.add(place, text);
    if (number < 0) return;
    room += (long) FORMS * text.length();
    lookInto(place, number, text, 0, text.length(), 0, 0, true);
  }

  private void lookInto(String place, int number, String text, int from, int to, int depth, int decoded, boolean isOwn) {
    int kinds = Kinds.in(text, from, to);
    if (!Kinds.isPlain(kinds) || Kinds.mayBeBase64(kinds) || Kinds.mayBeHost(kinds) || isToken(text, from)) waiting.add(new Piece(place, number, text, from, to, kinds, depth, decoded, isOwn));
  }

  // Taking it apart.

  private void takeApart(Piece sent) {
    int from = sent.from;
    int to = sent.to;
    while (from < to && sent.text.charAt(from) <= ' ') from++;
    while (from < to && sent.text.charAt(to - 1) <= ' ') to--;
    boolean isTrimmed = to - from == sent.to - sent.from;
    if (from == to || !isTrimmed && !index.add(sent.number, from, to, sent.isOwn)) return;
    Piece piece = isTrimmed ? sent : new Piece(sent.place, sent.number, sent.text, from, to, sent.kinds, sent.depth, sent.decoded, sent.isOwn);

    if (piece.depth == 0 && piece.place.equals(Input.MESSAGE) && !Kinds.isPlain(piece.kinds)) addBehindLength(piece);
    if (piece.has(Kinds.RETURN) && to - from <= CHANGED) addForm(piece, piece.value().replace("\r\n", "\n"), piece.isOwn);
    if (piece.depth < DEEPEST && addDocument(piece)) {
      index.setDocument(piece.number, from, to);
      index.setDocument(sent.number, sent.from, sent.to);
      return;
    }
    if (piece.decoded < DECODED) decode(piece);
    if (Kinds.mayBeHost(piece.kinds)) addPlainHost(piece);
    if (Kinds.isPlain(piece.kinds)) return;
    if (to - from <= CHANGED) change(piece);
    if (piece.has(Kinds.SLASH) && (to - from <= CHANGED || !piece.has(Kinds.SPACE))) addStraight(piece);
    if (piece.has(Kinds.CLIMB)) addClimbs(piece);
    if (piece.has(Kinds.LIST)) for (String separators : LISTS) addPieces(piece, separators);
    if (piece.has(Kinds.SPACE)) addPieces(piece, " \t\r\n");
    if (piece.depth == DEEPEST) return;
    if (piece.depth == 0 && piece.place.equals("path")) addSteps(piece);
    if (piece.has(Kinds.EQUALS)) addSettings(piece);
    if (piece.has(Kinds.QUOTE)) addQuoted(piece);
  }

  /**
   * Whoever reads a document takes the values out first. What programs do to a value they do to one of these. When we only cut the
   * document out of something, as out of a script that writes a page, nobody sent the values in it as such. What has no place in a
   * document is a piece of it like any other, or a text could hide by beginning like one.
   */
  private boolean addDocument(Piece piece) {
    if (isForm(piece)) addFields(piece);
    else if (isMarkup(piece.text, piece.from)) addMarkup(piece);
    else if (isJson(piece.text, piece.from, piece.to)) addMembers(piece);
    else if (isYaml(piece.text, piece.from, piece.to)) addLines(piece);
    else return false;
    return true;
  }

  private void decode(Piece piece) {
    if (piece.has(Kinds.PERCENT)) addDecoded(piece, Decoded.percent(piece.value()));
    if (isQuery(piece.place)) addDecoded(piece, Decoded.percent(piece.value().replace('+', ' ')));
    if (piece.has(Kinds.BACKSLASH)) addDecoded(piece, Decoded.unicode(piece.value()));
    if (piece.has(Kinds.AMPERSAND)) addDecoded(piece, Decoded.entities(piece.value()));
    if (Kinds.mayBeBase64(piece.kinds)) addDecoded(piece, Decoded.base64(piece.value()));
    if (isToken(piece.text, piece.from)) for (String part : piece.value().split("\\.")) addDecoded(piece, Decoded.base64(part));
  }

  /** Whether documents in Base64 begin here, with a dot between them. The first one begins with a brace and a quote. */
  private static boolean isToken(String text, int from) {
    return text.startsWith("eyJ", from) && text.indexOf('.', from) > 0;
  }

  private void addDecoded(Piece piece, String text) {
    if (text != null) addForm(piece, text, piece.depth, piece.decoded + 1, piece.isOwn);
  }

  /** Adds a form of something in {@code piece} that has to be looked into again. */
  private void addForm(Piece piece, String text, int depth, int decoded, boolean isOwn) {
    int number = addForm(piece, text, isOwn);
    if (number >= 0) lookInto(piece.place, number, text, 0, text.length(), depth, decoded, isOwn);
  }

  private int addForm(Piece piece, String text, boolean isOwn) {
    if (text.length() > room) return -1;
    int number = index.add(piece.number, text, isOwn);
    if (number >= 0) room -= text.length();
    return number;
  }

  /** What programs do to a value before they use it: they take quotes and lines out, and write a host in another way. */
  private void change(Piece piece) {
    String text = piece.value();
    if (piece.has(Kinds.QUOTE)) addForm(piece, text.replace("'", "").replace("\"", ""), piece.isOwn);
    if (BLANKS.matcher(text).find()) addForm(piece, BLANKS.matcher(text).replaceAll(" "), piece.isOwn);
    addPlainHost(piece);
  }

  /** Some libraries turn one way of writing a host into another. */
  private void addPlainHost(Piece piece) {
    String text = piece.value();
    String plain = Address.withPlainHost(text);
    if (!plain.equals(text)) addForm(piece, plain, piece.isOwn);
  }

  /** Java leaves out a slash behind another one or at the end, and a program that asks where a path leads the steps that lead nowhere. */
  private void addStraight(Piece piece) {
    String text = piece.value();
    addForm(piece, Places.withSingleSlashes(text), false);
    String straight = Places.straight(text);
    int number = addForm(piece, straight, false);
    int from = 0;
    while (straight.startsWith("../", from)) from += 3;
    if (number >= 0) index.addClimb(number, 0, from, straight.length(), piece.isOwn);
  }

  /** Adds the items of a list, and of each item the lines. That takes no room, so a list may be as long as somebody likes. */
  private void addPieces(Piece piece, String separators) {
    int from = piece.from;
    for (int at = from, line = from; at <= piece.to; at++) {
      char c = at < piece.to ? piece.text.charAt(at) : separators.charAt(0);
      boolean isEnd = separators.indexOf(c) >= 0;
      if (!isEnd && c != '\n') continue;
      addItem(piece, line, at);
      line = at + 1;
      if (!isEnd) continue;
      addItem(piece, from, at);
      from = line;
    }
  }

  private void addItem(Piece piece, int from, int to) {
    while (from < to && piece.text.charAt(from) <= ' ') from++;
    while (from < to && piece.text.charAt(to - 1) <= ' ') to--;
    if (!Kinds.isPlain(Kinds.in(piece.text, from, to))) index.add(piece.number, from, to, false);
  }

  /**
   * What stands behind the last step up of a path such as {@code ../../conf/x.xml}. Nothing else is left when a program works out
   * where that leads.
   */
  private void addClimbs(Piece piece) {
    String text = piece.text;
    int end = piece.to;
    for (int at = text.lastIndexOf("..", end - 3), path; at >= piece.from; at = text.lastIndexOf("..", path - 1)) {
      path = at;
      if (!Places.isSeparator(text.charAt(at + 2))) continue;
      while (path > piece.from && UseFile.inPath(text.charAt(path - 1))) path--;
      int to = at + 3;
      while (to < end && UseFile.inPath(text.charAt(to))) to++;
      index.addClimb(piece.number, path, at + 3, to, false);
      // The name of a file may have blanks and other signs in it. Then it goes on to the next path that goes up.
      index.addClimb(piece.number, path, at + 3, end, path == piece.from && piece.isOwn);
      end = path - 1;
    }
  }

  private void addSteps(Piece piece) {
    int from = piece.from;
    for (int at = from; at <= piece.to; at++) {
      if (at < piece.to && piece.text.charAt(at) != '/' && piece.text.charAt(at) != ';') continue;
      addValue(piece, from, at, true);
      from = at + 1;
    }
  }

  /** The first letter or two of a text in a message may be a part of its length. */
  private void addBehindLength(Piece piece) {
    for (int from = piece.from + 1; from <= piece.from + 2 && !isByChance(piece.text, from, piece.to); from++) index.add(piece.number, from, piece.to, true);
  }

  /** Whether bytes that mean something else look like this by chance, as they do when two or three signs are side by side. A word is none. */
  private static boolean isByChance(String text, int from, int to) {
    return to - from < 4 && !Kinds.isPlain(Kinds.in(text, from, to));
  }

  // The values in a text that is itself written in some language.

  private void addValue(Piece piece, int from, int to, boolean isOwn) {
    if (index.add(piece.number, from, to, isOwn)) lookInto(piece.place, piece.number, piece.text, from, to, piece.depth + 1, piece.decoded, isOwn);
  }

  private void addTrimmed(Piece piece, int from, int to, boolean isOwn) {
    while (from < to && piece.text.charAt(from) <= ' ') from++;
    while (from < to && piece.text.charAt(to - 1) <= ' ') to--;
    addValue(piece, from, to, isOwn);
  }

  /** Adds what we only cut out. Nobody sent it as such, but a program may do the same. */
  private void addCut(Piece piece, int from, int to) {
    addTrimmed(piece, from, to, false);
  }

  /** What a server hands over that reads an address or a form: the names and the values. */
  private void addFields(Piece piece) {
    for (int at = piece.from, end; at < piece.to; at = end + 1) {
      end = piece.next('&', at);
      int name = at;
      while (name < end && piece.text.charAt(name) != '=') name++;
      addValue(piece, at, name, piece.isOwn);
      if (name < end) addValue(piece, name + 1, end, piece.isOwn);
    }
  }

  /** What stands behind the names in lines such as {@code home = /srv}. */
  private void addSettings(Piece piece) {
    int equals = -1;
    for (int line = piece.from; line < piece.to; ) {
      int end = line;
      while (end < piece.to && piece.text.charAt(end) != '\n' && piece.text.charAt(end) != '\r') end++;
      if (equals < line) equals = piece.next('=', line);
      int from = line;
      int to = equals;
      while (from < to && piece.text.charAt(from) <= ' ') from++;
      while (from < to && piece.text.charAt(to - 1) <= ' ') to--;
      if (equals < end && from < to && Kinds.isPlain(Kinds.in(piece.text, from, to))) addCut(piece, equals + 1, end);
      line = end + 1;
    }
  }

  /** What a reader of YAML hands over: what stands behind a name or a dash in a line, and the lines below {@code script: |}. */
  private void addLines(Piece piece) {
    Matcher head = SETTING.matcher(piece.text);
    for (int at = piece.from; at < piece.to; ) {
      int end = piece.next('\n', at);
      head.region(at, end).lookingAt();
      int from = head.end();
      at = end + 1;
      if (from == head.end(1)) addCut(piece, from, end);
      if (from == end || from == head.end(1)) continue;
      char first = piece.text.charAt(from);
      int close = first == '"' || first == '\'' ? endOfQuoted(piece, from) : piece.to;
      if (first == '|' || first == '>') at = addBlock(piece, at, head.end(1) - head.start());
      else if (close == piece.to) addTrimmed(piece, from, end, piece.isOwn);
      else {
        addInQuotes(piece, from + 1, close, first, true);
        at = piece.next('\n', close) + 1;
      }
    }
  }

  /** Adds the lines from {@code at} on that stand further in than {@code outside}, without the distance of the first. */
  private int addBlock(Piece piece, int at, int outside) {
    var block = new StringBuilder();
    int distance = 0;
    while (at < piece.to) {
      int end = Math.min(piece.next('\n', at) + 1, piece.to);
      int first = at;
      while (first != end && piece.text.charAt(first) <= ' ') first++;
      // A line without text belongs to the block, however short it is.
      if (first != end && first - at <= outside) break;
      if (first != end && distance == 0) distance = first - at;
      block.append(piece.text, Math.min(at + distance, first), end);
      at = end;
    }
    addForm(piece, block.toString(), piece.depth + 1, piece.decoded, piece.isOwn);
    return at;
  }

  /** What a reader of XML or of a page hands over: what stands between two tags, and the attributes in one. */
  private void addMarkup(Piece piece) {
    String text = piece.text;
    boolean isOpen = false;
    for (int at = piece.from; at < piece.to; ) {
      int tag = piece.next('<', at);
      while (tag < piece.to && !isMarkup(text, tag)) tag = piece.next('<', tag + 1);
      // All that an element holds is a value. A page has pieces of sentences there as well, such as ");" behind a bold word.
      boolean isWhole = isOpen && text.startsWith("</", tag);
      addTrimmed(piece, at, tag, piece.isOwn && countWords(text, at, tag) > (isWhole ? 0 : 1));
      if (tag == piece.to) return;
      if (text.startsWith(VERBATIM, tag)) {
        at = addVerbatim(piece, tag);
        continue;
      }
      int close = addAttributes(piece, tag);
      isOpen = close < piece.to && text.charAt(tag + 1) != '/' && text.charAt(close - 1) != '/';
      at = close + 1;
    }
  }

  /** @return where the tag ends that begins at {@code tag} */
  private int addAttributes(Piece piece, int tag) {
    int at = tag + 1;
    while (at < piece.to && UseFile.inPath(piece.text.charAt(at))) at++;
    // Some libraries write the class of an object there.
    if (piece.text.substring(tag, at).contains(".")) addValue(piece, tag + 1, at, piece.isOwn);
    boolean isList = false;
    for (; at < piece.to && piece.text.charAt(at) != '>'; at++) {
      char c = piece.text.charAt(at);
      int end = c == '"' || c == '\'' ? piece.next(c, at + 1) : piece.to;
      if (end != piece.to) {
        addValue(piece, at + 1, end, piece.isOwn);
        at = end;
      }
      isList |= c == ',' || c == ';' || c == '|';
    }
    // A program that divides a list does not ask whether it looks like a tag.
    if (isList) addCut(piece, tag + 1, at);
    return at;
  }

  /** Whoever writes a text with {@code ]]>} in it divides it there, and the second part follows at once. */
  private int addVerbatim(Piece piece, int from) {
    int end = from;
    while (piece.text.startsWith(VERBATIM, end)) {
      while (end != piece.to && !piece.text.startsWith("]]>", end)) end++;
      if (end == piece.to) return addRest(piece, from + VERBATIM.length());
      end += 3;
    }
    String value = piece.text.substring(from + VERBATIM.length(), end - 3);
    if (value.contains(VERBATIM)) addForm(piece, value.replace("]]>" + VERBATIM, ""), piece.depth + 1, piece.decoded, piece.isOwn);
    else addValue(piece, from + VERBATIM.length(), end - 3, piece.isOwn);
    return end;
  }

  /** What nobody closes may go on behind what we know. */
  private int addRest(Piece piece, int from) {
    addCut(piece, from, piece.to);
    return piece.to;
  }

  /** What a reader of JSON hands over: the texts. Some take words without quotes for texts, too. */
  private void addMembers(Piece piece) {
    int word = piece.from;
    boolean isWord = false; // whether one has begun, so that an apostrophe is a letter of it
    for (int at = piece.from; at < piece.to; at++) {
      char c = piece.text.charAt(at);
      if (c == '"' || c == '\'' && !isWord) {
        int end = endOfQuoted(piece, at);
        if (end == piece.to) {
          addRest(piece, at + 1);
          return;
        }
        addInQuotes(piece, at + 1, end, c, true);
        at = end;
        word = end + 1;
      } else if ("{}[],:".indexOf(c) >= 0) {
        addCut(piece, word, at);
        word = at + 1;
        isWord = false;
      } else if (c > ' ') {
        isWord = true;
      }
    }
  }

  /** What stands in quotes in any other text. A sentence has quotes as well, and an apostrophe is a letter. */
  private void addQuoted(Piece piece) {
    // A quote that nobody closes is a letter like any other, as in "don't", and nobody closes the ones behind it either.
    boolean single = true;
    boolean twofold = true;
    for (int at = piece.from; at < piece.to; at++) {
      char quote = piece.text.charAt(at);
      if (quote == '\'' ? !single : quote != '"' || !twofold) continue;
      int end = endOfQuoted(piece, at);
      if (end == piece.to) {
        if (quote == '"') twofold = false;
        else single = false;
        continue;
      }
      addInQuotes(piece, at + 1, end, quote, false);
      at = end;
    }
  }

  /** Where the quote stands that closes the one at {@code at}, or the end of the piece. */
  private static int endOfQuoted(Piece piece, int at) {
    char quote = piece.text.charAt(at);
    for (int end = at + 1; end < piece.to; end++) {
      char c = piece.text.charAt(end);
      boolean isDoubled = c == quote && end + 1 < piece.to && piece.text.charAt(end + 1) == quote;
      if (c == quote && !isDoubled) return end;
      if (isDoubled || c == '\\') end++;
    }
    return piece.to;
  }

  /**
   * Adds what stands between two quotes as the languages read it that double a quote or put a backslash before it. That is
   * how {@code name = 'x'' or 1=1 --'} is one harmless value here, and an attack in the query that the program makes of it.
   *
   * @param isDocument whether every reader of the text does that. Of any other text nobody knows how it is read
   */
  private void addInQuotes(Piece piece, int from, int to, char quote, boolean isDocument) {
    boolean isOwn = isDocument && piece.isOwn;
    String value = unquoted(piece.text, from, to, quote);
    if (value.length() == to - from) {
      addValue(piece, from, to, isOwn);
      return;
    }
    if (isDocument) index.add(piece.number, from, to, false);
    else addValue(piece, from, to, false);
    addForm(piece, value, piece.depth + 1, piece.decoded, isOwn);
  }

  /** What stands between two quotes, as most languages read it. */
  private static String unquoted(String text, int from, int to, char quote) {
    var value = new StringBuilder(to - from);
    for (int at = from; at < to; at++) {
      char c = text.charAt(at);
      if (c == quote) at++;
      if (c != '\\' || at + 1 == to) {
        value.append(c);
        continue;
      }
      char escaped = text.charAt(++at);
      int code = escaped == 'u' && at + 4 < to ? Decoded.hex(text, at + 1, 4) : -1;
      if (code >= 0) at += 4;
      int letter = "bfnrt".indexOf(escaped);
      value.append(code >= 0 ? (char) code : letter >= 0 ? "\b\f\n\r\t".charAt(letter) : escaped);
    }
    return value.toString();
  }

  /** What kinds of characters stand in a stretch of text, one bit for each. */
  private static final class Kinds {
    static final int PERCENT = 1;
    static final int BACKSLASH = 1 << 1;
    static final int AMPERSAND = 1 << 2;
    static final int QUOTE = 1 << 3;
    static final int RETURN = 1 << 4;
    static final int LIST = 1 << 5;
    static final int SPACE = 1 << 6;
    static final int EQUALS = 1 << 7;
    /** Two dots, which may be a step up. */
    static final int CLIMB = 1 << 8;
    static final int SLASH = 1 << 11;
    /** Characters that a word, a number or a name does not have. */
    private static final int OTHER = 1 << 9;
    /** Characters that text in Base64 does not have. */
    private static final int NOT_BASE64 = 1 << 10;
    /** Characters that an address in numbers does not have. */
    private static final int NOT_HOST = 1 << 12;
    private static final int[] OF = new int[128];

    static {
      for (int c = 0; c < OF.length; c++) {
        boolean word = c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
        OF[c] = (word || "_.@+:-".indexOf(c) >= 0 ? 0 : OTHER) | (word || "+/=-_ \t\r\n".indexOf(c) >= 0 ? 0 : NOT_BASE64)
            | (Character.digit(c, 16) >= 0 || "xX.:".indexOf(c) >= 0 ? 0 : NOT_HOST);
      }
      mark(PERCENT, "%");
      mark(BACKSLASH, "\\");
      mark(AMPERSAND, "&");
      mark(QUOTE, "'\"");
      mark(RETURN, "\r");
      mark(LIST, ",;|\n");
      mark(SPACE, " \t\r\n");
      mark(EQUALS, "=");
      mark(SLASH, "/\\");
    }

    private Kinds() {}

    private static void mark(int kind, String characters) {
      for (int i = 0; i < characters.length(); i++) OF[characters.charAt(i)] |= kind;
    }

    static int in(String text, int from, int to) {
      int kinds = 0;
      for (int i = from; i < to; i++) {
        char c = text.charAt(i);
        kinds |= c < 128 ? OF[c] : NOT_BASE64 | NOT_HOST | (Character.isLetterOrDigit(c) ? 0 : OTHER);
        // Two dashes begin a comment, or an option.
        if (c == '-' && i > from && text.charAt(i - 1) == '-') kinds |= OTHER;
        if (c == '.' && i > from && text.charAt(i - 1) == '.') kinds |= CLIMB | OTHER;
      }
      return kinds;
    }

    /** Whether it is a word, a number or a name, which rarely decides anything. */
    static boolean isPlain(int kinds) {
      return (kinds & OTHER) == 0;
    }

    static boolean mayBeBase64(int kinds) {
      return (kinds & NOT_BASE64) == 0;
    }

    static boolean mayBeHost(int kinds) {
      return (kinds & NOT_HOST) == 0;
    }
  }
}
