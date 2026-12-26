package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.lang.ref.SoftReference;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/** The commands of a script for a shell, and what somebody decides who wrote a part of it. */
final class Commands {
  /**
   * What people write where the program shall put something in, such as {@code {{day}}}, {@code ${day}}, {@code $[day]} and
   * {@code @day@}. With {@code {{#if day}}} they have it leave something out, and then nobody can say what was theirs.
   */
  private static final Pattern PLACE = Pattern.compile("(?:\\{\\{(?![#/^!>])[^{}\n]{1,200}}|[$#%@]\\{[^{}\n]{1,200})}|\\$\\[[^\\[\\]\n]{1,200}]|@[\\w.:-]{1,200}@");
  /** Nobody leaves more places open in one command, writes the same piece of one more often, or runs more files at once. */
  private static final int MOST = 1 << 6;

  /** What this thread took apart last. Whoever looks at many parts of one script asks for it again and again. */
  private static final ThreadLocal<SoftReference<Commands>> LAST = new ThreadLocal<>();

  /**
   * The words of one command without their quotes, and where each stands. Nobody can say it of what another command says, as in
   * {@code $(which tea) --cup}. Then the place is null.
   */
  private record Command(List<String> words, List<Token> places) {
    Command() {
      this(new ArrayList<>(), new ArrayList<>());
    }

    void add(String word, Token place) {
      words.add(word);
      places.add(place);
    }

    /** Goes on with the last word. */
    void extend(String text, Token more) {
      int last = words.size() - 1;
      Token place = places.get(last);
      words.set(last, words.get(last) + text);
      places.set(last, place == null ? more : new Token(Kind.WORD, place.from(), more.to(), true));
    }

    boolean endsWithoutPlace() {
      return !places.isEmpty() && places.get(places.size() - 1) == null;
    }
  }

  /** Word number {@code number} of a command, and where it stands with its quotes. */
  private record Word(CommandLine line, int number, Token place) {}

  /** The command that goes on with a token, and how many words it has in front of that. */
  private record Open(Command command, int size) {}

  /** A file with code, and what that is written in. */
  record Script(String path, Language language) {}

  private final Tokens tokens;
  private final List<CommandLine> lines = new ArrayList<>();
  /** All words that stand somewhere, by where they begin. */
  private final TreeMap<Integer, Word> words = new TreeMap<>();
  /** What stands in front of each token, and in front of the end. */
  private final List<Open> open = new ArrayList<>();

  private Commands(Tokens tokens) {
    this.tokens = tokens;
    for (Command command : cut()) {
      CommandLine line = CommandLine.of(command.words);
      lines.add(line);
      for (int i = 0; i < command.places.size(); i++) {
        Token place = command.places.get(i);
        if (place != null) words.put(place.from(), new Word(line, i, place));
      }
    }
  }

  private static Commands of(String script, Language language) {
    SoftReference<Commands> last = LAST.get();
    Commands known = last == null ? null : last.get();
    if (known == null || known.tokens.language() != language || !known.tokens.text().equals(script)) {
      known = new Commands(Tokens.of(script, language));
      LAST.set(new SoftReference<>(known));
    }
    return known;
  }

  /** The files that a command runs, or that the commands run which stand in its script. */
  static List<Script> files(CommandLine line) {
    if (line.file() != null) return List.of(new Script(line.file(), line.fileLanguage()));
    if (line.script() < 0 || line.language().use != Use.COMMANDS) return List.of();
    var files = new ArrayList<Script>();
    var copies = new HashMap<String, String>(); // which of them is made first, and what of
    String directory = "";
    for (CommandLine each : of(line.script(line.script(), line.lastScript() + 1), line.language()).lines) {
      List<String> words = each.words();
      if (words.size() == 2 && words.get(0).equals("cd")) directory = in(directory, words.get(1)) + '/';
      if (words.size() == 3 && List.of("cp", "mv").contains(words.get(0))) copies.put(in(directory, words.get(2)), in(directory, words.get(1)));
      for (Script file : files(each)) {
        if (files.size() == MOST) return files;
        String path = in(directory, file.path);
        files.add(new Script(copies.getOrDefault(path, path), file.language));
      }
    }
    return files;
  }

  private static String in(String directory, String path) {
    return Places.isAbsolute(path) ? path : directory + path;
  }

  /**
   * What the part decides in the code of the command {@code line} that stands in {@code text} from {@code from} to {@code to}.
   * This is all of a script or a piece of one, and word number {@code index} holds it.
   */
  static Choice inScript(CommandLine line, int index, String text, int from, int to, Part part) {
    if (!part.touches(from, to)) return null;
    int first = line.script();
    boolean isOneWord = first == line.lastScript();
    String here = text.substring(from, to);
    // Some programs join all words that follow. Then these are one script.
    String before = index == first ? "" : line.script(first, index) + ' ';
    String script = isOneWord ? here : before + here + ' ' + line.script(index + 1, line.lastScript() + 1);
    if (part.covers(from, to) && (isOneWord || part.known() == null || part.inKnown(script, 0) >= 0)) {
      // Whoever wrote the option as well did not hand in a script. He made one of what the program took for something else.
      // Unless he wrote the whole command.
      List<String> words = line.words();
      int option = line.option();
      String code = option == first ? words.get(first) : script;
      boolean writesOption = part.known() != null && option >= 0 && part.isBehind(words.subList(option, first), code);
      return writesOption && !part.isBehind(words.subList(0, first), code) ? Choice.COMMAND_GRAMMAR : Choice.RUN_SCRIPT;
    }
    Part inside = part.within(from, to);
    inside = new Part(inside.author(), inside.from() + before.length(), inside.to() + before.length(), inside.known(), inside.place());
    Choice choice = decidedBy(script, line.language(), inside);
    return choice != null && isWhole(script, line.language(), inside) ? Choice.RUN_SCRIPT : choice;
  }

  static Choice decidedBy(String script, Language language, Part part) {
    if (language.use == Use.COMMANDS) return of(script, language).decidedBy(part);
    for (Tokens each : Tokens.readings(script, language)) if (!each.fillsInValues(part)) return Choice.COMMAND_GRAMMAR;
    return null;
  }

  private Choice decidedBy(Part part) {
    if (writesGrammar(part)) return Choice.COMMAND_GRAMMAR;
    String script = tokens.text();
    boolean starts = false;
    Integer first = words.floorKey(part.from());
    for (Word word : words.subMap(first == null ? part.from() : first, part.to()).values()) {
      CommandLine line = word.line;
      Token place = word.place;
      int quote = place.kind() == Kind.LITERAL ? 1 : 0;
      int from = place.from() + quote;
      int to = Math.max(from, place.to() - quote);
      String here = script.substring(from, to);
      Part inside = part.within(from, to);
      if (inside.from() >= inside.to()) continue;
      if (word.number == line.program()) {
        if (line.isWordOfShell()) continue;
        int next = tokens.at(place.to());
        boolean isByChance = next < tokens.list().size() && !endsCommand(next) && part.isByChance(script, tokens.text(tokens.list().get(next)));
        starts |= !isByChance && Places.choosesDirectory(here, inside);
      } else if (line.isScript(word.number)) {
        if (word.number == line.script()) from = Math.min(to, from + line.from());
        // The quotes may also stand behind the option, as in --command="ls a".
        boolean isQuoted = to - from > 1 && tokens.language().quotes.indexOf(script.charAt(from)) >= 0 && script.charAt(to - 1) == script.charAt(from);
        Choice choice = isQuoted ? inScript(line, word.number, script, from + 1, to - 1, part) : inScript(line, word.number, script, from, to, part);
        if (choice != null) return choice;
      } else if (line.runsCode(word.number, here, inside)) {
        return Choice.COMMAND_GRAMMAR;
      }
    }
    return starts ? Choice.START_PROGRAM : null;
  }

  /**
   * Whether the part is all of a command in the script, or of several. Then the program left a place for commands there, and put
   * others or nothing around it. Whoever breaks out of a value goes on with a command that the program began. Where nobody can say
   * who wrote it, nobody can say that either.
   *
   * @param language what the script is written in, or null when it is a page
   */
  static boolean isWhole(String script, Language language, Part part) {
    if (part.known() == null) return false;
    int from = part.from();
    // The end of the line above says nothing.
    while (from + 1 < part.to() && script.charAt(from) <= ' ') from++;
    part = new Part(part.author(), from, part.to(), part.known(), part.place());
    return language != null && language.use == Use.COMMANDS ? of(script, language).isWhole(part) : part.isLinesOf(script);
  }

  private boolean isWhole(Part part) {
    String script = Index.fold(tokens.text());
    int begin = begin(tokens.at(part.from()));
    int behind = tokens.at(part.to());
    Map.Entry<Integer, Word> name = words.ceilingEntry(begin);
    // With more than the name of its program, the command is his, whoever goes on with it.
    boolean isMore = name != null && !script.substring(Math.min(part.to(), name.getValue().place.to()), part.to()).trim().isEmpty();
    boolean isOver = isMore || behind == tokens.list().size() || tokens.list().get(behind).from() >= part.to() && endsCommand(behind);
    if (part.from() <= begin && isOver) return true;
    // It may be a piece of something longer that he wrote, and the program changed what stands beside it.
    String piece = script.substring(part.from(), part.to());
    int at = part.known().indexOf(piece);
    for (int i = 0; i < MOST && at >= 0; i++, at = part.known().indexOf(piece, at + 1)) {
      if ((isOver || goesOn(script, part, at + piece.length())) && wroteFrom(begin, script, part, at)) return true;
    }
    return false;
  }

  /**
   * Where the command begins with the name of its program that token number {@code at} goes on with or ends, or the comment. When
   * a new one begins with that token, this is where it stands, and -1 when nobody can say it.
   */
  private int begin(int at) {
    List<Token> list = tokens.list();
    if (at > 0 && list.get(at - 1).kind() == Kind.COMMENT) return list.get(at - 1).from();
    Open before = open.get(at);
    int from = at < list.size() ? list.get(at).from() : tokens.text().length();
    var words = new ArrayList<>(before.command.words.subList(0, before.size));
    // It may only go on with the last word.
    Map.Entry<Integer, Word> word = this.words.lowerEntry(from);
    if (word == null || word.getValue().place.to() <= from) words.add("");
    int program = CommandLine.of(words).program();
    // The name of a file may follow instead of that of a program.
    if (program == before.size) return at > 0 && isOneOf(at - 1, "<>") ? -1 : from;
    Token place = before.command.places.get(program);
    return place == null ? -1 : place.from();
  }

  /** Whether token number {@code at} ends a command, or begins to say where it writes to. The number of an open file may stand in front of that. */
  private boolean endsCommand(int at) {
    boolean isNumber = tokens.list().get(at).kind() == Kind.NUMBER && at + 1 < tokens.list().size() && tokens.list().get(at).to() == tokens.list().get(at + 1).from();
    return isOneOf(isNumber ? at + 1 : at, "<>") || isOneOf(at, ");&|\n(");
  }

  private boolean isOneOf(int at, String signs) {
    return tokens.list().get(at).kind() == Kind.SYMBOL && signs.indexOf(tokens.text().charAt(tokens.list().get(at).from())) >= 0;
  }

  /** Whether the author's text goes on at {@code there} with a place that he left open, or as the script does but for the blanks. */
  private static boolean goesOn(String script, Part part, int there) {
    String sent = part.known();
    if (PLACE.matcher(sent).region(there, sent.length()).lookingAt()) return true;
    int here = behindBlanks(script, part.to());
    int next = behindBlanks(sent, there);
    return next > there && next < sent.length() && here < script.length() && sent.charAt(next) == script.charAt(here);
  }

  private static int behindBlanks(String text, int at) {
    while (at < text.length() && text.charAt(at) == ' ') at++;
    return at;
  }

  /**
   * Whether the author of the part, which stands at {@code there} in his text, also wrote what stands before it in the script
   * from {@code begin} on, except for what the program put into the places that he left open. What he wrote in front of one is
   * looked for right before that. So nobody passes off as his own what the program wrote farther away.
   */
  private static boolean wroteFrom(int begin, String script, Part part, int there) {
    String sent = part.known();
    int here = part.from();
    for (int places = 0; here > begin && begin >= 0; ) {
      if (there == 0) return false;
      if (script.charAt(here - 1) == sent.charAt(there - 1)) {
        here--;
        there--;
      } else if (script.charAt(here - 1) == '\n' && sent.charAt(there - 1) == ' ') {
        // The program took away the blanks with which each line of a longer text began.
        there--;
      } else {
        int place = beforePlaces(sent, there);
        int word = place;
        while (word > 0 && sent.charAt(word - 1) == ' ') word--;
        while (word > 0 && sent.charAt(word - 1) > ' ' && beforePlaces(sent, word) == word) word--;
        if (place == there || word == place || ++places > MOST) return false;
        for (here -= place - word; !script.startsWith(sent.substring(word, place), here); here--) if (here <= begin) return false;
        here += place - word;
        there = place;
      }
    }
    return begin >= 0;
  }

  /** Where the places begin that somebody left open and that end at {@code end} of his text, or {@code end} when there is none. */
  private static int beforePlaces(String sent, int end) {
    while (end > 0 && "}]@".indexOf(sent.charAt(end - 1)) >= 0) {
      char last = sent.charAt(end - 1);
      int open = last == '@' ? sent.lastIndexOf('@', end - 2) : sent.lastIndexOf(last == ']' ? '[' : '{', end) - 1;
      if (open < 0 || !PLACE.matcher(sent).region(open, end).matches()) break;
      end = open;
    }
    return end;
  }

  /** Whether the part says more than words that the script has a place for. */
  private boolean writesGrammar(Part part) {
    boolean inside = tokens.insideOne(part.from(), part.to()) || isInWord(part);
    for (int i = tokens.at(part.from()); i < tokens.list().size() && tokens.list().get(i).from() < part.to(); i++) {
      Token token = tokens.list().get(i);
      if (token.kind() == Kind.SYMBOL || token.kind() == Kind.COMMENT && !inside) return true;
      if (token.kind() == Kind.LITERAL && (!inside && !part.covers(token.from(), token.to()) || expands(token, part))) return true;
    }
    return false;
  }

  /**
   * Whether the shell reads all of the part in one word, as it was written. For the apostrophe in {@code O'Brien} a program ends its
   * quotes, writes it in others and begins them again. One of those looks as if the client had written it. The others look as if
   * nobody had.
   */
  private boolean isInWord(Part part) {
    Map.Entry<Integer, Word> first = words.floorEntry(part.from());
    if (first == null || first.getValue().place.to() < part.to()) return false;
    Word word = first.getValue();
    return part.known() == null || word.line.words().get(word.number).contains(tokens.text().substring(part.from(), part.to()));
  }

  /** Whether the part makes a text in quotes run a command or read a variable. */
  private boolean expands(Token literal, Part part) {
    String script = tokens.text();
    if (tokens.language().expands.get(0).indexOf(script.charAt(literal.from())) < 0) return false;
    for (int i = Math.max(literal.from(), part.from()); i < Math.min(literal.to(), part.to()); i++) {
      char c = script.charAt(i);
      if (c == tokens.language().escape) i++;
      else if (c == '`' || c == '$' && i + 1 < script.length() && "({".indexOf(script.charAt(i + 1)) >= 0) return true;
    }
    return false;
  }

  /** Cuts the script into its commands. What stands in parentheses or between backquotes is one of its own. */
  private List<Command> cut() {
    String script = tokens.text();
    var commands = new ArrayList<Command>();
    Deque<Command> around = new ArrayDeque<>(); // the commands in which another one stands
    var files = new Command(); // where a command reads from and writes to
    var now = new Command();
    Command last = now; // the one that the last word belongs to
    boolean isFile = false;
    boolean isBackQuoted = false;
    int end = -1; // of the last word, which goes on when nothing separates it from the next one
    for (Token token : tokens.list()) {
      open.add(new Open(now, now.words.size()));
      if (token.kind() == Kind.COMMENT) continue;
      if (token.kind() != Kind.SYMBOL) {
        String word = word(token);
        if (token.from() == end) {
          last.extend(word, token);
        } else {
          last = isFile ? files : now;
          last.add(word, token);
          isFile = false;
        }
        end = token.to();
        continue;
      }
      char c = script.charAt(token.from());
      if ("$%^".indexOf(c) >= 0) {
        if (token.from() == end) end = token.to();
        continue;
      }
      boolean touches = token.from() == end;
      end = -1;
      if (c == '<' || c == '>') {
        isFile = true;
        continue;
      }
      // The number of an open file follows.
      if (c == '&' && isFile) continue;
      isFile = false;
      boolean closes = c == ')' || c == '`' && isBackQuoted;
      if (c == '`') isBackQuoted = !isBackQuoted;
      if (c == '(' || c == '`' && !closes) {
        // What it says is a word of the command around it, or goes on with the word that it touches.
        if (!touches && (c == '`' || script.startsWith("$", token.from() - 1))) now.add("", null);
        around.push(now);
      } else {
        commands.add(now);
      }
      now = closes && !around.isEmpty() ? around.pop() : new Command();
      if (closes && now.endsWithoutPlace()) {
        last = now;
        end = token.to();
      }
    }
    open.add(new Open(now, now.words.size()));
    commands.addAll(around);
    commands.add(now);
    return commands;
  }

  /** What the shell makes of a word: it takes away the quotes and the signs that escape others, and makes several words of a list in braces. */
  private String word(Token token) {
    String word = tokens.text(token);
    boolean isQuoted = token.kind() == Kind.LITERAL;
    if (isQuoted) word = word.substring(1, Math.max(1, word.length() - (token.closed() ? 1 : 0)));
    char escape = tokens.language().escape;
    if (word.indexOf(escape) >= 0 && !tokens.text().startsWith("'", token.from())) word = without(escape, word);
    return tokens.language() == Language.SHELL && !isQuoted && word.startsWith("{") && word.indexOf(',') > 0 ? word.substring(1, word.indexOf(',')) : word;
  }

  private static String without(char escape, String word) {
    var plain = new StringBuilder(word.length());
    for (int i = 0; i < word.length(); i++) {
      if (word.charAt(i) == escape && i + 1 < word.length()) i++;
      plain.append(word.charAt(i));
    }
    return plain.toString();
  }
}
