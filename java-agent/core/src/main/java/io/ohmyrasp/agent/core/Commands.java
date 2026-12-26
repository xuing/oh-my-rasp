package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** The commands of a script for a shell, and what somebody decides who wrote a part of it. */
final class Commands {
  /**
   * What people write where the program shall put something in, such as {@code {{day}}}, {@code ${day}}, {@code $[day]} and
   * {@code @day@}. With {@code {{#if day}}} they have it leave something out, and then nobody can say what was theirs.
   */
  private static final Pattern PLACE = Pattern.compile("(?:(?:\\{\\{(?![#/^!>])[^{}\n]{1,200}}|[$#%@]\\{[^{}\n]{1,200})}|\\$\\[[^\\[\\]\n]{1,200}]|@[\\w.:-]{1,200}@)++");
  private static final Pattern BEGIN_OF_LINE = Pattern.compile("\n +");
  private static final Pattern LAST_WORD = Pattern.compile("\\S+\\s*\\z");
  /** Nobody writes the same piece of a command more often, or runs more files at once. */
  private static final int MOST = 1 << 6;
  /** Nobody writes more into the places that he leaves open in one command. */
  private static final int LONGEST = 1 << 10;

  static final Recent<Tokens.Source, Commands> RECENT = new Recent<>(source -> new Commands(source.text(), Tokens.of(source.text(), source.language())));

  /**
   * The words of one command without their quotes, and where each stands. Nobody can say it of what another command says, as in
   * {@code $(which tea) --cup}. Then the place is null.
   */
  private static final class Command {
    final List<StringBuilder> words = new ArrayList<>();
    final List<Token> places = new ArrayList<>();
    /** What they mean, as soon as all are known. */
    CommandLine line;

    void add(String word, Token place) {
      words.add(new StringBuilder(word));
      places.add(place);
    }

    /** Goes on with the last word. */
    void extend(String text, Token more) {
      int last = words.size() - 1;
      Token place = places.get(last);
      words.get(last).append(text);
      places.set(last, place == null ? more : new Token(Kind.WORD, place.from(), more.to(), true));
    }
  }

  /** Word number {@code number} of a command, which may still have to follow. */
  private record Word(Command command, int number) {
    /** Where it stands with its quotes, or null. */
    Token place() {
      return number < command.places.size() ? command.places.get(number) : null;
    }
  }

  /** A file with code, and what that is written in. */
  record Script(String path, Language language) {}

  /** The script as somebody wrote it. The tokens have it as the shell reads it. */
  private final String script;
  private final Tokens tokens;
  private final List<CommandLine> lines = new ArrayList<>();
  /** For each token, and for the end, the word that it belongs to or stands in front of. */
  private final List<Word> words = new ArrayList<>();

  private Commands(String script, Tokens tokens) {
    this.script = script;
    this.tokens = tokens;
    for (Command command : cut()) lines.add(command.line = CommandLine.of(command.words.stream().map(StringBuilder::toString).collect(Collectors.toList())));
  }

  private static Commands of(String script, Language language) {
    return RECENT.of(new Tokens.Source(script, language));
  }

  /** The files that a command runs, or that the commands run which stand in its script. */
  static List<Script> files(CommandLine line) {
    if (line.file() != null) return List.of(new Script(line.file(), line.fileLanguage()));
    if (line.script() == -1 || line.language().use != Use.COMMANDS) return List.of();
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
    // Some programs join all words that follow. Then these are one script.
    String before = index == first ? "" : line.script(first, index) + ' ';
    String behind = index == line.lastScript() ? "" : ' ' + line.script(index + 1, line.lastScript() + 1);
    String script = before + text.substring(from, to) + behind;
    if (part.covers(from, to) && (part.known() == null || part.inKnown(script, 0) >= 0)) {
      // Whoever wrote the option as well did not hand in a script. He made one of what the program took for something else.
      // Unless he wrote the whole command.
      List<String> words = line.words();
      int option = line.option();
      String code = option == first ? words.get(first) : script;
      boolean writesOption = part.known() != null && option != -1 && part.isBehind(words.subList(option, first), code);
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
    boolean starts = false;
    Word before = null;
    for (int i : tokens.in(part)) {
      Word word = words.get(i);
      Token place = word.place();
      if (place == null || word.equals(before)) continue;
      before = word;
      CommandLine line = word.command.line;
      int quote = place.kind() == Kind.LITERAL ? 1 : 0;
      int from = place.from() + quote;
      int to = Math.max(from, place.to() - quote);
      String here = script.substring(from, to);
      Part inside = part.within(from, to);
      if (inside.from() >= inside.to()) continue;
      if (word.number == line.program()) {
        if (line.isWordOfShell()) continue;
        int next = tokens.at(place.to());
        boolean isByChance = next < tokens.list().size() && !endsCommand(next) && part.isByChance(script, script.substring(tokens.list().get(next).from(), tokens.list().get(next).to()));
        starts |= !isByChance && Places.choosesDirectory(here, inside);
      } else if (line.isScript(word.number)) {
        if (word.number == line.script()) from = Math.min(to, from + line.from());
        // The quotes may also stand behind the option, as in --command="ls a".
        String read = tokens.text().substring(from, to);
        boolean isQuoted = read.length() > 1 && tokens.language().quotes.indexOf(read.charAt(0)) >= 0 && read.charAt(read.length() - 1) == read.charAt(0);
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
   * @param part which decides something there, so it is more than blanks
   */
  static boolean isWhole(String script, Language language, Part part) {
    if (part.known() == null) return false;
    return language != null && language.use == Use.COMMANDS ? of(script, language).isWhole(part) : part.isLinesOf(script);
  }

  private boolean isWhole(Part part) {
    int[] in = tokens.in(part);
    int begin = begin(part, in[0]);
    int end = in[in.length - 1];
    // With more than the name of its program, the command is his, whoever goes on with it.
    boolean isMore = words.get(end).number > words.get(end).command.line.program();
    boolean isOver = isMore || tokens.list().get(end).to() <= part.to() && (end + 1 == tokens.list().size() || endsCommand(end + 1));
    if (part.from() <= begin && isOver) return true;
    // It may be a piece of something longer that he wrote, and the program changed what stands beside it.
    String command = plain(script.substring(Math.min(begin, part.from()), part.from()));
    String piece = Index.fold(script.substring(part.from(), part.to()));
    String sent = part.known();
    int at = sent.indexOf(piece);
    for (int i = 0; i < MOST && at >= 0; i++, at = sent.indexOf(piece, at + 1)) {
      if ((isOver || goesOn(script, part, at + piece.length())) && wrote(command, plain(sent.substring(Math.max(0, at - LONGEST - 4 * command.length()), at)))) return true;
    }
    return false;
  }

  /** Without the blanks at the beginning of its lines. A program takes them away when it reads a script out of a longer text. */
  private static String plain(String text) {
    return BEGIN_OF_LINE.matcher(Index.fold(text)).replaceAll("\n");
  }

  /**
   * Where somebody has to begin who writes all of the command or the comment that the part goes on with. That is behind the
   * part when it begins a new one, and the beginning of the script when nobody can say it.
   *
   * @param at the number of the first token of the part
   */
  private int begin(Part part, int at) {
    Token beside = tokens.list().get(tokens.at(part.from() - 1));
    if (beside.kind() == Kind.COMMENT) return beside.from();
    // The name of a file may follow instead of that of a program.
    if (at > 0 && isOneOf(at - 1, "<>")) return 0;
    Word word = words.get(at);
    int program = word.command.line.program();
    Token name = new Word(word.command, Math.min(word.number, program)).place();
    return name != null ? name.from() : word.number > program ? 0 : tokens.text().length();
  }

  /** Whether token number {@code at} ends a command, or begins to say where it writes to. */
  private boolean endsCommand(int at) {
    return isOneOf(at, "<>);&|\n(");
  }

  private boolean isOneOf(int at, String signs) {
    return tokens.list().get(at).kind() == Kind.SYMBOL && signs.indexOf(tokens.text().charAt(tokens.list().get(at).to() - 1)) >= 0;
  }

  /** Whether the author's text goes on at {@code there} with a place that he left open, or as the script does but for the blanks. */
  private static boolean goesOn(String script, Part part, int there) {
    String sent = part.known();
    if (PLACE.matcher(sent).region(there, sent.length()).lookingAt()) return true;
    int next = behindBlanks(sent, there);
    return next < sent.length() && sent.charAt(next) == script.charAt(behindBlanks(script, part.to()));
  }

  private static int behindBlanks(String text, int at) {
    while (at < text.length() && text.charAt(at) == ' ') at++;
    return at;
  }

  /**
   * Whether {@code sent} ends with the whole {@code command}, except for what the program put into the places that somebody left
   * open there. The word in front of a place is looked for right before that. So nobody passes off as his own what the program
   * wrote farther away.
   */
  private static boolean wrote(String command, String sent) {
    String[] pieces = PLACE.split(sent, -1);
    for (int i = pieces.length - 1; !pieces[i].endsWith(command); i--) {
      if (i == 0 || !command.endsWith(pieces[i])) return false;
      Matcher word = LAST_WORD.matcher(pieces[i - 1]);
      int at = word.find() ? command.lastIndexOf(word.group(), command.length() - pieces[i].length() - word.group().length()) : -1;
      if (at < 0) return false;
      command = command.substring(0, at + word.group().length());
    }
    return true;
  }

  /** Whether the part says more than words that the script has a place for. */
  private boolean writesGrammar(Part part) {
    boolean inside = tokens.insideOne(part.from(), part.to()) || isInWord(part);
    for (int i : tokens.in(part)) {
      Token token = tokens.list().get(i);
      if (token.kind() == Kind.SYMBOL || token.kind() == Kind.COMMENT && !inside) return true;
      if (token.kind() == Kind.LITERAL && (!inside && !part.covers(token.from(), token.to()) || expands(token, part))) return true;
      // The sign behind the part means nothing any more when the part ends with the one that takes this away.
      if (part.known() != null && part.to() < token.to() && isEscaped(token, part.to()) && tokens.text().charAt(part.to()) != tokens.language().escape) return true;
    }
    return false;
  }

  /** Whether what stands in front of {@code at} in the token takes away what the sign there means. */
  private boolean isEscaped(Token token, int at) {
    int escape = token.kind() == Kind.LITERAL ? tokens.language().escapeIn(tokens.text().charAt(token.from())) : tokens.language().escape;
    int from = at;
    while (from > token.from() && tokens.text().charAt(from - 1) == escape) from--;
    return (at - from) % 2 != 0;
  }

  /**
   * Whether the shell reads all of the part in one word, as it was written. For the apostrophe in {@code O'Brien} a program ends its
   * quotes, writes it in others and begins them again. One of those looks as if the client had written it. The others look as if
   * nobody had.
   */
  private boolean isInWord(Part part) {
    Word word = words.get(tokens.at(part.from()));
    Token place = word.place();
    if (place == null || part.from() < place.from() || place.to() < part.to()) return false;
    return part.known() == null || word.command.line.words().get(word.number).contains(tokens.text().substring(part.from(), part.to()));
  }

  /** Whether the part makes a text in quotes run a command or read a variable. */
  private boolean expands(Token literal, Part part) {
    String read = tokens.text();
    if (tokens.language().expands.get(0).indexOf(read.charAt(literal.from())) < 0) return false;
    for (int i = Math.max(literal.from(), part.from()) + (isEscaped(literal, part.from()) ? 1 : 0); i < Math.min(literal.to(), part.to()); i++) {
      char c = read.charAt(i);
      if (c == tokens.language().escape) i++;
      else if (c == '`' || c == '$' && i + 1 < read.length() && "({".indexOf(read.charAt(i + 1)) >= 0) return true;
    }
    return false;
  }

  /** Cuts the script into its commands. What stands in parentheses or between backquotes is one of its own. */
  private List<Command> cut() {
    String read = tokens.text();
    var commands = new ArrayList<Command>();
    Deque<Command> around = new ArrayDeque<>(); // the commands in which another one stands
    var files = new Command(); // where a command reads from and writes to
    var now = new Command();
    Command last = now; // the one that the last word belongs to
    boolean isFile = false;
    boolean isBackQuoted = false;
    int end = -1; // of the last word, which goes on when nothing separates it from the next one
    for (Token token : tokens.list()) {
      boolean goesOn = token.from() == end;
      words.add(new Word(now, now.words.size() - (goesOn && last == now ? 1 : 0)));
      if (token.kind() == Kind.COMMENT) continue;
      if (token.kind() != Kind.SYMBOL) {
        if (goesOn) {
          last.extend(word(token), token);
        } else {
          last = isFile ? files : now;
          last.add(word(token), token);
          isFile = false;
        }
        end = token.to();
        continue;
      }
      char c = read.charAt(token.to() - 1);
      if ("$%".indexOf(c) >= 0) {
        if (goesOn) end = token.to();
        continue;
      }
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
        if (!goesOn && (c == '`' || read.startsWith("$", token.from() - 1))) now.add("", null);
        around.push(now);
      } else {
        commands.add(now);
      }
      now = closes && !around.isEmpty() ? around.pop() : new Command();
      if (closes && !now.words.isEmpty()) {
        last = now;
        end = token.to();
      }
    }
    words.add(new Word(now, now.words.size()));
    commands.addAll(around);
    commands.add(now);
    return commands;
  }

  /** What the shell makes of a word: it takes away the quotes and the signs that escape, and makes several words of a list in braces. */
  private String word(Token token) {
    String word = tokens.text(token);
    boolean isQuoted = token.kind() == Kind.LITERAL;
    int escape = isQuoted ? tokens.language().escapeIn(word.charAt(0)) : tokens.language().escape;
    if (isQuoted) word = word.substring(1, word.length() - (token.closed() ? 1 : 0));
    var plain = new StringBuilder(word.length());
    for (int i = 0; i < word.length(); i++) plain.append(word.charAt(i) == escape && i + 1 < word.length() ? word.charAt(++i) : word.charAt(i));
    word = plain.toString();
    return !isQuoted && tokens.language() == Language.SHELL && word.startsWith("{") && word.contains(",") ? word.substring(1, word.indexOf(',')) : word;
  }
}
