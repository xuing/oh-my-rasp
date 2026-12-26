package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Language.Use;
import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/** The commands of a script for a shell, and what somebody decides who wrote a part of it. */
final class Commands {

  /** The words of one command without their quotes, and where each stands, or null for one that stands in front of the script. */
  private record Command(List<String> words, List<Token> places) {
    Command() {
      this(new ArrayList<>(), new ArrayList<>());
    }

    void add(String word, Token place) {
      words.add(word);
      places.add(place);
    }

    /** Goes on with the last word. */
    void extend(String text, int to) {
      int last = words.size() - 1;
      words.set(last, words.get(last) + text);
      places.set(last, new Token(Kind.WORD, places.get(last).from(), to, true));
    }
  }

  private Commands() {}

  /**
   * What the part decides in the code of the command {@code line} that stands in {@code text} from {@code from} to {@code to}.
   * This is all of a script or a piece of one, and word number {@code index} holds it.
   */
  static Choice inScript(CommandLine line, int index, String text, int from, int to, Part part) {
    if (!part.touches(from, to)) return null;
    int first = line.script();
    String script = String.join(" ", line.scriptBefore(line.lastScript() + 1));
    if (part.covers(from, to) && (first == line.lastScript() || part.known() == null || part.inKnown(script, 0) >= 0)) {
      // Whoever wrote the option as well did not hand in a script. He made one of what the program took for something else.
      // Unless he wrote the whole command.
      List<String> before = line.words().subList(0, first);
      boolean isJoined = line.option() == first;
      boolean writesOption = part.known() != null && (isJoined ? part.from() < from : line.option() >= 0 && part.isBehind(before.subList(line.option(), first), script));
      return writesOption && !part.isBehind(before, isJoined ? line.words().get(first) : script) ? Choice.COMMAND_GRAMMAR : Choice.RUN_SCRIPT;
    }
    return decidedBy(text.substring(from, to), line.language(), line.scriptBefore(index), part.within(from, to));
  }

  /** @param before the words that stand in front of the script and belong to its first command */
  static Choice decidedBy(String script, Language language, List<String> before, Part part) {
    Tokens tokens = Tokens.of(script, language);
    if (language.use != Use.COMMANDS) {
      for (Tokens each : Tokens.readings(script, language)) if (!each.fillsInValues(part)) return Choice.COMMAND_GRAMMAR;
      return null;
    }
    if (writesGrammar(tokens, part)) return Choice.COMMAND_GRAMMAR;
    boolean starts = false;
    for (Command command : of(tokens, before)) {
      CommandLine line = CommandLine.of(command.words);
      for (int i = 0; i < command.words.size(); i++) {
        Token place = command.places.get(i);
        if (place == null || !part.touches(place.from(), place.to())) continue;
        String word = script.substring(place.from(), place.to());
        int quote = place.kind() == Kind.LITERAL ? 1 : 0;
        if (i == line.program()) {
          int from = place.from() + quote;
          int to = Math.max(from, place.to() - quote);
          int next = tokens.at(place.to());
          boolean isByChance = next < tokens.list().size() && part.isByChance(script, tokens.text(tokens.list().get(next)));
          starts |= !isByChance && Places.choosesFile(script.substring(from, to), part.within(from, to));
        } else if (line.isScript(i)) {
          int from = place.from() + quote + (i == line.script() ? line.from() : 0);
          int to = Math.max(from, place.to() - quote);
          // The quotes may also stand behind the option, as in --command="ls a".
          boolean isQuoted = to - from > 1 && language.quotes.indexOf(script.charAt(from)) >= 0 && script.charAt(to - 1) == script.charAt(from);
          Choice inside = isQuoted ? inScript(line, i, script, from + 1, to - 1, part) : inScript(line, i, script, from, to, part);
          if (inside != null) return inside;
        } else if (line.runsCode(i, word, part.within(place.from(), place.to()))) {
          return Choice.COMMAND_GRAMMAR;
        }
      }
    }
    return starts ? Choice.START_PROGRAM : null;
  }

  /** Whether the part says more than words that the script has a place for. */
  private static boolean writesGrammar(Tokens tokens, Part part) {
    boolean inside = tokens.insideOne(part.from(), part.to());
    for (int i = tokens.at(part.from()); i < tokens.list().size() && tokens.list().get(i).from() < part.to(); i++) {
      Token token = tokens.list().get(i);
      if (token.kind() == Kind.SYMBOL || token.kind() == Kind.COMMENT && !inside) return true;
      if (token.kind() == Kind.LITERAL && (!inside && !part.covers(token.from(), token.to()) || expands(tokens, token, part))) return true;
    }
    return false;
  }

  /** Whether the part makes a text in quotes run a command or read a variable. */
  private static boolean expands(Tokens tokens, Token literal, Part part) {
    String script = tokens.text();
    if (tokens.language().expands.get(0).indexOf(script.charAt(literal.from())) < 0) return false;
    for (int i = Math.max(literal.from(), part.from()); i < Math.min(literal.to(), part.to()); i++) {
      char c = script.charAt(i);
      if (c == '\\') i++;
      else if (c == '`' || c == '$' && i + 1 < script.length() && "({".indexOf(script.charAt(i + 1)) >= 0) return true;
    }
    return false;
  }

  /** Cuts a script into its commands. What stands in parentheses or between backquotes is one of its own. */
  private static List<Command> of(Tokens tokens, List<String> before) {
    String script = tokens.text();
    var commands = new ArrayList<Command>();
    Deque<Command> around = new ArrayDeque<>(); // the commands in which another one stands
    var files = new Command(); // where a command reads from and writes to
    var now = new Command();
    for (String word : before) now.add(word, null);
    Command last = now; // the one that the last word belongs to
    boolean isFile = false;
    boolean isBackQuoted = false;
    int end = -1; // of the last word, which goes on when nothing separates it from the next one
    for (Token token : tokens.list()) {
      if (token.kind() == Kind.COMMENT) continue;
      if (token.kind() != Kind.SYMBOL) {
        String word = word(tokens, token);
        if (token.from() == end) {
          last.extend(word, token.to());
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
      if (c == '(' || c == '`' && !closes) around.push(now);
      else commands.add(now);
      now = closes && !around.isEmpty() ? around.pop() : new Command();
    }
    commands.add(now);
    commands.addAll(around);
    return commands;
  }

  /** What the shell makes of a word: it takes away the quotes and the backslashes, and makes several words of a list in braces. */
  private static String word(Tokens tokens, Token token) {
    String word = tokens.text(token);
    boolean isQuoted = token.kind() == Kind.LITERAL;
    if (isQuoted) word = word.substring(1, Math.max(1, word.length() - (token.closed() ? 1 : 0)));
    if (tokens.language() != Language.SHELL) return word;
    if (word.indexOf('\\') >= 0 && !tokens.text().startsWith("'", token.from())) word = withoutBackslashes(word);
    return !isQuoted && word.startsWith("{") && word.indexOf(',') > 0 ? word.substring(1, word.indexOf(',')) : word;
  }

  private static String withoutBackslashes(String word) {
    var plain = new StringBuilder(word.length());
    for (int i = 0; i < word.length(); i++) {
      if (word.charAt(i) == '\\' && i + 1 < word.length()) i++;
      plain.append(word.charAt(i));
    }
    return plain.toString();
  }
}
