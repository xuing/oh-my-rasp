package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.ArrayList;
import java.util.List;

/**
 * Starts a program.
 *
 * @param settings the variables set for it that can make it run other code, each as {@code NAME=value}
 * @param script what the file says that the program is going to run, or null when nobody wrote it just now
 */
public record Start(List<String> argv, List<String> settings, String script) implements Operation {
  /** Variables that make a program load a library, run a file or take more options. */
  private static final List<String> VARIABLES = List.of(
      "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "ENV", "PROMPT_COMMAND", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
      "JDK_JAVA_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "PERL5LIB", "RUBYOPT", "NODE_OPTIONS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS",
      "GIT_EXTERNAL_DIFF", "PAGER", "EDITOR", "PATH");

  /** Whether the variable can make a program run other code. */
  public static boolean runsCode(String variable) {
    return VARIABLES.contains(variable);
  }

  /** The file that holds the script which the command {@code argv} runs, or null. */
  public static String scriptOf(List<String> argv) {
    return CommandLine.of(argv).file();
  }

  @Override
  public List<String> texts() {
    if (settings.isEmpty() && script == null) return argv;
    var texts = new ArrayList<>(argv);
    texts.addAll(settings);
    if (script != null) texts.add(script);
    return texts;
  }

  @Override
  public Choice whole() {
    return Choice.START_PROGRAM;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (index == argv.size() + settings.size()) return writesLines(part) ? Choice.RUN_SCRIPT : null;
    if (index >= argv.size()) return writesEntry(settings.get(index - argv.size()), part) ? Choice.COMMAND_GRAMMAR : null;
    CommandLine line = CommandLine.of(argv);
    String argument = argv.get(index);
    // Below Java an argument ends at a zero, and the next one begins there. Java refuses that, but not every library asks it.
    if (argument.substring(part.from(), part.to()).indexOf('\0') >= 0) return Choice.COMMAND_GRAMMAR;
    if (index == line.program()) {
      boolean alone = index + 1 == argv.size();
      return Places.choosesFile(argument, part) && (alone || !isByChance(part, argument, argv.get(index + 1))) ? Choice.START_PROGRAM : null;
    }
    if (line.isScript(index)) {
      // Whoever wrote the option as well did not hand in a script. He made one of what the program took for something else.
      if (part.covers(0, argument.length())) return part.isBehind(argv.get(index - 1), argument) ? Choice.COMMAND_GRAMMAR : Choice.RUN_SCRIPT;
      if (line.language().isShell()) return inShell(argument, line.language(), part, index == line.script());
      return Tokens.of(argument, line.language()).fillsInValues(part) ? null : Choice.START_PROGRAM;
    }
    // An argument that the program meant as a value becomes an option when it starts with a dash.
    return part.from() == 0 && index > line.program() && line.runsCode(argument) ? Choice.COMMAND_GRAMMAR : null;
  }

  @Override
  public boolean isCode(int index) {
    return index < argv.size() ? CommandLine.of(argv).isScript(index) : index == argv.size() + settings.size();
  }

  @Override
  public Look look(int index) {
    return index == argv.size() + settings.size() ? Look.VALUES : Look.STRETCHES;
  }

  /** Whether the argument is a word that is the whole command, for this machine or for a shell. */
  @Override
  public boolean isWord(int index) {
    if (index >= argv.size() || argv.size() > 1 && !CommandLine.of(argv).isScript(index)) return false;
    String argument = argv.get(index);
    for (int i = 0; i < argument.length(); i++) if (!Part.isWordCharacter(argument.charAt(i))) return false;
    return true;
  }

  @Override
  public boolean isKept() {
    return true;
  }

  @Override
  public boolean isKnownAttack() {
    for (String argument : argv) if (KnownAttack.isReverseShell(argument) || KnownAttack.namesCallback(argument)) return true;
    int inline = CommandLine.of(argv).script();
    return inline >= 0 && KnownAttack.isGlue(argv.get(inline));
  }

  /**
   * Whether a word is the name of the program by chance. Who chose the program brought its arguments too, so the word stands
   * alone in the request while the command goes on.
   */
  private static boolean isByChance(Part part, String text, String next) {
    return part.isWordOf(text) && part.inKnown(next, 0) < 0;
  }

  /** Whether the part writes whole lines of the script. Programs put a few of their own above what they are sent. */
  private boolean writesLines(Part part) {
    return (part.from() == 0 || script.charAt(part.from() - 1) == '\n') && (part.to() == script.length() || script.charAt(part.to()) == '\n');
  }

  /** Whether the part writes a file or a directory that the setting names. Several stand between colons. */
  private static boolean writesEntry(String setting, Part part) {
    int value = setting.indexOf('=') + 1;
    return !part.isWordOf(setting) && part.to() > value && (part.from() <= value || ":;".indexOf(setting.charAt(part.from() - 1)) >= 0);
  }

  private static Choice inShell(String script, Language language, Part part, boolean startsCommand) {
    Tokens tokens = Tokens.of(script, language);
    boolean inside = tokens.insideOne(part.from(), part.to());
    boolean command = false;
    boolean isBackQuoted = false;
    for (int i = 0; i < tokens.list().size(); i++) {
      Token token = tokens.list().get(i);
      boolean mine = part.touches(token.from(), token.to());
      if (token.kind() == Kind.SYMBOL) {
        if (mine) return Choice.COMMAND_GRAMMAR;
        char symbol = script.charAt(token.from());
        if (symbol == '`') isBackQuoted = !isBackQuoted;
        startsCommand = switch (symbol) {
          // A file follows, or the rest of the command in which another one stands, or a comment.
          case '<', '>', ')', '#' -> false;
          case '$', '%', '^' -> startsCommand;
          case '`' -> isBackQuoted;
          default -> true;
        };
        continue;
      }
      if (mine) {
        if (startsCommand) command |= i + 1 == tokens.list().size() || !isByChance(part, script, tokens.text(tokens.list().get(i + 1)));
        else if (part.from() <= token.from() && CommandLine.runsCode(tokens.first(), tokens.text(token))) return Choice.COMMAND_GRAMMAR;
        if (token.kind() == Kind.LITERAL && (!inside && !part.covers(token.from(), token.to()) || expands(script, token, part))) {
          return Choice.COMMAND_GRAMMAR;
        }
      }
      startsCommand = false;
    }
    return command ? Choice.START_PROGRAM : null;
  }

  /** Whether the part makes a double-quoted literal of a POSIX shell run a command or read a variable. */
  private static boolean expands(String script, Token literal, Part part) {
    if (script.charAt(literal.from()) != '"') return false;
    for (int i = Math.max(literal.from(), part.from()); i < Math.min(literal.to(), part.to()); i++) {
      char c = script.charAt(i);
      if (c == '\\') i++;
      else if (c == '`' || c == '$' && i + 1 < script.length() && "({".indexOf(script.charAt(i + 1)) >= 0) return true;
    }
    return false;
  }
}
