package io.ohmyrasp.agent.core;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Starts a program.
 *
 * @param settings the variables set for it that can make it run other code, each as {@code NAME=value}
 * @param script what the file says that the program is going to run, or null when nobody wrote it just now
 */
public record Start(List<String> argv, List<String> settings, String script) implements Operation {
  /** Variables that hold a command for a shell. */
  private static final List<String> COMMANDS = List.of("PROMPT_COMMAND", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXTERNAL_DIFF", "PAGER", "EDITOR");

  /** Variables that make a program load a library, run a file or take more options. */
  private static final List<String> VARIABLES = List.of(
      "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "ENV", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
      "PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "PERL5LIB", "RUBYOPT", "NODE_OPTIONS", "PATH");

  /** To a shell, a word somewhere behind one of these signs is a command or a file. */
  private static final Pattern SHELL_SIGN = Pattern.compile("[^`;|&$<>\\n]*+[`;|&$<>\\n]\\W*+\\w");

  /** What programs make up when they need a new name, such as {@code 7046f9e1} or {@code 6930491496543341853}. */
  private static final Pattern MADE_UP = Pattern.compile("[0-9a-fA-F]{8,}+(?:-[0-9a-fA-F]{4,}+)*+");

  /** Whether the variable can make a program run other code. */
  public static boolean runsCode(String variable) {
    return VARIABLES.contains(variable) || COMMANDS.contains(variable);
  }

  static final Recent<List<String>, CommandLine> RECENT = new Recent<>(CommandLine::of);

  public Start {
    argv = List.copyOf(argv);
  }

  /** The files with scripts that the command {@code argv} runs, itself or through a shell. */
  public static List<String> scriptsOf(List<String> argv) {
    var files = new ArrayList<String>();
    for (Commands.Script each : Commands.files(CommandLine.of(argv))) files.add(each.path());
    return files;
  }

  private CommandLine line() {
    return RECENT.of(argv);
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

  /** Most arguments are values, and there may be thousands. */
  @Override
  public boolean matters(int index) {
    return index >= argv.size() || line().matters(index) || argv.get(index).indexOf('\0') >= 0;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (index == argv.size() + settings.size()) return inFile(part);
    if (index >= argv.size()) return runsCode(settings.get(index - argv.size()), part) ? Choice.COMMAND_GRAMMAR : null;
    CommandLine line = line();
    String argument = argv.get(index);
    // Below Java an argument ends at a zero, and the next one begins there. Java refuses that, but not every library asks it.
    if (argument.substring(part.from(), part.to()).indexOf('\0') >= 0) return Choice.COMMAND_GRAMMAR;
    if (index == line.program()) {
      boolean alone = index + 1 == argv.size();
      return Places.choosesDirectory(argument, part) && !isReader(argument) && (alone || !part.isByChance(argument, argv.get(index + 1))) ? Choice.START_PROGRAM : null;
    }
    if (line.isScript(index)) return Commands.inScript(line, index, argument, index == line.script() ? line.from() : 0, argument.length(), part);
    // An argument that the program meant as a value becomes an option when it starts with a dash.
    return line.runsCode(index, argument, part) ? Choice.COMMAND_GRAMMAR : null;
  }

  /** Whether the script in the file says in its first line that this program shall read it. Then whoever wrote that chose the program. */
  private boolean isReader(String program) {
    return script != null && script.startsWith("#!") && Operand.standsIn(script.substring(0, (script + '\n').indexOf('\n')), program);
  }

  private Choice inFile(Part part) {
    // What nobody can explain is a script that was there before.
    if (part.known() == null) return Choice.RUN_SCRIPT;
    List<Commands.Script> files = Commands.files(line());
    Language language = files.isEmpty() ? line().fileLanguage() : files.get(0).language();
    boolean isShell = language.use == Language.Use.COMMANDS;
    Choice choice = isShell ? Commands.decidedBy(script, language, part) : new Evaluate(script, language).decidedBy(0, part);
    // Programs put a few lines of their own above what they are sent.
    return (choice != null || !isShell) && Commands.isWhole(script, language, part) ? Choice.RUN_SCRIPT : choice == null ? null : Choice.COMMAND_GRAMMAR;
  }

  @Override
  public boolean isCode(int index) {
    return index < argv.size() ? line().isScript(index) : index == argv.size() + settings.size();
  }

  @Override
  public boolean mayBePicked(int index, String text, Part part) {
    if (part.isMentioned(text, index + 1 < argv.size() ? argv.get(index + 1) : "")) return false;
    return Operation.super.mayBePicked(index, text, part) || isCode(index) && SHELL_SIGN.matcher(text).region(part.from(), part.to()).lookingAt();
  }

  @Override
  public Look look(int index) {
    return index == argv.size() + settings.size() ? Look.VALUES : Look.STRETCHES;
  }

  /** The program started just this before. */
  @Override
  public boolean isAsked(Part part) {
    return false;
  }

  /** Many programs write a script into a file with a new name each time they run it. What is in there says what it does. */
  @Override
  public Object shape() {
    List<Commands.Script> files = script == null ? List.of() : Commands.files(line());
    if (files.size() != 1) return this;
    var words = new ArrayList<>(argv);
    words.replaceAll(word -> MADE_UP.matcher(word.replace(files.get(0).path(), "")).replaceAll(""));
    return new Start(words, settings, script);
  }

  /** Whether the argument is a word that is the whole command, for this machine or for a shell. */
  @Override
  public boolean isWord(int index) {
    if (index >= argv.size() || argv.size() > 1 && !line().isScript(index)) return false;
    return Part.isWord(argv.get(index), 0, argv.get(index).length());
  }

  @Override
  public boolean isKept() {
    return true;
  }

  @Override
  public boolean isKnownAttack() {
    for (String argument : argv) if (KnownAttack.isReverseShell(argument) || KnownAttack.namesCallback(argument)) return true;
    int inline = line().script();
    return inline != -1 && KnownAttack.isGlue(argv.get(inline));
  }

  /** Whether the part writes a command, or a file, a directory or an option that the variable names which is set here. */
  static boolean runsCode(String setting, Part part) {
    int value = setting.indexOf('=') + 1;
    if (part.isWordOf(setting) || part.to() <= value) return false;
    String name = setting.substring(0, Math.max(0, value - 1));
    if (!runsCode(name)) return false;
    if (COMMANDS.contains(name)) {
      return Commands.decidedBy(setting.substring(value), Language.SHELL, part.within(value, setting.length())) != null;
    }
    // Several stand between colons, or between blanks where they are no directories.
    return part.from() <= value || (name.endsWith("PATH") ? ":;'\"" : ":;'\" ").indexOf(setting.charAt(part.from() - 1)) >= 0;
  }
}
