package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/** Starts a program. */
public record Start(List<String> argv) implements Operation {

  @Override
  public List<String> texts() {
    return argv;
  }

  @Override
  public Choice whole() {
    return Choice.START_PROGRAM;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    CommandLine line = CommandLine.of(argv);
    String argument = argv.get(index);
    if (index == line.program()) return Choice.START_PROGRAM;
    if (line.isScript(index)) {
      if (line.language().isShell()) return inShell(argument, line.language(), part, index == line.script());
      return Tokens.of(argument, line.language()).fillsInValues(part) ? null : Choice.START_PROGRAM;
    }
    // An argument that the program meant as a value becomes an option when it starts with a dash.
    return part.from() == 0 && index > line.program() && line.runsCode(argument) ? Choice.COMMAND_GRAMMAR : null;
  }

  private static Choice inShell(String script, Language language, Part part, boolean startsCommand) {
    Tokens tokens = Tokens.of(script, language);
    boolean inside = tokens.insideOne(part.from(), part.to());
    boolean command = false;
    for (Token token : tokens.list()) {
      boolean mine = part.touches(token.from(), token.to());
      if (token.kind() == Kind.SYMBOL) {
        if (mine) return Choice.COMMAND_GRAMMAR;
        // What follows a redirection is a file. What follows anything else is another command.
        startsCommand = "<>".indexOf(script.charAt(token.from())) < 0;
        continue;
      }
      if (mine) {
        if (startsCommand) command = true;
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
