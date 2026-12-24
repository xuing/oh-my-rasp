package io.ohmyrasp.core;

import io.ohmyrasp.core.Operation.Use;
import io.ohmyrasp.core.Tokens.Kind;
import io.ohmyrasp.core.Tokens.Token;
import java.util.List;

/** Says which texts an operation consists of, and what a part of such a text decided. */
final class Splitter {
  private static final List<Choice> NONE = List.of();

  private Splitter() {}

  static List<String> texts(Operation operation) {
    return switch (operation) {
      case Operation.Start start -> start.argv();
      case Operation.Query query -> List.of(query.text());
      case Operation.File file -> Place.scriptSuffix(file) instanceof String suffix ? List.of(file.path(), suffix) : List.of(file.path());
      case Operation.Connect connect -> List.of(connect.url());
      case Operation.Evaluate evaluate -> List.of(evaluate.text());
      case Operation.Load load -> List.of(load.from());
      case Operation.Create create -> List.of(create.type());
      case Operation.Assign assign -> List.of(assign.path());
    };
  }

  /** What was decided when somebody chose the operation itself. */
  static Choice whole(Operation operation) {
    return switch (operation) {
      case Operation.Start _ -> Choice.START_PROGRAM;
      case Operation.Query _ -> Choice.QUERY_GRAMMAR;
      case Operation.File file -> file.use() == Use.READ || file.use() == Use.LIST ? Choice.READ_ELSEWHERE : Choice.WRITE_ELSEWHERE;
      case Operation.Connect _ -> Choice.CONNECT_INSIDE;
      case Operation.Evaluate _ -> Choice.WRITE_CODE;
      case Operation.Load _ -> Choice.LOAD_CODE;
      case Operation.Create _ -> Choice.CREATE_TYPE;
      case Operation.Assign _ -> Choice.CHANGE_SETTINGS;
    };
  }

  /** What {@code part} of the operation's text number {@code index} decided. */
  static List<Choice> choices(Operation operation, int index, Part part) {
    return switch (operation) {
      case Operation.Start start -> command(start.argv(), index, part);
      case Operation.Query query -> isData(query.text(), query.language(), part) ? NONE : List.of(Choice.QUERY_GRAMMAR);
      // A program that renames an upload often keeps the suffix it was given, so the suffix has an author of its own.
      case Operation.File file -> index == 1 ? List.of(Choice.WRITE_RUNNABLE) : file(file, part);
      case Operation.Connect connect -> Address.leadsInside(connect, part) ? List.of(Choice.CONNECT_INSIDE) : NONE;
      case Operation.Evaluate evaluate -> calls(evaluate, part) ? List.of(Choice.WRITE_CODE) : NONE;
      case Operation.Load load -> Address.isRemote(load.from()) && Address.choosesHost(load.from(), part) ? List.of(Choice.LOAD_CODE) : NONE;
      case Operation.Create _ -> List.of(Choice.CREATE_TYPE);
      case Operation.Assign assign -> Setting.leavesTheObject(assign.path()) ? List.of(Choice.CHANGE_SETTINGS) : NONE;
    };
  }

  // --- Commands

  private static List<Choice> command(List<String> argv, int index, Part part) {
    CommandLine line = CommandLine.of(argv);
    String argument = argv.get(index);
    if (index == line.program()) return List.of(Choice.START_PROGRAM);
    if (line.isScript(index)) {
      return line.language().isShell() ? shell(argument, line.language(), part, index == line.script())
          : isData(argument, line.language(), part) ? NONE : List.of(Choice.START_PROGRAM);
    }
    return part.from() == 0 && index > line.program() && line.runsCode(argument) ? List.of(Choice.COMMAND_GRAMMAR) : NONE;
  }

  private static List<Choice> shell(String script, Language language, Part part, boolean startsCommand) {
    Tokens tokens = Tokens.of(script, language);
    boolean command = false;
    boolean grammar = false;
    for (Token token : tokens.list()) {
      boolean mine = token.from() < part.to() && part.from() < token.to();
      if (token.kind() == Kind.SYMBOL) {
        grammar |= mine;
        // What follows a redirection is a file. What follows anything else is another command.
        startsCommand = "<>".indexOf(script.charAt(token.from())) < 0;
        continue;
      }
      if (mine && startsCommand) command = true;
      if (mine && token.kind() == Kind.LITERAL) grammar |= !tokens.insideOne(part.from(), part.to()) && !covers(part, token) || expands(script, token, part);
      // An argument that the program meant as a value becomes an option when it starts with a dash.
      if (mine && !startsCommand && script.charAt(token.from()) == '-' && part.from() <= token.from()) {
        grammar |= part.author() != Author.UNKNOWN && CommandLine.runsCode(firstWord(tokens), script.substring(token.from(), token.to()));
      }
      startsCommand = false;
    }
    return grammar ? List.of(Choice.COMMAND_GRAMMAR) : command ? List.of(Choice.START_PROGRAM) : NONE;
  }

  private static String firstWord(Tokens tokens) {
    Token first = tokens.list().getFirst();
    return tokens.text().substring(first.from(), first.to());
  }

  private static boolean covers(Part part, Token token) {
    return part.from() <= token.from() && token.to() <= part.to();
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

  // --- Queries and expressions

  /** Whether the part only fills in values: it stays inside one token, or lists whole values. */
  private static boolean isData(String text, Language language, Part part) {
    Tokens tokens = Tokens.of(text, language);
    if (tokens.insideOne(part.from(), part.to())) return true;
    int depth = 0;
    Token before = null;
    for (Token token : tokens.list()) {
      if (token.to() <= part.from()) continue;
      if (token.from() >= part.to()) break;
      if (!covers(part, token)) return false;
      switch (token.kind()) {
        case COMMENT -> {
          return false;
        }
        case LITERAL, NUMBER -> {}
        case WORD -> {
          // Two words in a row are a clause, unless the second one only says how to sort.
          if (before != null && before.kind() == Kind.WORD && !isSortOrder(tokens, token)) return false;
        }
        case SYMBOL -> {
          char c = text.charAt(token.from());
          if (c == '(') {
            // A word before a parenthesis makes a call.
            if (before == null || before.kind() == Kind.WORD) return false;
            depth++;
          } else if (c == ')') {
            if (--depth < 0) return false;
          } else if (",.+-*/%".indexOf(c) < 0) {
            return false;
          }
        }
      }
      before = token;
    }
    return depth == 0;
  }

  private static boolean isSortOrder(Tokens tokens, Token word) {
    return tokens.is(word, "asc") || tokens.is(word, "desc") || tokens.is(word, "nulls") || tokens.is(word, "first") || tokens.is(word, "last");
  }

  /**
   * Whether the part of an expression goes beyond naming properties and comparing them. A path such as
   * {@code user.address[0].city} reads data. A call, an assignment, a type or a new object is a program.
   */
  private static boolean calls(Operation.Evaluate evaluate, Part part) {
    String text = evaluate.text();
    Tokens tokens = Tokens.of(text, evaluate.language());
    if (tokens.insideOne(part.from(), part.to())) return false;
    Token before = null;
    for (Token token : tokens.list()) {
      boolean mine = token.from() < part.to() && part.from() < token.to();
      if (mine && token.kind() == Kind.SYMBOL) {
        char c = text.charAt(token.from());
        if (c == '(' && before != null && before.kind() == Kind.WORD) return true;
        if (c == '@' || c == '#' || c == ';') return true;
        if (c == '=' && !isComparison(text, token.from())) return true;
      }
      if (mine && token.kind() == Kind.WORD && tokens.is(token, "new")) return true;
      before = token;
    }
    return false;
  }

  private static boolean isComparison(String text, int at) {
    return at > 0 && "=!<>~".indexOf(text.charAt(at - 1)) >= 0 || at + 1 < text.length() && "=~".indexOf(text.charAt(at + 1)) >= 0;
  }

  // --- Files

  private static List<Choice> file(Operation.File file, Part part) {
    boolean change = file.use() == Use.WRITE || file.use() == Use.DELETE;
    if (file.use() == Use.WRITE && Place.runsBySystem(file.path()) && part.to() == file.path().length()) return List.of(Choice.WRITE_RUNNABLE);
    if (!Place.leaves(file.path(), part)) return NONE;
    return List.of(change ? Choice.WRITE_ELSEWHERE : Choice.READ_ELSEWHERE);
  }
}
