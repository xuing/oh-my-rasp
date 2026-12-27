package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * How a language is cut into tokens. Languages that parse queries, commands and expressions differ in a few details,
 * and those details are all this table holds.
 */
public enum Language {
  /** SQL whose dialect is not known, or one where a backslash is an ordinary character. */
  SQL(Use.VALUES, "'\"`", List.of(""), -1, List.of("--", "/*"), "$"),
  /** SQL where a backslash escapes, as in MySQL. */
  SQL_BACKSLASH(Use.VALUES, "'\"`", List.of(""), '\\', List.of("--", "#", "/*"), "$"),
  /** A filter for a directory. Only parentheses, the star and the backslash mean anything inside a value. */
  LDAP(Use.VALUES, "", List.of(""), -1, List.of(), " !#$%&'+,-./:;<>?@[]^`{|}~\""),
  XPATH(Use.VALUES, "'\"", List.of(""), -1, List.of(), "-"),
  /** Expression languages. They compute values. */
  EXPRESSION(Use.VALUES, "'\"`", List.of("`", "\""), '\\', List.of("//", "/*"), "$"),
  /** Expressions that write a quote twice and take a backslash for a letter, as in Spring. */
  EXPRESSION_DOUBLED(Use.VALUES, "'\"", List.of(""), -1, List.of(), "$"),
  /** Programming languages. Running code is what their engines are for. Code may stand between backquotes, or in double quotes as in Groovy. */
  SCRIPT(Use.LINES, "'\"`", List.of("`", "\"/"), '\\', List.of("//", "/*"), "$"),
  /** JavaScript, which has code only between backquotes. */
  JAVASCRIPT(Use.LINES, "'\"`", List.of("`"), '\\', List.of("//", "/*"), "$"),
  /** Those in which a hash sign begins a comment, as in Python, which has no code in texts, and Ruby, which has. */
  SCRIPT_HASH(Use.LINES, "'\"`", List.of("", "\"`/"), '\\', List.of("#"), "$"),
  /** What a browser runs. A text in quotes ends with its line. */
  PAGE(Use.VALUES, "'\"`", List.of(""), '\\', List.of("//", "<!--", "/*"), "$"),
  /** What a compiler makes a class of. It may have as many lines as the program itself. */
  JAVA(Use.LINES, "'\"", List.of(""), '\\', List.of("//", "/*"), "$"),
  /** Text for a reader with expressions in it, each behind a dollar or a hash sign, or in a tag such as {@code <% %>}. */
  TEMPLATE(EXPRESSION, List.of("", "'\"`"), "$!{", "${", "#{", "<%", "$!", "$", "#@", "#"),
  /** The same with the other kind of expressions, as in Velocity. A text in double quotes is a template of its own there. */
  TEMPLATE_DOUBLED(EXPRESSION_DOUBLED, List.of("\""), "$!{", "${", "$!", "$", "#@", "#"),
  /** Text with expressions in two braces, as in Pebble and Handlebars. */
  TEMPLATE_BRACES(EXPRESSION, List.of("", "\""), "{{", "{%"),
  /** Text with expressions behind an at sign. */
  TEMPLATE_AT(EXPRESSION, List.of(""), "@{", "@"),
  /** A POSIX shell. */
  SHELL(Use.COMMANDS, "'\"", List.of("\""), '\\', List.of("#"), "/.-+:=,@%^~*?[]{}!#"),
  POWERSHELL(Use.COMMANDS, "'\"", List.of("\""), '`', List.of("#"), "/.-+:=,@%^~*?[]{}!#\\"),
  /** The command interpreter of Windows. */
  WINDOWS_SHELL(Use.COMMANDS, "\"", List.of(""), '^', List.of(), "/.-+:=,@~*?[]{}!'$\\#`");

  /** What a text in the language is: something with values in it, the lines of a program, commands, or text for a reader. */
  enum Use { VALUES, LINES, COMMANDS, TEXT }

  final Use use;
  /** Characters that open a literal and close it again. */
  final String quotes;
  /**
   * Those between which code may stand, as in {@code "Hello ${name}"}. A pattern stands between slashes. Engines differ in
   * this, so there may be more than one answer. Then a text is read in each of these ways.
   */
  final List<String> expands;
  /** What takes away what the next character means, or -1. */
  final int escape;
  /** What begins a comment. One that begins with {@code /*} goes on until it is closed, and any other to the end of its line. */
  final List<String> comments;
  /** Characters besides letters, digits and the underscore that do not end a word. */
  final String wordExtras;
  /** What may stand in front of an expression in a text. One that begins like another stands before it. */
  final String[] signs;

  Language(Use use, String quotes, List<String> expands, int escape, List<String> comments, String wordExtras, String... signs) {
    this.use = use;
    this.quotes = quotes;
    this.expands = expands;
    this.escape = escape;
    this.comments = comments;
    this.wordExtras = wordExtras;
    this.signs = signs;
  }

  /** @param code what the expressions in the text are written in */
  Language(Language code, List<String> expands, String... signs) {
    this(Use.TEXT, code.quotes, expands, code.escape, code.comments, code.wordExtras, signs);
  }

  /** Whether running code is what an engine for the language is there for. Whoever wrote a text in it may have asked for that. */
  public boolean isScript() {
    return this == SCRIPT || this == JAVASCRIPT || this == SCRIPT_HASH;
  }

  /** Whether a database is asked in it, for which a value is only a value. */
  public boolean isSql() {
    return this == SQL || this == SQL_BACKSLASH;
  }

  /** Whether a doubled quote stands for the quote itself. In an expression it does not matter whether that is one text or two. */
  boolean doublesQuotes() {
    return this == SQL || this == SQL_BACKSLASH || this == POWERSHELL;
  }

  /** The sign that escapes between two quotes, or -1. A shell takes all as it is between single ones, and that of Windows between any. */
  int escapeIn(char quote) {
    return use == Use.COMMANDS && (quote == '\'' || this == WINDOWS_SHELL) ? -1 : escape;
  }

  /**
   * The text with one sign for all that mean the same. PowerShell takes the curved quotes of a text processor for straight ones, and
   * whatever looks like a dash for one. Every character stays where it is.
   */
  String plain(String text) {
    if (this != POWERSHELL) return text;
    char[] plain = text.toCharArray();
    for (int i = 0; i < plain.length; i++) if (plain[i] >= '\u2013' && plain[i] <= '\u201e') plain[i] = "---\u2016\u2017''''\"\"\"".charAt(plain[i] - '\u2013');
    return new String(plain);
  }

  /** A browser knows more signs that end a line. */
  boolean endsLine(char c) {
    return c == '\n' || this == PAGE && "\r\u2028\u2029".indexOf(c) >= 0;
  }

  /**
   * To a shell and to a directory all signs of other languages are letters, such as the apostrophe that phones write. The shells of
   * Windows take some of their blanks for a blank.
   */
  boolean inWord(char c) {
    boolean isForeign = c > '~' && (this == LDAP || this == SHELL || use == Use.COMMANDS && !Character.isSpaceChar(c) && !Character.isISOControl(c));
    return Part.isWordCharacter(c) || wordExtras.indexOf(c) >= 0 || isForeign;
  }
}
