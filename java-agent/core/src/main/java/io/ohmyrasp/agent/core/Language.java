package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * How a language is cut into tokens. Languages that parse queries, commands and expressions differ in a few details,
 * and those details are all this table holds.
 */
public enum Language {
  /** SQL whose dialect is not known, or one where a backslash is an ordinary character. */
  SQL(Use.VALUES, "'\"`", List.of(""), true, false, new String[] {"--"}, true, "$"),
  /** SQL where a backslash escapes, as in MySQL. */
  SQL_BACKSLASH(Use.VALUES, "'\"`", List.of(""), true, true, new String[] {"--", "#"}, true, "$"),
  /** A filter for a directory. Only parentheses, the star and the backslash mean anything inside a value. */
  LDAP(Use.VALUES, "", List.of(""), false, false, new String[0], false, " !#$%&'+,-./:;<>?@[]^`{|}~\""),
  XPATH(Use.VALUES, "'\"", List.of(""), false, false, new String[0], false, "-"),
  /** Expression languages. They compute values. */
  EXPRESSION(Use.VALUES, "'\"`", List.of("`", "\""), false, true, new String[] {"//"}, true, "$"),
  /** Expressions that write a quote twice and take a backslash for a letter, as in Spring. */
  EXPRESSION_DOUBLED(Use.VALUES, "'\"", List.of(""), true, false, new String[0], false, "$"),
  /** Programming languages. Running code is what their engines are for. Code may stand between backquotes, or in double quotes as in Groovy. */
  SCRIPT(Use.LINES, "'\"`", List.of("`", "\"/"), false, true, new String[] {"//"}, true, "$"),
  /** Those in which a hash sign begins a comment, as in Python, which has no code in texts, and Ruby, which has. */
  SCRIPT_HASH(Use.LINES, "'\"`", List.of("", "\"`/"), false, true, new String[] {"#"}, false, "$"),
  /** What a browser runs. A text in quotes ends with its line. */
  PAGE(Use.PAGE, "'\"`", List.of(""), false, true, new String[] {"//", "<!--"}, true, "$"),
  /** What a compiler makes a class of. It may have as many lines as the program itself. */
  JAVA(Use.LINES, "'\"", List.of(""), false, true, new String[] {"//"}, true, "$"),
  /** Text for a reader with expressions in it, each behind a dollar or a hash sign, or in a tag such as {@code <% %>}. */
  TEMPLATE(EXPRESSION, List.of("", "'\"`"), "${", "#{", "$!{", "<%", "$", "$!", "#", "#@"),
  /** The same with the other kind of expressions, as in Velocity. A text in double quotes is a template of its own there. */
  TEMPLATE_DOUBLED(EXPRESSION_DOUBLED, List.of("\""), "${", "$!{", "$", "$!", "#", "#@"),
  /** Text with expressions in two braces, as in Pebble and Handlebars. */
  TEMPLATE_BRACES(EXPRESSION, List.of("", "\""), "{{", "{%"),
  /** Text with expressions behind an at sign. */
  TEMPLATE_AT(EXPRESSION, List.of(""), "@{", "@"),
  /** A POSIX shell. */
  SHELL(Use.COMMANDS, "'\"", List.of("\""), false, true, new String[] {"#"}, false, "/.-+:=,@%^~*?[]{}!"),
  POWERSHELL(Use.COMMANDS, "'\"", List.of("\""), true, false, new String[] {"#"}, false, "/.-+:=,@%^~*?[]{}!\\"),
  /** The command interpreter of Windows. */
  WINDOWS_SHELL(Use.COMMANDS, "\"", List.of(""), false, false, new String[0], false, "/.-+:=,@~*?[]{}!'$\\#`");

  /** What a text in the language is: something with values in it, the lines of a program, commands, text for a reader, or a script in a page. */
  enum Use { VALUES, LINES, COMMANDS, TEXT, PAGE }

  final Use use;
  /** Characters that open a literal and close it again. */
  final String quotes;
  /**
   * Those between which code may stand, as in {@code "Hello ${name}"}. A pattern stands between slashes. Engines differ in
   * this, so there may be more than one answer. Then a text is read in each of these ways.
   */
  final List<String> expands;
  /** Whether a doubled quote stands for the quote itself. */
  final boolean doubled;
  final boolean backslash;
  final String[] lineComments;
  final boolean blockComments;
  /** Characters besides letters, digits and the underscore that do not end a word. */
  final String wordExtras;
  /** What the expressions in a text are written in, and what may stand in front of one. */
  final Language code;
  final String[] signs;

  Language(Use use, String quotes, List<String> expands, boolean doubled, boolean backslash, String[] lineComments, boolean blockComments, String wordExtras) {
    this.use = use;
    this.quotes = quotes;
    this.expands = expands;
    this.doubled = doubled;
    this.backslash = backslash;
    this.lineComments = lineComments;
    this.blockComments = blockComments;
    this.wordExtras = wordExtras;
    this.code = this;
    this.signs = new String[0];
  }

  Language(Language code, List<String> expands, String... signs) {
    this.use = Use.TEXT;
    this.quotes = code.quotes;
    this.expands = expands;
    this.doubled = code.doubled;
    this.backslash = code.backslash;
    this.lineComments = code.lineComments;
    this.blockComments = code.blockComments;
    this.wordExtras = code.wordExtras;
    this.code = code;
    this.signs = signs;
  }

  /** Whether running code is what an engine for the language is there for. Whoever wrote a text in it may have asked for that. */
  public boolean isScript() {
    return this == SCRIPT || this == SCRIPT_HASH;
  }

  /** A browser knows more signs that end a line. */
  boolean endsLine(char c) {
    return c == '\n' || this == PAGE && "\r\u2028\u2029".indexOf(c) >= 0;
  }

  boolean inWord(char c) {
    return Part.isWordCharacter(c) || wordExtras.indexOf(c) >= 0;
  }
}
