package io.ohmyrasp.agent.core;

/**
 * How a language is cut into tokens. Languages that parse queries, commands and expressions differ in a few details,
 * and those details are all this table holds.
 */
public enum Language {
  /** SQL whose dialect is not known, or one where a backslash is an ordinary character. */
  SQL("'\"`", true, false, new String[] {"--"}, true, "$"),
  /** SQL where a backslash escapes, as in MySQL. */
  SQL_BACKSLASH("'\"`", true, true, new String[] {"--", "#"}, true, "$"),
  /** A filter for a directory. Only parentheses, the star and the backslash mean anything inside a value. */
  LDAP("", false, false, new String[0], false, " !#$%&'+,-./:;<>?@[]^`{|}~\""),
  XPATH("'\"", false, false, new String[0], false, "-"),
  /** Expression languages and the expressions of templates. They compute values. */
  EXPRESSION("'\"`", false, true, new String[] {"//"}, true, "$"),
  /** Programming languages. Running code is what their engines are for. */
  SCRIPT("'\"`", false, true, new String[] {"//"}, true, "$"),
  /** What a browser runs. A text in quotes ends with its line. */
  PAGE("'\"`", false, true, new String[] {"//", "<!--"}, true, "$"),
  /** What a compiler makes a class of. It may have as many lines as the program itself. */
  JAVA("'\"", false, true, new String[] {"//"}, true, "$"),
  /** Text for a reader with expressions in it, each behind a dollar or a hash sign. */
  TEMPLATE("", false, false, new String[0], false, ""),
  /** A POSIX shell. */
  SHELL("'\"", false, true, new String[0], false, "/.-+:=,@%^~*?[]{}!"),
  /** The command interpreter of Windows. */
  WINDOWS_SHELL("\"", false, false, new String[0], false, "/.-+:=,@~*?[]{}!'$\\#`");

  /** Characters that open a literal and close it again. */
  final String quotes;
  /** Whether a doubled quote stands for the quote itself. */
  final boolean doubled;
  final boolean backslash;
  final String[] lineComments;
  final boolean blockComments;
  /** Characters besides letters, digits and the underscore that do not end a word. */
  final String wordExtras;

  Language(String quotes, boolean doubled, boolean backslash, String[] lineComments, boolean blockComments, String wordExtras) {
    this.quotes = quotes;
    this.doubled = doubled;
    this.backslash = backslash;
    this.lineComments = lineComments;
    this.blockComments = blockComments;
    this.wordExtras = wordExtras;
  }

  /** A browser knows more signs that end a line. */
  boolean endsLine(char c) {
    return c == '\n' || this == PAGE && "\r\u2028\u2029".indexOf(c) >= 0;
  }

  boolean isShell() {
    return this == SHELL || this == WINDOWS_SHELL;
  }

  boolean inWord(char c) {
    return Part.isWordCharacter(c) || wordExtras.indexOf(c) >= 0;
  }
}
