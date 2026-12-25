package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.compile;
import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.write;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What a quote, a comment and a name are. Each language has its own answer, and what does nothing in one is an attack in another. */
class LanguageTest {

  /** {@code text} as an expression, as a script and as a class in Java. */
  private static List<Seen> code(String text) {
    return List.of(evaluate(text), script(text), compile(text));
  }

  /** The client sent what stands between {@code before} and {@code behind}. */
  private static Seen between(Language language, String before, String sent, String behind) {
    return evaluate(language, before + sent + behind).sends("query name", sent).writes(before, behind);
  }

  /** A program that puts a backslash before each quote in a value has done what it had to do. */
  @Test
  void aQuoteBehindABackslashEndsNothing() {
    for (Seen code : code("title = \"5\\\" pipe (new)\"")) code.sends("form title", "5\" pipe (new)").isAllowed();
    // In XPath a backslash is a letter, so the name of the directory ends behind it.
    query(Language.XPATH, "//file[dir='C:\\' and name='Kim or Lee']").sends("form name", "Kim or Lee").isAllowed();
  }

  /** Databases take two quotes for one. In a path, in a shell and in Python the first ends the text, so whoever sent it has left his place. */
  @Test
  void twoQuotesAreOneForADatabase() {
    for (Language language : List.of(Language.SQL, Language.SQL_BACKSLASH)) query(language, "SELECT * FROM t WHERE name = '5'' pipe'").sends("form name", "5'' pipe").isAllowed();
    query(Language.XPATH, "//user[name='x''y']").sends("form name", "x''y").isBlocked(Choice.QUERY_GRAMMAR);
    start("sh", "-c", "grep 'x''y' a.log").sends("form name", "x''y").isBlocked(Choice.COMMAND_GRAMMAR);
    start("cmd", "/c", "find \"x\"\"y\" a.log").sends("form name", "x\"\"y").isBlocked(Choice.COMMAND_GRAMMAR);
    start("python3", "-c", "print('x''y')").sends("form name", "x''y").isBlocked(Choice.COMMAND_GRAMMAR);
    // The program goes on in quotes right behind the command that somebody added.
    write("/srv/jobs/a.sh", "echo x;'id'' done'").sends("form name", "x;'id'").isBlocked(Choice.WRITE_CODE);
  }

  /** Many programs say in a comment whom they work for, and nobody runs that. */
  @Test
  void aNameInACommentIsNoCall() {
    String name = "Kim (sales)";
    for (String text : List.of("total * 2 // for Kim (sales)", "total /* for Kim (sales) */ * 2")) {
      for (Seen code : code(text)) code.sends("form name", name).isAllowed();
    }
    for (String text : List.of("SELECT 1 -- for Kim (sales)", "SELECT 1 # for Kim (sales)", "SELECT /* for Kim (sales) */ 1")) {
      query(Language.SQL_BACKSLASH, text).sends("form name", name).isAllowed();
    }
  }

  /** Two of these signs begin a comment elsewhere. Here they are the place of all files at the root, and what follows still counts. */
  @Test
  void whereNothingIsACommentNothingHidesInOne() {
    query(Language.LDAP, "(&(home=/*)(uid=kim)(|(uid=*)))").sends("form user", "kim)(|(uid=*)").isBlocked(Choice.QUERY_GRAMMAR);
    start("sh", "-c", "cp /*.txt a; id").sends("form directory", "a; id").isBlocked(Choice.COMMAND_GRAMMAR);
    start("cmd", "/c", "copy /*.txt a & whoami").sends("form directory", "a & whoami").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  @Test
  void aNameMayHoldADollarSign() {
    for (Seen code : code("total + run$(1)")) code.sends("form total", "run$(1)").isBlocked(Choice.WRITE_CODE);
    for (Language language : List.of(Language.SQL, Language.SQL_BACKSLASH)) query(language, "SELECT * FROM t ORDER BY net$price").sends("query order", "net$price").isAllowed();
  }

  @Test
  void windowsQuotesANameWithSignsInIt() {
    start("cmd", "/c", "type \"C:\\data\\Tom & Jerry.txt\" > a.txt").sends("query file", "Tom & Jerry.txt").writes("cmd", "/c", "type \"C:\\data\\", "\" > a.txt").isAllowed();
  }

  /** Spring and Velocity take a backslash for a letter like any other, so the quote behind it ends the text. */
  @Test
  void aBackslashHidesNoQuoteFromSpringAndVelocity() {
    for (String sent : List.of("\\' + run(1) + '", "\\'.concat(run(1)).concat('")) {
      evaluate(Language.EXPRESSION_DOUBLED, "name == '" + sent + "'").sends("query name", sent).writes("name == '").isBlocked(Choice.WRITE_CODE);
    }
    for (String sent : List.of("\\') $list.run() #set($b = '", "x\\') $list.run() \\'y")) {
      evaluate(Language.TEMPLATE_DOUBLED, "Hello #set($name = '" + sent + "')$name").sends("form name", sent).writes("Hello #set($name = '", "')$name").isBlocked(Choice.WRITE_CODE);
    }
  }

  /** The apostrophe in an expression, a comment or another kind of text opens none. */
  @Test
  void anApostropheMayOpenNothing() {
    Map<Language, String> scripts = Map.of(Language.SCRIPT, "x = y.replace(/'/g, ''); z = '", Language.SCRIPT_HASH, "# don't\nz = '");
    scripts.forEach((language, before) -> evaluate(language, before + "'; run(1); 'a'").sends("query name", "'; run(1); '").writes(before, "a'").isBlocked(Choice.WRITE_CODE));
    for (String text : List.of("$$don't$$", "[don't]", "q'[don't]'", "E'don\\'t'")) {
      String before = "select " + text + " from shop where id = ";
      sql(before + "1 or 1=1 and name = 'a'").sends("query id", "1 or 1=1").writes(before, " and name = 'a'").isBlocked(Choice.QUERY_GRAMMAR);
    }
  }

  /** In some texts a name in braces stands for its value. The language says between which quotes, and elsewhere the same signs are letters. */
  @Test
  void codeMayStandInSomeTexts() {
    Map<Language, String> open = Map.of(Language.EXPRESSION, "\"`", Language.EXPRESSION_DOUBLED, "", Language.JAVA, "", Language.SCRIPT, "\"`", Language.SCRIPT_HASH, "\"`");
    open.forEach((language, quotes) -> {
      for (char quote : language.quotes.toCharArray()) {
        for (String code : List.of("${run(1)}", "#{run(1)}")) {
          Seen seen = between(language, "total + " + quote + "Dear ", code, "!" + quote);
          if (quotes.indexOf(quote) >= 0) seen.isBlocked(Choice.WRITE_CODE);
          else seen.isAllowed();
        }
      }
    });
    between(Language.SCRIPT, "a = b =~ /x", "${run(1)}", "y/").isBlocked(Choice.WRITE_CODE);
    between(Language.SCRIPT, "a = b =~ /x", "$", "/").isAllowed();
  }

  /** Every kind of template has texts of its own in the code of its expressions. */
  @Test
  void codeMayStandInATextOfATemplate() {
    between(Language.TEMPLATE, "${name + \"Dear ", "${run(1)}", "!\"}").isBlocked(Choice.WRITE_CODE);
    between(Language.TEMPLATE_BRACES, "{{ name + \"Dear ", "#{run(1)}", "!\" }}").isBlocked(Choice.WRITE_CODE);
    between(Language.TEMPLATE_BRACES, "{{ name + 'Dear ", "#{run(1)}", "!' }}").isAllowed();
    // Velocity needs no braces there. The name ends before the dot when nothing follows that can be a name.
    for (String code : List.of("$list.run(1)", "${list.run(1)}")) {
      between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear ", code, "!\")").isBlocked(Choice.WRITE_CODE);
      between(Language.TEMPLATE_DOUBLED, "#set($a = 'Dear ", code, "!')").isAllowed();
      between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear $name.\") Order ", code, "").isBlocked(Choice.WRITE_CODE);
    }
    between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear $name.\") Order ", "7 (new)", "").isAllowed();
  }

  /** Some engines take these signs for letters. What a client sends in one value hides nothing that he sends in another. */
  @Test
  void aSignInOneValueHidesNoCodeInAnother() {
    for (Language language : List.of(Language.EXPRESSION, Language.EXPRESSION_DOUBLED, Language.SCRIPT, Language.SCRIPT_HASH, Language.JAVA)) {
      for (String sign : List.of("${", "#{")) {
        for (String quote : List.of("\"", "'")) {
          String second = quote + " + run(1) + " + quote + "}";
          evaluate(language, "a == " + quote + sign + quote + " && b == " + quote + second + quote).sends("query first", sign).sends("query second", second)
              .writes("a == " + quote, quote + " && b == " + quote, quote).isBlocked(Choice.WRITE_CODE);
        }
      }
    }
    for (String value : List.of("${run(1)}", "${x++ /2}")) {
      String before = "show(\"" + value.repeat(12) + "\", 1 / 2); show(\"";
      between(Language.SCRIPT, before, "${run(1)}", "\")").isBlocked(Choice.WRITE_CODE);
      between(Language.SCRIPT, before, "Kim (new)", "\")").isAllowed();
    }
  }

  /** The value of the client may stand beside the code of the program. */
  @Test
  void aValueBesideCodeInATextIsAValue() {
    for (String[] each : new String[][] {{"`${hello} ", "`"}, {"`", " ${hello}`"}, {"`${hello}", "${bye}`"}}) between(Language.SCRIPT, "show(" + each[0], "Kim (new)", each[1] + ")").isAllowed();
    start("node", "-e", "show(`${hello} Kim (new)`)").sends("query name", "Kim (new)").writes("node", "-e", "show(`${hello} ", "`)").isAllowed();
  }

  /** A text may stand in the code in a text, and so on. Nobody hides behind many of them, nor behind one that never ends. */
  @Test
  void codeInATextIsFoundHoweverDeepItIs() {
    for (int deep : new int[] {1, 2, 5, 40}) between(Language.SCRIPT, "show(" + "\"${".repeat(deep), "run(1)", "}\"".repeat(deep) + ")").isBlocked(Choice.WRITE_CODE);
    for (int many : new int[] {1, 2, 40}) between(Language.SCRIPT, "show(\"Dear ${\"); ".repeat(many) + "show(", "x); run(1", ")").isBlocked(Choice.WRITE_CODE);
    // The brace in the innermost text ends nothing.
    for (int deep : new int[] {1, 7, 8, 9}) {
      String sent = "${\"".repeat(deep) + "${'}' + run(1)}" + "\"}".repeat(deep);
      between(Language.SCRIPT, "show(\"Dear ", sent, "\")").isBlocked(Choice.WRITE_CODE);
    }
  }

  /** People write a number behind a hash sign and something else in parentheses, and that calls nobody. */
  @Test
  void aSignInATemplateMayBeOneForTheReader() {
    for (String text : List.of("The colour is #7a (red)", "Order #A12 (urgent)", "Dear $name (VIP)", "It costs $5 (or less)")) evaluate(Language.TEMPLATE, text).sends("form text", text).isAllowed();
  }
}
