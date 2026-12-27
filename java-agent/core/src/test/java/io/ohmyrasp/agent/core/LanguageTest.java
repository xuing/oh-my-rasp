package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.compile;
import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.show;
import static io.ohmyrasp.agent.core.Seen.sql;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.write;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** What a quote, a comment and a name are. Each language has its own answer, and what does nothing in one is an attack in another. */
class LanguageTest {

  /** {@code text} as an expression, as a script, as one for a browser or a server, and as a class in Java. */
  private static List<Seen> code(String text) {
    return List.of(evaluate(text), script(text), evaluate(Language.JAVASCRIPT, text), compile(text));
  }

  /** The client sent what stands between {@code before} and {@code behind}. */
  private static Seen between(Language language, String before, String sent, String behind) {
    return evaluate(language, before + sent + behind).sends("query name", sent).writes(before, behind);
  }

  /** The same in a script of a page that a browser shows. */
  private static Seen shown(String before, String sent, String behind) {
    return show("<script>" + before + sent + behind + "</script>").sends("parameter q", sent);
  }

  /** A program that puts a backslash before each quote in a value has done what it had to do. */
  @Test
  void aQuoteBehindABackslashEndsNothing() {
    for (Seen code : code("title = \"5\\\" pipe (new)\"")) code.sends("form title", "5\" pipe (new)").isAllowed();
    // In XPath a backslash is a letter, so the name of the directory ends behind it.
    query(Language.XPATH, "//file[dir='C:\\' and name='Kim or Lee']").sends("form name", "Kim or Lee").isAllowed();
  }

  /** Expressions in a template and Python do the same. Spring and the two shells of Windows take a backslash for a letter. */
  @Test
  void aBackslashMeansWhatTheLanguageSays() {
    between(Language.SCRIPT_HASH, "title = '", "Kim\\'s (new) shop", "'").isAllowed();
    between(Language.TEMPLATE, "Dear ${name + '", "Kim\\'s (new) shop", "'}").isAllowed();
    between(Language.TEMPLATE_BRACES, "Dear {{ name + '", "Kim\\'s (new) shop", "' }}").isAllowed();
    between(Language.TEMPLATE_AT, "Dear @{name + '", "Kim\\'s (new) shop", "'}").isAllowed();
    start("powershell", "-Command", "Copy-Item 'C:\\data\\' 'D:\\Tom & Jerry' -Force").sends("form name", "Tom & Jerry").writes("powershell", "-Command", "Copy-Item 'C:\\data\\' 'D:\\", "' -Force").isAllowed();
    start("cmd", "/c", "copy \"C:\\data\\\" \"D:\\Tom & Jerry\" /y").sends("form name", "Tom & Jerry").writes("cmd", "/c", "copy \"C:\\data\\\" \"D:\\", "\" /y").isAllowed();
  }

  /** One of the shells of Windows has a sign of its own for that, except between single quotes. */
  @Test
  void aDatabaseIsAskedInTwoOfThem() {
    for (Language language : Language.values()) assertEquals(language.name().startsWith("SQL"), language.isSql(), language.name());
  }

  @Test
  void aBackquoteEscapesInOneShell() {
    start("powershell", "-Command", "Get-Item \"D:\\5`\" pipe & more\"").sends("form name", "5\" pipe & more").writes("powershell", "-Command", "Get-Item \"D:\\", "\"").isAllowed();
    start("powershell", "-Command", "Get-Item 'D:\\5`' & calc").sends("form name", "5`' & calc").isBlocked(Choice.COMMAND_GRAMMAR);
    start("powershell", "-Command", "whoa`mi").sends("form name", "whoa`mi").writes("powershell", "-Command").isBlocked(Choice.RUN_SCRIPT);
    start("powershell", "-Command", "dir; whoa`mi").sends("form name", "whoa`mi").writes("powershell", "-Command", "dir; ").isBlocked(Choice.RUN_SCRIPT);
  }

  /** Databases take two quotes for one. In a path, in a shell and in Python the first ends the text, so whoever sent it has left his place. */
  @Test
  void twoQuotesAreOneForADatabase() {
    for (Language language : List.of(Language.SQL, Language.SQL_BACKSLASH)) query(language, "SELECT * FROM t WHERE name = '5'' pipe'").sends("form name", "5'' pipe").isAllowed();
    query(Language.XPATH, "//user[name='x''y']").sends("form name", "x''y").isBlocked(Choice.QUERY_GRAMMAR);
    start("sh", "-c", "grep 'x''y' a.log").sends("form name", "x''y").isBlocked(Choice.COMMAND_GRAMMAR);
    start("cmd", "/c", "find \"x\"\"y\" a.log").sends("form name", "x\"\"y").isBlocked(Choice.COMMAND_GRAMMAR);
    start("python3", "-c", "print('x''y')").sends("form name", "x''y").isBlocked(Choice.COMMAND_GRAMMAR);
    // Spring, Velocity and PowerShell do as databases do.
    between(Language.EXPRESSION_DOUBLED, "name == '", "O''Neill (new)", "'").isAllowed();
    between(Language.TEMPLATE_DOUBLED, "#set($name = '", "O''Neill (new)", "')$name").isAllowed();
    start("powershell", "-Command", "Get-Item 'O''Neill & Sons' -Force").sends("form name", "O''Neill & Sons").writes("powershell", "-Command", "Get-Item '", "' -Force").isAllowed();

    // The program goes on in quotes right behind the command that somebody added.
    write("/srv/jobs/a.sh", "echo x;'id'' done'").sends("form name", "x;'id'").isBlocked(Choice.WRITE_CODE);
  }

  /** In a program a text may stand between three quotes, and then one or two in it end nothing. To all others two of them are a text without letters. */
  @Test
  void aTextMayStandBetweenThreeQuotes() {
    Map<Language, String> quotes = Map.of(Language.SCRIPT, "'", Language.SCRIPT_HASH, "'", Language.JAVA, "\"");
    quotes.forEach((language, quote) -> {
      String three = quote.repeat(3);
      String before = "title = " + three + "\nThe " + quote + "big" + quote + " shop of ";
      between(language, before, "Kim (" + quote.repeat(2) + "new" + quote.repeat(2) + ")", three).isAllowed();
      between(language, before, three + "; run(1); " + three, " and others" + three).isBlocked(Choice.WRITE_CODE);
    });
    for (Language language : List.of(Language.SQL, Language.SQL_BACKSLASH)) {
      query(language, "SELECT * FROM t WHERE name = '''a' or 1=1 -- '").sends("form name", "''a' or 1=1 -- ").isBlocked(Choice.QUERY_GRAMMAR);
    }
    query(Language.XPATH, "//user[name='''a' or 'b'='b']").sends("form name", "''a' or 'b'='b").isBlocked(Choice.QUERY_GRAMMAR);
    for (Language language : List.of(Language.EXPRESSION, Language.EXPRESSION_DOUBLED)) between(language, "name == '", "''a' + run(1) + '", "'").isBlocked(Choice.WRITE_CODE);
  }

  /** A slash may divide, and what stands between two of them is code then. */
  @Test
  void nothingHidesBetweenTwoDivisions() {
    for (String half : List.of("total / 2", "lowercase / 2", "(a + b) / 2", "a[0] / 2", "list.sum { it.size } / 2", "a++ / 2", "a-- / 2", "7 / 2", "'7' / 2")) {
      between(Language.SCRIPT, "half = " + half + " + ", "run(1)", " / 3").isBlocked(Choice.WRITE_CODE);
    }
  }

  /** Or it begins a pattern, and a quote in one opens no text. A slash between brackets does not end it. */
  @Test
  void aQuoteInAPatternOpensNothing() {
    for (String before : List.of("a = b.replace(/'/g, ''); ", "a = b.split(',', /'/); ", "a = /'/; ", "a = { quote: /'/ }; ", "a = [/'/]; ", "a = !/'/.test(b); ", "a = b && /'/.test(b); ", "a = b || /'/.test(b); ",
        "a = b ? /'/ : 7; ", "if (b) { /'/.test(b) }; ", "b(); /'/.test(b); ", "a = b =~ /'/; ", "a = b.find(c => /'/.test(c)); ", "a << /'/; ", "a = b + /'/; ", "a = b - /'/; ", "/'/.test(b); ",
        "function c(b) { return /'/.test(b) } ", "switch (b) { case /'/: a = 7 } ", "a = [\n" + " ".repeat(40) + "/'/]; ", "a = b.replace(/[/']/g, ''); ", "a = b.replace(/\\/'/g, ''); ", "a = b.replace(/[\\]/']/g, ''); ")) {
      between(Language.SCRIPT, before + "name = '", "Kim (new)", "'").isAllowed();
      between(Language.SCRIPT, before + "name = '", "'; run(1); '", "'").isBlocked(Choice.WRITE_CODE);
      shown(before + "name = '", "Kim (new)", "'").isAllowed();
      shown(before + "name = '", "'; run(1); '", "'").isBlocked(Choice.PAGE_GRAMMAR);
    }
  }

  /** We do not know every place where a pattern may stand. A quote in one that was not found opens nothing in the next line, because no text of a page goes on there. */
  @Test
  void aTextInAPageEndsWithItsLine() {
    for (String end : List.of("\n", "\r", "\r\n")) {
      String before = "if (a) /'/.test(b);" + end + "var q = '";
      shown(before, "Kim (new)", "';").isAllowed();
      shown(before, "'-run(1)-'", "';").isBlocked(Choice.PAGE_GRAMMAR);
    }
    // Between backquotes it does.
    shown("var a = `It's" + "\n", "Kim (new)", "`;").isAllowed();
    // Letters behind a pattern say how to compare, so this does not break the script as a word behind another text does.
    shown("var a = /", "x/g-run(1)-/", "/.test(b);").isBlocked(Choice.PAGE_GRAMMAR);
  }

  /** In Python a slash between names divides nothing and begins no pattern. */
  @Test
  void aSlashWithoutAnotherInItsLineBeginsNothing() {
    String before = "def ask(shop, /, name):\n  return name\nname = '";
    between(Language.SCRIPT_HASH, before, "Kim (new)", "' # 1/2").isAllowed();
    between(Language.SCRIPT_HASH, before, "'; run(1); '", "' # 1/2").isBlocked(Choice.WRITE_CODE);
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
    for (String text : List.of("start(); // for Kim (sales)\nend();", "start() /* for Kim (sales) */; end();", "<!-- for Kim (sales)\nstart(); end();")) show("<script>" + text + "</script>").sends("parameter q", name).isAllowed();
    for (String behind : List.of("", ";", "; ", " &", " |", "(")) {
      String before = "date" + behind + (behind.isEmpty() ? " " : "") + "# asked for by ";
      start("sh", "-c", before + name).sends("form name", name).writes("sh", "-c", before).isAllowed();
      start("powershell", "-Command", before + name).sends("form name", name).writes("powershell", "-Command", before).isAllowed();
    }
  }

  /** Two of these signs begin a comment elsewhere. Here they are the place of all files at the root, and what follows still counts. */
  @Test
  void whereNothingIsACommentNothingHidesInOne() {
    query(Language.LDAP, "(&(home=/*)(uid=kim)(|(uid=*)))").sends("form user", "kim)(|(uid=*)").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "(&(home=/x)(uid=*)(a=/)(mail=*))").sends("form home", "/x)(uid=*)(a=/").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "(uid=SHOP\\kim\\)").sends("form user", "SHOP\\kim\\").isBlocked(Choice.QUERY_GRAMMAR);
    query(Language.LDAP, "uid=SHOP\\").sends("form user", "SHOP\\").isAllowed();
    start("sh", "-c", "cat /srv/shop#1/a.txt; id").sends("form file", "a.txt; id").isBlocked(Choice.COMMAND_GRAMMAR);
    start("sh", "-c", "cp /*.txt a; id").sends("form directory", "a; id").isBlocked(Choice.COMMAND_GRAMMAR);
    start("cmd", "/c", "copy /*.txt a & whoami").sends("form directory", "a & whoami").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** Whoever may write a script may write a line of one. An engine for scripts is there to be asked in them, so nobody is refused only because we cannot read the login. */
  @Test
  void anEngineForTheScriptsOfBrowsersIsOneForScripts() {
    for (Language language : List.of(Language.SCRIPT, Language.JAVASCRIPT, Language.SCRIPT_HASH)) {
      evaluate(language, "var a = 1;\nshop.total = run(2);\nshow(a);").sends("form script", "shop.total = run(2);").byUser().isRecorded(Choice.WRITE_CODE);
      evaluate(language, "run(2)").sends("form script", "run(2)").isRecorded(Choice.WRITE_CODE);
    }
    evaluate(Language.JAVA, "run(2)").sends("form script", "run(2)").isBlocked(Choice.WRITE_CODE);
  }

  @Test
  void aNameMayHoldADollarSign() {
    for (Seen code : code("total + run$(1)")) code.sends("form total", "run$(1)").isBlocked(Choice.WRITE_CODE);
    for (Language language : List.of(Language.EXPRESSION_DOUBLED, Language.SCRIPT_HASH)) between(language, "total + ", "run$(1)", "").isBlocked(Choice.WRITE_CODE);
    shown("var total = '", "'-$(1)-'", "';").isBlocked(Choice.PAGE_GRAMMAR);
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
    for (String text : List.of("$$don't$$", "$a$5$$, don't$a$", "$$don't\ndo$$", "[don't]", "q'[don't]'", "q'(don't)'", "q'{don't}'", "Q'<don't>'", "q'!don't!'", "E'don\\'t'", "e'don''t \\' do'", "$$don't$$, $b$don't$$b$")) {
      String before = "select " + text + " from shop where id = ";
      sql(before + "1 or 1=1 and name = 'a'").sends("query id", "1 or 1=1").writes(before, " and name = 'a'").isBlocked(Choice.QUERY_GRAMMAR);
      sql(before + "7 and name = 'Kim or Lee'").sends("form name", "Kim or Lee").writes(before, "7 and name = '").isAllowed();
    }
    sql("select * from shop where name = $$Kim or Lee$$").sends("form name", "Kim or Lee").isAllowed();
    sql("select * from shop where name = $$Kim or Lee$$").sends("form name", "$$Kim or Lee$$").isAllowed();
    sql("select * from shop where name = $$Kim$$ or 1=1 or name = $$$$").sends("form name", "Kim$$ or 1=1 or name = $$").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Behind a word, or with quotes at once, brackets stand around a list. A bracket in one of its values does not end it. */
  @Test
  void aListInBracketsIsNoName() {
    for (String[] list : new String[][] {{"array['", "']"}, {"array[lower('", "')]"}, {"['", "']"}, {"array[name, '", "']"}}) {
      String before = "select * from shop where tags = " + list[0];
      sql(before + "x]" + list[1] + " and name = 'Kim or Lee'").sends("query tag", "x]").sends("form name", "Kim or Lee").isAllowed();
      sql(before + "x]" + list[1] + " and id = 1 or 1=1 and name = 'a'").sends("query tag", "x]").sends("query id", "1 or 1=1").isBlocked(Choice.QUERY_GRAMMAR);
    }
    sql("select [name, 'x', sleep(5), 'y'] from shop").sends("query tag", "x', sleep(5), 'y").isBlocked(Choice.QUERY_GRAMMAR);
  }

  /** Looking for the end of each would keep us busy for minutes. */
  @Test
  void nobodyKeepsUsBusyWithTextsThatDoNotEnd() {
    String names = IntStream.range(0, 100_000).mapToObj(i -> "$a" + i + "$ ").collect(Collectors.joining());
    for (String text : List.of(names, "q'a b ".repeat(100_000), "[a ".repeat(100_000))) IndexTest.assertQuick(text.substring(0, 6), () -> Tokens.read(text, Language.SQL));
    for (String text : List.of("=/[".repeat(100_000), "`${".repeat(300_000), "`${` ".repeat(100_000))) IndexTest.assertQuick(text.substring(0, 6), () -> Tokens.read(text, Language.SCRIPT));
  }

  /** What begins like such a text and has no end is none. */
  @Test
  void aTextWithoutAnEndHidesNothing() {
    for (String text : List.of("$$", "$a$", "q'[", "E'", "[don't")) {
      for (int many : new int[] {1, 7, 8, 9, 20}) {
        String sent = (text + " ").repeat(many) + "or 1=1";
        sql("select * from shop where id = " + sent).sends("query id", sent).isBlocked(Choice.QUERY_GRAMMAR);
      }
    }
    for (String text : List.of("$$", "$a$", "$a$ $b$", "$1", "[don]")) sql("select * from shop where note = '" + text + "' and id = 7").sends("form note", text).isAllowed();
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
    // Most signs in a text begin no code, and a text may end before the code in it does.
    between(Language.SCRIPT, "show(`It costs $5. ", "Kim (new)", "`)").isAllowed();
    between(Language.SCRIPT, "sign = \"${\"; name = \"", "Kim (new)", "\"").isAllowed();
  }

  /** Every kind of template has texts of its own in the code of its expressions. */
  @Test
  void codeMayStandInATextOfATemplate() {
    between(Language.TEMPLATE, "${name + \"Dear ", "${run(1)}", "!\"}").isBlocked(Choice.WRITE_CODE);
    between(Language.TEMPLATE, "#{'Dear ", "#{run(1)}", "!'}").isBlocked(Choice.WRITE_CODE);
    between(Language.TEMPLATE_BRACES, "{{ name + \"Dear ", "#{run(1)}", "!\" }}").isBlocked(Choice.WRITE_CODE);
    between(Language.TEMPLATE_BRACES, "{{ name + 'Dear ", "#{run(1)}", "!' }}").isAllowed();
    // Velocity needs no braces there. The name ends before the dot when nothing follows that can be a name.
    for (String code : List.of("$list.run(1)", "${list.run(1)}")) {
      between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear ", code, "!\")").isBlocked(Choice.WRITE_CODE);
      between(Language.TEMPLATE_DOUBLED, "#set($a = 'Dear ", code, "!')").isAllowed();
      between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear $name.\") Order ", code, "").isBlocked(Choice.WRITE_CODE);
    }
    between(Language.TEMPLATE_DOUBLED, "#set($a = \"Dear $name.\") Order ", "7 (new)", "").isAllowed();
    // An exclamation mark says that nothing shall be shown for a name without a value, and an at sign that a text follows.
    for (String code : List.of("$!list.run(1)", "$!{list.run(1)}", "#@show(list.run(1)) here #end")) for (Language language : List.of(Language.TEMPLATE, Language.TEMPLATE_DOUBLED)) between(language, "Dear ", code, "").isBlocked(Choice.WRITE_CODE);
    // A tag ends with two signs, and one of them alone compares.
    between(Language.TEMPLATE, "Dear <%= size > 7 ? \"many\" : ", "run(1)", " %>").isBlocked(Choice.WRITE_CODE);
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
    start("node", "-e", "show(`Kim (new) ${hello}`)").sends("query name", "Kim (new)").writes("node", "-e", "show(`", " ${hello}`)").isAllowed();
    start("powershell", "-Command", "Write-Output \"Dear $(id) and others\"").sends("form name", "$(id)").isBlocked(Choice.COMMAND_GRAMMAR);
  }

  /** A text may stand in the code in a text, and so on. Nobody hides behind many of them, nor behind one that never ends. */
  @Test
  void codeInATextIsFoundHoweverDeepItIs() {
    for (int deep : new int[] {1, 2, 5, 7, 8, 9, 40}) {
      for (String before : List.of("", "\"Dear \" + ")) between(Language.SCRIPT, "show(" + "\"${".repeat(deep) + before, "run(1)", "}\"".repeat(deep) + ")").isBlocked(Choice.WRITE_CODE);
    }
    for (int many : new int[] {1, 2, 7, 8, 9, 40}) {
      for (String quote : List.of("\"", "`")) {
        String before = ("show(" + quote + "Dear ${" + quote + "); ").repeat(many);
        between(Language.SCRIPT, before + "show(", "x); run(1", ")").isBlocked(Choice.WRITE_CODE);
        between(Language.SCRIPT, before + "show(" + quote, "${run(1)}", quote + ")").isBlocked(Choice.WRITE_CODE);
      }
    }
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
