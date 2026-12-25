package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.compile;
import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.query;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.start;
import static io.ohmyrasp.agent.core.Seen.write;

import java.util.List;
import org.junit.jupiter.api.Test;

/** What a quote, a comment and a name are. Each language has its own answer, and what does nothing in one is an attack in another. */
class LanguageTest {

  /** {@code text} as an expression, as a script and as a class in Java. */
  private static List<Seen> code(String text) {
    return List.of(evaluate(text), script(text), compile(text));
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
    start("python3", "-c", "print('x''y')").sends("form name", "x''y").isBlocked(Choice.START_PROGRAM);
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
}
