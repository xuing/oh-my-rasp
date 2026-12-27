package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Whoever may type statements may type any. So everything that programs have asked in the recordings is typed here by somebody who was let
 * in, and a tool runs it as it is or with something of its own around it. Nobody has to call a table by an English name for that.
 */
class ConsoleTest {
  /** What a tool makes of a statement, and of one that gives an answer. */
  private static final List<String> TOOLS = List.of("§", "§\n", "/* report 42 */ §", "-- report 42\n§", "EXPLAIN §");
  private static final List<String> FOR_ANSWERS = List.of("§\nLIMIT 100", "SELECT * FROM (\n§\n) t LIMIT 5", "CREATE VIEW v AS §");
  /** A recording cuts what is longer. */
  private static final int CUT = 4000;

  /** The words of the language, in every place where one of the statements has them. */
  private static final Set<String> KEYWORDS = Set.copyOf(List.of(("select from where and or not in is null like between exists as on join left right inner outer full cross natural using group by having order asc desc nulls first last limit"
      + " offset fetch next rows row only union all distinct intersect except case when then else end insert into values update set delete merge matched create table alter drop truncate add column constraint primary key foreign"
      + " references unique index view if cascade restrict default check with recursive returning over partition window for share of nowait skip locked explain analyze show describe desc call use begin commit rollback start"
      + " transaction isolation level cast interval true false date time timestamp int integer bigint smallint varchar char text boolean numeric decimal double precision real float engine charset collate comment auto_increment"
      + " ignore duplicate conflict do nothing replace temporary temp to escape regexp rlike ilike any some lateral vacuum grant revoke lock tables after modify change rename identity bytea blob clob json jsonb uuid unsigned"
      + " character varying without zone language function alias pragma optimize refresh exec execute declare copy load kill").split(" ")));

  private static List<String> statements() throws IOException {
    var statements = new LinkedHashSet<String>();
    for (Path file : Mutation.recordings(Path.of("..", "corpus"))) Recording.read(file, line -> { if (line.operation() instanceof Query query && query.language().isSql()) statements.add(query.text()); });
    for (String line : PhrasesTest.lines("statements.txt")) statements.add(line.replace("\\n", "\n").replace("\\t", "\t"));
    // What runs code is for nobody, and a broken statement is none.
    statements.removeIf(text -> {
      Tokens tokens = Tokens.of(text, Language.SQL);
      return text.length() >= CUT || !tokens.areClosed(tokens.all()) || new Query(text, Language.SQL).runsCode() || !Query.isStatement(Index.fold(text), 0, text.length());
    });
    return new ArrayList<>(statements);
  }

  /** The statement with other names in it, each with as many letters. What stands in front of a bracket may be a function of the database. */
  private static String inAnotherScript(String text) {
    var out = new StringBuilder();
    int at = 0;
    for (Token token : Tokens.of(text, Language.SQL).list()) {
      String word = text.substring(token.from(), token.to());
      boolean isName = token.kind() == Kind.WORD && !KEYWORDS.contains(word.toLowerCase(Locale.ROOT)) && !text.startsWith("(", token.to());
      out.append(text, at, token.from()).append(isName ? word.chars().mapToObj(c -> String.valueOf(Character.isLetter(c) ? (char) (0x3042 + Character.toLowerCase(c) % 64) : (char) c)).collect(Collectors.joining()) : word);
      at = token.to();
    }
    return out.append(text.substring(at)).toString();
  }

  /** The code that engines have read in the recordings: scripts, expressions and templates. */
  private static List<Operation> code() throws IOException {
    var code = new LinkedHashSet<Operation>();
    for (Path file : Mutation.recordings(Path.of("..", "corpus"))) Recording.read(file, line -> { if (line.operation() instanceof Evaluate evaluated && !evaluated.text().isBlank() && evaluated.text().length() < CUT) code.add(evaluated); });
    return new ArrayList<>(code);
  }

  /** What a browser sends of a form. A script of the page writes the blanks in another way. */
  static final Map<String, UnaryOperator<String>> FORMS = Map.of(
      "a form", text -> "id=7&text=" + URLEncoder.encode(text, StandardCharsets.UTF_8) + "&limit=100",
      "a form that a script writes", text -> "id=7&text=" + URLEncoder.encode(text, StandardCharsets.UTF_8).replace("+", "%20").replace("%27", "'").replace("%28", "(").replace("%29", ")"),
      "JSON in a form", text -> "id=7&job=" + URLEncoder.encode(FormatTest.FORMATS.get("JSON").apply(text), StandardCharsets.UTF_8));

  private static Verdict typed(Operation operation, String place, String text) {
    var written = new Written();
    written.add(place, text);
    var request = new Request.Known(written.all(), Request.Caller.LET_IN, Request.From.FAR, false, false, 0, Request.Cause.THIS_SITE);
    return Judge.judge(new Observation.Known(operation, List.of(), Set.of(), request, null, List.of(), List.of(), false));
  }

  /** The program reads what he typed, and what else could be made of it has no author. */
  @Test
  void itDoesNotMatterHowHisBrowserSendsIt() throws IOException {
    var operations = new ArrayList<>(code());
    for (String statement : statements()) operations.add(new Query(statement.replace("\r\n", "\n"), Language.SQL));
    var refused = new ArrayList<String>();
    for (int i = 0; i < operations.size(); i += Broken.asked > 0 ? 11 : 1) {
      Operation operation = operations.get(i);
      String text = operation.texts().get(0);
      if (typed(operation, "parameter text", text).action() == Action.BLOCK) continue;
      FORMS.forEach((way, writes) -> {
        Verdict verdict = typed(operation, "form", writes.apply(text));
        if (verdict.action() == Action.BLOCK) refused.add(way + ": " + operation + "\n    for " + verdict.part());
      });
      FormatTest.FORMATS.forEach((way, writes) -> {
        // In a table a backslash is a letter, and we read it as JSON does.
        if (way.equals("CSV") && text.contains("\\")) return;
        Verdict verdict = typed(operation, "body", writes.apply(text));
        if (verdict.action() == Action.BLOCK) refused.add(way + ": " + operation + "\n    for " + verdict.part());
      });
    }
    assertEquals("", String.join("\n", refused.subList(0, Math.min(40, refused.size()))), refused.size() + " texts are refused");
  }

  @Test
  void whoeverWasLetInMayTypeWhateverAProgramAsks() throws IOException {
    var refused = new ArrayList<String>();
    List<String> statements = statements();
    // The mutation check asks about some of them.
    for (int i = 0; i < statements.size(); i += Broken.asked > 0 ? 7 : 1) {
      String statement = statements.get(i);
      for (String typed : List.of(statement, inAnotherScript(statement))) {
        var tools = new ArrayList<>(TOOLS);
        if (statement.trim().toLowerCase(Locale.ROOT).startsWith("select")) tools.addAll(FOR_ANSWERS);
        for (String tool : tools) {
          Verdict verdict = Seen.sql(tool.replace("§", typed)).sends("form sql", typed).writes(tool.split("§")).byUser().judged();
          if (verdict.action() == Action.BLOCK) refused.add(tool.replace("\n", "\\n").replace("§", typed) + "\n    for " + verdict.part());
        }
      }
    }
    assertEquals("", String.join("\n", refused.subList(0, Math.min(20, refused.size()))), refused.size() + " statements are refused");
    assertTrue(statements.size() > 1000, statements.size() + " statements");
  }
}
