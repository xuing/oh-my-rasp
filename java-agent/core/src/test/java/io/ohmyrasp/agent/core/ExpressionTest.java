package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.path;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.template;
import static io.ohmyrasp.agent.core.Seen.write;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What a client may write into an expression, a script or a template of the program. */
class ExpressionTest {

  @Test
  void aComparisonIsAQuestion() {
    for (String sign : new String[] {"==", "!=", "<=", ">=", "=~", "~=", "<", ">"}) evaluate("age " + sign + " 18").sends("query filter", "age " + sign + " 18").isAllowed();
    for (String text : new String[] {"admin=true", "admin = true", "new int[9]"}) evaluate(text).sends("query filter", text).isBlocked(Choice.WRITE_CODE);
    evaluate(" admin=true\n").sends("query filter", "admin=true").isBlocked(Choice.WRITE_CODE);
    // The last step of a path names something that belongs to the program.
    evaluate("find(user.admin=true)").sends("query filter", "user.admin=true").isBlocked(Choice.WRITE_CODE);
    evaluate("#vip=true, id != null").sends("query field", "vip=true, id").writes("#", " != null").isBlocked(Choice.WRITE_CODE);
    // Whoever ends a line has not written the next one.
    evaluate("x = kim; y = 2").sends("query name", "kim;").isAllowed();
  }

  /** Some words mean something to the language. Where the program expects a value, each of them is one. */
  @Test
  void anyWordIsAValue() {
    for (String word : new String[] {"new", "class", "true", "kim"}) {
      evaluate("state == " + word).sends("query state", word).writes("state == ").isAllowed();
      script("show(" + word + ")").sends("query state", word).writes("show(", ")").isAllowed();
    }
  }

  /** Scripts are made of the same few words. Whoever sent half of one has not sent most of it. Blanks do not count. */
  @Test
  void whatIsMostOfAScriptIsMoreThanHalf() {
    String half = "a.load(7) + ";
    script(half + "b.show(8);").sends("body", "The help says " + half + "and more.").isAllowed();
    script(half + "b.show(8) \n").sends("body", "The help says " + half + "and more.").isBlocked(Choice.WRITE_CODE);
  }

  /** The program cuts off the end of what it was sent. While more than three quarters are left, the script is still his. */
  @Test
  void aScriptThatWasCutIsStillTheClients() {
    String sent = "show(a.load(7))\nshow(b) ";
    for (int length : new int[] {23, 18}) script("a = 1; b = 2; c = 3; d = 4; " + sent.substring(0, length)).sends("body", sent).isBlocked(Choice.WRITE_CODE);
    script("a = 1; b = 2; c = 3; d = 4; " + sent.substring(0, 17)).sends("body", sent).isAllowed();
  }

  /** The program may take only a part of what it was sent, and build something longer around it. */
  @Test
  void aPieceOfWhatWasSentIsStillTheClients() {
    String call = "java.lang.Thread.sleep(9)";
    String sent = "0" + call + ".then(more)";
    evaluate("total > 100 && customer.city == 'Paris' && items.size > 3 && " + call).sends("query filter", sent).isBlocked(Choice.WRITE_CODE);
    path("//shop/country[@name = 'France']/city[@name = 'Paris']/street[" + call + "]").sends("query field", sent).isBlocked(Choice.WRITE_CODE);
  }

  @Test
  void aPieceOfAListIsStillTheClients() {
    evaluate("user.run(1)").sends("query fields", "name,run(1),city").isBlocked(Choice.WRITE_CODE);
  }

  /** A form holds the text as it was and as it shall be. */
  @Test
  void whoeverWasLetInMayChangeAnExpression() {
    evaluate("user.load(7) && user.check(8)").sends("form before", "user.load(7) && user.check(9)").sends("form text", "user.load(7) && user.check(8)").byUser()
        .isRecorded(Choice.WRITE_CODE);
  }

  @Test
  void aTypedScriptHasToEndWhereItsPlaceEnds() {
    String typed = "x = [1, 2]\nshow(x)";
    for (String text : new String[] {"import shop.Items\n" + typed, " " + typed + "\nclose()", "import shop.Items\n\t " + typed + " \n", typed + " "}) {
      script(text).sends("form script", typed).byUser().isRecorded(Choice.WRITE_CODE);
      script(text).sends("form script", typed + "\n").byUser().isRecorded(Choice.WRITE_CODE);
    }
    script("import shop.Items\n" + typed + "\nclose()").sends("form script", typed + "\n").byUser().isRecorded(Choice.WRITE_CODE);
    script("!" + typed).sends("form script", typed).byUser().isBlocked(Choice.WRITE_CODE);
    script("x = [\n1]; run(1); y = [2\n]").sends("form list", "1]; run(1); y = [2").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** As in NiFi, which puts its own imports before the script. What is sent with the script names a type of the same package. */
  @Test
  void whoeverNamesATypeDidNotWriteTheImportsOfTheProgram() {
    String imports = "import org.apache.nifi.components.*\nimport org.apache.nifi.flowfile.FlowFile\nimport org.apache.nifi.processor.*\nimport org.apache.nifi.processor.io.*\nimport org.apache.nifi.processors.script.*\n";
    String typed = "def file = session.get()\nif (file == null) return\nfile = session.putAttribute(file, 'greeting', \"it's open\")\nsession.transfer(file, REL_SUCCESS)";
    String body = "{\"component\": {\"type\": \"org.apache.nifi.processors.script.ExecuteScript\", \"bundle\": {\"group\": \"org.apache.nifi\"}, \"properties\": {\"Script Body\": \""
        + typed.replace("\"", "\\\"").replace("\n", "\\n") + "\"}}}";
    script(imports + typed).sends("member Script Body", typed).sends("body", body).byUser().isRecorded(Choice.WRITE_CODE);
    script(imports + typed).sends("member Script Body", typed).sends("body", body).byStranger().isBlocked(Choice.WRITE_CODE);
    // One who writes from the middle of a line on writes it into something that the program does.
    script("x = 1\nrun(2)\nshow(x)").sends("form number", "1\nrun(2)").byUser().isBlocked(Choice.WRITE_CODE);
    script("important 1\nrun(2)\nshow(x)").sends("form number", "1\nrun(2)").byUser().isBlocked(Choice.WRITE_CODE);
    // What he imports runs nothing, so it does not matter that the program wrote the beginning of that line.
    script("import java.util.Date\nrun(1)").sends("form script", "Date\nrun(1)").byUser().isRecorded(Choice.WRITE_CODE);
    script("import shop.Items; x = 1\nrun(2)\nshow(x)").sends("form number", "1\nrun(2)").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** Velocity, JFinal and Beetl run what stands behind these signs. */
  @Test
  void codeInATemplateIsCodeWhereverItStands() {
    for (String code : new String[] {
        "$a.run()", "$!a.run()", "${a.run()}", "$!{a.run()}", "#{a.run()}", "#set($a = run(1))", "#set ($a = 1)", "#@run(1)", "$a[ 0 ].run()", "$a['x y'].run()", "${ [1, 2].run() }", "${ {'x': 1 }.run() }",
        "#set( a = b.run() )"}) {
      template("Dear reader, " + code + ".").sends("form text", code).writes("Dear reader, ", ".").isBlocked(Choice.WRITE_CODE);
    }
    for (String before : new String[] {"${", "#set($a = ", "$a[", "#if ( ", "${ {'a': 1, 'b': ", "$a.get(1)."}) {
      template(before + "run(1)").sends("form text", "run(1)").writes(before).isBlocked(Choice.WRITE_CODE);
    }
  }

  /** What stands behind the code of the program is text for the reader again. */
  @Test
  void textInATemplateIsText() {
    for (String before : new String[] {
        "$a ", "$a.b, ", "$a.b\n", "${a.b}", "$a[0] ", "#set($a = 1) ", "#set($a = [1, 2]) ", "#set($a = {'b': 1}) ", "#if ($a.isOpen()) ", "$a.b() ", "${ {'b': 1} } "}) {
      template(before + "call open(1)").sends("form text", "open(1)").writes(before, "call ").isAllowed();
    }
    for (String text : new String[] {
        "Dear $user.name\n", "It costs 5 $", "Oh $!", "Oh ${", "Hello ${(user.name)}", "$user.name of ${(user.city)}", "${count}new"}) {
      template(text).sends("form text", text).isAllowed();
    }
    template("Dear $new customer").sends("form variable", "$new").isAllowed();
  }

  /** In these languages code may stand in a text. */
  @Test
  void aTextOfAScriptMayHoldCode() {
    for (String[] each : new String[][] {{"print(\"Hello ", "${run(1)}", "\")"}, {"print(\"\"\"Hello ", "${run(1)}", "\"\"\")"}, {"print(`Hello ", "${run(1)}", "`)"}, {"puts \"Hello ", "#{run(1)}", "\""}}) {
      script(each[0] + each[1] + each[2]).sends("query name", each[1]).writes(each[0], each[2]).isBlocked(Choice.WRITE_CODE);
    }
  }

  /** Groovy takes a text in front of another one for the name of what it shall call, so this is evaluate('run(1)'). */
  @Test
  void twoTextsSideBySideAreACallInGroovy() {
    for (String sent : List.of("evaluate''run(1)", "evaluate' 'run(1)")) script("title = '" + sent + "'").sends("form title", sent).writes("title = '").isBlocked(Choice.WRITE_CODE);
  }

  /** There a call needs no parentheses. */
  @Test
  void aWordBeforeATextCallsSomething() {
    for (String sent : List.of("run 'x'", "x = run 'x'")) script(sent).sends("form text", sent).isRecorded(Choice.WRITE_CODE);
    script("x = run 'x'\nshow(x)").sends("form text", "run 'x'").writes("x = ").isBlocked(Choice.WRITE_CODE);
  }

  @Test
  void aWordBetweenTwoValuesComparesThem() {
    for (String sent : List.of("a and 'b'", "['a', 'b']", "'kim'")) script(sent).sends("form text", sent).isAllowed();
    for (String value : List.of("f(1) ", "a[1] ")) script(value + "and 'b'").sends("form text", "and 'b'").writes(value).isAllowed();
    // This is only the end of a word.
    script("return 'kim'").sends("form text", "n 'kim'").isAllowed();
  }

  /** In Groovy, Ruby, gnuplot and a shell a command ends with its line, and a call needs no parentheses. */
  @Test
  void aNewLineBeginsANewCommand() {
    script("title = 'x'\nevaluate 'run(1)'").sends("form title", "x'\nevaluate 'run(1)").writes("title = '").isBlocked(Choice.WRITE_CODE);
    write("/tmp/chart.gp", "set title \"x\"\nsystem \"id\"\n").sends("form title", "x\"\nsystem \"id").writes("set title \"").isBlocked(Choice.WRITE_CODE);
    write("/tmp/a.sh", "echo x\nid\n").sends("form title", "x\nid").writes("echo ").isBlocked(Choice.WRITE_CODE);
  }

  /** The agent hands over Pebble, Jinjava, Handlebars, Beetl, JFinal and Rythm as templates. This is how they mark code. */
  @Test
  void everyTemplateHasItsOwnSigns() {
    Map<Language, List<String>> signs = Map.of(
        Language.TEMPLATE, List.of("<% x.run(); %>", "#(x.run())"), Language.TEMPLATE_BRACES, List.of("{{x.run()}}", "{%set x=run(1)%}"),
        Language.TEMPLATE_AT, List.of("@(x.run())", "@x.run()", "@{x.run()}"));
    signs.forEach((language, codes) -> {
      for (String code : codes) {
        evaluate(language, code).sends("form text", code).isBlocked(Choice.WRITE_CODE);
        evaluate(language, "Hello " + code + "!").sends("form text", code).writes("Hello ", "!").isBlocked(Choice.WRITE_CODE);
      }
    });
  }

  @Test
  void aSettingOfAScriptMayBeNamedLikeOneOfThePage() {
    for (String line : List.of("@size=20", "int[]size=20")) script(line + "\nshow(size)").sends("path", "/list?size=20").sends("query", "size=20").isAllowed();
    script("$size=20\nshow(size)").sends("query", "$size=20").byUser().isRecorded(Choice.WRITE_CODE);
  }

  @Test
  void aNameInATemplateMayBeAnyWord() {
    template("$new and old").sends("form text", "$new and old").isAllowed();
  }

  /** FreeMarker needs parentheses around a name of which any part may be missing. */
  @Test
  void twoExpressionsSideBySideAreNoCall() {
    template("${first} ${(user.last)!}").sends("form text", "${first} ${(user.last)!}").isAllowed();
    template("${first}${(user.last)!}").sends("form text", "${first}${(user.last)!}").isAllowed();
  }

  /** Where a product has a place for a value, somebody who was let in may type any expression. It goes on with what comes out. */
  @Test
  void anExpressionMayStandWhereverAValueMay() {
    for (String place : List.of("x = §;", "§", " §\t", "x =\t§\t;\r\n", "x = §\r\n", "f(§)", "f(1, §)", "[ § ]", "{ § }", "{ size: § }", "c ? § : 1", "c ? 1 : §", "a && §", "a || §", "a + §", "a - §", "a * §", "a / §", "a % §", "a < §", "a > §", "!§", "~§",
        "a ^ §", "return §;", "§; a()", "a(); §.trim()", " §.trim()", "\t§\t+ 1", "if (a) { b() } §.trim()", "f(§, 1)", "x = §.trim()", "x = §[0]", "§ && a", "§ || a", "§ + 1", "§ - 1", "§ * 2", "§ / 2", "§ % 2", "§ < 5", "§ > 5", "§ == 5", "§ != 5", "§ ^ 1")) {
      for (String own : List.of("find(\"tea\")", "find('a', 5).name", "teas[find(1)]", "[find(1), 2]", "find(1)\n  .trim()", "find(1) +\n  find(2)", "find(1) // the first\n  + find(2)", "find(1) + // both\n  find(2)", "[\n  find(1),\n  { size: 5, name: 'tea' }\n]")) {
        script(place.replace("§", own)).sends("form field", own).byUser().isRecorded(Choice.WRITE_CODE);
        script(place.replace("§", own)).sends("form field", own).byStranger().isBlocked(Choice.WRITE_CODE);
      }
    }
  }

  /** It ends where its place does, and what stands beside the place is more than a word. */
  @Test
  void whoeverBeginsSomethingElseLeavesThePlaceForAValue() {
    for (String own : List.of("1; find(2)", "find(1); 2", "1, find(2)", "find(1)\nfind(2)", "teas[1]\nfind(2)", "{ 1 }\nfind(2)", "'tea'\nfind(2)", "find(1)\n[2]", "find(1)\n(2)", "find(1)\n{ 2 }", "find(1)\n'tea'", "find(1)); f(find(2)", "find(1)]; [find(2)")) {
      for (String place : List.of("x = §;", "f(§)", "return §")) script(place.replace("§", own)).sends("form field", own).byUser().isBlocked(Choice.WRITE_CODE);
    }
    for (String place : List.of("show §", "§ more", "shop.§", "x = @§", "x = §@a")) script(place.replace("§", "find(1)")).sends("form field", "find(1)").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** With these signs an engine names an object or a class of its own. A name behind the sign of the program is a value. */
  @Test
  void whoeverWritesTheSignTooNamesAnObjectOfTheEngine() {
    for (String name : List.of("#root", "@shop")) {
      evaluate("size == " + name).sends("query size", name).writes("size == ").byStranger().isBlocked(Choice.WRITE_CODE);
      evaluate("size == " + name).sends("query size", name.substring(1)).writes("size == " + name.charAt(0)).byStranger().isAllowed();
    }
  }

  /** People who set up a report work something out of what the program calls by a name, and the program puts that into a formula of its own. */
  @Test
  void whoeverWorksSomethingOutOfVariablesCallsNobody() {
    for (String sent : new String[] {"#price * #quantity", "#order.price", "#price > 5 ? #price : 5"}) {
      evaluate(Language.EXPRESSION_DOUBLED, "(" + sent + ") * 1.2").sends("form formula", sent).writes("(", ") * 1.2").byUser().isRecorded(Choice.WRITE_CODE);
      evaluate(Language.EXPRESSION_DOUBLED, "(" + sent + ") * 1.2").sends("form formula", sent).writes("(", ") * 1.2").byStranger().isBlocked(Choice.WRITE_CODE);
    }
    for (String sent : new String[] {"#price.getClass()", "#price = 5", "total = #price", "T(java.lang.System).exit(1)", "@shop.name", "new int[9]", "#price) * (#quantity"}) {
      evaluate(Language.EXPRESSION_DOUBLED, "(" + sent + ") * 1.2").sends("form formula", sent).writes("(", ") * 1.2").byUser().isBlocked(Choice.WRITE_CODE);
    }
  }

  /** In a text for a reader the engine numbers the rows, and gives the number a name with a sign. */
  @Test
  void aRowOfATableHasANumber() {
    String sent = "{{@index}}. {{name}} {{#if @first}}new{{/if}}";
    evaluate(Language.TEMPLATE_BRACES, "{{#each items}}" + sent + "{{/each}}").sends("form line", sent).writes("{{#each items}}", "{{/each}}").byStranger().isAllowed();
    evaluate(Language.TEMPLATE_BRACES, "<p>{{run(1)}}</p>").sends("form line", "{{run(1)}}").writes("<p>", "</p>").byStranger().isBlocked(Choice.WRITE_CODE);
  }

  /** In JavaScript a text in double quotes says what it says. */
  @Test
  void onlyBetweenBackquotesHasJavaScriptCodeInATextOfItsOwn() {
    evaluate(Language.JAVASCRIPT, "const a = \"${round(total)}\";").sends("query q", "${round(total)}").writes("const a = \"", "\";").isAllowed();
    evaluate(Language.JAVASCRIPT, "const a = `${round(total)}`;").sends("query q", "${round(total)}").writes("const a = `", "`;").byStranger().isBlocked(Choice.WRITE_CODE);
    evaluate(Language.SCRIPT, "const a = \"${round(total)}\";").sends("query q", "${round(total)}").writes("const a = \"", "\";").byStranger().isBlocked(Choice.WRITE_CODE);
  }

  /** Parentheses hold a condition together, and only behind a name they are a call. */
  @Test
  void aConditionMayStandInParentheses() {
    String sent = "@stock > 0 and (@lang = 'ja' or (@lang = 'en')) or (@pages mod (2) = 1 and @pages div (2) > 9)";
    path("//book[" + sent + "]").sends("query filter", sent).writes("//book[", "]").byStranger().isAllowed();
    path("//book[@stock > 0 and run(1)]").sends("query filter", "@stock > 0 and run(1)").writes("//book[", "]").byStranger().isBlocked(Choice.WRITE_CODE);
  }

  /** JEXL compares the beginning and the end of a text like that. */
  @Test
  void aComparisonIsNoAssignment() {
    for (String text : List.of("name =^ 'kim'", "name =$ 'kim'", "name =$'kim'", "name =$\"kim\"", "name =$")) evaluate(text).sends("query filter", text).isAllowed();
    evaluate("name =$kim").sends("query filter", "name =$kim").isBlocked(Choice.WRITE_CODE);
  }
}
