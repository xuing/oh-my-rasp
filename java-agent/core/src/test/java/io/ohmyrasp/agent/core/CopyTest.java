package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;

/**
 * A script that somebody sends is the same script when the program writes it in another way, or puts something of its own around it. So
 * whoever may run a script may do that in every product, and whoever may not is stopped in every product.
 */
class CopyTest {
  /** What products do with a script before they run it. */
  private static final Map<String, UnaryOperator<String>> WRAPS = new LinkedHashMap<>();

  static {
    WRAPS.put("a function around it", script -> "function run() {\n" + script + "\n}");
    WRAPS.put("a function that begins in its first line", script -> "function run(msg) {" + script + "\n}");
    WRAPS.put("a function, with the script further in", script -> "// Made by the shop. Do not change this file, it is written again each time.\nfunction run(msg, metadata, type) {\n    " + script.replace("\n", "\n    ") + "\n}\nrun(load(), {}, 'order');\n");
    WRAPS.put("something before each line", script -> "import shop.Tools;\nimport shop.orders.*;\n\n\t" + script.replace("\n", "\n\t"));
    WRAPS.put("a sandbox that writes it anew", script -> "var run = function (msg) {\n  " + script.replace("; ", ";\n    ").replace("{ ", "{\n      ").replace(" }", "\n    }").replace("\n", "\n  ") + "\n};\nrun(5);");
    WRAPS.put("a try around it", script -> "try {\n\t" + script + " \n} catch (e) {\n\tlog(e);\n}");
  }

  private static List<String> scripts() throws IOException {
    var scripts = new ArrayList<String>();
    for (String each : Files.readString(Path.of("src", "test", "resources", "texts.txt")).split("(?m)^== ")) {
      if (each.startsWith("SCRIPT\n")) scripts.add(each.substring(7).strip());
    }
    return scripts;
  }

  private static Seen by(Seen seen, Request.Caller caller) {
    return caller == Request.Caller.LET_IN ? seen.byUser() : caller == Request.Caller.STRANGER ? seen.byStranger() : caller == Request.Caller.PEER ? seen.byPeer() : seen;
  }

  @Test
  void aScriptIsTheSameWhateverStandsAroundIt() throws IOException {
    var differences = new ArrayList<String>();
    for (String script : scripts()) {
      for (Request.Caller caller : Request.Caller.values()) {
        Verdict plain = by(Seen.script(script).sends("form script", script), caller).judged();
        WRAPS.forEach((name, wrap) -> {
          // Of somebody whom nobody knows, a piece in a line of the program is no script.
          if (name.endsWith("in its first line") && caller != Request.Caller.LET_IN && caller != Request.Caller.STRANGER) return;
          Verdict there = by(Seen.script(wrap.apply(script)).sends("form script", script), caller).judged();
          if (there.action() != plain.action() || there.choice() != plain.choice()) differences.add(caller + ", " + name + ": " + there.action() + " " + there.choice() + " [" + there.part() + "], alone " + plain.action() + "\n" + wrap.apply(script));
        });
      }
    }
    differences.stream().limit(12).forEach(System.err::println);
    assertEquals(0, differences.size());
  }

  private static final String[] FIRST = {"def total = orders.findAll { it.price > 10 }", "log.info(\"${total.size()} orders\")", "for (order in total) {", "  order.done(new Date())", "}", "mail.send('kim@shop.example', total)"};

  private static String lines(String... lines) {
    return String.join("\n", lines) + "\n";
  }

  /** People try a script in the browser, and then they put it where the product finds it, with a line more or less. */
  /** Hardly two signs stand side by side in both, and yet it is the same script. */
  /** Of a script that somebody sent, a program may leave out a little. */
  @Test
  void threeQuartersAreNotYetNearlyAll() {
    assertTrue(Operand.isNearlyAll(4, 5) && Operand.isNearlyAll(1, 1));
    assertFalse(Operand.isNearlyAll(3, 4) || Operand.isNearlyAll(2, 3));
    assertTrue(Operand.isMost(3, 4));
    assertFalse(Operand.isMost(2, 4));
  }

  @Test
  void aProgramMayWriteEveryBlankAnew() {
    String sent = "a=b(goods);\nc.d(goods);\ne=f(goods);\ng.h(goods);";
    String made = "a = b (goods) ;\nc . d (goods) ;\ne = f (goods) ;\ng . h (goods) ;";
    // Now and then a stretch seems to have been sent that was not. So a single name may be found for the wrong reason.
    for (String name : List.of("goods", "items", "order", "price", "stock", "sales", "rates", "store", "carts", "pages")) {
      Seen.script(made.replace("goods", name)).sends("body", sent.replace("goods", name)).byStranger().isBlocked(Choice.WRITE_CODE);
    }
    Seen.script(made).sends("body", "e=f(goods) is what I need").byStranger().isAllowed();
  }

  @Test
  void aScriptMayHaveChangedSinceSomebodySentIt() {
    String script = lines(FIRST);
    var versions = new ArrayList<String>();
    for (int line = 0; line < FIRST.length; line++) {
      String[] other = FIRST.clone();
      if (line != 4) {
        other[line] = other[line].replace("total", "sums").replace("orders", "goods").replace("order", "each");
        versions.add(lines(other));
      }
      var more = new ArrayList<>(List.of(FIRST));
      more.add(line, "print('step')");
      versions.add(lines(more.toArray(String[]::new)));
      if (line == 2 || line == 4) continue;
      var less = new ArrayList<>(List.of(FIRST));
      less.remove(line);
      versions.add(lines(less.toArray(String[]::new)));
    }
    for (String sent : versions) {
      Seen.script(script).sends("form script", sent).byUser().isRecorded(Choice.WRITE_CODE);
      Seen.script(script).sends("form script", sent).byStranger().isBlocked(Choice.WRITE_CODE);
      Seen.script(sent).sends("form script", script).byUser().isRecorded(Choice.WRITE_CODE);
      Seen.script(sent).sends("form script", script).byStranger().isBlocked(Choice.WRITE_CODE);
    }
  }

  private static final String PIPELINE = """
      pipeline {
        agent any
        options { timestamps() }
        stages {
          stage('Build') {
            steps { sh './gradlew clean build' }
          }
          stage('Tidy') { steps { sh '''git clean -fdx
      git gc --auto
      ./tidy.sh''' } }
        }
      }
      """;
  private static final String BACKUP = """
      #!/bin/bash -e
      cd /srv/shop
      tar -czf /srv/backup/shop-$(date +%F).tgz data
      find /srv/backup -name '*.tgz' -mtime +30 -delete
      echo all done
      """;

  /** What somebody may have typed in the browser before {@code script} came out of a file. */
  private static List<String> versions(String script, String first, String last, String more, String comment) {
    var lines = new ArrayList<>(List.of(script.split("\n")));
    var versions = new ArrayList<String>(List.of(script, comment + "\n" + script, script + "\n" + script));
    for (int changed = 0; changed < 5; changed++) {
      var other = new ArrayList<>(lines);
      if (changed == 0) other.set(0, first);
      if (changed == 1) other.set(lines.size() - 1, last);
      if (changed == 2) other.add(3, more);
      if (changed == 3) other.remove(2);
      if (changed == 4) other.remove(lines.size() - 1);
      versions.add(String.join("\n", other) + "\n");
    }
    for (String each : List.copyOf(versions)) versions.add(each.replace("\n", "\r\n"));
    return versions;
  }

  @Test
  void peopleTryAScriptInTheBrowserAndPutItIntoAFileThen() {
    for (String typed : versions(PIPELINE, "node {", "// end", "  environment { SHOP = 'http://shop.example' }", "// tried on Friday")) {
      Seen.script(PIPELINE).sends("form script", typed).byUser().isRecorded(Choice.WRITE_CODE);
      Seen.script(PIPELINE).sends("form script", typed).byStranger().isBlocked(Choice.WRITE_CODE);
    }
    for (String typed : versions(BACKUP, "#!/bin/sh", "echo ready", "mkdir -p /srv/backup", "# tried on Friday")) {
      Seen.start("/bin/bash", "-c", BACKUP).sends("form script", typed).byUser().isRecorded(Choice.RUN_SCRIPT);
      Seen.start("/bin/bash", "-c", BACKUP).sends("form script", typed).byStranger().isBlocked(Choice.RUN_SCRIPT);
      Seen.startScript(BACKUP, "/bin/bash", "/tmp/job7.sh").sends("form script", typed).byUser().isRecorded(Choice.RUN_SCRIPT);
      Seen.startScript(BACKUP, "/bin/bash", "/tmp/job7.sh").sends("form script", typed).byStranger().isBlocked(Choice.RUN_SCRIPT);
    }
  }

  /** Mirth Connect asks for the value of each field of a message like that. */
  @Test
  void anExpressionMayStandWhereTheProgramHasAPlaceForOne() {
    for (String place : List.of("var mapping;\n\ntry {\n\tmapping = §; \n} catch (e) {\n\tmapping = '';\n}", "show(§)", "show(1, §, 2)", "rows.each { § }", "if (§) { run() }", "function f() { return §; }")) {
      for (String own : List.of("JSON.parse(msg).name", "msg['PID']['PID.5'].toString()", "(a, b).trim()")) {
        String script = place.replace("§", own);
        Seen.script(script).sends("form mapping", own).byUser().isRecorded(Choice.WRITE_CODE);
        Seen.script(script).sends("form mapping", own).byStranger().isBlocked(Choice.WRITE_CODE);
        Seen.script(script).sends("form mapping", own).isBlocked(Choice.WRITE_CODE);
        Seen.evaluate(Language.EXPRESSION, script).sends("form mapping", own).byUser().isBlocked(Choice.WRITE_CODE);
      }
      // One that ends the place and begins something else is no expression.
      for (String own : List.of("1; JSON.parse(msg)", "1, JSON.parse(msg)", "1); JSON.parse(msg", "'a' + JSON.parse(msg")) {
        if (!place.equals("rows.each { § }") || !own.endsWith(")")) Seen.script(place.replace("§", own)).sends("form mapping", own).byUser().isBlocked(Choice.WRITE_CODE);
      }
    }
  }

  /** He changes a line in the browser, and before that the script had been changed in the file. */
  @Test
  void aScriptMayHaveChangedOnBothSides() {
    List<String> lines = List.of("print('begin')", "def goods = shop.findAll { it.price > 10 }", "for (each in goods) {", "  each.close(new Date())", "}", "mail.send('kim@shop.example', goods)", "print('begin')");
    var versions = new LinkedHashMap<String, String>();
    versions.put("the same", String.join("\n", lines) + "\n");
    for (int line = 0; line < lines.size(); line++) {
      var other = new ArrayList<>(lines);
      other.add(line, "log.info('step')");
      versions.put("more at " + line, String.join("\n", other) + "\n");
      other.remove(line);
      other.set(line, lines.get(line).replace("goods", "teas").replace("each", "tea").replace("print", "show").replace("}", "}; // all"));
      versions.put("other " + line, String.join("\n", other) + "\n");
      other.remove(line);
      versions.put("without " + line, String.join("\n", other) + "\n");
    }
    versions.forEach((saved, program) -> versions.forEach((typed, sent) -> {
      // Without one of these no bracket has its other half.
      if (saved.equals("without 2") || saved.equals("without 4")) return;
      if (Seen.script(program).sends("form script", sent).byUser().judged().action() != Action.RECORD) differences.add("saved " + saved + ", typed " + typed + ", somebody who was let in");
      if (Seen.script(program).sends("form script", sent).byStranger().judged().action() != Action.BLOCK) differences.add("saved " + saved + ", typed " + typed + ", a stranger");
    }));
    assertEquals(List.of(), differences);
  }

  /** He gives a thing another name, and it stands in nearly every line. */
  @Test
  void somebodyMayRenameWhatHisScriptUses() {
    for (String line : List.of("def goods = shop.all()", "log.info('goods: ' + goods.size() + ' of ' + goods.total() + ' goods')")) {
      String script = line + "\ngoods.each { it.close(new Date()) }\ngoods.clear()\n" + line;
      for (String program : List.of("§", "def run(shop) {\n  §\n}\n")) {
        Seen seen = Seen.script(program.replace("§", script)).sends("form name", "it.close").sends("form script", script.replace("goods", "teas"));
        seen.byUser().isRecorded(Choice.WRITE_CODE);
        seen.byStranger().isBlocked(Choice.WRITE_CODE);
      }
    }
  }

  private final List<String> differences = new ArrayList<>();
  private static final String GOODS = "def goods = shop.findAll { it.price > 10 }\nfor (each in goods) {\n  each.close(new Date())\n}\nmail.send('kim@shop.example', goods)";

  /** A wiki takes the script out of a page, and writes the title of the page into lines of its own. */
  @Test
  void hisValuesMayStandInLinesOfTheProgram() {
    for (String page : List.of("= Weekly report =\n\n{{groovy}}\n§\n{{/groovy}}\n", "{{groovy}}\n§\n{{/groovy}}\n\nWeekly report\n", "Weekly report\n§", "§\nWeekly report")) {
      for (String program : List.of("§\n", "// page 'Weekly report', made by the wiki\n§\n", "§\n// page 'Weekly report', made by the wiki\n", "// page 'Weekly report', made by the wiki\n§\n// end of 'Weekly report', made by the wiki\n",
          "log.info('Weekly report');\nstart()\n\n§\n", "start()\n§\nstop()\nlog.info('Weekly report');\n")) {
        for (String typed : List.of(GOODS, GOODS.replace("10", "${ price }"), GOODS.replace("10", "${ price }").replace("kim@", "${ who }@"), GOODS.replace("each.close(new Date())", "each.check()"))) {
          Seen.script(program.replace("§", GOODS)).sends("form page", page.replace("§", typed)).byUser().isRecorded(Choice.WRITE_CODE);
          Seen.script(program.replace("§", GOODS)).sends("form page", page.replace("§", typed)).byStranger().isBlocked(Choice.WRITE_CODE);
          // He sends the script by itself as well.
          Seen.script(program.replace("§", GOODS)).sends("form script", GOODS).sends("form page", page.replace("§", typed)).byUser().isRecorded(Choice.WRITE_CODE);
        }
      }
    }
    // He may write the script, and that does not allow him to leave the place of the title.
    String title = "x'); shop.wipe(); print('";
    Seen.script("log.info('" + title + "');\n" + GOODS + "\n").sends("form page", "= " + title + " =\n\n{{groovy}}\n" + GOODS + "\n{{/groovy}}\n").byUser().isBlocked(Choice.WRITE_CODE);
    Seen.script(GOODS + "\nlog.info('" + title + "');\n").sends("form page", "{{groovy}}\n" + GOODS + "\n{{/groovy}}\n\n" + title + "\n").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** Most of a long program is not his, but nearly all that he wrote is there. The program may stand in one line. */
  @Test
  void aShortScriptInALongProgramIsHis() {
    String around = "import a.B\n" + "orders.lock(new Date())\ntools.each { it.open(orders) }\norders.check(tools)\n".repeat(4);
    for (String[] typed : new String[][] {{"teas.close(${ which }); teas.open(); teas.count()", "teas.close(5); teas.open(); teas.count()"}, {"import a.B\nteas.close(7); teas.open(); teas.count()", "teas.close(7); teas.open(); teas.count()"}}) {
      for (String program : List.of(around + typed[1] + "\n" + around, (around + typed[1] + "\n" + around).replace("\n", "; "))) {
        Seen.script(program).sends("form script", typed[0]).byUser().isRecorded(Choice.WRITE_CODE);
        Seen.script(program).sends("form script", typed[0]).byStranger().isBlocked(Choice.WRITE_CODE);
      }
    }
  }

  /** The program puts an expression of his into a line of its own, with a value in the place that he left open. */
  @Test
  void anExpressionWithAPlaceIsHisInALineOfTheProgram() {
    String around = "orders.lock(new Date())\ntools.each { it.open(orders) }\norders.check(tools)\n".repeat(4);
    Seen seen = Seen.script(around + "x = teas.load(5).first() + cups.load(7).first();\n" + around).sends("form field", "teas.load(${ id }).first() + cups.load(7).first()");
    seen.byStranger().isBlocked(Choice.WRITE_CODE);
    seen.byUser().isRecorded(Choice.WRITE_CODE);
  }

  /** People write about programs, and name what these call. */
  @Test
  void whoeverMentionsTheCallsOfAProgramDidNotWriteIt() {
    for (String mail : List.of("shop.close() and shop.open()", "first shop.close(), then later shop.open()", "please call shop.close() today, and when we have counted all of the teas and cups, call shop.open() again", "I wonder about shop.close() or shop.open()\nin it")) {
      for (String program : List.of("shop.close()\nshop.open()\n", "shop.close(); " + "teas.count(5); ".repeat(4) + "shop.open()", "run { shop.close(); }\nrun { shop.open(); }\n")) Seen.script(program).isNotBlamedOn(mail);
    }
    Seen.script("shop.close(); shop.open()").isNotBlamedOn("please call shop.close() today, and when we have counted all of the teas and cups that are left, call shop.open() again");
    // Whoever says it twice has not written more of the program.
    for (String end : List.of(".open()", ".openAll()")) {
      Seen.script("shop.list(teas.load(5).first())" + end + "; orders.lock(new Date()); orders.print(teas)").isNotBlamedOn("why shop.list(teas.load(5).first() or teas.load(5).first())" + end + " and not another one?");
    }
  }

  /** A line of code in a sentence, and the end of one method with the beginning of the next, are no script of his. */
  @Test
  void whoeverQuotesALineDidNotWriteTheProgram() {
    String library = "var total = 1;\n".repeat(100);
    String line = "return words.join('-') + shop.sum(5, 7).toString().trim() + shop.load(name).trim();";
    for (String text : List.of("In there I found: §\nWhat is it good for?", "In there I found\n§ and that is all.")) Seen.script(library + line + "\n" + library).isNotBlamedOn(text.replace("§", line));
    for (String piece : List.of(line + "\n}", line + "\n}\nfunction load(name) {\n  var words = shop.load(name).split(' ');")) {
      Seen.script(library + piece + "\n" + library).isNotBlamedOn("In there I found\n" + piece + "\nWhat is it good for? Can anybody help me with it, please?");
    }
  }

  /** What the program writes into the last line behind his script is not his, whether he has changed the script since or not. */
  @Test
  void aProgramMayGoOnInTheLineOfHisScript() {
    for (String typed : List.of(GOODS, GOODS.replace("each.close(new Date())", "each.check()"))) {
      for (String program : List.of("§.wipe()", "§ + 5", "5 + §")) Seen.script(program.replace("§", GOODS)).sends("form script", typed).byUser().isBlocked(Choice.WRITE_CODE);
      for (String program : List.of("§; shop.wipe()", "shop.wipe(); §", "run { § }")) Seen.script(program.replace("§", GOODS)).sends("form script", typed).byUser().isRecorded(Choice.WRITE_CODE);
    }
  }

  /** A script begins and ends with calls of a library, and he may write them in another way than the program does. */
  @Test
  void aProgramMayBeginAScriptInAnotherWay() {
    String own = "onReady(() => {\n  show(a.load());\n  shop.close();\n  shop.count(5);\n});";
    String library = "var total = 1;\n".repeat(20);
    for (String around : List.of("", library)) Seen.script(around + own.replace("onReady(() => {", "$(document).ready(function() {") + "\n" + around).sends("form script", own).byUser().isRecorded(Choice.WRITE_CODE);
    // A value beside it is no script, and a short one is his however the program writes it.
    Seen.script("log('tea for Kim'); a.b( 5 ); shop.close(); orders.lock(new Date()); orders.check(shop)").sends("body", "{\"note\": \"tea for Kim\", \"code\": \"a.b(5)\"}").byStranger().isBlocked(Choice.WRITE_CODE);
  }

  /** However many places he leaves open for the program, it is still his script. */
  @Test
  void aScriptWithManyPlacesIsStillHis() {
    var sent = new StringBuilder();
    for (int i = 0; i < 2000; i++) sent.append(i % 3 == 0 ? "shop.add(${" : "shop.sum" + i + "(${").append(i).append("});\n");
    for (String value : List.of("7", "1234")) {
      Seen.script(sent.toString().replaceAll("\\$\\{\\d+}", value)).sends("form script", sent.toString()).byStranger().isBlocked(Choice.WRITE_CODE);
      Seen.script(sent.toString().replaceAll("\\$\\{\\d+}", value)).sends("form script", sent.toString()).byUser().isRecorded(Choice.WRITE_CODE);
    }
  }

  /** Mirth Connect compiles what somebody typed without the comment above it, behind functions of its own. */
  @Test
  void aProgramMayLeaveOutAComment() {
    String code = "function greet(name) {\n  var words = String(name).split(/\\s+/);  // a < b\n  return \"It's \" + words.join(' ') + '; 50% off';\n}";
    String library = "var x = 1;\n".repeat(200);
    for (String comment : List.of("/** Says hello.\n    It's for every channel. */\n", "// Don't change \"it\n", "/* 5\" pipe */\n")) {
      for (String script : List.of(code, "function own() { return globalMap; }\n" + code + "\nown();", library + code, library + code + "\n" + library)) {
        Seen.script(script).sends("form code", comment + code).byUser().isRecorded(Choice.WRITE_CODE);
        Seen.script(script).sends("form code", comment + code).byStranger().isBlocked(Choice.WRITE_CODE);
        Seen.script(script).sends("body", "<template><name>Ann's</name><code>" + (comment + code).replace("<", "&lt;") + "</code></template>").byUser().isRecorded(Choice.WRITE_CODE);
      }
    }
  }

  /** A program takes some lines out of what somebody sent, in a format that we do not know, and puts them into a long script. */
  @Test
  void linesThatWereCopiedAreHis() {
    String code = "function greet(name) {\n  var words = shop.load(name).split(' ');\n  return words.join('-') + shop.sum(5);\n}";
    String library = "var total = 1;\n".repeat(100);
    for (String around : List.of("Please run this;\n§\nvar is a word in it. " + "Some words about that. ".repeat(20), "== greet ==\n§\n== end ==", "%start\n  §\n%end\n" + "Some words about that. ".repeat(20), "Please run this for me, it is what we talked about last week when you asked for it:\n\n§\n")) {
      String sent = around.replace("§", around.contains("  §") ? code.replace("\n", "\n  ") : code);
      Seen.script(library + code + "\n" + library).sends("form text", sent).byStranger().isBlocked(Choice.WRITE_CODE);
      Seen.script(library + code + "\n" + library).sends("form text", sent).byUser().isRecorded(Choice.WRITE_CODE);
    }
    String half = "join(words, '-') + shop.sum(5) + shop.load('some tea', 'green', 500, 'Tokyo')";
    Seen.script(library + "  return " + half + ";\n" + library).isNotBlamedOn("I found this somewhere, and I wonder what it is good for. Can anybody help me with it?\n  x = " + half + "\nThank you very much.");
    String line = "shop.load('some tea', 'green', 500, 'Tokyo', 'by air', 'next week', 'Ann', 'Kim');";
    Seen.script(library + line + "\n" + library).isNotBlamedOn("I found this somewhere, and I wonder what it is good for. Can anybody help me with it? It says " + line + " and works.");
    // Few words, half a line, and lines that open more than they close may be in two programs by chance.
    for (String shared : List.of("  return shop.sum(5);", "function load(name) {\n  var words = shop.load(name).split(' ');\n  if (words.length > 5) {")) {
      Seen.script(library + shared + "\n" + library).isNotBlamedOn("I found this somewhere, and I wonder what it is good for. Can anybody help me with it?\n" + shared + "\nThank you very much.");
    }
  }

  /** Every page of a server is compiled with the same lines at its beginning. */
  @Test
  void importsRunNothing() {
    String imports = "import javax.servlet.*;\nimport javax.servlet.http.*;\nimport javax.servlet.jsp.*;";
    String page = "package org.apache.jsp;\n\n" + imports + "\nimport java.util.*;\n\npublic final class a_jsp extends HttpJspBase {\n  void show(JspWriter out) throws Exception {\n    out.write(\"<p>\");\n  }\n}\n";
    for (String sent : List.of(imports, "What does this mean?\n" + imports + "\nimport java.util.*;\n")) Seen.compile(page).isNotBlamedOn(sent);
    Seen.script("import shop.*;\nshop.load(5);").sends("form script", "import shop.*;\nshop.load(5);").byStranger().isBlocked(Choice.WRITE_CODE);
    Seen.compile("class A {\n  int a = 5; import shop.B; int c = run(7);\n}").sends("form number", "5; import shop.B; int c = run(7)").byStranger().isBlocked(Choice.WRITE_CODE);
  }

  /** He asks for the same field in two places, and in one of them something is done with it. */
  @Test
  void anExpressionMayStandInSeveralPlaces() {
    String field = "msg['PID']['PID.5'].toString()";
    String step = "msg['PID']['PID.5'] = " + field + ".toUpperCase();";
    String script = "function step1() {\n  " + step + "\n}\nfunction step2() {\n  mapping = " + field + ";\n}\n";
    Seen.script(script).sends("body", "<steps><step>" + step + "</step><step>" + field + "</step></steps>").byUser().isRecorded(Choice.WRITE_CODE);
    Seen.script(script).sends("body", "<steps><step>" + step + "</step><step>" + field + "</step></steps>").byStranger().isBlocked(Choice.WRITE_CODE);
    for (String place : List.of("x = 5 + §", "x = §.length()", "x = a < § && b", "x = §[0]", "x = c ? § : 5")) Seen.script(place.replace("§", field)).sends("form field", field).byUser().isRecorded(Choice.WRITE_CODE);
    for (String place : List.of("x = '§'", "x = 'a§b' + 5")) Seen.script(place.replace("§", "'; run(1); '")).sends("form field", "'; run(1); '").byUser().isBlocked(Choice.WRITE_CODE);
  }

  /** OpenRefine has the language in front of the script, with a sign behind it that also ends the program's own line. */
  @Test
  void aLineOfTheProgramMayEndAsHisTextBegins() {
    for (String own : List.of("return value.strip()", "import re\nreturn re.sub('a', value.lower())")) {
      String script = "def f(value, cell, cells, row):\n  " + own.replace("\n", "\n  ");
      for (String prefix : List.of("jython:", "row):", "")) {
        Seen.evaluate(Language.SCRIPT_HASH, script).sends("form expression", prefix + own).byUser().isRecorded(Choice.WRITE_CODE);
        Seen.evaluate(Language.SCRIPT_HASH, script).sends("form expression", prefix + own).byStranger().isBlocked(Choice.WRITE_CODE);
      }
    }
    // And the same at the end.
    Seen.script("function run() {\n  show(a.load())\n}").sends("form expression", "{{ show(a.load()) }}").byUser().isRecorded(Choice.WRITE_CODE);
  }

  /** Whoever wrote one call did not write another one whose name begins or ends alike. */
  @Test
  void aWordIsOnlyTheSameAsAWhole() {
    String source = "package shop;\nclass Barrier {\n  void set() throws Exception {\n    client.create().creatingParentContainersIfNeeded().forPath(path);\n  }\n}\n";
    for (String sent : List.of("<call>create().creatingParentContainers()</call>", "<call>recreate().creatingParentContainers</call>", "[\"client.create().creatingParentContainersIf(5)\"]")) Seen.compile(source).isNotBlamedOn(sent);
    // He wrote all that he could, and the program added to his last word, or to his first.
    Seen.script("orders.load(5); teaShop.close()").sends("form name", "orders.load(5); tea").isBlocked(Choice.WRITE_CODE);
    Seen.script("myorders.load(5); tea.close()").sends("form name", "orders.load(5); tea").isBlocked(Choice.WRITE_CODE);
    // The same when the program writes it with other blanks, and when it has cut his words.
    for (String program : List.of("shop.orders.load( 5 );teaShop.close()", "myorders.load( 5 );tea.close()", "ers.load( 5 );tea.close(); cups.close()", "shop.orders.load( 5 );te")) Seen.script(program).sends("form name", "orders.load(5); tea").isBlocked(Choice.WRITE_CODE);
    Seen.script("shop.orders.load( 5 );teapotsOfKim.close(); cups.close()").sends("form name", "orders.load(5); teapots").isBlocked(Choice.WRITE_CODE);
    // Only one of them goes on, and the program begins or ends with it.
    Seen.script("shutdown(5); a.load(5)").isNotBlamedOn("please call shutdownAll(5) today");
    Seen.script("a.load(5); b = shutdown").isNotBlamedOn("the option preshutdown says that");
    Seen.compile("class A { void set() { client.recreate().creatingParentContainers(); } }").isNotBlamedOn("why create().creatingParentContainers()?");
    Seen.compile("class A { void set() { client.create().creatingParentContainers(); } }").isNotBlamedOn("client.create().creatingParentContainersIfNeeded()?");
  }

  /** Whoever fills in a value may not leave his place, however much of the script he wrote that way, and whoever he is. */
  @Test
  void aValueIsNoScript() {
    for (String value : List.of("\"; new Shop().close(); \"", "x\" + new Shop().close() + \"", "\"\nnew Shop().close()\n\"")) {
      for (String script : List.of("var q = \"§\";", "var q = \"§\";\nshop.find(q);", "function run() {\n  return shop.find(\"§\");\n}", "title = \"Shop: §\"; run()")) {
        Seen.script(script.replace("§", value)).sends("form name", value).byUser().isBlocked(Choice.WRITE_CODE);
        // A longer text with the same in it does not make it any better.
        Seen.script(script.replace("§", value)).sends("form name", value).sends("form note", "I like " + value + " very much").byUser().isBlocked(Choice.WRITE_CODE);
      }
    }
  }

  /** The text goes on in a script of its own, with tags in the texts that it prints. */
  @Test
  void aScriptThatPrintsAPageIsNoPage() {
    for (String script : List.of("out.println(\"<b>it's ${new Date().year + 1900}</b>\")", "println \"<td>${user.name.trim()}</td>\"", "def xml = \"<order><id>${UUID.randomUUID()}</id></order>\"\nxml.trim()")) {
      Seen.script("import shop.Tools\n" + script + "\n").sends("form script", script).byUser().isRecorded(Choice.WRITE_CODE);
      Seen.script("import shop.Tools\n" + script + "\n").sends("form script", script).byStranger().isBlocked(Choice.WRITE_CODE);
    }
  }
}
