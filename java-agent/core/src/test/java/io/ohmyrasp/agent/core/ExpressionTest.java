package io.ohmyrasp.agent.core;

import static io.ohmyrasp.agent.core.Seen.evaluate;
import static io.ohmyrasp.agent.core.Seen.path;
import static io.ohmyrasp.agent.core.Seen.script;
import static io.ohmyrasp.agent.core.Seen.template;

import org.junit.jupiter.api.Test;

/** What a client may write into an expression, a script or a template of the program. */
class ExpressionTest {

  @Test
  void aComparisonIsAQuestion() {
    for (String sign : new String[] {"==", "!=", "<=", ">=", "=~", "~=", "<", ">"}) evaluate("age " + sign + " 18").sends("query filter", "age " + sign + " 18").isAllowed();
    for (String text : new String[] {"admin=true", "admin = true", "new int[9]"}) evaluate(text).sends("query filter", text).isBlocked(Choice.WRITE_CODE);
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

  /** Scripts are made of the same few words. Whoever sent half of one has not sent most of it. */
  @Test
  void whatIsMostOfAScriptIsMoreThanHalf() {
    String half = "a.load(7) + ";
    script(half + "b.show(8);\n\n").sends("body", "The help says " + half + "and more.").isAllowed();
    script(half + "b.show(8);\n").sends("body", "The help says " + half + "and more.").isBlocked(Choice.WRITE_CODE);
  }

  /** The program cuts off the end of what it was sent. While more than three quarters are left, the script is still his. */
  @Test
  void aScriptThatWasCutIsStillTheClients() {
    String sent = "show(a.load(7))\nshow(b) ";
    for (int length : new int[] {23, 19}) script("a = 1; b = 2; c = 3; " + sent.substring(0, length)).sends("body", sent).isBlocked(Choice.WRITE_CODE);
    script("a = 1; b = 2; c = 3; " + sent.substring(0, 18)).sends("body", sent).isAllowed();
  }

  /** The program may take only a part of what it was sent, and build something longer around it. */
  @Test
  void aPieceOfWhatWasSentIsStillTheClients() {
    String call = "java.lang.Thread.sleep(9)";
    String sent = "0" + call + ".then(more)";
    evaluate("total > 100 && customer.city == 'Paris' && items.size > 3 && " + call).sends("query filter", sent).isBlocked(Choice.WRITE_CODE);
    path("//shop/country[@name = 'France']/city[@name = 'Paris']/street[" + call + "]").sends("query field", sent).isBlocked(Choice.WRITE_CODE);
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
    }
    script("!" + typed).sends("form script", typed).byUser().isBlocked(Choice.WRITE_CODE);
    script("x = [\n1]; run(1); y = [2\n]").sends("form list", "1]; run(1); y = [2").byUser().isBlocked(Choice.WRITE_CODE);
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
}
