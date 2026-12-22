package io.ohmyrasp.agent.rules.general;

import static io.ohmyrasp.agent.rules.general.JavaCompilation.*;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;

class JavaCompilationTest {
  @Test
  void proseAndDataDoNotTurnOrdinaryMethodsIntoProcessLaunches() {
    for (String sample : List.of(
        "thread.start(); // cross check with ProcessBuilder",
        "/* ProcessBuilder */ task.start();",
        "String doc = \"ProcessBuilder.start()\";",
        "String example = \"java.lang.Runtime getRuntime .exec\";",
        "String link = \"https://host/ProcessBuilder\"; timer.start();",
        "String doc = \"\\\"ProcessBuilder\\\"\"; task.start();",
        "String doc = \"\"\"\ntext about ProcessBuilder.start()\n\"\"\";",
        "tool.getMethod(\"help\"); timer.start(); // ProcessBuilder",
        "char quote = '\\''; /* ScriptEngineManager */ report.eval();")) {
      assertEquals(NONE, classify(sample), sample);
    }
  }

  @Test
  void actualOperationsAroundCommentsAndQuotedTextAreStillChecked() {
    for (String source : List.of(
        "new ProcessBuilder(\"java\", \"-version\").start();",
        "new ProcessBuilder(\"echo\", \"// report\").start();",
        "new ProcessBuilder(\"/*\"). /* probe */ start();",
        "String note = \"end \\\"quote\\\"\"; new ProcessBuilder().start();",
        "String label = \"\"\"\nexample\n\"\"\"; new ProcessBuilder().start();",
        "char slash = '/'; // comment\r\nnew ProcessBuilder().start();",
        "Runtime.getRuntime() /* report */ .exec(command);",
        "ProcessBuilder.class.getMethod(\"start\");",
        "Class.forName(\"java.lang.ProcessBuilder\").getMethod(\"start\");")) {
      assertEquals(PROCESS, classify(source), source);
    }
    assertEquals(SCRIPT, classify("new ScriptEngineManager().getEngineByName(name).eval(text);"));
    assertEquals(NONE, classify("String example = \"ScriptEngineManager .eval(\";"));
  }

  @Test
  void ordinaryRegexAndConnectionCallsDoNotExecuteSampleText() {
    String data = "String caption = \"ProcessBuilder\"; String smile = \"\\uD83D\\uDE42\"; ";
    assertEquals(NONE, classify(data + "Pattern.compile(pattern); connection.start();"));
    assertEquals(PROCESS, classify(data + "Pattern.compile(pattern); new ProcessBuilder().start();"));
    assertEquals(PROCESS, classify("compiler.compile(\"new ProcessBuilder().start();\");"));
  }

  @Test
  void unicodeTranslationFollowsJavaInputRules() {
    String slash = "\\";
    assertEquals("AB", unicode("\\u0041\\uuu0042"));
    assertEquals(slash + slash + "u0041", unicode(slash + slash + "u0041"));
    assertEquals(slash + slash + "A", unicode(slash + slash + slash + "u0041"));
    assertEquals(slash + "A", unicode("\\u005c\\u0041"));
    assertEquals(slash + "u0041", unicode("\\u005cu0041"));
    assertEquals(null, unicode("\\u12"));
    assertEquals(null, unicode("\\u12zz"));
    assertEquals(NONE, classify("String label = \"\\u00e9\"; connection.start(); // ProcessBuilder"));
  }

  @Test
  void incompleteOrAmbiguousSourcesKeepTheConservativeCheck() {
    assertEquals(PROCESS, classify("new ProcessBuilder().start(); /*"));
    assertEquals(PROCESS, classify("String caption = \"unfinished\nProcessBuilder.start();"));
    assertEquals(PROCESS, classify("String encoded = \"\\u0041\"; new ProcessBuilder().start();"));
    assertEquals(NONE, classify(null));
    assertEquals(NONE, classify(""));
  }
}
