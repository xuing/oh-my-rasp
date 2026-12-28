package io.ohmyrasp.agent.core;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.function.BiConsumer;
import org.junit.jupiter.api.Test;

/** What ordinary programs do for ordinary clients is allowed. The operations are in src/test/resources/ordinary.txt. */
class OrdinaryTest {
  private static final String[][] SHORT = {{"id", "10"}, {"or", "asc"}, {"in", "us"}, {"en", "true"}, {"sh", "1"}};

  @Test
  void isAllowedWhoeverAsks() throws IOException {
    var stopped = new ArrayList<String>();
    judgeEach((key, verdict) -> {
      // The judge may report a command for which nobody can account without blaming the client.
      boolean isUnexplained = verdict.action() == Action.RECORD && verdict.author() == Author.UNKNOWN;
      if (verdict.action() != Action.ALLOW && !isUnexplained) stopped.add(key + ": " + verdict.explain());
    });
    assertEquals("", String.join("\n", stopped));
  }

  static void judgeEach(BiConsumer<String, Verdict> result) throws IOException {
    var cases = new HashSet<String>();
    String operation = null;
    for (String line : Files.readAllLines(Path.of("src", "test", "resources", "ordinary.txt"))) {
      if (line.startsWith("== ")) {
        operation = line.substring(3).split(":")[0];
      } else if (!line.isEmpty() && !line.startsWith("#")) {
        String[] parts = line.split(" <- ", 2);
        for (Request.Caller caller : new Request.Caller[] {Request.Caller.NOT_KNOWN, Request.Caller.STRANGER}) {
          String key = operation + " " + line + "\n    " + caller;
          if (!cases.add(key)) throw new IOException("duplicate operation in ordinary.txt");
          Seen described = describe(operation, parts[0]);
          for (String[] parameter : SHORT) described.sends("query " + parameter[0], parameter[1]).sends("name", parameter[0]);
          if (parts.length > 1) described.sends("form input", parts[1]);
          if (caller == Request.Caller.STRANGER) described.byStranger();
          result.accept(key, described.judged());
        }
      }
    }
    if (cases.isEmpty()) throw new IOException("no operations in ordinary.txt");
  }

  private static Seen describe(String operation, String text) {
    return switch (operation) {
      case "sql" -> Seen.sql(text);
      case "xpath" -> Seen.query(Language.XPATH, text);
      case "start" -> Seen.start(text.split(" "));
      case "read" -> Seen.read(text);
      case "connect" -> Seen.connect(text);
      case "resolve" -> Seen.resolve(text);
      case "serve" -> Seen.serve(text);
      case "evaluate" -> Seen.evaluate(text);
      default -> throw new IllegalArgumentException(operation);
    };
  }
}
