package io.ohmyrasp.playground;

import java.io.IOException;
import java.io.StringWriter;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.springframework.expression.spel.standard.SpelExpressionParser;

/** Programs, and languages that can start one. */
final class Programs {
  private static final VelocityEngine TEMPLATES = new VelocityEngine();

  private Programs() {}

  static String ping(String host) throws IOException {
    return output(new ProcessBuilder("sh", "-c", "echo ping " + host));
  }

  static String run(String program) throws IOException {
    return output(new ProcessBuilder(program));
  }

  private static String output(ProcessBuilder program) throws IOException {
    Process process = program.redirectErrorStream(true).start();
    process.getOutputStream().close();
    return Text.of(process.getInputStream());
  }

  /** What a client wants to know about a name. */
  static String expression(String field) {
    return String.valueOf(new SpelExpressionParser().parseExpression(field).getValue("Alice"));
  }

  static String template(String text) {
    StringWriter letter = new StringWriter();
    VelocityContext names = new VelocityContext();
    names.put("name", "Alice");
    TEMPLATES.evaluate(names, letter, "letter", "Dear $name, " + text);
    return letter.toString();
  }
}
