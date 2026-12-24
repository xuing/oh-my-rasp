package io.ohmyrasp.agent.core;

import io.ohmyrasp.agent.core.Tokens.Kind;
import io.ohmyrasp.agent.core.Tokens.Token;
import java.util.List;

/** Evaluates text as an expression, a template or a program. */
public record Evaluate(String text, Language language) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(text);
  }

  @Override
  public Choice whole() {
    return Choice.WRITE_CODE;
  }

  /**
   * Naming properties and comparing them is data: a path such as {@code user.address[0].city} reads a value. A call, an
   * assignment, a type or a new object is a program.
   */
  @Override
  public Choice decidedBy(int index, Part part) {
    Tokens tokens = Tokens.of(text, language);
    if (tokens.insideOne(part.from(), part.to())) return null;
    Token before = null;
    for (Token token : tokens.list()) {
      if (part.touches(token.from(), token.to())) {
        if (token.kind() == Kind.WORD && tokens.is(token, "new")) return Choice.WRITE_CODE;
        if (token.kind() == Kind.SYMBOL) {
          char c = text.charAt(token.from());
          if (c == '@' || c == '#' || c == ';' || c == '=' && !isComparison(token.from())
              || c == '(' && before != null && before.kind() == Kind.WORD) return Choice.WRITE_CODE;
        }
      }
      before = token;
    }
    return null;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isChartThatStartsAProgram(text);
  }

  private boolean isComparison(int equals) {
    return equals > 0 && "=!<>~".indexOf(text.charAt(equals - 1)) >= 0
        || equals + 1 < text.length() && "=~".indexOf(text.charAt(equals + 1)) >= 0;
  }
}
