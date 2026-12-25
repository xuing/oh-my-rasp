import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

public final class Spel implements Library {
  @Override public String run(String text) {
    return "got " + new SpelExpressionParser().parseExpression(text).getValue(new StandardEvaluationContext(new Person()));
  }
}
