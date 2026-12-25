import org.apache.commons.text.StringSubstitutor;

public final class CommonsText implements Library {
  @Override public String run(String text) {
    return "wrote " + StringSubstitutor.createInterpolator().replace(text);
  }
}
