package io.ohmyrasp.agent.lowered;

/** What {@link String} has got since Java 8, as far as the agent uses it. */
public final class Strings {
  private Strings() {}

  public static boolean isBlank(String text) {
    for (int at = 0, c; at < text.length(); at += Character.charCount(c)) {
      c = text.codePointAt(at);
      if (!Character.isWhitespace(c)) return false;
    }
    return true;
  }

  public static String repeat(String text, int times) {
    if (times < 0) throw new IllegalArgumentException("times is negative: " + times);
    StringBuilder all = new StringBuilder(Math.multiplyExact(text.length(), times));
    for (int i = 0; i < times; i++) all.append(text);
    return all.toString();
  }
}
