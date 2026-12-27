package io.ohmyrasp.agent.lowered;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.charset.Charset;

/** What {@link URLEncoder} has got since Java 8, as far as the agent uses it. */
public final class Urls {
  private Urls() {}

  public static String encode(String text, Charset charset) {
    try {
      return URLEncoder.encode(text, charset.name());
    } catch (UnsupportedEncodingException e) {
      throw new IllegalArgumentException(e); // The JVM has the charset, or nobody could hold it.
    }
  }
}
