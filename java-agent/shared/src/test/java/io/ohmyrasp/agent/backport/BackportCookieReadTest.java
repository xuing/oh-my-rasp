package io.ohmyrasp.agent.backport;

import static org.junit.jupiter.api.Assertions.assertTrue;
import java.util.Enumeration;
import org.junit.jupiter.api.Test;

public class BackportCookieReadTest {
  public Enumeration<String> getHeaders(String name) {
    return new Enumeration<String>() {
      int reads;
      public boolean hasMoreElements() { return true; }
      public String nextElement() {
        if (reads++ == 0) return "report=daily";
        throw new IllegalStateException("headers unavailable");
      }
    };
  }

  @Test
  void discardsPartialCookieValuesWhenAnApplicationEnumerationFails() {
    assertTrue(BackportRequestClassifier.cookieValues(this, "report").isEmpty());
  }
}
