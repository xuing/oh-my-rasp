package io.ohmyrasp.agent.rules.general;

import java.util.regex.Pattern;

/**
 * Out-of-band callback collection domain list shared across DNS, HTTP/SSRF, and direct process
 * destination detectors on every agent line. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class CallbackDomain {
  private static final Pattern DNSLOG_DOMAIN =
      Pattern.compile(
          "(?i)(?:[a-z0-9_-]+\\.)*((?:ceye|exeye|sslip|nip)\\.io|dnslog\\.cn|(?:vcap|bxss)\\.me|xip\\.(?:name|io)|burpcollaborator\\.net|tu4\\.org|2xss\\.cc|request\\.bin|requestbin\\.net|pipedream\\.net|canarytokens\\.com)$");

  private CallbackDomain() {}

  public static boolean matches(String normalizedHost) {
    return normalizedHost != null
        && !normalizedHost.isEmpty()
        && normalizedHost.length() <= 253
        && DNSLOG_DOMAIN.matcher(normalizedHost).matches();
  }
}
