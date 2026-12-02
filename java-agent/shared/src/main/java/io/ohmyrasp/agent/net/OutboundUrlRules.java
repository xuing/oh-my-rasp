package io.ohmyrasp.agent.net;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shared outbound URL protocol and host-obfuscation rules used by both primary and backport
 * agents. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class OutboundUrlRules {
  public static final Set<String> SSRF_PROTOCOLS =
      Collections.unmodifiableSet(
          new HashSet<String>(
              Arrays.asList(
                  "file", "ftp", "gopher", "dict", "jar", "netdoc", "mailto", "ldap", "ldaps",
                  "rmi", "tftp")));

  private static final Pattern HEX_HOST = Pattern.compile("0x[0-9a-f]+");
  private static final Pattern DECIMAL_HOST = Pattern.compile("\\d+");
  private static final Pattern PERCENT_ENCODED_HOST = Pattern.compile(".*%[0-9a-fA-F]{2}.*");
  private static final Pattern IDEOGRAPHIC_DOT_HOST = Pattern.compile(".*[。｡．].*");

  private OutboundUrlRules() {}

  public static boolean isDangerousProtocol(String scheme) {
    if (scheme == null || scheme.isEmpty()) {
      return false;
    }
    return SSRF_PROTOCOLS.contains(scheme.toLowerCase(Locale.ROOT));
  }

  public static boolean isLocalArchiveUrl(String rawUrl, String scheme) {
    if (rawUrl == null || !"jar".equalsIgnoreCase(scheme)) {
      return false;
    }
    String lower = rawUrl.toLowerCase(Locale.ROOT);
    return lower.startsWith("jar:file:") || lower.startsWith("jar:nested:");
  }

  public static boolean looksObfuscatedHost(String host) {
    if (host == null || host.trim().isEmpty()) {
      return false;
    }
    // URI.getHost retains the zone identifier of a scoped IPv6 address.
    if (host.indexOf(':') >= 0) {
      return false;
    }
    return HEX_HOST.matcher(host).matches()
        || DECIMAL_HOST.matcher(host).matches()
        || PERCENT_ENCODED_HOST.matcher(host).matches()
        || IDEOGRAPHIC_DOT_HOST.matcher(host).matches();
  }
}
