package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Texts that nobody writes but attackers. They are refused whoever seems to have written them, so that an attack is still
 * seen when we lost track of where its text came from. This is knowledge about attackers, not about programs: it grows old,
 * and the rest of the algorithm does not depend on it. Nothing belongs here that a normal program does even rarely.
 */
final class KnownAttack {
  /** Services that tell an attacker that a server looked them up. */
  private static final List<String> CALLBACKS = List.of(
      "dnslog.cn", "ceye.io", "exeye.io", "bxss.me", "tu4.org", "2xss.cc", "burpcollaborator.net", "oastify.com", "interact.sh",
      "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "dnslog.link", "eyes.sh", "callback.red");

  /** An axis or a legend of a chart that starts a program: gnuplot runs one wherever a value may stand. */
  private static final Pattern CHART = Pattern.compile(
      "(?i)\\b(?:[xy]2?range|key)\\b[^\\r\\n]{0,300}\\b(?:system|shell)[ \\t]*\\(|\\bkey\\b[^\\r\\n]{0,300};[ \\t]*system[ \\t]+[a-z_(]|;[ \\t]*system[ \\t]*[\"']");

  /**
   * A script that only puts a command together again: {@code $@|sh}, or {@code {echo,aWQ=}|{base64,-d}|{bash,-i}}. Java
   * tears a command apart at its spaces, and who wrote the program can pass the words one by one.
   */
  private static final Pattern GLUE = Pattern.compile("\\$[@*]\\s*\\|\\s*\\w*sh\\b|\\{(?:echo|base64),[^}]*}\\s*\\|\\s*\\{");

  /**
   * The way from a page of Confluence to the switch that opens its installation again, CVE-2023-22515. Many programs fill
   * their objects by such paths, and nothing but the name tells this one from theirs.
   */
  private static final String SETUP = "bootstrapStatusProvider.";

  /**
   * What ColdFusion keeps for its administrators, asked for so that its own list does not match, CVE-2023-29298. Two slashes
   * are ordinary everywhere else.
   */
  private static final Pattern BESIDE_THE_LIST = Pattern.compile("(?i)//cfide/(?!scripts/)");

  private KnownAttack() {}

  static boolean misleadsColdFusion(String path) {
    return BESIDE_THE_LIST.matcher(path).find();
  }

  static boolean opensSetup(String property) {
    return property.startsWith(SETUP);
  }

  static boolean isGlue(String script) {
    return GLUE.matcher(script).find();
  }

  static boolean isChartThatStartsAProgram(String script) {
    return CHART.matcher(script).find();
  }

  static boolean isCallback(String host) {
    String name = host.toLowerCase(Locale.ROOT);
    for (String service : CALLBACKS) if (name.endsWith(service) && (name.length() == service.length() || name.charAt(name.length() - service.length() - 1) == '.')) return true;
    return false;
  }

  /** Whether a word of {@code text} is the name of such a service, alone or inside a URL. */
  static boolean namesCallback(String text) {
    int from = 0;
    for (int at = 0; at <= text.length(); at++) {
      if (at < text.length() && (Part.isWordCharacter(text.charAt(at)) || ".-".indexOf(text.charAt(at)) >= 0)) continue;
      if (at - from > 6 && isCallback(text.substring(from, at))) return true;
      from = at + 1;
    }
    return false;
  }

  /**
   * Whether the script gives a shell to another machine. Programs open {@code /dev/tcp} to see whether a port answers;
   * nobody but an attacker connects an interactive shell to it.
   */
  static boolean isReverseShell(String script) {
    if (script.indexOf("/dev/tcp/") < 0 && script.indexOf("/dev/udp/") < 0) return false;
    for (int at = script.indexOf("sh -i"); at >= 0; at = script.indexOf("sh -i", at + 1)) {
      if (at + 5 == script.length() || !Part.isWordCharacter(script.charAt(at + 5))) return true;
    }
    return false;
  }
}
