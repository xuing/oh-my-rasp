package io.ohmyrasp.agent.core;

import java.util.List;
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
  /** The name of such a service with a name in front of it or alone, as a host or inside a longer text. A dot may stand at the end of each name. */
  private static final Pattern CALLBACK = Pattern.compile("(?i)(?<![\\p{L}\\p{Nd}_-])(?:" + String.join("|", CALLBACKS).replace(".", "\\.") + ")(?!\\.?[\\p{L}\\p{Nd}_-])");
  private static final Pattern SOCKET = Pattern.compile("/dev/tcp/|/dev/udp/");
  private static final Pattern INTERACTIVE = Pattern.compile("sh -i(?![\\p{L}\\p{Nd}_])");

  /**
   * A script that only puts a command together again: {@code $@|sh}, or {@code {echo,aWQ=}|{base64,-d}|{bash,-i}}. Java
   * tears a command apart at its spaces, and who wrote the program can pass the words one by one.
   */
  private static final Pattern GLUE = Pattern.compile("\\$[@*]\\s*\\|\\s*\\w*sh\\b|\\{(?:echo|base64),[^}]*}\\s*\\|\\s*\\{");

  private KnownAttack() {}

  static boolean isGlue(String script) {
    return GLUE.matcher(script).find();
  }

  static boolean namesCallback(String text) {
    return CALLBACK.matcher(text).find();
  }

  /**
   * Whether the script gives a shell to another machine. Programs open {@code /dev/tcp} to see whether a port answers;
   * nobody but an attacker connects an interactive shell to it.
   */
  static boolean isReverseShell(String script) {
    return SOCKET.matcher(script).find() && INTERACTIVE.matcher(script).find();
  }
}
