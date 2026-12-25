package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Address;
import io.ohmyrasp.agent.core.Request;
import java.util.Collection;
import java.util.Map;

/** What somebody outside sent to this program, each fact worked out when somebody asks for it. */
abstract class Sent implements Request {
  /** What a program was sent is kept up to a limit. A text of this length that turns up again was sent. */
  private static final int LONG = 1024;

  private Boolean climbs;

  /** Whether the client sent {@code text}, alone or inside something longer. */
  final boolean brought(String text) {
    for (Input input : inputs()) if (input.text().contains(text) || input.text().length() >= LONG && text.contains(input.text())) return true;
    return false;
  }

  /** Whether the client named the server {@code host}, other than as the one it is talking to. */
  final boolean named(String host) {
    for (Input input : inputs()) if (!input.isReturnAddress() && input.text().contains("://" + host)) return true;
    return false;
  }

  /** Whether the client sent a document that refers to others. */
  final boolean hasReferences() {
    return brought("<!DOCTYPE") || brought("<!ENTITY") || brought("XInclude");
  }

  @Override
  public boolean climbs() {
    if (climbs == null) climbs = Request.super.climbs();
    return climbs;
  }

  /** Whether somebody at {@code address}, or somebody for whom that one asks, is outside this private network. */
  static boolean isDistant(String address, Collection<Map.Entry<String, String>> headers) {
    if (!isNear(address)) return true;
    // A server in front of this one says for whom it asks.
    for (Map.Entry<String, String> header : headers) {
      String name = header.getKey();
      if (!name.equalsIgnoreCase("X-Forwarded-For") && !name.equalsIgnoreCase("X-Real-IP") && !name.equalsIgnoreCase("Forwarded")) continue;
      for (String each : header.getValue().split("[,;]")) {
        String client = each.trim();
        if (client.regionMatches(true, 0, "for=", 0, 4)) client = client.substring(4);
        else if (client.indexOf('=') >= 0) continue;
        client = client.replace("\"", "");
        if (!client.startsWith("[") && client.indexOf(':') == client.lastIndexOf(':') && client.indexOf(':') > 0) {
          client = client.substring(0, client.indexOf(':'));
        }
        if (!client.isEmpty() && !isNear(client)) return true;
      }
    }
    return false;
  }

  private static boolean isNear(String address) {
    return address != null && (Address.isInside(address) || Address.isPrivate(address));
  }
}
