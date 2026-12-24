package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Opens a URL.
 *
 * @param address the address its host resolved to, or null while that is not known
 */
public record Connect(String url, String address) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(url);
  }

  @Override
  public Choice whole() {
    return Choice.CONNECT_INSIDE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    if (Address.choosesProtocol(url, part)) return Choice.CONNECT_INSIDE;
    if (!Address.choosesHost(url, part)) return null;
    String destination = Address.destination(url, address);
    if (Address.isInside(Address.host(url)) || Address.isInside(destination)) return Choice.CONNECT_INSIDE;
    return Address.isPrivate(destination) ? Choice.CONNECT_PRIVATE : null;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isCallback(Address.host(url));
  }
}
