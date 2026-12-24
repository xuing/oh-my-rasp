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
    return Address.leadsInside(url, address, part) ? Choice.CONNECT_INSIDE : null;
  }
}
