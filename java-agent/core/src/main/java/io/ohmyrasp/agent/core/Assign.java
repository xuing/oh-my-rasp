package io.ohmyrasp.agent.core;

import java.util.List;

/** Sets a property that data named by its path, such as {@code user.address[0].city}. */
public record Assign(String path) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(path);
  }

  @Override
  public Choice whole() {
    return Choice.CHANGE_SETTINGS;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return leavesTheObject() ? Choice.CHANGE_SETTINGS : null;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.opensSetup(path);
  }

  /**
   * Whether the path leaves the object it starts from. Every Java object leads to its class, and from there to the class
   * loader and the framework behind it. A form field never means to go there. A last segment named {@code class} only
   * names a value and goes nowhere.
   */
  private boolean leavesTheObject() {
    int from = 0;
    for (int at = 0; at < path.length(); at++) {
      if (".[]'\"".indexOf(path.charAt(at)) < 0) continue;
      String segment = path.substring(from, at);
      from = at + 1;
      if (segment.equals("class") || segment.equalsIgnoreCase("classLoader") || segment.equals("protectionDomain")) return true;
    }
    return false;
  }
}
