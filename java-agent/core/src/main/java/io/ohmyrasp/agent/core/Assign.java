package io.ohmyrasp.agent.core;

import java.util.List;
import java.util.regex.Pattern;

/** Sets a property that data named by its path, such as {@code user.address[0].city}. */
public record Assign(String path) implements Operation {
  /**
   * A step out of the object where the path starts. Every Java object leads to its class, and from there to the class loader
   * and the framework behind it. A form field never means to go there. A last step named {@code class} only names a value and
   * goes nowhere.
   */
  private static final Pattern OUT = Pattern.compile("(?:^|[.\\[\\]'\"])(?:class|(?i:classLoader)|protectionDomain)[.\\[\\]'\"]");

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
    return OUT.matcher(path).find() ? Choice.CHANGE_SETTINGS : null;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.opensSetup(path);
  }
}
