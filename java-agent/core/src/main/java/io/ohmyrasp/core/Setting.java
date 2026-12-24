package io.ohmyrasp.core;

/** Property paths, such as {@code user.address[0].city}, that data names. */
final class Setting {
  private Setting() {}

  /**
   * Whether the path leaves the object it starts from. Every Java object leads to its class, and from there to the class
   * loader and the framework behind it. A form field never means to go there. A last segment named {@code class} only
   * names a value and goes nowhere.
   */
  static boolean leavesTheObject(String path) {
    int from = 0;
    for (int at = 0; at <= path.length(); at++) {
      char c = at < path.length() ? path.charAt(at) : '.';
      if (".[]'\"".indexOf(c) < 0) continue;
      String segment = path.substring(from, at);
      from = at + 1;
      if (at < path.length() && (segment.equals("class") || segment.equalsIgnoreCase("classLoader") || segment.equals("protectionDomain"))) return true;
    }
    return false;
  }
}
