package com.vendor.agent.launch;

/** A class of the program that has a name like ours. It notes that somebody made it set itself up. */
final class AgentLauncher {
  static String state = System.setProperty("com.vendor.agent.launch", "set up") + " installed";

  private AgentLauncher() {}
}
