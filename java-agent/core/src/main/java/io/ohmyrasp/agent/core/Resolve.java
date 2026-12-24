package io.ohmyrasp.agent.core;

import java.util.List;

/** Looks up the address of a host. That tells whoever owns the name that somebody did, and nothing more. */
public record Resolve(String host) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(host);
  }

  @Override
  public Choice whole() {
    return null;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return null;
  }

  @Override
  public boolean isKnownAttack() {
    return KnownAttack.isCallback(host);
  }

  @Override
  public boolean isHarmless(Request request) {
    return !isKnownAttack();
  }
}
