package io.ohmyrasp.agent.core;

import java.util.List;

/**
 * Loads code, or an object that brings its own code, from a location.
 *
 * @param library whether it is a native library, which runs wherever it is
 */
public record Load(String from, boolean library) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(from);
  }

  @Override
  public Choice whole() {
    return library || Address.isRemote(from) ? Choice.LOAD_CODE : null;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return (library ? Places.choosesFile(from, part) : Address.isRemote(from) && Address.choosesHost(from, part)) ? Choice.LOAD_CODE : null;
  }

  @Override
  public boolean isKept() {
    return true;
  }

  @Override
  public boolean isKnownAttack() {
    return !library && KnownAttack.namesCallback(from);
  }
}
