package io.ohmyrasp.core;

import java.util.List;

/** Loads code, or an object that brings its own code, from a location. */
public record Load(String from) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(from);
  }

  @Override
  public Choice whole() {
    return Choice.LOAD_CODE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return Address.isRemote(from) && Address.choosesHost(from, part) ? Choice.LOAD_CODE : null;
  }
}
