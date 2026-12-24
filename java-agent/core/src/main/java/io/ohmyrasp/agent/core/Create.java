package io.ohmyrasp.agent.core;

import java.util.List;

/** Creates an object of a type that data named and the interface it came through does not expect. */
public record Create(String type) implements Operation {

  @Override
  public List<String> texts() {
    return List.of(type);
  }

  @Override
  public Choice whole() {
    return Choice.CREATE_TYPE;
  }

  @Override
  public Choice decidedBy(int index, Part part) {
    return Choice.CREATE_TYPE;
  }
}
