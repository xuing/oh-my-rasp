package io.ohmyrasp.agent.asm;

/** Mutable per-class dirty tracker threaded through visitors during one transform pass. */
final class TransformState {
  private boolean modified;

  void markModified() {
    this.modified = true;
  }

  boolean isModified() {
    return modified;
  }
}
