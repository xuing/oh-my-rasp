package io.ohmyrasp.agent.asm;

/** Mutable per-class dirty tracker threaded through visitors during one transform pass. */
final class TransformState {
  private boolean modified;
  final java.util.Set<String> covariantServletAccessors;

  TransformState() { this(java.util.Collections.emptySet()); }

  TransformState(java.util.Set<String> covariantServletAccessors) {
    this.covariantServletAccessors = covariantServletAccessors;
  }

  void markModified() {
    this.modified = true;
  }

  boolean isModified() {
    return modified;
  }
}
