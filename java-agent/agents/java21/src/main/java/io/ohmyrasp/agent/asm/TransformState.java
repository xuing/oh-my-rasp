package io.ohmyrasp.agent.asm;

/** Mutable per-class dirty tracker threaded through visitors during one transform pass. */
final class TransformState {
  private boolean modified;
  final java.util.Set<String> covariantServletAccessors;

  final JavacTaskInputs javacTasks;

  TransformState() {
    covariantServletAccessors = java.util.Collections.emptySet();
    javacTasks = null;
  }

  TransformState(org.objectweb.asm.ClassReader reader) {
    covariantServletAccessors = io.ohmyrasp.agent.http.ServletParameterVisitor.covariantAccessors(reader);
    javacTasks = JavacTaskInputs.TOOL.equals(reader.getClassName()) ? new JavacTaskInputs(reader) : null;
  }

  void markModified() {
    this.modified = true;
  }

  boolean isModified() {
    return modified;
  }
}
