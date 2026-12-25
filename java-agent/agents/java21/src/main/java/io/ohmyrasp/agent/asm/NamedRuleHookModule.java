package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.rules.product.dataease.FilterVerificationVisitor;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitVisitor;
import io.ohmyrasp.agent.rules.product.yarn.YarnSubmitVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Methods of single products whose holes nothing general can see. Each has a rule of its own. */
final class NamedRuleHookModule implements HookModule {
  private static final Type HOOKS = Type.getObjectType(EntryAdvice.HOOKS);

  @Override
  public boolean names(String className) {
    return className.equals(FilterVerificationVisitor.OWNER) || className.equals(SparkSubmitVisitor.OWNER) || className.equals(YarnSubmitVisitor.OWNER);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    return switch (method.type().name()) {
      case FilterVerificationVisitor.OWNER -> FilterVerificationVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      case SparkSubmitVisitor.OWNER -> SparkSubmitVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      case YarnSubmitVisitor.OWNER -> YarnSubmitVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      default -> visitor;
    };
  }
}
