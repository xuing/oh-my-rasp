package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.rules.product.dataease.FilterVerificationVisitor;
import io.ohmyrasp.agent.rules.product.spark.SparkSubmitVisitor;
import io.ohmyrasp.agent.rules.product.yarn.YarnSubmitVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;

/** Methods of single products whose holes nothing general can see, and the platform's signatures. Each has a rule of its own. */
final class NamedRuleHookModule extends HookTable {
  private static final Type HOOKS = Type.getObjectType(EntryAdvice.HOOKS);

  NamedRuleHookModule() {
    before("javax/crypto/Mac.init(Ljava/security/Key;)V", "beforeSign(Ljava/lang/Object;Ljava/security/Key;)V", THIS, 0);
    before("javax/crypto/Mac.init(Ljava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", "beforeSign(Ljava/lang/Object;Ljava/security/Key;)V", THIS, 0);
    after("javax/crypto/Mac.doFinal()[B", "afterSign([BLjava/lang/Object;)V", RESULT, THIS);
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || className.equals(FilterVerificationVisitor.OWNER) || className.equals(SparkSubmitVisitor.OWNER) || className.equals(YarnSubmitVisitor.OWNER);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    return switch (method.type().name()) {
      case FilterVerificationVisitor.OWNER -> FilterVerificationVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      case SparkSubmitVisitor.OWNER -> SparkSubmitVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      case YarnSubmitVisitor.OWNER -> YarnSubmitVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), HOOKS);
      default -> super.add(method, visitor);
    };
  }
}
