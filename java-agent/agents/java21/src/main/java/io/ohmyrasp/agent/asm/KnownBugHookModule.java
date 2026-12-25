package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.jmx.JmxAttributeReadVisitor;
import io.ohmyrasp.agent.rules.product.elasticsearch.Lz4TransportVisitor;
import org.objectweb.asm.MethodVisitor;

/** Bugs of the platform and of libraries that do their harm without any operation we could judge. Each is stopped where it is. */
final class KnownBugHookModule extends HookTable {
  KnownBugHookModule() {
    before("java/util/Base64$Decoder.decode0([BII[B)I", "beforeBase64Decode([BIIZZ)V", 0, 1, 2, new Field("isURL", "Z"), new Field("isMIME", "Z"));
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || className.equals(JmxAttributeReadVisitor.OWNER) || className.equals(Lz4TransportVisitor.OWNER);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    return switch (method.type().name()) {
      case JmxAttributeReadVisitor.OWNER -> JmxAttributeReadVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), EntryAdvice.HOOKS);
      case Lz4TransportVisitor.OWNER -> Lz4TransportVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), EntryAdvice.HOOKS);
      default -> super.add(method, visitor);
    };
  }
}
