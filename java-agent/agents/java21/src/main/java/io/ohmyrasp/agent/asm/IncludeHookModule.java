package io.ohmyrasp.agent.asm;

import org.objectweb.asm.MethodVisitor;

/** A document makes the program that reads it open something else: an entity of XML, or an attachment of a message. */
final class IncludeHookModule extends HookTable {
  private static final Argument NAME = new Argument("String", false);
  private static final Argument SOURCE = new Argument("XMLInputSource", false);

  IncludeHookModule() {
    given("beforeAttachment(Ljava/lang/Object;)V", "*/activation/URLDataSource URL <init>");
  }

  /** Every parser of XML in use is Xerces, in the platform or as a library. */
  private static boolean opensEntities(String className) {
    return className.endsWith("xerces/internal/impl/XMLEntityManager") || className.endsWith("xerces/impl/XMLEntityManager");
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || opensEntities(className);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    if (!opensEntities(method.type().name())) return super.add(method, visitor);
    if (!method.name().equals("setupCurrentEntity") || !NAME.isIn(method) || !SOURCE.isIn(method)) return visitor;
    return new EntryAdvice(method, visitor) {
      /** By now the parser knows that nobody else provides the entity, and what its address is in full. */
      @Override
      public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
        if (owner.equals("java/net/URL") && name.equals("openConnection") && descriptor.equals("()Ljava/net/URLConnection;")) {
          dup();
          NAME.push(method, this);
          SOURCE.push(method, this);
          invokeHook("beforeEntity(Ljava/net/URL;Ljava/lang/String;Ljava/lang/Object;)V");
        }
        super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
      }
    };
  }
}
