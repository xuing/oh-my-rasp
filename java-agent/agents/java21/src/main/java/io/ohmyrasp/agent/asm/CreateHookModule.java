package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.rules.product.activemq.OpenWireThrowableVisitor;
import org.objectweb.asm.MethodVisitor;

/** Data names a type, and a library is about to look for the class or to create an object of it. */
final class CreateHookModule extends HookTable {
  private static final String OBJECT_STREAM = "java/io/ObjectInputStream";

  CreateHookModule() {
    given("beforeCreate(Ljava/lang/String;)V", """
        */fastjson/util/TypeUtils                FIRST loadClass
        */fastjson/parser/ParserConfig           FIRST checkAutoType
        */fastjson2/util/TypeUtils               FIRST loadClass
        */fastjson2/reader/ObjectReaderProvider  FIRST checkAutoType
        */jsontype/impl/ClassNameIdResolver      FIRST typeFromId _typeFromId
        */xstream/mapper/CachingMapper           FIRST realClass
        */xstream/mapper/DefaultMapper           FIRST realClass
        */snakeyaml/constructor/Constructor      FIRST getClassForName
        */hessian/io/SerializerFactory           FIRST getDeserializer
        """);
    // XMLDecoder catches what the calls in its document throw and goes on. What the agent refuses has to end it.
    before("com/sun/beans/decoder/DocumentHandler.handleException(Ljava/lang/Exception;)V", "rethrowIfOhMyRaspBlock(Ljava/lang/Object;)V", 0);
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || className.equals(OBJECT_STREAM) || OpenWireThrowableVisitor.matches(className);
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    String type = method.type().name();
    if (OpenWireThrowableVisitor.matches(type)) return OpenWireThrowableVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), EntryAdvice.HOOKS);
    // Where the stream checks a class differs between versions of Java.
    if (type.equals(OBJECT_STREAM)) return Platform.get().serialClassCheck(visitor, method.name(), method.descriptor());
    MethodVisitor added = super.add(method, visitor);
    if (!type.endsWith("/fastjson/parser/ParserConfig") || !method.name().equals("checkAutoType")) return added;
    return new EntryAdvice(method, added) {
      /** It also looks for the file of the class, and a loader may take the name for an address. */
      @Override
      public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
        if (owner.equals("java/lang/ClassLoader") && name.equals("getResourceAsStream")) {
          dup();
          invokeHook("beforeClassFile(Ljava/lang/String;)V");
        }
        super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
      }
    };
  }
}
