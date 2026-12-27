package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.rules.product.activemq.OpenWireThrowableVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/** Data names a type, and a library is about to look for the class or to create an object of it. */
final class CreateHookModule extends HookTable {
  private static final String OBJECT_STREAM = "java/io/ObjectInputStream";

  CreateHookModule() {
    given("beforeCreate(Ljava/lang/String;)V", """
        */fastjson/util/TypeUtils                            FIRST loadClass
        */fastjson/parser/ParserConfig                       FIRST checkAutoType
        */fastjson2/util/TypeUtils                           FIRST loadClass
        */fastjson2/reader/ObjectReaderProvider              FIRST checkAutoType
        */jsontype/impl/ClassNameIdResolver                  FIRST typeFromId _typeFromId
        */xstream/mapper/CachingMapper                       FIRST realClass
        */xstream/mapper/DefaultMapper                       FIRST realClass
        */snakeyaml/constructor/Constructor                  FIRST getClassForName
        */snakeyaml/constructor/CustomClassLoaderConstructor FIRST getClassForName
        */hessian/io/SerializerFactory                       FIRST getDeserializer
        */dubbo/common/utils/DefaultSerializeClassChecker    FIRST loadClass
        */dubbo/common/beanutil/JavaBeanSerializeUtil        FIRST name2Class
        com/esotericsoftware/kryo/util/DefaultClassResolver  FIRST getTypeByName
        org/nustaq/serialization/FSTClazzNameRegistry        FIRST classForName
        org/exolab/castor/xml/UnmarshalHandler               FIRST loadClass
        org/exolab/castor/xml/util/resolvers/ResolveHelpers  FIRST loadClass
        com/cedarsoftware/util/io/MetaUtils                  FIRST classForName
        com/esotericsoftware/yamlbeans/YamlReader            FIRST findTagClass
        org/jboss/marshalling/AbstractClassResolver          FIRST loadClass
        org/apache/fury/resolver/ClassResolver               FIRST loadClass
        org/apache/fory/resolver/ClassResolver               FIRST loadClass
        org/apache/fory/resolver/TypeResolver                FIRST loadClass
        */protostuff/runtime/RuntimeEnv                      FIRST loadClass
        com/owlike/genson/Genson                             FIRST classFor
        """);
    // XMLDecoder catches what the calls in its document throw and goes on. What the agent refuses has to end it.
    before("com/sun/beans/decoder/DocumentHandler.handleException(Ljava/lang/Exception;)V", "rethrowIfOhMyRaspBlock(Ljava/lang/Object;)V", 0);
  }

  @Override
  public boolean names(String className) {
    return super.names(className) || className.equals(OBJECT_STREAM) || OpenWireThrowableVisitor.matches(className) || reads(className);
  }

  /** Whether the class looks up the types in its data through a method that a program may use for names of its own. */
  private static boolean reads(String type) {
    return type.endsWith("/dubbo/common/utils/PojoUtils") || type.equals("com/cedarsoftware/io/JsonParser");
  }

  @Override
  public MethodVisitor add(Target method, MethodVisitor visitor) {
    String type = method.type().name();
    if (OpenWireThrowableVisitor.matches(type)) return OpenWireThrowableVisitor.wrap(visitor, method.access(), method.name(), method.descriptor(), EntryAdvice.HOOKS);
    // Where the stream checks a class differs between versions of Java.
    if (type.equals(OBJECT_STREAM)) return Platform.get().serialClassCheck(visitor, method.name(), method.descriptor());
    MethodVisitor added = super.add(method, visitor);
    boolean checks = type.endsWith("/fastjson/parser/ParserConfig") && method.name().equals("checkAutoType");
    boolean reads = reads(type);
    if (!checks && !reads) return added;
    return new EntryAdvice(method, added) {
      @Override
      public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
        // It also looks for the file of the class, and a loader may take the name for an address.
        if (checks && owner.equals("java/lang/ClassLoader") && name.equals("getResourceAsStream")) {
          dup();
          invokeHook("beforeClassFile(Ljava/lang/String;)V");
        }
        int more = Type.getArgumentTypes(descriptor).length - 1;
        if (reads && opcode == Opcodes.INVOKESTATIC && name.equals("forName") && descriptor.startsWith("(Ljava/lang/String;") && more <= 2) {
          // On the name may lie the loader to ask, and whether to set the class up.
          if (more == 0) {
            dup();
          } else if (more == 1) {
            dup2();
            pop();
          } else {
            dup2X1();
            pop2();
            dupX2();
          }
          invokeHook("beforeCreate(Ljava/lang/String;)V");
        }
        super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
      }
    };
  }
}
