package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** A transformer leaves bytecode unchanged when the defining loader cannot resolve the agent. */
final class AgentReachTest {
  @Test
  void anIsolatingLoaderReceivesTheOriginalClassAndCanInstantiateIt() throws Exception {
    byte[] original = baseXPathClass();
    OhMyRaspTransformer transformer = new OhMyRaspTransformer();
    IsolatingLoader isolated = new IsolatingLoader();
    ClassLoader ordinary = new ClassLoader(AgentReachTest.class.getClassLoader()) {};

    assertNull(transformer.transform(null, isolated, "org/jaxen/BaseXPath", null, null, original));
    assertNotNull(transformer.transform(null, ordinary, "org/jaxen/BaseXPath", null, null, original));

    Class<?> type = isolated.define(original);
    type.getConstructor(String.class).newInstance("/catalog/book");
  }

  private static byte[] baseXPathClass() {
    ClassWriter writer = new ClassWriter(0);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "org/jaxen/BaseXPath", null, "java/lang/Object", null);
    MethodVisitor constructor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "(Ljava/lang/String;)V", null, null);
    constructor.visitCode();
    constructor.visitVarInsn(Opcodes.ALOAD, 0);
    constructor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
    constructor.visitInsn(Opcodes.RETURN);
    constructor.visitMaxs(2, 2);
    constructor.visitEnd();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static final class IsolatingLoader extends ClassLoader {
    IsolatingLoader() {
      super(AgentReachTest.class.getClassLoader());
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (!name.startsWith("java.") && !name.startsWith("javax.")
          && !name.startsWith("jdk.") && !name.startsWith("sun.")) {
        throw new ClassNotFoundException(name);
      }
      return super.loadClass(name, resolve);
    }

    Class<?> define(byte[] bytes) {
      return defineClass("org.jaxen.BaseXPath", bytes, 0, bytes.length);
    }
  }
}
