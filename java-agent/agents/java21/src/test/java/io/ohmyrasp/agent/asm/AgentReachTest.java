package io.ohmyrasp.agent.asm;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.ohmyrasp.agent.hook.AgentReach;
import io.ohmyrasp.agent.hook.OhMyRaspHooks;
import java.lang.reflect.Constructor;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.SimpleRemapper;

/** A transformer leaves bytecode unchanged when the defining loader cannot resolve the agent, and sees to it that it can. */
final class AgentReachTest {
  @Test
  void aLoaderThatOnlyKnowsItsOwnClassesFindsTheAgent() throws Exception {
    // Under another name, because the agent does not touch its own classes.
    var original = new ClassWriter(0);
    try (var file = IsolatingLoader.class.getResourceAsStream("AgentReachTest$IsolatingLoader.class")) {
      new ClassReader(file).accept(new ClassRemapper(original, new SimpleRemapper(Type.getInternalName(IsolatingLoader.class), "modules/Loader")), 0);
    }
    byte[] changed = new OhMyRaspTransformer().transform(AgentReachTest.class.getClassLoader(), "modules/Loader", null, null, original.toByteArray());
    var definer = new ClassLoader(AgentReachTest.class.getClassLoader()) {
      Class<?> define(byte[] bytes) {
        return defineClass("modules.Loader", bytes, 0, bytes.length);
      }
    };
    Constructor<?> constructor = definer.define(changed).getDeclaredConstructor();
    constructor.setAccessible(true);
    var loader = (ClassLoader) constructor.newInstance();

    assertFalse(AgentReach.reaches(new IsolatingLoader(), OhMyRaspHooks.class.getName()));
    assertTrue(AgentReach.reaches(loader, OhMyRaspHooks.class.getName()));
    assertThrows(ClassNotFoundException.class, () -> loader.loadClass("org.jaxen.BaseXPath"));
  }

  @Test
  void anIsolatingLoaderReceivesTheOriginalClassAndCanInstantiateIt() throws Exception {
    byte[] original = baseXPathClass();
    OhMyRaspTransformer transformer = new OhMyRaspTransformer();
    IsolatingLoader isolated = new IsolatingLoader();
    ClassLoader ordinary = new ClassLoader(AgentReachTest.class.getClassLoader()) {};

    assertNull(transformer.transform(isolated, "org/jaxen/BaseXPath", null, null, original));
    assertNotNull(transformer.transform(ordinary, "org/jaxen/BaseXPath", null, null, original));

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
      super(ClassLoader.getSystemClassLoader());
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
