package io.ohmyrasp.agent.asm;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/** Class files for tests of what the agent adds to classes. */
final class ClassFiles {
  private static final String AGENT = "io/ohmyrasp/agent/";
  /** The loader of a program that can see the agent. */
  static final ClassLoader PROGRAM = new ClassLoader(ClassFiles.class.getClassLoader()) {};

  private ClassFiles() {}

  /** A public class whose methods, each a name with its types, return nothing, null or zero. */
  static byte[] of(String name, String parent, List<String> interfaces, String... methods) {
    return of(Opcodes.ACC_PUBLIC, name, parent, interfaces, methods);
  }

  /** @param access of every method */
  static byte[] of(int access, String name, String parent, List<String> interfaces, String... methods) {
    var writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER | access & Opcodes.ACC_ABSTRACT, name, null, parent, interfaces.toArray(new String[0]));
    MethodVisitor constructor = writer.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
    constructor.visitCode();
    constructor.visitVarInsn(Opcodes.ALOAD, 0);
    constructor.visitMethodInsn(Opcodes.INVOKESPECIAL, parent, "<init>", "()V", false);
    constructor.visitInsn(Opcodes.RETURN);
    constructor.visitMaxs(0, 0);
    constructor.visitEnd();
    for (String method : methods) {
      int types = method.indexOf('(');
      MethodVisitor code = writer.visitMethod(access, method.substring(0, types), method.substring(types), null, null);
      if ((access & Opcodes.ACC_ABSTRACT) == 0) {
        code.visitCode();
        Type result = Type.getReturnType(method.substring(types));
        if (result.getSort() >= Type.ARRAY) code.visitInsn(Opcodes.ACONST_NULL);
        else if (result.getSort() != Type.VOID) code.visitInsn(result.getOpcode(Opcodes.IADD) == Opcodes.IADD ? Opcodes.ICONST_0 : result.getSort() == Type.LONG ? Opcodes.LCONST_0 : Opcodes.FCONST_0);
        code.visitInsn(result.getOpcode(Opcodes.IRETURN));
        code.visitMaxs(0, 0);
      }
      code.visitEnd();
    }
    writer.visitEnd();
    return writer.toByteArray();
  }

  static byte[] ofObject(String name, String... methods) {
    return of(name, "java/lang/Object", List.of(), methods);
  }

  /** The file of a class that the platform or a library brings. */
  static byte[] read(String name) throws IOException {
    try (InputStream file = ClassLoader.getSystemResourceAsStream(name + ".class")) {
      if (file == null) throw new IOException("no class " + name);
      return file.readAllBytes();
    }
  }

  /** The class as the agent changes it when {@code loader} defines it, or null when it leaves it alone. */
  static byte[] changed(ClassLoader loader, String name, byte[] file) {
    return new OhMyRaspTransformer().transform(loader, name, null, null, file);
  }

  /** The methods of the agent that each method of a class calls, in order. A class that the agent left alone has none. */
  static Map<String, List<String>> calls(byte[] file) {
    var calls = new TreeMap<String, List<String>>();
    if (file == null) return calls;
    new ClassReader(file).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override
      public MethodVisitor visitMethod(int access, String method, String types, String signature, String[] exceptions) {
        return new MethodVisitor(Opcodes.ASM9) {
          @Override
          public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            if (owner.startsWith(AGENT)) calls.computeIfAbsent(method + types, none -> new ArrayList<>()).add(owner.substring(owner.lastIndexOf('/') + 1) + '.' + name + descriptor);
          }
        };
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    return calls;
  }

  /** Defines the classes of a library as the agent changes them, for a program that can also see everything else here. */
  static ClassLoader library(String... packages) {
    return library(UnaryOperator.identity(), packages);
  }

  /** @param more what else to change in a class that the agent has changed */
  static ClassLoader library(UnaryOperator<byte[]> more, String... packages) {
    return new ClassLoader(ClassFiles.class.getClassLoader()) {
      @Override
      protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        synchronized (getClassLoadingLock(name)) {
          Class<?> known = findLoadedClass(name);
          if (known != null) return known;
          for (String each : packages) if (name.startsWith(each)) return define(name);
          return super.loadClass(name, resolve);
        }
      }

      private Class<?> define(String name) throws ClassNotFoundException {
        try {
          String slashed = name.replace('.', '/');
          byte[] file = read(slashed);
          byte[] changed = changed(this, slashed, file);
          byte[] used = changed == null ? file : more.apply(changed);
          return defineClass(name, used, 0, used.length);
        } catch (IOException missing) {
          throw new ClassNotFoundException(name, missing);
        }
      }
    };
  }
}
