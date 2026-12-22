package io.ohmyrasp.agent.file;

import io.ohmyrasp.agent.asm.ScopedMethodAdvice;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/**
 * Wraps Tomcat's WAR unpack ({@code ExpandWar.expand(Host, URL, String)}) and Jasper's JSP compile
 * ({@code Compiler.compile(boolean, boolean)}, which {@code JDTCompiler} inherits) in a {@link ContainerDeployment}
 * scope, entered with the method's own class and the objects that say where it writes, and left on every way out.
 * A separate token binds javac's directory-based output operation to its file manager.
 * The backport lines apply it in their file transformers, the primary in {@code ContainerDeploymentHookModule}.
 */
public final class ContainerDeploymentVisitor {
  public static final String EXPAND_WAR = "org/apache/catalina/startup/ExpandWar";
  public static final String COMPILER = "org/apache/jasper/compiler/Compiler";
  private static final String JAVAC_FILE = "com/sun/tools/javac/file/PathFileObject";
  private static final String JAR_FILE = "java/util/jar/JarFile";
  private static final String MANAGER = "Lcom/sun/tools/javac/file/BaseFileManager;";
  private static final String EXPAND = "(Lorg/apache/catalina/Host;Ljava/net/URL;Ljava/lang/String;)Ljava/lang/String;";
  private static final String COMPILE = "(ZZ)V";
  private static final Type OBSERVER = Type.getType(ContainerDeployment.class);

  private ContainerDeploymentVisitor() {}

  public static boolean matches(String owner) {
    return EXPAND_WAR.equals(owner) || COMPILER.equals(owner) || JAVAC_FILE.equals(owner) || JAR_FILE.equals(owner);
  }

  public static MethodVisitor wrap(String owner, MethodVisitor visitor, int access, String name, String descriptor) {
    if (visitor == null || (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
      return visitor;
    }
    boolean isStatic = (access & Opcodes.ACC_STATIC) != 0;
    if (JAR_FILE.equals(owner) && !isStatic && "getInputStream".equals(name)
        && "(Ljava/util/zip/ZipEntry;)Ljava/io/InputStream;".equals(descriptor)) {
      return new MethodVisitor(Opcodes.ASM9, visitor) {
        @Override public void visitInsn(int op) {
          if (op == Opcodes.ARETURN) {
            super.visitInsn(Opcodes.DUP);
            super.visitVarInsn(Opcodes.ALOAD, 0);
            super.visitVarInsn(Opcodes.ALOAD, 1);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, Type.getInternalName(ModuleCache.class), "opened",
                "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V", false);
          }
          super.visitInsn(op);
        }
      };
    }
    if (JAVAC_FILE.equals(owner) && !isStatic && "openOutputStream".equals(name)
        && "()Ljava/io/OutputStream;".equals(descriptor)) {
      return javacOutput(visitor, access, name, descriptor);
    }
    final boolean war = EXPAND_WAR.equals(owner) && "expand".equals(name) && EXPAND.equals(descriptor) && isStatic;
    boolean jsp = COMPILER.equals(owner) && "compile".equals(name) && COMPILE.equals(descriptor) && !isStatic;
    if (!war && !jsp) {
      return visitor;
    }
    final Type ownerType = Type.getObjectType(owner);
    return new ScopedMethodAdvice(Opcodes.ASM9, visitor, access, name, descriptor) {
      @Override protected void enterDispatch() {
        push(ownerType);
        if (war) {
          loadArg(0);
          loadArg(2);
          invokeStatic(OBSERVER, Method.getMethod("void enterWarExpand(Class, Object, String)"));
        } else {
          loadThis();
          invokeStatic(OBSERVER, Method.getMethod("void enterJspCompile(Class, Object)"));
        }
      }

      @Override protected void exitDispatch() {
        invokeStatic(OBSERVER, Method.getMethod("void exit()"));
      }
    };
  }

  // Do not assume an internal field exists in another JDK. Only load it if javac itself reads it.
  private static MethodVisitor javacOutput(final MethodVisitor visitor, final int access, final String name,
      final String descriptor) {
    return new org.objectweb.asm.tree.MethodNode(Opcodes.ASM9, access, name, descriptor, null, null) {
      private boolean known;

      @Override public void visitFieldInsn(int opcode, String owner, String field, String desc) {
        if (opcode == Opcodes.GETFIELD && JAVAC_FILE.equals(owner) && "fileManager".equals(field)
            && MANAGER.equals(desc)) known = true;
        super.visitFieldInsn(opcode, owner, field, desc);
      }

      @Override public void visitEnd() {
        if (!known) {
          accept(visitor);
          return;
        }
        final Type observer = Type.getType(JavacClassOutput.class);
        accept(new ScopedMethodAdvice(Opcodes.ASM9, visitor, access, name, descriptor, true) {
          @Override protected void enterDispatch() {
            loadThis();
            loadThis();
            getField(Type.getObjectType(JAVAC_FILE), "fileManager", Type.getType(MANAGER));
            invokeStatic(observer, Method.getMethod("Object enter(Object, Object)"));
          }

          @Override protected void exitDispatch() {
            loadToken();
            invokeStatic(observer, Method.getMethod("void exit(Object)"));
          }
        });
      }
    };
  }
}
