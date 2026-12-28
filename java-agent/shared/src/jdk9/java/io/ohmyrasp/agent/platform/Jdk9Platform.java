package io.ohmyrasp.agent.platform;

import java.io.IOException;
import java.io.InputStream;
import java.util.EnumSet;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.LocalVariablesSorter;

/** Java 9 and later: the real {@code StackWalker}, modules and {@code java.io.ObjectInputFilter}. */
final class Jdk9Platform extends Platform {
  private static final String COMPILER = "jdk.compiler";
  private static final String GUARD = "io/ohmyrasp/agent/platform/Jdk9SerialFilter";
  private static final String STREAM = "java/io/ObjectInputStream";
  private static final String FILTER = "Ljava/io/ObjectInputFilter;";
  private static final String INFO = "Ljava/io/ObjectInputFilter$FilterInfo;";
  private static final String STATUS = "Ljava/io/ObjectInputFilter$Status;";

  private static final StackWalker NAMES = StackWalker.getInstance(
      EnumSet.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_REFLECT_FRAMES));
  private static final StackWalker CLASSES = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);
  private static final StackWalker FRAMES = StackWalker.getInstance(
      EnumSet.of(StackWalker.Option.RETAIN_CLASS_REFERENCE, StackWalker.Option.SHOW_HIDDEN_FRAMES));

  @Override String ownClasses() {
    return "io.ohmyrasp.agent.platform.Jdk9";
  }

  /** One walk: hands each frame's class name to the caller until it says stop. Not a lambda: hooks call it. */
  private static final class NameWalk implements Function<Stream<StackWalker.StackFrame>, Void> {
    private final FrameNames names;

    NameWalk(FrameNames names) {
      this.names = names;
    }

    @Override public Void apply(Stream<StackWalker.StackFrame> frames) {
      java.util.Iterator<StackWalker.StackFrame> it = frames.iterator();
      boolean first = true;
      while (it.hasNext()) {
        StackWalker.StackFrame frame = it.next();
        if (first) {
          first = false;
          if (frame.getDeclaringClass() == Jdk9Platform.class) continue;
        }
        if (!names.frame(frame.getClassName())) break;
      }
      return null;
    }
  }

  @Override public void callerNames(FrameNames names) {
    NAMES.walk(new NameWalk(names));
  }

  private static final class ClassWalk implements Consumer<StackWalker.StackFrame> {
    final Class<?>[] found;
    int count;
    boolean own = true;

    ClassWalk(int limit) {
      found = new Class<?>[limit];
    }

    @Override public void accept(StackWalker.StackFrame frame) {
      Class<?> type = frame.getDeclaringClass();
      if (own && type == Jdk9Platform.class) return;
      own = false;
      if (count < found.length) found[count++] = type;
    }
  }

  @Override public Class<?>[] callerClasses(int limit) {
    ClassWalk walk = new ClassWalk(limit);
    CLASSES.forEach(walk);
    return walk.count == limit ? walk.found : java.util.Arrays.copyOf(walk.found, walk.count);
  }

  /** One walk: hands each frame to the caller until it says stop. */
  private static final class FrameWalk implements Function<Stream<StackWalker.StackFrame>, Void> {
    private final Frames visitor;

    FrameWalk(Frames visitor) {
      this.visitor = visitor;
    }

    @Override public Void apply(Stream<StackWalker.StackFrame> frames) {
      java.util.Iterator<StackWalker.StackFrame> it = frames.iterator();
      boolean own = true;
      while (it.hasNext()) {
        StackWalker.StackFrame frame = it.next();
        if (own && frame.getDeclaringClass() == Jdk9Platform.class) continue;
        own = false;
        if (!visitor.frame(frame.getDeclaringClass(), frame.getClassName(), frame)) break;
      }
      return null;
    }
  }

  @Override public void callers(Frames visitor) {
    FRAMES.walk(new FrameWalk(visitor));
  }

  @Override public String methodOf(Object call) {
    return ((StackWalker.StackFrame) call).getMethodName();
  }

  @Override public boolean platformClass(Class<?> type) {
    ClassLoader loader = type.getClassLoader();
    return loader == null || loader == ClassLoader.getPlatformClassLoader();
  }

  @Override public Thread isolatedThread(Runnable task, String name) {
    return new Thread(null, task, name, 0, false);
  }

  @Override public boolean exported(Class<?> type) {
    return type.getModule().isExported(type.getPackageName());
  }

  @Override public boolean platformCompiler(Class<?> type) {
    Module module = type.getModule();
    return COMPILER.equals(module.getName()) && module.getLayer() == ModuleLayer.boot();
  }

  @Override public InputStream platformCompilerClass(String internalName) {
    Module compiler = ModuleLayer.boot().findModule(COMPILER).orElse(null);
    if (compiler == null) return null;
    try {
      return compiler.getResourceAsStream(internalName + ".class");
    } catch (IOException unreadable) {
      return null;
    }
  }

  @Override public boolean platformCompilerFrame(StackTraceElement frame) {
    return COMPILER.equals(frame.getModuleName());
  }

  @Override public MethodVisitor serialClassCheck(MethodVisitor visitor, String name, String descriptor) {
    if (!"filterCheck".equals(name) || !"(Ljava/lang/Class;I)V".equals(descriptor)) return visitor;
    return new LocalVariablesSorter(Opcodes.ASM9, Opcodes.ACC_PRIVATE, descriptor, visitor) {
      /** The method asks for the filter up to four times. We may be turned on meanwhile, and it has to get the same answer. */
      private int watching;

      @Override public void visitCode() {
        super.visitCode();
        super.visitMethodInsn(Opcodes.INVOKESTATIC, GUARD, "watches", "()Z", false);
        watching = newLocal(Type.BOOLEAN_TYPE);
        mv.visitVarInsn(Opcodes.ISTORE, watching);
      }

      @Override public void visitFieldInsn(int opcode, String owner, String field, String desc) {
        super.visitFieldInsn(opcode, owner, field, desc);
        if (opcode == Opcodes.GETFIELD && STREAM.equals(owner) && "serialFilter".equals(field) && FILTER.equals(desc)) {
          mv.visitVarInsn(Opcodes.ILOAD, watching);
          super.visitMethodInsn(Opcodes.INVOKESTATIC, GUARD, "filterOrGuard", "(" + FILTER + "Z)" + FILTER, false);
        }
      }

      @Override public void visitMethodInsn(int opcode, String owner, String method, String desc, boolean itf) {
        if (opcode == Opcodes.INVOKEINTERFACE && "java/io/ObjectInputFilter".equals(owner)
            && "checkInput".equals(method) && ("(" + INFO + ")" + STATUS).equals(desc)) {
          mv.visitVarInsn(Opcodes.ALOAD, 0);
          super.visitMethodInsn(Opcodes.INVOKESTATIC, GUARD, method,
              "(" + FILTER + INFO + "L" + STREAM + ";)" + STATUS, false);
        } else {
          super.visitMethodInsn(opcode, owner, method, desc, itf);
        }
      }
    };
  }
}
