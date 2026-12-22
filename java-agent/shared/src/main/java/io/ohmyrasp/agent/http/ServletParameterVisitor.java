package io.ohmyrasp.agent.http;

import io.ohmyrasp.agent.asm.ScopedMethodAdvice;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.Method;

/**
 * Instruments the parameter accessors of classes that directly implement the servlet HTTP request interface.
 * The agent does not ask a container for form or multipart parameters at request entry: that access makes the
 * container consume the body. When the application itself makes one of these calls, the normal return of the
 * implementation supplies its entry token and, for getParameterMap, the map it is returning. This lets the
 * hook observe the application's actual result without asking a stateful wrapper a second time. Inherited
 * implementations are not rewritten here; the call reaches the class that defines it.
 *
 * <p>Entries count how many accessors are still running on the thread; only a normal return that closes the
 * outermost one adopts. A block the hook throws is the agent's decision and reaches the application's own
 * parameter call; an agent failure is caught inside the hook. Classes of loaders that cannot resolve the agent
 * are not selected by the transformers.
 */
public final class ServletParameterVisitor {
  private static final Method BEFORE = Method.getMethod("java.lang.Object beforeParameterAccess(Object)");
  private static final Method AFTER = Method.getMethod("void afterParameterAccess(Object)");
  private static final Method AFTER_MAP = Method.getMethod("void afterParameterAccess(Object,Object)");
  private static final Method AFTER_EXCEPTIONALLY = Method.getMethod("void afterParameterAccessExceptionally(Object)");

  private ServletParameterVisitor() {}

  /** Whether one of these direct interfaces is the javax or Jakarta servlet HTTP request interface. */
  public static boolean matches(String superName, String[] interfaces) {
    if ("javax/servlet/http/HttpServletRequestWrapper".equals(superName)
        || "jakarta/servlet/http/HttpServletRequestWrapper".equals(superName)) return true;
    if (interfaces == null) {
      return false;
    }
    for (int i = 0; i < interfaces.length; i++) {
      if ("javax/servlet/http/HttpServletRequest".equals(interfaces[i])
          || "jakarta/servlet/http/HttpServletRequest".equals(interfaces[i])) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether the application's parameter calls on this container request reach the hooks: the class that implements
   * them is one this visitor rewrites. A class loader of an OSGi container (GlassFish, Felix) keeps the agent out, and
   * a class that takes the servlet interface from another one is not recognized. A type that is no servlet request
   * stands for itself, as in {@link ServletContracts}.
   */
  static boolean advised(Object request) {
    Class<?> type = request.getClass();
    if (ServletContracts.of(request) == type) return true;
    try {
      return loadedTarget(type.getMethod("getParameterMap").getDeclaringClass());
    } catch (NoSuchMethodException | LinkageError unavailable) {
      return false;
    }
  }

  /** An already-loaded direct implementation, for retransformation on a late attach. */
  public static boolean loadedTarget(Class<?> type) {
    if (type == null || type.isInterface() || !RequestBodyVisitor.loaderSeesAgent(type.getClassLoader())) {
      return false;
    }
    Class<?> parent = type.getSuperclass();
    if (parent != null && ("javax.servlet.http.HttpServletRequestWrapper".equals(parent.getName())
        || "jakarta.servlet.http.HttpServletRequestWrapper".equals(parent.getName()))) return true;
    Class<?>[] interfaces = type.getInterfaces();
    for (int i = 0; i < interfaces.length; i++) {
      String name = interfaces[i].getName();
      if ("javax.servlet.http.HttpServletRequest".equals(name)
          || "jakarta.servlet.http.HttpServletRequest".equals(name)) {
        return true;
      }
    }
    return false;
  }

  /** Find concrete return descriptors from the compiler's own servlet bridges without loading application types. */
  public static Set<String> covariantAccessors(final ClassReader reader) {
    if (!matches(reader.getSuperName(), reader.getInterfaces())) return Collections.emptySet();
    final Set<String> targets = new HashSet<String>();
    reader.accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public MethodVisitor visitMethod(int access, final String name, final String desc,
          String signature, String[] exceptions) {
        if ((access & Opcodes.ACC_BRIDGE) == 0 || !accessor(name, desc)
            || !("getParameterMap".equals(name) || "getParameterNames".equals(name))) return null;
        return new MethodVisitor(Opcodes.ASM9) {
          @Override public void visitMethodInsn(int opcode, String owner, String target, String descriptor,
              boolean isInterface) {
            if (opcode == Opcodes.INVOKEVIRTUAL && owner.equals(reader.getClassName()) && name.equals(target)
                && descriptor.startsWith("()L") && !desc.equals(descriptor)) targets.add(name + descriptor);
          }
        };
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
    return targets;
  }

  /** Advises the entry and normal return of one of the four parameter accessors, or returns {@code visitor} unchanged. */
  public static MethodVisitor wrap(MethodVisitor visitor, int access, String name, String descriptor, Type hooks) {
    return wrap(visitor, access, name, descriptor, hooks, Collections.<String>emptySet());
  }

  public static MethodVisitor wrap(MethodVisitor visitor, int access, String name, String descriptor, Type hooks,
      Set<String> covariant) {
    if ((access & (Opcodes.ACC_STATIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_BRIDGE)) != 0
        || !(accessor(name, descriptor) || (!covariant.isEmpty() && covariant.contains(name + descriptor)))) {
      return visitor;
    }
    return new Advice(visitor, access, name, descriptor, hooks);
  }

  /** Whether this signature is one of the four servlet parameter accessors the visitor advises. */
  public static boolean accessor(String name, String descriptor) {
    return ("getParameter".equals(name) && "(Ljava/lang/String;)Ljava/lang/String;".equals(descriptor))
        || ("getParameterValues".equals(name) && "(Ljava/lang/String;)[Ljava/lang/String;".equals(descriptor))
        || ("getParameterMap".equals(name) && "()Ljava/util/Map;".equals(descriptor))
        || ("getParameterNames".equals(name) && "()Ljava/util/Enumeration;".equals(descriptor));
  }

  /**
   * The token pair of one accessor call: the entry leaves the token the scope opened (null when the hooks were
   * off), the normal exit adopts, the exceptional exit only restores the depth — an accessor that threw parsed
   * nothing, so adopting then would consume the body for nothing.
   */
  private static final class Advice extends ScopedMethodAdvice {
    private final Type hooks;
    private final Type resultType;
    private final boolean returnsMap;
    private int result = -1;

    Advice(MethodVisitor visitor, int access, String name, String descriptor, Type hooks) {
      super(Opcodes.ASM9, visitor, access, name, descriptor, true);
      this.hooks = hooks;
      this.resultType = Type.getReturnType(descriptor);
      this.returnsMap = "getParameterMap".equals(name);
    }

    @Override protected void enterDispatch() {
      result = newLocal(resultType);
      // Initialise the slot before the body starts, so every branch path has it; the value is replaced with
      // the method's own result at each normal return.
      visitInsn(ACONST_NULL);
      storeLocal(result);
      loadThis();
      invokeStatic(hooks, BEFORE);
    }

    @Override protected void exitDispatch() {
      storeLocal(result);
      loadToken();
      if (returnsMap) loadLocal(result);
      invokeStatic(hooks, returnsMap ? AFTER_MAP : AFTER);
      loadLocal(result);
    }

    @Override protected void exitDispatchExceptionally() {
      loadToken();
      invokeStatic(hooks, AFTER_EXCEPTIONALLY);
    }
  }
}
