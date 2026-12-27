import io.ohmyrasp.agent.platform.Platform;
import io.ohmyrasp.agent.shaded.asm.ClassReader;
import io.ohmyrasp.agent.shaded.asm.ClassVisitor;
import io.ohmyrasp.agent.shaded.asm.FieldVisitor;
import io.ohmyrasp.agent.shaded.asm.Handle;
import io.ohmyrasp.agent.shaded.asm.MethodVisitor;
import io.ohmyrasp.agent.shaded.asm.Opcodes;
import io.ohmyrasp.agent.shaded.asm.Type;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Resolves, on the running JDK, everything the agent JAR's classes name in the JDK and in the JAR itself: each
 * class, and each method and field with its exact descriptor. Java 8 source; reads class files with the JAR's own
 * shaded ASM. Prints one line per reference that does not resolve and exits 1 when there is one.
 */
public final class LinkageCheck {
  private static final String[] CHECKED = {"java/", "javax/", "jdk/", "sun/", "com/sun/", "io/ohmyrasp/"};
  private static final TreeMap<String, Set<String>> missing = new TreeMap<String, Set<String>>();
  private static final ClassLoader LOADER = LinkageCheck.class.getClassLoader();
  private static int classes;
  private static int references;

  public static void main(String[] args) throws Exception {
    Set<String> allowed = new HashSet<String>();
    for (int i = 1; i < args.length; i++) allowed.add(args[i]);
    JarFile jar = new JarFile(args[0]);
    try {
      for (Enumeration<JarEntry> entries = jar.entries(); entries.hasMoreElements();) {
        JarEntry entry = entries.nextElement();
        String name = entry.getName();
        if (!name.endsWith(".class") || name.startsWith("META-INF/")) continue;
        String binary = name.substring(0, name.length() - 6).replace('/', '.');
        // The platform implementation for another JDK range is never loaded here.
        if (!Platform.runs(binary)) continue;
        byte[] bytes = read(jar.getInputStream(entry));
        int major = ((bytes[6] & 0xff) << 8) | (bytes[7] & 0xff);
        int feature = Integer.getInteger("linkage.feature");
        if (major - 44 > feature) {
          report(binary, "class-file version " + major + " does not load on Java " + feature);
          continue;
        }
        classes++;
        scan(binary, bytes);
      }
    } finally {
      jar.close();
    }
    int failures = 0;
    for (java.util.Map.Entry<String, Set<String>> entry : missing.entrySet()) {
      if (allowed.contains(entry.getKey())) continue;
      failures++;
      StringBuilder users = new StringBuilder();
      int shown = 0;
      for (String user : entry.getValue()) {
        if (shown++ == 3) { users.append(", ..."); break; }
        users.append(users.length() == 0 ? "" : ", ").append(user);
      }
      System.out.println("MISSING " + entry.getKey() + "  <- " + users);
    }
    for (String name : allowed) {
      if (!missing.containsKey(name)) {
        failures++;
        System.out.println("STALE " + name + ": listed as absent on this JDK, but it resolves (or nothing names it)");
      }
    }
    System.out.println(classes + " classes, " + references + " references to the JDK and the JAR, " + failures
        + " unresolved on Java " + System.getProperty("java.version"));
    System.exit(failures == 0 ? 0 : 1);
  }

  static byte[] read(InputStream in) throws java.io.IOException {
    try {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[8192];
      for (int n; (n = in.read(buffer)) > 0;) out.write(buffer, 0, n);
      return out.toByteArray();
    } finally {
      in.close();
    }
  }

  private static void report(String user, String what) {
    Set<String> users = missing.get(what);
    if (users == null) missing.put(what, users = new TreeSet<String>());
    users.add(user);
  }

  private static boolean checked(String internal) {
    for (String prefix : CHECKED) if (internal.startsWith(prefix)) return true;
    return false;
  }

  private static Class<?> type(String user, String internal) {
    if (internal == null) return null;
    while (internal.startsWith("[")) internal = internal.substring(1);
    if (internal.length() == 1) return null;                       // a primitive array
    if (internal.endsWith(";")) internal = internal.substring(1, internal.length() - 1);
    if (!checked(internal)) return null;
    references++;
    try {
      return Class.forName(internal.replace('/', '.'), false, LOADER);
    } catch (ClassNotFoundException | LinkageError absent) {
      report(user, internal);
      return null;
    }
  }

  private static void types(String user, String descriptor) {
    Type parsed = Type.getType(descriptor);
    if (parsed.getSort() == Type.METHOD) {
      type(user, parsed.getReturnType().getDescriptor());
      for (Type argument : parsed.getArgumentTypes()) type(user, argument.getDescriptor());
    } else {
      type(user, descriptor);
    }
  }

  /** Every class and interface {@code start} is or inherits from, itself first. */
  private static List<Class<?>> lineage(Class<?> start) {
    List<Class<?>> all = new ArrayList<Class<?>>();
    ArrayDeque<Class<?>> pending = new ArrayDeque<Class<?>>(Collections.<Class<?>>singleton(start));
    while (!pending.isEmpty()) {
      Class<?> next = pending.removeFirst();
      if (all.contains(next)) continue;
      all.add(next);
      if (next.getSuperclass() != null) pending.add(next.getSuperclass());
      for (Class<?> implemented : next.getInterfaces()) pending.add(implemented);
    }
    if (start.isInterface()) all.add(Object.class);
    return all;
  }

  private static void method(String user, String owner, String name, String descriptor) {
    types(user, descriptor);
    if (owner.startsWith("[")) owner = "java/lang/Object";
    Class<?> declaring = type(user, owner);
    if (declaring == null) return;
    references++;
    try {
      for (Class<?> candidate : lineage(declaring)) {
        if ("<init>".equals(name)) {
          for (Constructor<?> constructor : candidate.getDeclaredConstructors()) {
            if (Type.getConstructorDescriptor(constructor).equals(descriptor)) return;
          }
          break;
        }
        for (Method method : candidate.getDeclaredMethods()) {
          if (!method.getName().equals(name)) continue;
          if (Type.getMethodDescriptor(method).equals(descriptor)) return;
          // MethodHandle.invoke and its kind accept any descriptor.
          if (candidate.getName().startsWith("java.lang.invoke.") && method.isVarArgs()
              && java.lang.reflect.Modifier.isNative(method.getModifiers())) return;
        }
      }
    } catch (LinkageError unreadable) {
      report(user, owner + " (its members cannot be read: " + unreadable + ")");
      return;
    }
    report(user, owner + "." + name + descriptor);
  }

  private static void field(String user, String owner, String name, String descriptor) {
    types(user, descriptor);
    Class<?> declaring = type(user, owner);
    if (declaring == null) return;
    references++;
    for (Class<?> candidate : lineage(declaring)) {
      for (Field field : candidate.getDeclaredFields()) {
        if (field.getName().equals(name) && Type.getDescriptor(field.getType()).equals(descriptor)) return;
      }
    }
    report(user, owner + "." + name + ":" + descriptor);
  }

  private static void constant(String user, Object value) {
    if (value instanceof Type) {
      types(user, ((Type) value).getDescriptor());
    } else if (value instanceof Handle) {
      Handle handle = (Handle) value;
      if (handle.getTag() <= Opcodes.H_PUTSTATIC) field(user, handle.getOwner(), handle.getName(), handle.getDesc());
      else method(user, handle.getOwner(), handle.getName(), handle.getDesc());
    }
  }

  /** What this one class names and the running JDK does not show. */
  static Set<String> unresolved(String name, byte[] bytes) {
    missing.clear();
    scan(name, bytes);
    return new TreeSet<String>(missing.keySet());
  }

  private static void scan(final String user, byte[] bytes) {
    new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
      @Override public void visit(int version, int access, String name, String signature, String superName,
          String[] interfaces) {
        type(user, superName);
        if (interfaces != null) for (String implemented : interfaces) type(user, implemented);
      }

      @Override public FieldVisitor visitField(int access, String name, String descriptor, String signature,
          Object value) {
        types(user, descriptor);
        return null;
      }

      @Override public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
          String[] exceptions) {
        types(user, descriptor);
        if (exceptions != null) for (String thrown : exceptions) type(user, thrown);
        return new MethodVisitor(Opcodes.ASM9) {
          @Override public void visitTypeInsn(int opcode, String type) {
            type(user, type);
          }

          @Override public void visitFieldInsn(int opcode, String owner, String field, String desc) {
            field(user, owner, field, desc);
          }

          @Override public void visitMethodInsn(int opcode, String owner, String method, String desc, boolean itf) {
            method(user, owner, method, desc);
          }

          @Override public void visitInvokeDynamicInsn(String method, String desc, Handle bootstrap, Object... args) {
            types(user, desc);
            constant(user, bootstrap);
            for (Object argument : args) constant(user, argument);
          }

          @Override public void visitLdcInsn(Object value) {
            constant(user, value);
          }

          @Override public void visitMultiANewArrayInsn(String desc, int dimensions) {
            types(user, desc);
          }

          @Override public void visitTryCatchBlock(io.ohmyrasp.agent.shaded.asm.Label start,
              io.ohmyrasp.agent.shaded.asm.Label end, io.ohmyrasp.agent.shaded.asm.Label handler, String type) {
            type(user, type);
          }
        };
      }
    }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
  }
}
