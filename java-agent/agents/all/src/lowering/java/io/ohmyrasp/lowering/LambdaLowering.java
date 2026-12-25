package io.ohmyrasp.lowering;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.GeneratorAdapter;
import org.objectweb.asm.commons.Method;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

/**
 * Build step: replaces every lambda and method reference in a directory of class files with a plain class, so that
 * the agent JAR holds no {@code invokedynamic} instruction.
 *
 * <p>Why: an {@code invokedynamic} call site is linked the first time it runs. Linking spins a class and loads
 * {@code java.lang.invoke} machinery, and the agent's code runs inside hooked JDK methods, where that can re-enter
 * the hook. On Java 8 the first lambda also costs about a tenth of a second. A class written here is an ordinary
 * class of the JAR: the preload list names it and the agent loads it before the first hook runs.
 *
 * <p>For a call site {@code invokedynamic name(captured...)Iface} bootstrapped by
 * {@code LambdaMetafactory.metafactory(erased, impl, instantiated)}, in class {@code Owner}, this writes
 *
 * <pre>
 * final class Owner$$L&lt;n&gt; implements Iface {
 *   private final C0 c0; ...                       // the captured values
 *   static Iface make(C0 c0, ...)                  // what the call site now calls (one shared instance when
 *                                                  // nothing is captured)
 *   public R name(erased parameters) { return impl(c0, ..., parameters converted as the JDK's own
 *                                                  // lambda class converts them); }
 * }
 * </pre>
 *
 * and gives the new class, which is in the owner's package, a way to call a private {@code impl}. Anything it
 * cannot express fails the build and names the call site: another bootstrap method ({@code altMetafactory} for
 * serializable lambdas and marker interfaces, string concatenation, a record's methods, a pattern switch, a
 * dynamic constant), {@code super::method}, and a method implemented in a class outside the directory that is not
 * accessible from the owner's package.
 */
public final class LambdaLowering {
  private static final String METAFACTORY = "java/lang/invoke/LambdaMetafactory";

  private LambdaLowering() {}

  /** {@code LambdaLowering IN-DIRECTORY OUT-DIRECTORY}: every file of IN, class files lowered, into OUT. */
  public static void main(String[] args) throws IOException {
    if (args.length != 2) {
      throw new IllegalArgumentException("usage: LambdaLowering IN-DIRECTORY OUT-DIRECTORY");
    }
    Path in = Path.of(args[0]);
    Path out = Path.of(args[1]);
    Map<String, byte[]> classes = new LinkedHashMap<>();
    List<Path> others = new ArrayList<>();
    try (Stream<Path> files = Files.walk(in)) {
      for (Path file : (Iterable<Path>) files.filter(Files::isRegularFile).sorted()::iterator) {
        String name = in.relativize(file).toString().replace('\\', '/');
        if (name.endsWith(".class")) {
          classes.put(name.substring(0, name.length() - ".class".length()), Files.readAllBytes(file));
        } else {
          others.add(file);
        }
      }
    }
    for (Map.Entry<String, byte[]> lowered : lower(classes).entrySet()) {
      Path target = out.resolve(lowered.getKey() + ".class");
      Files.createDirectories(target.getParent());
      Files.write(target, lowered.getValue());
    }
    for (Path file : others) {
      Path target = out.resolve(in.relativize(file).toString());
      Files.createDirectories(target.getParent());
      Files.copy(file, target);
    }
  }

  /** The classes by internal name, lowered, with the classes written for their lambdas added. */
  public static Map<String, byte[]> lower(Map<String, byte[]> classes) {
    Map<String, ClassNode> nodes = new LinkedHashMap<>();
    for (Map.Entry<String, byte[]> entry : classes.entrySet()) {
      ClassNode node = new ClassNode();
      new ClassReader(entry.getValue()).accept(node, 0);
      nodes.put(entry.getKey(), node);
    }
    Map<String, byte[]> written = new LinkedHashMap<>();
    Set<String> opened = new HashSet<>();   // owner.name+descriptor of each private implementation method given a way in
    Set<String> changed = new HashSet<>();
    for (ClassNode owner : nodes.values()) {
      int count = 0;
      for (MethodNode method : new ArrayList<>(owner.methods)) {   // a copy: lowering can add a method beside one
        for (AbstractInsnNode insn : method.instructions.toArray()) {
          String where = owner.name + "." + method.name + method.desc;
          if (insn instanceof LdcInsnNode && ((LdcInsnNode) insn).cst instanceof ConstantDynamic) {
            throw new IllegalStateException(where + " loads a dynamic constant, which the agent JAR must not hold");
          }
          if (!(insn instanceof InvokeDynamicInsnNode)) {
            continue;
          }
          InvokeDynamicInsnNode site = (InvokeDynamicInsnNode) insn;
          if (!site.bsm.getOwner().equals(METAFACTORY) || !site.bsm.getName().equals("metafactory")) {
            throw new IllegalStateException(where + " holds an invokedynamic call site bootstrapped by "
                + site.bsm.getOwner() + "." + site.bsm.getName() + ". Only plain lambdas and method references are "
                + "lowered: a serializable lambda or one with marker interfaces needs a named class, string "
                + "concatenation needs -XDstringConcat=inline, and records and pattern switches are lowered before "
                + "this step.");
          }
          String name = owner.name + "$$L" + count++;
          Handle impl = open((Handle) site.bsmArgs[1], owner, nodes, opened, where);
          written.put(name, lambdaClass(name, site, impl, where));
          method.instructions.set(site,
              new MethodInsnNode(Opcodes.INVOKESTATIC, name, "make", site.desc, false));
          changed.add(owner.name);
        }
      }
    }
    Map<String, byte[]> result = new LinkedHashMap<>();
    for (Map.Entry<String, ClassNode> entry : nodes.entrySet()) {
      ClassNode node = entry.getValue();
      if (!changed.contains(node.name) && !touched(node, opened)) {
        result.put(entry.getKey(), classes.get(entry.getKey()));
        continue;
      }
      // The replaced instruction takes and leaves the same values, so frames and maxima stay as they are.
      ClassWriter writer = new ClassWriter(0);
      node.accept(writer);
      result.put(entry.getKey(), writer.toByteArray());
    }
    for (String name : written.keySet()) {
      if (result.containsKey(name)) {
        throw new IllegalStateException("a class named " + name + " exists already");
      }
    }
    result.putAll(written);
    return result;
  }

  private static boolean touched(ClassNode node, Set<String> opened) {
    for (MethodNode method : node.methods) {
      if (opened.contains(node.name + "." + method.name + method.desc)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The method the lambda's class calls: the implementation method itself when a class in the owner's package can
   * call it, else a way in. A private static method gets package access. A private instance method stays private,
   * because with package access a same-named method of a subclass would override it; a static method added beside
   * it calls it, and the lambda's class calls that.
   */
  private static Handle open(Handle impl, ClassNode owner, Map<String, ClassNode> nodes, Set<String> opened, String where) {
    ClassNode holder = nodes.get(impl.getOwner());
    if (holder == null) {
      if (impl.getTag() == Opcodes.H_INVOKESPECIAL) {
        throw new IllegalStateException(where + " uses super::" + impl.getName() + ", which is not lowered: call it from a named class");
      }
      // A method of the JDK or of another module: the JDK's own lambda class could only call it if it is
      // accessible, and so can ours, except for a protected method reached through a subclass.
      return impl;
    }
    MethodNode found = null;
    for (MethodNode method : holder.methods) {
      if (method.name.equals(impl.getName()) && method.desc.equals(impl.getDesc())) {
        found = method;
      }
    }
    boolean samePackage = packageOf(holder.name).equals(packageOf(owner.name));
    if (found == null || (found.access & Opcodes.ACC_PRIVATE) == 0) {
      if (impl.getTag() == Opcodes.H_INVOKESPECIAL) {
        throw new IllegalStateException(where + " uses super::" + impl.getName() + ", which is not lowered: call it from a named class");
      }
      if (found != null && !samePackage && (found.access & Opcodes.ACC_PUBLIC) == 0) {
        throw new IllegalStateException(where + " refers to " + holder.name + "." + found.name
            + ", which a class of the package " + packageOf(owner.name) + " cannot call: call it from a named class");
      }
      return impl;
    }
    if (!samePackage || (holder.access & Opcodes.ACC_INTERFACE) != 0) {
      throw new IllegalStateException(where + " refers to the private " + holder.name + "." + found.name
          + ", which is not lowered here: call it from a named class");
    }
    opened.add(holder.name + "." + found.name + found.desc);
    if ((found.access & Opcodes.ACC_STATIC) != 0) {
      found.access &= ~Opcodes.ACC_PRIVATE;
      return impl;
    }
    // static R name$L(Holder self, parameters...) { return self.name(parameters...); }
    String bridgeName = found.name + "$L";
    String bridgeDesc = "(L" + holder.name + ";" + found.desc.substring(1);
    for (MethodNode method : holder.methods) {
      if (method.name.equals(bridgeName) && method.desc.equals(bridgeDesc)) {
        return new Handle(Opcodes.H_INVOKESTATIC, holder.name, bridgeName, bridgeDesc, false);
      }
    }
    MethodNode bridge = new MethodNode(Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC, bridgeName, bridgeDesc, null,
        found.exceptions.toArray(new String[0]));
    int slot = 0;
    for (Type argument : Type.getArgumentTypes(bridgeDesc)) {
      bridge.visitVarInsn(argument.getOpcode(Opcodes.ILOAD), slot);
      slot += argument.getSize();
    }
    bridge.visitMethodInsn(Opcodes.INVOKESPECIAL, holder.name, found.name, found.desc, false);
    Type returned = Type.getReturnType(found.desc);
    bridge.visitInsn(returned.getOpcode(Opcodes.IRETURN));
    bridge.visitMaxs(Math.max(slot, returned.getSize()), slot);
    bridge.visitEnd();
    holder.methods.add(bridge);
    return new Handle(Opcodes.H_INVOKESTATIC, holder.name, bridgeName, bridgeDesc, false);
  }

  private static String packageOf(String internalName) {
    int slash = internalName.lastIndexOf('/');
    return slash < 0 ? "" : internalName.substring(0, slash);
  }

  private static byte[] lambdaClass(String name, InvokeDynamicInsnNode site, Handle impl, String where) {
    Type iface = Type.getReturnType(site.desc);
    Type[] captured = Type.getArgumentTypes(site.desc);
    Type erased = (Type) site.bsmArgs[0];
    Type instantiated = (Type) site.bsmArgs[2];
    Type self = Type.getObjectType(name);

    ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
    writer.visit(Opcodes.V1_8, Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC, name, null,
        "java/lang/Object", new String[] {iface.getInternalName()});
    for (int i = 0; i < captured.length; i++) {
      writer.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL, "c" + i, captured[i].getDescriptor(), null, null).visitEnd();
    }
    if (captured.length == 0) {
      writer.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL, "INSTANCE", self.getDescriptor(), null, null)
          .visitEnd();
      GeneratorAdapter init = new GeneratorAdapter(Opcodes.ACC_STATIC, new Method("<clinit>", "()V"), null, null, writer);
      init.visitCode();
      init.newInstance(self);
      init.dup();
      init.invokeConstructor(self, new Method("<init>", "()V"));
      init.putStatic(self, "INSTANCE", self);
      init.returnValue();
      init.endMethod();
    }

    Method constructor = new Method("<init>", Type.VOID_TYPE, captured);
    GeneratorAdapter create = new GeneratorAdapter(Opcodes.ACC_PRIVATE, constructor, null, null, writer);
    create.visitCode();
    create.loadThis();
    create.invokeConstructor(Type.getObjectType("java/lang/Object"), new Method("<init>", "()V"));
    for (int i = 0; i < captured.length; i++) {
      create.loadThis();
      create.loadArg(i);
      create.putField(self, "c" + i, captured[i]);
    }
    create.returnValue();
    create.endMethod();

    GeneratorAdapter make = new GeneratorAdapter(Opcodes.ACC_STATIC, new Method("make", iface, captured), null, null, writer);
    make.visitCode();
    if (captured.length == 0) {
      make.getStatic(self, "INSTANCE", self);
    } else {
      make.newInstance(self);
      make.dup();
      make.loadArgs();
      make.invokeConstructor(self, constructor);
    }
    make.returnValue();
    make.endMethod();

    // What the implementation takes, in order: its receiver if it has one, then its parameters.
    List<Type> wanted = new ArrayList<>();
    boolean constructs = impl.getTag() == Opcodes.H_NEWINVOKESPECIAL;
    boolean isStatic = impl.getTag() == Opcodes.H_INVOKESTATIC;
    Type implOwner = Type.getObjectType(impl.getOwner());
    if (!constructs && !isStatic) {
      wanted.add(implOwner);
    }
    for (Type parameter : Type.getArgumentTypes(impl.getDesc())) {
      wanted.add(parameter);
    }
    Type[] erasedParameters = erased.getArgumentTypes();
    Type[] parameters = instantiated.getArgumentTypes();
    if (wanted.size() != captured.length + parameters.length || erasedParameters.length != parameters.length) {
      throw new IllegalStateException(where + ": the lambda for " + impl + " does not line up with its interface method");
    }
    GeneratorAdapter call = new GeneratorAdapter(Opcodes.ACC_PUBLIC, new Method(site.name, erased.getDescriptor()), null, null, writer);
    call.visitCode();
    if (constructs) {
      call.newInstance(implOwner);
      call.dup();
    }
    for (int i = 0; i < captured.length; i++) {
      call.loadThis();
      call.getField(self, "c" + i, captured[i]);
      convert(call, captured[i], wanted.get(i), where);
    }
    for (int i = 0; i < parameters.length; i++) {
      call.loadArg(i);
      convert(call, erasedParameters[i], parameters[i], where);
      convert(call, parameters[i], wanted.get(captured.length + i), where);
    }
    Type result;
    switch (impl.getTag()) {
      case Opcodes.H_INVOKESTATIC:
        call.visitMethodInsn(Opcodes.INVOKESTATIC, impl.getOwner(), impl.getName(), impl.getDesc(), impl.isInterface());
        result = Type.getReturnType(impl.getDesc());
        break;
      case Opcodes.H_INVOKEVIRTUAL:
        call.visitMethodInsn(Opcodes.INVOKEVIRTUAL, impl.getOwner(), impl.getName(), impl.getDesc(), false);
        result = Type.getReturnType(impl.getDesc());
        break;
      case Opcodes.H_INVOKEINTERFACE:
        call.visitMethodInsn(Opcodes.INVOKEINTERFACE, impl.getOwner(), impl.getName(), impl.getDesc(), true);
        result = Type.getReturnType(impl.getDesc());
        break;
      case Opcodes.H_NEWINVOKESPECIAL:
        call.visitMethodInsn(Opcodes.INVOKESPECIAL, impl.getOwner(), "<init>", impl.getDesc(), false);
        result = implOwner;
        break;
      default:
        throw new IllegalStateException(where + ": a lambda over " + impl + " is not lowered");
    }
    Type declared = erased.getReturnType();
    if (declared.getSort() == Type.VOID) {
      if (result.getSize() == 2) {
        call.pop2();
      } else if (result.getSize() == 1) {
        call.pop();
      }
    } else {
      if (result.getSort() == Type.VOID) {
        throw new IllegalStateException(where + ": " + impl + " returns nothing where a value is needed");
      }
      convert(call, result, instantiated.getReturnType(), where);
      convert(call, instantiated.getReturnType(), declared, where);
    }
    call.returnValue();
    call.endMethod();
    writer.visitEnd();
    return writer.toByteArray();
  }

  private static boolean primitive(Type type) {
    return type.getSort() != Type.OBJECT && type.getSort() != Type.ARRAY;
  }

  private static final Map<String, Type> UNBOXED = new HashMap<>();

  static {
    UNBOXED.put("java/lang/Boolean", Type.BOOLEAN_TYPE);
    UNBOXED.put("java/lang/Byte", Type.BYTE_TYPE);
    UNBOXED.put("java/lang/Character", Type.CHAR_TYPE);
    UNBOXED.put("java/lang/Short", Type.SHORT_TYPE);
    UNBOXED.put("java/lang/Integer", Type.INT_TYPE);
    UNBOXED.put("java/lang/Long", Type.LONG_TYPE);
    UNBOXED.put("java/lang/Float", Type.FLOAT_TYPE);
    UNBOXED.put("java/lang/Double", Type.DOUBLE_TYPE);
  }

  /** Converts the value on the stack from {@code from} to {@code to}, as a lambda's own class does. */
  private static void convert(GeneratorAdapter code, Type from, Type to, String where) {
    if (from.equals(to)) {
      return;
    }
    if (primitive(from) && primitive(to)) {
      code.cast(from, to);                       // widening, as in (long) int
    } else if (primitive(from)) {
      code.valueOf(from);                        // box into the primitive's own wrapper
      if (!to.getInternalName().equals("java/lang/Object") && !to.getInternalName().equals("java/lang/Number")
          && UNBOXED.get(to.getInternalName()) == null) {
        code.checkCast(to);
      }
    } else if (primitive(to)) {
      Type wrapper = UNBOXED.get(from.getInternalName());
      if (wrapper == null) {
        // From Object or Number: cast to the wrapper of the primitive wanted, then unbox.
        code.unbox(to);
      } else {
        code.unbox(wrapper);
        code.cast(wrapper, to);
      }
    } else if (!to.getInternalName().equals("java/lang/Object")) {
      code.checkCast(to);
    }
  }
}
