package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.hook.AgentReach;
import io.ohmyrasp.agent.hook.KnownVulnerabilities;
import io.ohmyrasp.agent.observe.Contents;
import io.ohmyrasp.agent.observe.Login;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Adds the calls of the modules to the classes that have something to tell, and leaves every other class as it is. */
public final class OhMyRaspTransformer implements ClassFileTransformer {
  /**
   * What our calls need on the stack at most, above what the method has there. ASM could work the stack out, but only from
   * the frames, and the JVM hands out the classes of the platform without them, because it never verifies those. A method
   * with too small a stack breaks the JVM itself, as soon as it collects garbage while the method runs.
   */
  private static final int ROOM = 8;

  private final HookRegistry registry;
  /** The names of the classes that got calls from us, with slashes. Taking the agent out has to give these their bytes back. */
  private final Set<String> rewritten = ConcurrentHashMap.newKeySet();
  /** The names of the classes that it could not read or change, as Java writes them. */
  private final Set<String> failed = ConcurrentHashMap.newKeySet();
  /** Loads the classes of the platform that the bootstrap loader does not. */
  private final ClassLoader platform = ClassLoader.getSystemClassLoader().getParent();

  public OhMyRaspTransformer() {
    this(HookRegistry.defaults());
  }

  public OhMyRaspTransformer(HookRegistry registry) {
    this.registry = registry;
  }

  public static int api() {
    return Opcodes.ASM9;
  }

  /** The names of the classes that this transformer has changed, with slashes. */
  public Set<String> rewritten() {
    return rewritten;
  }

  /** The names of the classes that go on without our calls because this transformer failed, as Java writes them. */
  public Set<String> failed() {
    return failed;
  }

  @Override
  public byte[] transform(ClassLoader loader, String className, Class<?> loaded, ProtectionDomain domain, byte[] file) {
    if (className == null || file == null || className.startsWith("io/ohmyrasp/agent/")) return null;
    // The hook-miss report reads the finished class afterwards and is not part of the transform: see HookMissProbe.
    HookMissProbe probe = null;
    byte[] changed;
    try {
      if (loaded == null) Contents.defined(loader, file);
      Login.defined(loader, className);
      KnownVulnerabilities.defined(className);
      if ((loader == null || loader == platform) && !registry.names(className)) return null;
      // Before the class is read, so a class file this ASM cannot read is reported as a failed transform too.
      probe = HookMissProbe.of(className, registry);
      changed = change(file);
      if (loader != null && changed != null && !AgentReach.reaches(loader, EntryAdvice.HOOKS.replace('/', '.'))) changed = null;
      if (changed != null) rewritten.add(className);
    } catch (Throwable failure) {
      failed.add(className.replace('/', '.'));
      if (probe != null) probe.failed(file, domain, failure);
      if (Boolean.getBoolean("ohmyrasp.debug")) System.err.println("[OHMYRASP] transform failed for " + className + ": " + failure);
      return null;
    }
    if (probe != null) probe.finish(file, changed != null ? changed : file, domain);
    return changed;
  }

  /** @return the class with the calls in it, or null when it has nothing to tell */
  byte[] change(byte[] file) {
    var reader = new ClassReader(file);
    var type = new ClassShape(reader);
    // A proxy has no code of its own. What it passes a call on to is seen by itself.
    if ("java/lang/reflect/Proxy".equals(type.parent())) return null;
    List<HookModule> modules = registry.concernedBy(type);
    if (modules.isEmpty()) return null;
    var writer = new ClassWriter(reader, 0);
    var classes = new ClassVisitor(api(), writer) {
      boolean changed;

      @Override
      public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        MethodVisitor untouched = super.visitMethod(access, name, descriptor, signature, exceptions);
        MethodVisitor visitor = untouched;
        var method = new Target(type, access, name, descriptor);
        for (HookModule module : modules) visitor = module.add(method, visitor);
        if (visitor == untouched) return untouched;
        changed = true;
        return new MethodVisitor(api(), visitor) {
          @Override
          public void visitMaxs(int stack, int locals) {
            super.visitMaxs(stack + ROOM, locals);
          }
        };
      }
    };
    reader.accept(classes, ClassReader.EXPAND_FRAMES);
    return classes.changed ? writer.toByteArray() : null;
  }
}
