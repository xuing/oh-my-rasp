package io.ohmyrasp.agent.asm;

import io.ohmyrasp.agent.sql.JdbcSqlMethod;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

public final class OhMyRaspTransformer implements ClassFileTransformer {
  private final HookRegistry registry;

  public OhMyRaspTransformer() {
    this(HookRegistry.defaults());
  }

  public OhMyRaspTransformer(HookRegistry registry) {
    this.registry = registry;
  }

  @Override
  public byte[] transform(
      Module module,
      ClassLoader loader,
      String className,
      Class<?> classBeingRedefined,
      ProtectionDomain protectionDomain,
      byte[] classfileBuffer) {
    if (className == null || classfileBuffer == null || className.startsWith("io/ohmyrasp/agent/")
        || io.ohmyrasp.agent.http.RequestBodyVisitor.isOsgiLoader(loader)) {
      return null;
    }
    // The hook-miss report reads the finished class afterwards and is not part of the transform: see HookMissProbe.
    HookMissProbe probe = null;
    byte[] transformed;
    try {
      boolean loadedJdbc = JdbcSqlMethod.isJdbcImplementation(classBeingRedefined);
      boolean skip = shouldSkip(className);
      if (skip && !loadedJdbc && loader == null && !className.startsWith("javax/servlet/")) return null;
      // Before the class is read, so a class file this ASM cannot read is reported as a failed transform too.
      probe = HookMissProbe.of(className, registry, loader);
      ClassReader reader = new ClassReader(classfileBuffer);
      boolean jdbc = loadedJdbc || JdbcSqlMethod.directJdbcInterface(reader.getInterfaces());
      boolean multipartCaller = loader != null && io.ohmyrasp.agent.http.MultipartFilenameVisitor.multipartCaller(reader);
      if (skip && !jdbc && !io.ohmyrasp.agent.http.ServletParameterVisitor.matches(reader.getSuperName(), reader.getInterfaces())
          && !multipartCaller && !io.ohmyrasp.agent.http.MultipartFilenameVisitor.mentionsGetter(reader)) return null;
      if (Boolean.getBoolean("ohmyrasp.debug") && registry.isDirectTarget(className)) {
        System.err.println("[OHMYRASP] transforming hook target " + className);
      }
      ClassWriter writer = new ClassWriter(reader,
          io.ohmyrasp.agent.file.PlotWriteVisitor.OWNER.equals(className)
              ? ClassWriter.COMPUTE_FRAMES : ClassWriter.COMPUTE_MAXS);
      TransformState state = new TransformState(io.ohmyrasp.agent.http.ServletParameterVisitor.covariantAccessors(reader));
      ClassVisitor visitor = new HookClassVisitor(className, registry, writer, jdbc,
          io.ohmyrasp.agent.http.RequestBodyVisitor.loaderSeesAgent(loader), state);
      io.ohmyrasp.agent.http.MultipartCollectionVisitor multipartVisitor = null;
      if (multipartCaller) {
        multipartVisitor = new io.ohmyrasp.agent.http.MultipartCollectionVisitor(visitor,
            org.objectweb.asm.Type.getObjectType("io/ohmyrasp/agent/hook/OhMyRaspHooks"));
        visitor = multipartVisitor;
      }
      visitor = new SqlCallsiteClassVisitor(reader, visitor, state);
      reader.accept(visitor, ClassReader.EXPAND_FRAMES);
      if (multipartVisitor != null && multipartVisitor.changed()) {
        state.markModified();
      }
      transformed = state.isModified() ? writer.toByteArray() : null;
    } catch (Throwable throwable) {
      if (probe != null) probe.failed(classfileBuffer, protectionDomain, throwable);
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        System.err.println("[OHMYRASP] transform failed for " + className + ": " + throwable);
      }
      return null;
    }
    if (transformed != null && loader != null
        && !io.ohmyrasp.agent.hook.AgentReach.reaches(loader, "io.ohmyrasp.agent.hook.OhMyRaspHooks")) {
      transformed = null;
    }
    if (probe != null) probe.finish(classfileBuffer, transformed != null ? transformed : classfileBuffer, protectionDomain);
    return transformed;
  }

  private boolean shouldSkip(String className) {
    if (className.startsWith("org/objectweb/asm/")
        || className.startsWith("java/lang/instrument/")
        || className.startsWith("jdk/internal/reflect/")
        || className.startsWith("sun/reflect/")) {
      return true;
    }
    return isJdkClass(className) && !registry.isDirectTarget(className);
  }

  private static boolean isJdkClass(String className) {
    return className.startsWith("java/")
        || className.startsWith("javax/")
        || className.startsWith("jdk/")
        || className.startsWith("sun/")
        || className.startsWith("com/sun/");
  }

  static int api() {
    return Opcodes.ASM9;
  }
}
