package io.ohmyrasp.agent.asm;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.objectweb.asm.MethodVisitor;

public final class HookRegistry {
  private static final HookRegistry DEFAULT =
      new HookRegistry(
          List.of(
              new AgentReachHookModule(),
              new ProcessHookModule(),
              new NativeLibraryHookModule(),
              new Base64HookModule(),
              new ElasticLz4HookModule(),
              new FileHookModule(),
              new ContainerDeploymentHookModule(),
              new ArchiveHookModule(),
              new NetworkHookModule(),
              new ArrivalHookModule(),
              new JndiHookModule(),
              new ClassLoaderHookModule(),
              new SpringConfigHookModule(),
              new JmxHookModule(),
              new ArgumentParserHookModule(),
              new ExpressionHookModule(),
              new JavaCompilationHookModule(),
              new PolymorphicDeserializationHookModule(),
              new RmiRegistryHookModule(),
              new ObjectInputStreamHookModule(),
              new OpenWireHookModule(),
              new HttpInvokerHookModule(),
              new HessianHookModule(),
              new XmlRpcHookModule(),
              new JavaBeansHookModule(),
              new SessionHookModule(),
              new SqlHookModule(),
              new ServletHookModule(),
              new ServletParameterHookModule(),
              new WebFluxHookModule(),
              new IncludeHookModule(),
              new ResponseHookModule(),
              new JwtHookModule(),
              new SparkSubmitHookModule(),
              new YarnSubmitHookModule(),
              new MultipartUploadHookModule(),
              new XmlAttachmentHookModule(),
              new XxeHookModule(),
              new RequestBodyHookModule()));

  private final List<HookModule> modules;
  private final Map<String, HookModule> byName = new HashMap<>();

  private HookRegistry(List<HookModule> modules) {
    this.modules = List.copyOf(modules);
    for (HookModule module : this.modules) {
      byName.put(module.getClass().getSimpleName(), module);
    }
  }

  /** A registry of exactly these modules, for a test that needs a module the defaults do not have. */
  static HookRegistry of(List<HookModule> modules) {
    return new HookRegistry(modules);
  }

  /** The module of this registry with that simple class name, as the recorded hook maps name it, or null. */
  HookModule module(String simpleName) {
    return byName.get(simpleName);
  }

  public static HookRegistry defaults() {
    return DEFAULT;
  }

  public boolean isDirectTarget(String className) {
    if (className == null || className.isBlank()) {
      return false;
    }
    String internalName = className.replace('.', '/');
    for (HookModule module : modules) {
      if (module.matchesClass(internalName)) {
        return true;
      }
    }
    return false;
  }

  public boolean isRetransformTarget(String className) {
    return isDirectTarget(className);
  }

  MethodVisitor visitMethod(
      String className,
      MethodVisitor methodVisitor,
      int access,
      String methodName,
      String descriptor, boolean jdbcImplementation) {
    MethodMatchContext context =
        new MethodMatchContext(
            className, null, null, true, jdbcImplementation, access, methodName, descriptor, new TransformState());
    return visitMethod(context, methodVisitor);
  }

  /**
   * The first module that matches and wraps the method wins and marks {@code context.state()} modified.
   * Nothing of the hook-miss report is in this chain: it reads the finished class afterwards (see HookMissProbe).
   */
  MethodVisitor visitMethod(MethodMatchContext context, MethodVisitor methodVisitor) {
    for (HookModule module : modules) {
      if (!module.matchesMethod(context)) {
        continue;
      }
      MethodVisitor next = module.visitMethod(context, methodVisitor);
      if (next != methodVisitor) {
        context.state().markModified();
        return next;
      }
    }
    return methodVisitor;
  }
}
