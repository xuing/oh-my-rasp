package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.DeserializationDetector;
import io.ohmyrasp.agent.jmx.JmxAttributeDisplay;
import io.ohmyrasp.agent.model.Detection;
import java.io.ObjectInputStream;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;

/**
 * Deserialization, XMLDecoder/JavaBeans, Hessian, OpenWire, RMI bind, and runtime-repair hook
 * internals delegated from {@link OhMyRaspHooks}.
 */
final class DeserializationHooks {
  private DeserializationHooks() {}

  static void beforeRmiRegistryBind(String operation, String bindingName, Object remote) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    beforeRmiRegistryBind(operation, bindingName, remote, HookSupport.stackTraceClassNames());
  }

  static void beforeRmiRegistryBind(
      String operation, String bindingName, Object remote, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      String remoteClassName = remote == null ? "" : remote.getClass().getName();
      HookEmission.emit(DeserializationDetector.detectRmiRegistryBind(
          operation, bindingName, remoteClassName, OhMyRaspHooks.currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeRmiRegistryBind", throwable);
    }
  }

  static void beforeSyntheticRmiRegistryBind(
      String operation, String bindingName, String remoteClassName, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectRmiRegistryBind(
          operation, bindingName, remoteClassName, OhMyRaspHooks.currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticRmiRegistryBind", throwable);
    }
  }

  static void beforeDeserializationClass(String className) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectDeserialization(
          className, OhMyRaspHooks.currentRequest(), HookSupport.stackTraceClassNames()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeDeserializationClass", throwable);
    }
  }

  static void beforeSerialFilterClass(String className, ObjectInputStream stream) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    var finding = DeserializationDetector.detectDeserialization(
        className, OhMyRaspHooks.currentRequest(), HookSupport.stackTraceClassNames());
    if (finding.isEmpty()) return;
    boolean xmlRpc = XmlRpcReadScope.reads(stream);
    Detection event = finding.get();
    if (xmlRpc) {
      var details = new LinkedHashMap<>(event.details());
      details.put("stream_operation", "xmlrpc_extension_read");
      event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details);
    }
    HookEmission.emit(Optional.of(event));
  }

  static boolean isDangerousDeserialization(String className) {
    try {
      return DeserializationDetector.isDangerousDeserializationType(className);
    } catch (Throwable throwable) {
      return false;
    }
  }

  static Object jmxAttributeDisplayReceiver(Object value) {
    return JmxAttributeDisplay.receiver(value, HookEmission.runtimeRepairEnabled());
  }

  static boolean enforceElasticLz4Bounds() {
    return HookEmission.runtimeRepairEnabled();
  }

  static void beforeSyntheticDeserializationClass(String className, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectDeserialization(
          className, OhMyRaspHooks.currentRequest(), stackClassNames));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSyntheticDeserializationClass", throwable);
    }
  }

  static void afterObjectInputStreamConstruction(ObjectInputStream stream, Object input) {
    ServletObjectStreams.constructed(stream, input);
  }

  static void beforeServletObjectRead(ObjectInputStream stream) {
    if (HookEmission.detectionDisabled()
        || !HookEmission.policy().selectsAlgorithm("deserialization_http_object_stream")) {
      return;
    }
    String source = ServletObjectStreams.source(stream);
    if (source != null) {
      HookEmission.emit(DeserializationDetector.detectHttpObjectStreamDeserialization(
          source, OhMyRaspHooks.currentRequest()));
    }
  }

  static void beforeSessionDeserialization(String sessionId, String mechanism) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectSessionDeserialization(
          sessionId, mechanism, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeSessionDeserialization", throwable);
    }
  }

  static void beforePolymorphicType(String parser, String className) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectPolymorphicType(
          parser, className, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforePolymorphicType", throwable);
    }
  }

  static void beforeFastjsonClassResource(String resource) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    try {
      HookEmission.emit(DeserializationDetector.detectFastjsonClassResource(
          resource, OhMyRaspHooks.currentRequest()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFastjsonClassResource", throwable);
    }
  }

  static void beforeOpenWireThrowable(Class<?> selected) {
    if (HookEmission.detectionDisabled()) return;
    HookEmission.emit(DeserializationDetector.detectOpenWireThrowable(selected, OhMyRaspHooks.currentRequest()));
  }

  static void beforeHttpInvokerRead(Object exporter) {
    if (HookEmission.detectionDisabled()
        || !HookEmission.policy().selectsAlgorithm("deserialization_http_invoker")) {
      return;
    }
    for (Class<?> c = exporter.getClass(); c != null; c = c.getSuperclass()) {
      if ("org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter".equals(c.getName())
          || "org.springframework.remoting.httpinvoker.SimpleHttpInvokerServiceExporter".equals(c.getName())) {
        HookEmission.emit(DeserializationDetector.detectHttpInvokerDeserialization(
            "SpringHttpInvoker", OhMyRaspHooks.currentRequest()));
        return;
      }
    }
  }

  static void beforeHessianAllocation(Class<?> selected, String basis) {
    if (!HookEmission.detectionDisabled()) {
      HookEmission.emit(DeserializationDetector.detectHessianAllocation(
          selected, basis, OhMyRaspHooks.currentRequest()));
    }
  }

  static void beforeXmlRpcObjectRead(ObjectInputStream stream) {
    if (HookEmission.detectionDisabled()) return;
    XmlRpcReadScope.reading(stream);
    if (!HookEmission.policy().selectsAlgorithm("deserialization_xmlrpc_serialized")) return;
    HookEmission.emit(DeserializationDetector.detectXmlRpcSerializableValue(
        "ApacheXmlRpc", OhMyRaspHooks.currentRequest()));
  }

  static void beforeJavaBeansStatement(Object statement) {
    try {
      if (HookEmission.detectionDisabled()) return;
      Object target = HookSupport.invoke(statement, "getTarget").orElse(null);
      String methodName = HookSupport.invokeString(statement, "getMethodName").orElse("");
      String targetType = HookSupport.javaBeansTargetType(target);
      if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) return;
      Object arguments = HookSupport.invoke(statement, "getArguments").orElse(new Object[0]);
      HookEmission.emit(DeserializationDetector.detectXmlDecoderExpression(
          targetType,
          methodName,
          HookSupport.javaBeansArguments(target, arguments),
          OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames()));
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeJavaBeansStatement", throwable);
    }
  }

  static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) {
    try {
      xmlDecoderOperation(target, method == null ? "" : method.getName(), arguments);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXmlDecoderInvoke", throwable);
    }
    return arguments;
  }

  static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) {
    try {
      xmlDecoderOperation(type, "new", arguments);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeXmlDecoderNew", throwable);
    }
  }

  private static void xmlDecoderOperation(Object target, String methodName, Object[] arguments) {
    if (HookEmission.detectionDisabled()) return;
    String targetType = HookSupport.javaBeansTargetType(target);
    if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) return;
    HookEmission.emit(DeserializationDetector.detectXmlDecoderOperation(
        targetType, methodName, HookSupport.javaBeansArguments(target, arguments), OhMyRaspHooks.currentRequest()));
  }

  static void rethrowIfOhMyRaspBlock(Object throwable) {
    Throwable current = throwable instanceof Throwable value ? value : null;
    while (current != null) {
      if (current instanceof OhMyRaspBlockException blocked) {
        throw blocked;
      }
      current = current.getCause();
    }
  }
}
