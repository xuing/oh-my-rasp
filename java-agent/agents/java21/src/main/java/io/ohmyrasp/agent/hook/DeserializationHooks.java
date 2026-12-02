package io.ohmyrasp.agent.hook;

import io.ohmyrasp.agent.detect.DeserializationDetector;
import io.ohmyrasp.agent.jmx.JmxAttributeDisplay;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.rules.RuleIds;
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
  private static final int ORD_DESER_BLACKLIST = RuleIds.ordinalOf("deserialization_blacklist");
  private static final int ORD_DESER_RMI_BIND =
      RuleIds.ordinalOf("deserialization_rmi_registry_bind");
  private static final int ORD_DESER_HTTP_STREAM =
      RuleIds.ordinalOf("deserialization_http_object_stream");
  private static final int ORD_DESER_SESSION_FILE =
      RuleIds.ordinalOf("deserialization_session_file");
  private static final int ORD_DESER_POLYMORPHIC =
      RuleIds.ordinalOf("deserialization_polymorphic_type");
  private static final int ORD_DESER_FASTJSON =
      RuleIds.ordinalOf("deserialization_fastjson_resource_url");
  private static final int ORD_DESER_PROTOCOL =
      RuleIds.ordinalOf("deserialization_protocol_class");
  private static final int ORD_DESER_HTTP_INVOKER =
      RuleIds.ordinalOf("deserialization_http_invoker");
  private static final int ORD_DESER_HESSIAN = RuleIds.ordinalOf("deserialization_hessian_type");
  private static final int ORD_DESER_XMLRPC =
      RuleIds.ordinalOf("deserialization_xmlrpc_serialized");
  private static final int ORD_XML_DECODER_RUNTIME = RuleIds.ordinalOf("xml_decoder_runtime");

  private DeserializationHooks() {}

  static void beforeRmiRegistryBind(String operation, String bindingName, Object remote) {
    if (HookEmission.detectionDisabled() || !HookEmission.policy().selectsAlgorithm("deserialization_rmi_registry_bind")) {
      return;
    }
    try {
      beforeRmiRegistryBind(operation, bindingName, remote, HookSupport.stackTraceClassNames());
    } catch (OhMyRaspBlockException denied) {
      // RMI serializes the thrown exception. Keep the agent's Detection and classes off the wire.
      throw new SecurityException("Registry registration denied by policy");
    }
  }

  static void beforeRmiRegistryBind(
      String operation, String bindingName, Object remote, List<String> stackClassNames) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      String remoteClassName = remote == null ? "" : remote.getClass().getName();
      HookEmission.emitTimed(DeserializationDetector.detectRmiRegistryBind(
          operation, bindingName, remoteClassName, OhMyRaspHooks.currentRequest(), stackClassNames),
          ORD_DESER_RMI_BIND, started);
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
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectRmiRegistryBind(
          operation, bindingName, remoteClassName, OhMyRaspHooks.currentRequest(), stackClassNames),
          ORD_DESER_RMI_BIND, started);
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
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectDeserialization(
          className, OhMyRaspHooks.currentRequest(), HookSupport.stackTraceClassNames()),
          ORD_DESER_BLACKLIST, started);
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
    long started = System.nanoTime();
    var finding = DeserializationDetector.detectDeserialization(
        className, OhMyRaspHooks.currentRequest(), HookSupport.stackTraceClassNames());
    if (finding.isEmpty()) {
      HookEmission.recordRuleTiming(ORD_DESER_BLACKLIST, false, started);
      if (SemanticHooks.isActive()) {
        SemanticHooks.probeDeserialization(
            "ObjectInputStream.serialFilter", className, OhMyRaspHooks.currentRequest());
      }
      return;
    }
    boolean xmlRpc = XmlRpcReadScope.reads(stream);
    Detection event = finding.get();
    if (xmlRpc) {
      var details = new LinkedHashMap<>(event.details());
      details.put("stream_operation", "xmlrpc_extension_read");
      event = new Detection(event.timestamp(), event.hook(), event.algorithm(), event.action(),
          event.confidence(), event.message(), event.request(), details);
    }
    HookEmission.emitTimed(Optional.of(event), ORD_DESER_BLACKLIST, started);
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
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectDeserialization(
          className, OhMyRaspHooks.currentRequest(), stackClassNames),
          ORD_DESER_BLACKLIST, started);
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
    long started = System.nanoTime();
    String source = ServletObjectStreams.source(stream);
    if (source != null) {
      HookEmission.emitTimed(DeserializationDetector.detectHttpObjectStreamDeserialization(
          source, OhMyRaspHooks.currentRequest()), ORD_DESER_HTTP_STREAM, started);
    } else {
      HookEmission.recordRuleTiming(ORD_DESER_HTTP_STREAM, false, started);
    }
  }

  static void beforeSessionDeserialization(String sessionId, String mechanism) {
    if (HookEmission.detectionDisabled()) {
      return;
    }
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectSessionDeserialization(
          sessionId, mechanism, OhMyRaspHooks.currentRequest()), ORD_DESER_SESSION_FILE, started);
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
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectPolymorphicType(
          parser, className, OhMyRaspHooks.currentRequest()), ORD_DESER_POLYMORPHIC, started);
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
    long started = System.nanoTime();
    try {
      HookEmission.emitTimed(DeserializationDetector.detectFastjsonClassResource(
          resource, OhMyRaspHooks.currentRequest()), ORD_DESER_FASTJSON, started);
    } catch (OhMyRaspBlockException blocked) {
      throw blocked;
    } catch (Throwable throwable) {
      HookEmission.quiet("beforeFastjsonClassResource", throwable);
    }
  }

  static void beforeOpenWireThrowable(Class<?> selected) {
    if (HookEmission.detectionDisabled()) return;
    long started = System.nanoTime();
    HookEmission.emitTimed(DeserializationDetector.detectOpenWireThrowable(selected, OhMyRaspHooks.currentRequest()),
        ORD_DESER_PROTOCOL, started);
  }

  static void beforeHttpInvokerRead(Object exporter) {
    if (HookEmission.detectionDisabled()
        || !HookEmission.policy().selectsAlgorithm("deserialization_http_invoker")) {
      return;
    }
    long started = System.nanoTime();
    for (Class<?> c = exporter.getClass(); c != null; c = c.getSuperclass()) {
      if ("org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter".equals(c.getName())
          || "org.springframework.remoting.httpinvoker.SimpleHttpInvokerServiceExporter".equals(c.getName())) {
        HookEmission.emitTimed(DeserializationDetector.detectHttpInvokerDeserialization(
            "SpringHttpInvoker", OhMyRaspHooks.currentRequest()), ORD_DESER_HTTP_INVOKER, started);
        return;
      }
    }
    HookEmission.recordRuleTiming(ORD_DESER_HTTP_INVOKER, false, started);
  }

  static void beforeHessianAllocation(Class<?> selected, String basis) {
    if (!HookEmission.detectionDisabled()) {
      long started = System.nanoTime();
      HookEmission.emitTimed(DeserializationDetector.detectHessianAllocation(
          selected, basis, OhMyRaspHooks.currentRequest()), ORD_DESER_HESSIAN, started);
    }
  }

  static void beforeXmlRpcObjectRead(ObjectInputStream stream) {
    if (HookEmission.detectionDisabled()) return;
    XmlRpcReadScope.reading(stream);
    if (!HookEmission.policy().selectsAlgorithm("deserialization_xmlrpc_serialized")) return;
    long started = System.nanoTime();
    HookEmission.emitTimed(DeserializationDetector.detectXmlRpcSerializableValue(
        "ApacheXmlRpc", OhMyRaspHooks.currentRequest()), ORD_DESER_XMLRPC, started);
  }

  static void beforeJavaBeansStatement(Object statement) {
    try {
      if (HookEmission.detectionDisabled()) return;
      long started = System.nanoTime();
      Object target = HookSupport.invoke(statement, "getTarget").orElse(null);
      String methodName = HookSupport.invokeString(statement, "getMethodName").orElse("");
      String targetType = HookSupport.javaBeansTargetType(target);
      if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) {
        HookEmission.recordRuleTiming(ORD_XML_DECODER_RUNTIME, false, started);
        return;
      }
      Object arguments = HookSupport.invoke(statement, "getArguments").orElse(new Object[0]);
      HookEmission.emitTimed(DeserializationDetector.detectXmlDecoderExpression(
          targetType,
          methodName,
          HookSupport.javaBeansArguments(target, arguments),
          OhMyRaspHooks.currentRequest(),
          HookSupport.stackTraceClassNames()), ORD_XML_DECODER_RUNTIME, started);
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
    long started = System.nanoTime();
    String targetType = HookSupport.javaBeansTargetType(target);
    if (!DeserializationDetector.xmlDecoderCandidate(targetType, methodName)) {
      HookEmission.recordRuleTiming(ORD_XML_DECODER_RUNTIME, false, started);
      return;
    }
    HookEmission.emitTimed(DeserializationDetector.detectXmlDecoderOperation(
        targetType, methodName, HookSupport.javaBeansArguments(target, arguments), OhMyRaspHooks.currentRequest()),
        ORD_XML_DECODER_RUNTIME, started);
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
