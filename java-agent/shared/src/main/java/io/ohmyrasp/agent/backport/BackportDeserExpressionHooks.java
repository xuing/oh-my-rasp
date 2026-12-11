package io.ohmyrasp.agent.backport;

import io.ohmyrasp.agent.decision.Decision;
import io.ohmyrasp.agent.decision.DecisionCore;
import io.ohmyrasp.agent.file.ArchiveEntryContext;
import io.ohmyrasp.agent.file.ScriptFileWrite;
import io.ohmyrasp.agent.jmx.JmxDispatch;
import io.ohmyrasp.agent.loading.CodebaseUrls;
import io.ohmyrasp.agent.loading.ClassDefinitionOrigin;
import io.ohmyrasp.agent.serialization.StreamTypeNames;
import io.ohmyrasp.agent.rules.RuleIds;
import io.ohmyrasp.agent.rules.general.ExpressionSyntax;
import io.ohmyrasp.agent.rules.product.beanshell.BeanShellTypes;
import io.ohmyrasp.agent.jmx.JmxWriteScope;
import io.ohmyrasp.agent.xml.XmlCatalogResolution;
import java.io.FileWriter;
import java.lang.reflect.Array;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import io.ohmyrasp.agent.backport.BackportHooks.Finding;
import static io.ohmyrasp.agent.backport.BackportHooks.LAST_LOGGED_AT;
import static io.ohmyrasp.agent.backport.BackportHooks.REMOTE_JNDI_LOOKUP;
import static io.ohmyrasp.agent.backport.BackportEventWriter.*;
import static io.ohmyrasp.agent.backport.BackportRequestHooks.*;
import static io.ohmyrasp.agent.backport.BackportRequestClassifier.*;
import static io.ohmyrasp.agent.backport.BackportSqlHooks.*;
import static io.ohmyrasp.agent.backport.BackportFileHooks.*;
import static io.ohmyrasp.agent.backport.BackportProcessNetworkHooks.*;

/** Deserialization, ClassLoader/RMI, script/expression/compiler, JMX, JavaBeans, and XXE hooks. */
final class BackportDeserExpressionHooks {
  private static final int ORD_DESER_PROTOCOL =
      RuleIds.ordinalOf("deserialization_protocol_class");
  private static final int ORD_DESER_GADGET = RuleIds.ordinalOf("deserialization_gadget_class");
  private static final int ORD_DESER_HESSIAN = RuleIds.ordinalOf("deserialization_hessian_type");
  private static final int ORD_DESER_FASTJSON =
      RuleIds.ordinalOf("deserialization_fastjson_resource_url");
  private static final int ORD_CLASSLOADER_REMOTE = RuleIds.ordinalOf("classloader_remote");
  private static final int ORD_SCRIPT_RUNTIME = RuleIds.ordinalOf("script_runtime");
  private static final int ORD_JEXL_RUNTIME = RuleIds.ordinalOf("jexl_runtime");
  private static final int ORD_EL_RUNTIME = RuleIds.ordinalOf("el_runtime");
  private static final int ORD_XPATH_RUNTIME = RuleIds.ordinalOf("xpath_runtime");
  private static final int ORD_JAVA_COMPILE_RUNTIME = RuleIds.ordinalOf("java_compile_runtime");
  private static final int ORD_JMX_FILE_WRITE = RuleIds.ordinalOf("jmx_file_write");
  private static final int ORD_JMX_REMOTE_CONFIG = RuleIds.ordinalOf("jmx_remote_config");
  private static final int ORD_ARCHIVE_TRAVERSAL = RuleIds.ordinalOf("archive_traversal");
  private static final int ORD_XML_DECODER_RUNTIME = RuleIds.ordinalOf("xml_decoder_runtime");
  private static final int ORD_XXE_PROTOCOL = RuleIds.ordinalOf("xxe_protocol");

  private BackportDeserExpressionHooks() {}

  static final Pattern SCRIPT_LITERAL_EXECUTE =
      Pattern.compile("(?is)[\"'][^\"'\\r\\n]{1,200}[\"']\\s*\\.\\s*execute\\s*\\(");

  static void beforeOpenWireThrowable(Class<?> selected) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || selected == null) return;
    long started = System.nanoTime();
    if (Throwable.class.isAssignableFrom(selected)) {
      recordRuleTiming(ORD_DESER_PROTOCOL, false, started);
      return;
    }
    Finding finding = new Finding(rule("deserialization_protocol_class"), 100,
        "OpenWire selected a non-Throwable constructor for an exception",
        "class", selected.getName(), "non_throwable_constructor");
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "OpenWire.createThrowable", block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked an invalid OpenWire exception type");
  }

  static void afterObjectStreamClassResolve(Class<?> selected) {
    if (inactive()) return;
    inspectResolvedType(selected, "ObjectInputStream.resolveClass", "resolved_class");
  }

  static void afterObjectStreamProxyResolve(Class<?> selected) {
    if (inactive()) return;
    if (selected == null || RaspRuntime.detectionOff() || !java.lang.reflect.Proxy.isProxyClass(selected)) return;
    for (Class<?> iface : selected.getInterfaces()) {
      if (inspectResolvedType(iface, "ObjectInputStream.resolveProxyClass", "resolved_proxy_interface")) return;
    }
  }

  static void afterObjectStreamObjectReplace(Object replacement) {
    if (inactive()) return;
    if (replacement == null || RaspRuntime.detectionOff()) return;
    Class<?> type = replacement.getClass();
    if (java.lang.reflect.Proxy.isProxyClass(type)) {
      for (Class<?> iface : type.getInterfaces()) {
        if (inspectResolvedType(iface, "ObjectInputStream.resolveObject", "replaced_proxy_interface")) return;
      }
      return;
    }
    inspectResolvedType(type, "ObjectInputStream.resolveObject", "replaced_object");
  }

  static boolean inspectResolvedType(Class<?> selected, String hook, String basis) {
    if (selected == null || RaspRuntime.detectionOff()) return false;
    long started = System.nanoTime();
    String name = selected.getName();
    if (!StreamTypeNames.listed(name) || !BeanShellTypes.permitsTypeCheck(selected)) {
      recordRuleTiming(ORD_DESER_GADGET, false, started);
      BackportSemanticHooks.probeDeserialization(hook, name);
      return false;
    }
    Finding finding = new Finding(rule("deserialization_gadget_class"), deserializationConfidence(name),
        "Stream resolver selected a listed serialization type", "class", name, basis);
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, hook, block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked a listed serialization type");
    return true;
  }

  static void beforeHessianAllocation(Class<?> selected, String basis) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    if (!io.ohmyrasp.agent.rules.product.hessian.HessianAllocationTypes.listed(selected)) {
      recordRuleTiming(ORD_DESER_HESSIAN, false, started);
      return;
    }
    Finding finding = new Finding(rule("deserialization_hessian_type"), 95,
        "Hessian selected a listed type for allocation", "class", selected.getName(), basis);
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, "Hessian.allocate", block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked a listed Hessian allocation");
  }

  static void beforeFastjsonClassResource(String resource) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyFastjsonClassResource(resource);
    if (finding == null) {
      recordRuleTiming(ORD_DESER_FASTJSON, false, started);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    appendEvent(finding, "ParserConfig.checkAutoType.getResourceAsStream", action);
    if (block) {
      throw line().block(
          "OhMyRASP " + line().displayName + " blocked a Fastjson URL-shaped class resource");
    }
  }

  static void onClassResourceRead(java.net.URLConnection connection, Object resource) {
    if (inactive()) return;
    if (!RaspRuntime.detectionOff()) ClassDefinitionOrigin.read(connection, resource);
  }

  static void beforeClassDefinition(java.net.URL origin, Object handler, Object resource) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    String selected = ClassDefinitionOrigin.selected(resource, origin, handler);
    if (selected != null) onClassDefinitionSource(selected);
  }

  static void onClassDefinitionSource(String source) {
    if (inactive()) return;
    if (!RaspRuntime.detectionOff()) emitClassLoaderFinding(source, "URLClassLoader");
  }

  static void beforeRmiClassLoaderCodebase(String codebase) {
    if (inactive()) return;
    // An annotation alone does not select a codebase loader.
  }

  static void beforeRmiCodebaseLoader(URL[] urls) {
    if (inactive()) return;
    emitClassLoaderFindings(urls, "RMIClassLoader");
  }

  static void beforeScriptEval(String script) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyScriptEval(script);
    if (finding == null) {
      recordRuleTiming(ORD_SCRIPT_RUNTIME, false, started);
      BackportSemanticHooks.probeExpression("ScriptEngine.eval", script);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_SCRIPT.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_SCRIPT.set(finding.detailValue);
    appendEvent(finding, "ScriptEngine.eval", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious script evaluation");
    }
  }

  static void beforeJexlExpression(Object expression) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    String source = jexlSourceText(expression);
    Finding finding = classifyJexlExpression(source);
    if (finding == null) {
      recordRuleTiming(ORD_JEXL_RUNTIME, false, started);
      BackportSemanticHooks.probeExpression("CommonsJEXL.evaluate", source);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_JEXL.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_JEXL.set(finding.detailValue);
    appendEvent(finding, "CommonsJEXL.evaluate", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious JEXL evaluation");
    }
  }

  static void beforeElExpression(Object expression) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    String source = elSourceText(expression);
    Finding finding = classifyElExpression(source);
    if (finding == null) {
      recordRuleTiming(ORD_EL_RUNTIME, false, started);
      BackportSemanticHooks.probeExpression("UnifiedEL.evaluate", source);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_EL.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_EL.set(finding.detailValue);
    appendEvent(finding, "UnifiedEL.evaluate", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious EL evaluation");
    }
  }

  static void beforeXPathExpression(String expression) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || expression == null || expression.trim().length() == 0) return;
    long started = System.nanoTime();
    if (!ExpressionSyntax.containsRuntimeExpressionPrimitive("xpath", expression)) {
      recordRuleTiming(ORD_XPATH_RUNTIME, false, started);
      BackportSemanticHooks.probeExpression("XPath.evaluate", expression);
      return;
    }
    Finding finding = new Finding(
        rule("xpath_runtime"),
        95,
        "XPath expression evaluates a runtime execution capability",
        "expression",
        abbreviate(expression, 1200));
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_XPATH.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_XPATH.set(finding.detailValue);
    appendEvent(finding, "XPath.evaluate", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious XPath expression");
    }
  }

  static void beforeJavaCompilationSource(String compiler, Object source) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return;
    long started = System.nanoTime();
    emitJavaCompilationFinding(classifyJavaCompilation(compiler, javaSourceText(source)), started);
  }

  static void observeJavac(CharSequence text, boolean requestOrigin, boolean currentOwner) {
    if (text == null || RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return;
    long started = System.nanoTime();
    String content;
    try {
      content = text.toString();
    } catch (Throwable unavailable) {
      return;
    }
    Finding finding = classifyJavaCompilation("javac", content);
    if (currentOwner) {
      emitJavaCompilationFinding(finding, started);
      return;
    }
    if (finding == null) {
      recordRuleTiming(ORD_JAVA_COMPILE_RUNTIME, false, started);
      return;
    }
    Decision decision = DecisionCore.decide(DecisionCore.Finding.uncontrolled(finding.algorithm, finding.decisionBasis),
        RaspRuntime.controlSnapshot(), DecisionCore.RequestEvidence.forBackport(requestOrigin, RaspRuntime.inOwnIo(), RaspRuntime.legacyBlockFlag()));
    if (requestOrigin) {
      // A detached task cannot attribute its source to fields on the executing thread.
      finding = BackportEventWriter.detachedOperand(finding);
    }
    decision = BackportSemanticHooks.adjudicate(finding, decision, requestOrigin, false);
    recordRuleTiming(finding.algorithm, decision.blocks(), started);
    if (decision.suppressed()) return;
    try {
      BackportEventWriter.writeDetection(finding, "JavaCompiler.getTask", decision.blocks() ? "block" : "log", null, -1, true);
    } catch (Throwable reportingFailure) {
      // Keep the enforcement decision if the event sink fails.
    }
    if (decision.blocks()) throw line().block("OhMyRASP blocked suspicious Java compilation");
  }

  static void beforeJavaCompilationUnits(String compiler, Object units) {
    if (inactive()) return;
    if (RaspRuntime.detectionOff() || !RaspRuntime.isAlgorithmEnabled("java_compile_runtime")) return;
    List<String> sources = javaSourceTexts(units);
    for (String source : sources) {
      long started = System.nanoTime();
      emitJavaCompilationFinding(classifyJavaCompilation(compiler, source), started);
    }
  }

  static void beforeJmxStreamWrite(String path, int write) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (write != 0 && JmxWriteScope.current() != null) inspectJmxFileWrite(path, "stream_open");
  }

  static void beforeUnixChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (!write) return;
    ArchiveEntryContext.ChannelWrite open = ARCHIVE_ENTRY.atChannelOpen(path, directoryFd);
    if (open != null && !RaspRuntime.detectionOff()) {
      long started = System.nanoTime();
      emitFileFinding(classifyArchiveWrite(open.member, open.target, open.basis), null, "ArchiveEntry.write",
          ORD_ARCHIVE_TRAVERSAL, started);
    }
    beforeJmxChannelWrite(path, directoryFd, true);
  }

  static void beforeJmxChannelWrite(java.nio.file.Path path, int directoryFd, boolean write) {
    if (inactive()) return;
    if (RaspRuntime.inOwnIo()) return; // the agent's own I/O: before any application state
    if (write && JmxWriteScope.current() != null && (directoryFd < 0 || path.isAbsolute()))
      inspectJmxFileWrite(path.toString(), "channel_open");
  }

  static void inspectJmxFileWrite(String path, String operation) {
    JmxWriteScope scope = JmxWriteScope.current();
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    if (!ScriptFileWrite.isScriptFile(normalizePath(path)) || !scope.selects(path)) {
      recordRuleTiming(ORD_JMX_FILE_WRITE, false, started);
      return;
    }
    Finding finding = new Finding(rule("jmx_script_file_write"), 90,
        "A managed operation opens its selected script destination for writing", "path", path, "selected_write_open");
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, operation, block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked a managed file write");
  }

  static void beforeResolvedJmxInvoke(Object bean, String operation, Object arguments) {
    if (inactive()) return;
    inspectJmxInvoke(bean, operation, arguments, true);
  }

  static void beforeJmxMBeanInvoke(Object bean, String operation, Object arguments) {
    if (inactive()) return;
    inspectJmxInvoke(bean, operation, arguments, false);
  }

  static void inspectJmxInvoke(Object mbeanName, String operationName, Object arguments, boolean resolved) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    List<String> values = JmxDispatch.strings(arguments);
    String bean = JmxDispatch.name(mbeanName);
    emitJmxInvoke(classifyJmxMBeanInvoke(bean, operationName, values), started);
    if (resolved) JmxWriteScope.select(bean, operationName, values);
  }

  static void emitJmxInvoke(Finding finding, long started) {
    if (finding == null) {
      recordRuleTiming(ORD_JMX_REMOTE_CONFIG, false, started);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_JMX.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_JMX.set(finding.detailValue);
    appendEvent(finding, "JmxMBeanServer.invoke", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious JMX MBean invocation");
    }
  }

  /**
   * {@code java.beans.Expression.getValue()} and {@code Statement.execute()}, which every bean framework calls. The
   * target type and the method name decide first whether an XMLDecoder rule can match; only then are the arguments
   * read and the stack walked for XMLDecoder.
   */
  static void beforeJavaBeansStatement(Object statement) {
    if (inactive()) return;
    javaBeansStatement(statement, null);
  }

  static void beforeJavaBeansStatement(Object statement, List<String> stackClassNames) {
    if (inactive()) return;
    javaBeansStatement(statement, stackClassNames);
  }

  /** {@code stackClassNames} null: this thread's stack, walked only for an operation a rule can match. */
  static void javaBeansStatement(Object statement, List<String> stackClassNames) {
    try {
      if (RaspRuntime.detectionOff()) return;
      long started = System.nanoTime();
      Object target = invoke(statement, "getTarget");
      String methodName = invokeString(statement, "getMethodName");
      String targetType = javaBeansTargetType(target);
      if (!xmlDecoderCandidate(targetType, methodName)
          || !isXmlDecoderStack(stackClassNames == null ? stackTraceClassNames() : stackClassNames)) {
        recordRuleTiming(ORD_XML_DECODER_RUNTIME, false, started);
        return;
      }
      emitXmlDecoderFinding(classifyXmlDecoderOperation(
          targetType, methodName, javaBeansArguments(target, invoke(statement, "getArguments"))), "statement", started);
    } catch (Throwable throwable) {
      javaBeansHookFailed(throwable);
    }
  }

  /**
   * XMLDecoder's {@code <method>} and {@code <property>} elements, just before the decoder's own {@code
   * MethodUtil.invoke(method, target, arguments)}: returns {@code arguments}, which that call then takes, also when
   * the hook fails. The caller is a class of the decoder itself, so no stack is walked to find XMLDecoder.
   */
  static Object[] beforeXmlDecoderInvoke(Object[] arguments, Method method, Object target) {
    if (inactive()) return arguments;
    try {
      xmlDecoderOperation(target, method == null ? "" : method.getName(), arguments, "invoke");
    } catch (Throwable throwable) {
      javaBeansHookFailed(throwable);
    }
    return arguments;
  }

  /** XMLDecoder's {@code <new class="...">} element, before it looks up the constructor (as above, no stack walk). */
  static void beforeXmlDecoderNew(Class<?> type, Object[] arguments) {
    if (inactive()) return;
    try {
      xmlDecoderOperation(type, "new", arguments, "new");
    } catch (Throwable throwable) {
      javaBeansHookFailed(throwable);
    }
  }

  /** Called inside its entry's protected region: the target and the method decide before the arguments are read. */
  static void xmlDecoderOperation(Object target, String methodName, Object[] arguments, String observedAt) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    String targetType = javaBeansTargetType(target);
    if (!xmlDecoderCandidate(targetType, methodName)) {
      recordRuleTiming(ORD_XML_DECODER_RUNTIME, false, started);
      return;
    }
    emitXmlDecoderFinding(classifyXmlDecoderOperation(
        targetType, methodName, javaBeansArguments(target, arguments)), observedAt, started);
  }

  /** Rethrows the line's block; reports anything else best-effort, and never throws itself. */
  static void javaBeansHookFailed(Throwable throwable) {
    if (line().isBlock(throwable)) {
      throw (RuntimeException) throwable;
    }
    try {
      if (Boolean.getBoolean("ohmyrasp.debug")) {
        // On a request with a body, the exception's message may quote it: its class alone.
        System.err.println(line().logPrefix + " JavaBeans hook failed: "
            + (requestHasBody() ? throwable.getClass().getName() : String.valueOf(throwable)));
      }
    } catch (Throwable unreportable) {
      // The failure may be the application's object, whose toString() throws in turn: reporting never fails the call.
    }
  }

  /** Rethrows the line's block exception when {@code throwable} is one or has one among its first 16 causes. */
  static void rethrowIfBlock(Object throwable) {
    if (inactive()) return;
    Throwable current = throwable instanceof Throwable ? (Throwable) throwable : null;
    int depth = 0;
    while (current != null && depth < 16) {
      if (line().isBlock(current)) {
        throw (RuntimeException) current;
      }
      current = current.getCause();
      depth++;
    }
  }

  /** Returns the scope it opened, the token the reader's exit passes to AttachmentFileRead.endReference, or null. */
  static Object beginAttachmentReference(String id) {
    if (inactive()) return null;
    return io.ohmyrasp.agent.xml.AttachmentFileRead.beginReference(RaspRuntime.detectionOff() ? null : id, null);
  }

  static void beforeXmlEntity(String name, Object source) {
    if (inactive()) return;
    inspectXmlEntity(name, xmlEntitySystemId(source), null);
  }

  static void beforeXmlEntityOpen(URL target, String name, Object parserInput, Object document, String literal) {
    if (inactive()) return;
    if (target != null && !"[xml]".equals(name) && !RaspRuntime.detectionOff()
        && !XmlCatalogResolution.consumesPackagedDtd(name, target, parserInput, document, literal)) {
      inspectXmlEntity(name, XmlCatalogResolution.transportId(target), "parser_url_open");
    }
  }

  static void inspectXmlEntity(String name, String systemId, String basis) {
    if (RaspRuntime.detectionOff()) return;
    long started = System.nanoTime();
    Finding finding = classifyXxeEntity(name, systemId, basis);
    if (finding == null) {
      recordRuleTiming(ORD_XXE_PROTOCOL, false, started);
      BackportSemanticHooks.probeXxe("XMLEntityManager.setupCurrentEntity", systemId);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_XXE.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_XXE.set(finding.detailValue);
    appendEvent(finding, "XMLEntityManager.setupCurrentEntity", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious XML external entity");
    }
  }

  static int deserializationConfidence(String className) {
    String lower = className.toLowerCase(Locale.ROOT);
    if (lower.contains("templatesimpl")
        || lower.contains("jdbcrowsetimpl")
        || lower.contains("processbuilder")) {
      return 95;
    }
    if (lower.contains("invokertransformer")
        || lower.contains("beancomparator")
        || lower.startsWith("bsh.")
        || lower.contains("convertedclosure")) {
      return 92;
    }
    return 88;
  }

  static void emitClassLoaderFindings(Object sources, String mechanism) {
    if (RaspRuntime.detectionOff()) return;
    for (String value : CodebaseUrls.elements(sources)) emitClassLoaderFinding(value, mechanism);
  }

  static void emitClassLoaderFinding(String value, String mechanism) {
    long started = System.nanoTime();
    Finding finding = classifyClassLoaderSource(value, mechanism);
    if (finding == null) {
      recordRuleTiming(ORD_CLASSLOADER_REMOTE, false, started);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    appendEvent(finding, mechanism, block ? "block" : "log");
    if (block) throw line().block("OhMyRASP blocked a remote classloader codebase");
  }

  static Finding classifyClassLoaderSource(String source, String mechanism) {
    if (source == null) {
      return null;
    }
    String normalized = source.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String scheme = CodebaseUrls.remoteScheme(normalized);
    if (scheme.length() == 0) {
      return null;
    }
    int confidence = "RMIClassLoader".equals(mechanism) ? 94 : 90;
    return new Finding(
        rule("classloader_remote_codebase"),
        confidence,
        "Remote classloader codebase reached a " + line().displayName + " class loading sink",
        "codebase",
        mechanism + " " + scheme + " " + normalized,
        "RMIClassLoader".equals(mechanism) ? "rmi_codebase_loader_selection" : "url_class_definition");
  }

  static Finding classifyScriptEval(String script) {
    if (script == null) {
      return null;
    }
    String normalized = script.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String compact = normalized.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
    boolean runtimeExec =
        compact.indexOf("runtime") >= 0
            && compact.indexOf("getruntime") >= 0
            && compact.indexOf("exec") >= 0;
    boolean reflectiveRuntimeExec =
        compact.indexOf("java.lang.runtime") >= 0
            && (compact.indexOf("getmethod") >= 0 || compact.indexOf("getmethods") >= 0)
            && compact.indexOf("invoke") >= 0
            && compact.indexOf("exec") >= 0;
    boolean processBuilder =
        compact.indexOf("processbuilder") >= 0
            && (compact.indexOf(".start") >= 0
                || compact.indexOf("newprocessbuilder") >= 0
                || compact.indexOf("newjava.lang.processbuilder") >= 0);
    boolean nestedScriptEval =
        compact.indexOf("scriptenginemanager") >= 0 && compact.indexOf(".eval") >= 0;
    boolean literalExecute = SCRIPT_LITERAL_EXECUTE.matcher(normalized).find();
    if (!runtimeExec && !reflectiveRuntimeExec && !processBuilder && !nestedScriptEval && !literalExecute) {
      return null;
    }
    return new Finding(
        rule("script_engine_runtime_execution"),
        scriptConfidence(runtimeExec, processBuilder, reflectiveRuntimeExec, nestedScriptEval),
        "Script engine evaluation reached a " + line().displayName + " runtime execution primitive",
        "script",
        normalized);
  }

  static Finding classifyJexlExpression(String expression) {
    if (expression == null) {
      return null;
    }
    String normalized = expression.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String compact = normalized.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
    boolean runtimeExec =
        compact.indexOf("runtime") >= 0
            && compact.indexOf("getruntime") >= 0
            && compact.indexOf("exec") >= 0;
    boolean reflectiveRuntimeExec =
        compact.indexOf("java.lang.runtime") >= 0
            && compact.indexOf("forname") >= 0
            && compact.indexOf("getruntime") >= 0
            && compact.indexOf("exec") >= 0;
    boolean processBuilder =
        compact.indexOf("processbuilder") >= 0
            && (compact.indexOf(".start") >= 0
                || compact.indexOf("newprocessbuilder") >= 0
                || compact.indexOf("newjava.lang.processbuilder") >= 0);
    boolean nestedScriptEval =
        compact.indexOf("scriptenginemanager") >= 0 && compact.indexOf(".eval") >= 0;
    if (!runtimeExec && !reflectiveRuntimeExec && !processBuilder && !nestedScriptEval) {
      return null;
    }
    return new Finding(
        rule("jexl_runtime_execution"),
        runtimeExec || processBuilder || reflectiveRuntimeExec ? 90 : 86,
        "Commons JEXL evaluation reached a " + line().displayName + " runtime execution primitive",
        "expression",
        "engine=jexl expressionLength=" + normalized.length());
  }

  static Finding classifyElExpression(String expression) {
    if (expression == null) {
      return null;
    }
    String normalized = expression.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String compact = normalized.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
    boolean runtimeExec =
        compact.indexOf("runtime") >= 0
            && compact.indexOf("getruntime") >= 0
            && compact.indexOf("exec") >= 0;
    boolean reflectiveRuntimeExec =
        compact.indexOf("java.lang.runtime") >= 0
            && compact.indexOf("forname") >= 0
            && compact.indexOf("exec") >= 0
            && (compact.indexOf("getruntime") >= 0
                || compact.indexOf("getmethod") >= 0
                || compact.indexOf("getmethods") >= 0
                || compact.indexOf("getdeclaredmethod") >= 0
                || compact.indexOf("getdeclaredmethods") >= 0)
            && compact.indexOf("invoke") >= 0;
    boolean processBuilder =
        compact.indexOf("processbuilder") >= 0
            && (compact.indexOf(".start") >= 0
                || compact.indexOf("start(") >= 0
                || compact.indexOf("newprocessbuilder") >= 0
                || compact.indexOf("newjava.lang.processbuilder") >= 0);
    boolean nestedScriptEval =
        compact.indexOf("scriptenginemanager") >= 0 && compact.indexOf(".eval") >= 0;
    if (!runtimeExec && !reflectiveRuntimeExec && !processBuilder && !nestedScriptEval) {
      return null;
    }
    return new Finding(
        rule("el_runtime_execution"),
        runtimeExec || processBuilder || reflectiveRuntimeExec ? 90 : 86,
        "Unified EL evaluation reached a " + line().displayName + " runtime execution primitive",
        "expression",
        "engine=el expressionLength=" + normalized.length());
  }

  static Finding classifyJavaCompilation(String compiler, String source) {
    if (source == null) {
      return null;
    }
    String normalized = source.trim();
    if (normalized.length() == 0) {
      return null;
    }
    String compact = normalized.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
    boolean runtimeExec =
        compact.indexOf("runtime.getruntime().exec") >= 0
            || (compact.indexOf("java.lang.runtime") >= 0
                && compact.indexOf("getruntime") >= 0
                && compact.indexOf(".exec") >= 0);
    boolean processBuilder =
        compact.indexOf("processbuilder") >= 0
            && (compact.indexOf(".start(") >= 0
                || compact.indexOf("getmethod(\"start\"") >= 0
                || compact.indexOf("getmethod('start'") >= 0);
    boolean scriptEngineEval =
        compact.indexOf("scriptenginemanager") >= 0 && compact.indexOf(".eval(") >= 0;
    if (!runtimeExec && !processBuilder && !scriptEngineEval) {
      return null;
    }
    String normalizedCompiler = compiler == null || compiler.trim().length() == 0 ? "java" : compiler.trim();
    return new Finding(
        rule("java_compile_runtime_execution"),
        runtimeExec || processBuilder ? 94 : 88,
        "Java source compilation reached a " + line().displayName + " runtime execution primitive",
        "source",
        normalizedCompiler + " " + abbreviate(normalized, 1200));
  }

  static void emitJavaCompilationFinding(Finding finding, long started) {
    if (finding == null) {
      recordRuleTiming(ORD_JAVA_COMPILE_RUNTIME, false, started);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String previous = LAST_LOGGED_JAVA_COMPILE.get();
    if (!block && repeats(finding.detailValue, previous)) {
      return;
    }
    LAST_LOGGED_JAVA_COMPILE.set(finding.detailValue);
    appendEvent(finding, "JavaCompiler.getTask", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious Java compilation");
    }
  }

  static Finding classifyJmxMBeanInvoke(
      String bean, String operationName, List<String> values) {
    String operation = operationName == null ? "" : operationName.trim();
    if (operation.length() == 0 || !isMutatingJmxOperation(operation)) {
      return null;
    }
    for (String value : values) {
      if (looksLikeRemoteJmxConfig(value)) {
        return new Finding(
            rule("jmx_remote_config_source"),
            jmxRemoteConfigConfidence(value),
            "MBean invocation argument names a remote configuration source",
            "invoke",
            abbreviate(bean + " " + operation + " " + value, 1200));
      }
    }
    return null;
  }

  /**
   * Whether a rule of {@link #classifyXmlDecoderOperation} can match this target type and method name, whatever the
   * arguments. Asked first: reading the arguments calls their {@code toString()} and {@code Iterable} methods.
   */
  static boolean xmlDecoderCandidate(String targetType, String methodName) {
    String normalizedTarget = normalizeJavaTypeName(targetType);
    String normalizedMethod = lower(methodName);
    return xmlDecoderRuntimePrimitive(normalizedTarget, normalizedMethod)
        || xmlDecoderWriterConstruction(normalizedTarget, normalizedMethod);
  }

  static boolean xmlDecoderRuntimePrimitive(String normalizedTarget, String normalizedMethod) {
    return ("java.lang.ProcessBuilder".equals(normalizedTarget) && "start".equals(normalizedMethod))
        || ("java.lang.Runtime".equals(normalizedTarget) && normalizedMethod.startsWith("exec"))
        || ("java.lang.reflect.Method".equals(normalizedTarget) && "invoke".equals(normalizedMethod));
  }

  static boolean xmlDecoderWriterConstruction(String normalizedTarget, String normalizedMethod) {
    return ("java.io.PrintWriter".equals(normalizedTarget)
            || "java.io.FileWriter".equals(normalizedTarget)
            || "java.io.FileOutputStream".equals(normalizedTarget))
        && ("new".equals(normalizedMethod) || "newinstance".equals(normalizedMethod));
  }

  /** An operation of an XMLDecoder object graph: target type, method name ({@code new} for a constructor), arguments. */
  static Finding classifyXmlDecoderOperation(String targetType, String methodName, List<String> arguments) {
    String normalizedTarget = normalizeJavaTypeName(targetType);
    String normalizedMethod = lower(methodName);
    List<String> safeArguments = arguments == null ? new ArrayList<String>() : arguments;
    String joinedArguments = joinList(safeArguments);

    if (xmlDecoderRuntimePrimitive(normalizedTarget, normalizedMethod)) {
      return new Finding(
          rule("xml_decoder_runtime_execution"),
          95,
          "XMLDecoder object graph reached a " + line().displayName + " runtime execution primitive",
          "expression",
          abbreviate(normalizedTarget + " " + methodName + " " + joinedArguments, 1200));
    }

    if (xmlDecoderWriterConstruction(normalizedTarget, normalizedMethod)) {
      for (String argument : safeArguments) {
        String path = normalizePath(argument);
        if (ScriptFileWrite.isScriptFile(path)) {
          return new Finding(
              rule("xml_decoder_script_file_write"),
              95,
              "XMLDecoder object graph reached a " + line().displayName + " server-side script writer",
              "expression",
              abbreviate(normalizedTarget + " " + methodName + " " + path, 1200));
        }
      }
    }
    return null;
  }

  /**
   * {@code observedAt} (statement, invoke, new) is part of the repeat key: a finding at an element handler and one at
   * a statement are never one operation, so neither suppresses the other.
   */
  static void emitXmlDecoderFinding(Finding finding, String observedAt, long started) {
    if (finding == null) {
      recordRuleTiming(ORD_XML_DECODER_RUNTIME, false, started);
      return;
    }
    boolean block = shouldBlock(finding);
    recordRuleTiming(finding.algorithm, block, started);
    String action = block ? "block" : "log";
    String key = observedAt + " " + finding.detailValue;
    if (!block && repeats(key, LAST_LOGGED_XML_DECODER.get())) {
      return;
    }
    LAST_LOGGED_XML_DECODER.set(key);
    // Every observation path keeps the hook label XMLDecoder.Statement: the label is half of the (hook, algorithm)
    // pair that the API's catalogue, stored policies and the console persist, so a new one belongs to the event format.
    appendEvent(finding, "XMLDecoder.Statement", action);
    if (block) {
      throw line().block("OhMyRASP " + line().displayName + " blocked suspicious XMLDecoder object graph");
    }
  }

  static boolean isXmlDecoderStack(List<String> stackClassNames) {
    if (stackClassNames == null || stackClassNames.isEmpty()) {
      return false;
    }
    for (String className : stackClassNames) {
      if (className == null) {
        continue;
      }
      if ("java.beans.XMLDecoder".equals(className)
          || className.startsWith("com.sun.beans.decoder.")) {
        return true;
      }
    }
    return false;
  }

  static Finding classifyXxeEntity(String name, String systemId, String basis) {
    if ("[xml]".equals(name)) {
      return null;
    }
    String value = systemId == null ? "" : systemId.trim();
    if (value.length() == 0) {
      return null;
    }
    boolean localUrl = io.ohmyrasp.agent.net.OutboundUrlRules.isFileOrJarFileUrl(value);
    String effectiveBasis = localUrl && io.ohmyrasp.agent.net.OutboundUrlRules.isProtectedHostFileUrl(value)
        ? "protected_host_entity" : localUrl ? "local_entity" : basis;
    if (value.startsWith("\\\\") || value.startsWith("//")) {
      return new Finding(
          rule("xxe_external_entity_protocol"),
          96,
          "XML external entity reached a " + line().displayName + " parser with SMB/UNC source",
          "entity",
          String.valueOf(name) + " " + value, effectiveBasis);
    }
    String scheme = uriScheme(value);
    if (scheme.length() == 0 || !isXxeExternalScheme(scheme)) {
      return null;
    }
    return new Finding(
        rule("xxe_external_entity_protocol"),
        xxeConfidence(scheme),
        "XML external entity reached a " + line().displayName + " parser with protocol " + scheme,
        "entity",
        String.valueOf(name) + " " + abbreviate(value, 1200), effectiveBasis);
  }

  static String xmlEntitySystemId(Object source) {
    if (source == null) {
      return "";
    }
    if (source instanceof String || source instanceof URL) {
      return source.toString();
    }
    if (invoke(source, "getCharacterStream") != null || invoke(source, "getByteStream") != null) {
      return "";
    }
    Object systemId = invoke(source, "getSystemId");
    if (systemId != null) {
      return String.valueOf(systemId);
    }
    systemId = invoke(source, "getExpandedSystemId");
    if (systemId != null) {
      return String.valueOf(systemId);
    }
    systemId = invoke(source, "getLiteralSystemId");
    if (systemId != null) {
      return String.valueOf(systemId);
    }
    return "";
  }

  static boolean isXxeExternalScheme(String scheme) {
    return "file".equals(scheme)
        || "jar".equals(scheme)
        || "http".equals(scheme)
        || "https".equals(scheme)
        || "ftp".equals(scheme)
        || "ldap".equals(scheme)
        || "ldaps".equals(scheme)
        || "rmi".equals(scheme)
        || "iiop".equals(scheme)
        || "corbaname".equals(scheme)
        || "corbaloc".equals(scheme)
        || "gopher".equals(scheme)
        || "dict".equals(scheme);
  }

  static int xxeConfidence(String scheme) {
    if ("file".equals(scheme) || "jar".equals(scheme)) {
      return 95;
    }
    if ("http".equals(scheme) || "https".equals(scheme) || "ftp".equals(scheme)) {
      return 92;
    }
    return 90;
  }

  static boolean isMutatingJmxOperation(String operationName) {
    String normalized = lower(operationName);
    return normalized.startsWith("add")
        || normalized.startsWith("set")
        || normalized.startsWith("create")
        || normalized.startsWith("copy")
        || normalized.startsWith("load")
        || normalized.startsWith("reload")
        || normalized.startsWith("update")
        || normalized.startsWith("write")
        || normalized.startsWith("save")
        || normalized.startsWith("store")
        || normalized.startsWith("dump")
        || normalized.startsWith("install")
        || normalized.startsWith("deploy")
        || normalized.startsWith("import")
        || normalized.startsWith("start");
  }

  static boolean looksLikeRemoteJmxConfig(String argument) {
    String normalized = lower(argument == null ? "" : argument.trim());
    if (normalized.length() == 0 || !containsRemoteProtocol(normalized) || !JmxDispatch.isLocationArgument(argument)) {
      return false;
    }
    return normalized.indexOf("brokerconfig=") >= 0
        || normalized.indexOf("xbean:") >= 0
        || normalized.indexOf("spring:") >= 0
        || (normalized.indexOf("config") >= 0 && normalized.indexOf(".xml") >= 0);
  }

  static boolean containsRemoteProtocol(String value) {
    String normalized = lower(value);
    return normalized.indexOf("http://") >= 0
        || normalized.indexOf("https://") >= 0
        || normalized.indexOf("ftp://") >= 0
        || normalized.indexOf("ldap://") >= 0
        || normalized.indexOf("ldaps://") >= 0
        || normalized.indexOf("rmi://") >= 0
        || normalized.indexOf("iiop://") >= 0
        || normalized.indexOf("corbaname://") >= 0
        || normalized.indexOf("corbaloc://") >= 0;
  }

  static int jmxRemoteConfigConfidence(String value) {
    String normalized = lower(value);
    if (normalized.indexOf("brokerconfig=") >= 0 || normalized.indexOf("xbean:") >= 0) {
      return 94;
    }
    if (normalized.indexOf("spring:") >= 0) {
      return 92;
    }
    return 88;
  }

  static String jexlSourceText(Object expression) {
    String source = invokeString(expression, "getSourceText");
    if (source.length() > 0) {
      return source;
    }
    source = invokeString(expression, "getParsedText");
    if (source.length() > 0) {
      return source;
    }
    return expression == null ? "" : String.valueOf(expression);
  }

  static String elSourceText(Object expression) {
    String source = invokeString(expression, "getExpressionString");
    if (source.length() > 0) {
      return source;
    }
    source = invokeString(expression, "getExpression");
    if (source.length() > 0) {
      return source;
    }
    return expression == null ? "" : String.valueOf(expression);
  }

  static String javaBeansTargetType(Object target) {
    if (target instanceof Class<?>) {
      return ((Class<?>) target).getName();
    }
    return target == null ? "" : target.getClass().getName();
  }

  /**
   * At most 3 levels below the arguments array and 64 elements taken from any array or Iterable (a null, a blank or a
   * nested container counts as one), the primary's numbers too: an endless Iterable of skipped values ends.
   */
  static List<String> javaBeansArguments(Object target, Object arguments) {
    List<String> values = new ArrayList<String>();
    int[] budget = {64};
    collectJavaBeansArguments(values, arguments, 0, budget);
    if (target instanceof ProcessBuilder) {
      for (String item : ((ProcessBuilder) target).command()) {
        if (budget[0]-- <= 0) {
          break;
        }
        if (item != null && item.trim().length() > 0) {
          values.add(item.trim());
        }
      }
    }
    return values;
  }

  static void collectJavaBeansArguments(List<String> values, Object value, int depth, int[] budget) {
    if (value == null || depth > 3 || budget[0] <= 0) {
      return;
    }
    if (value instanceof Iterable<?>) {
      for (Object item : (Iterable<?>) value) {
        if (budget[0]-- <= 0) {
          return;
        }
        collectJavaBeansArguments(values, item, depth + 1, budget);
      }
      return;
    }
    Class<?> valueClass = value.getClass();
    if (valueClass.isArray()) {
      int length = Array.getLength(value);
      for (int i = 0; i < length && budget[0]-- > 0; i++) {
        collectJavaBeansArguments(values, Array.get(value, i), depth + 1, budget);
      }
      return;
    }
    String text = String.valueOf(value).trim();
    if (text.length() > 0) {
      values.add(text);
    }
  }

  static String normalizeJavaTypeName(String className) {
    if (className == null) {
      return "";
    }
    String normalized = className.trim().replace('/', '.');
    while (normalized.startsWith("[")) {
      normalized = normalized.startsWith("[L") ? normalized.substring(2) : normalized.substring(1);
    }
    if (normalized.endsWith(";")) {
      normalized = normalized.substring(0, normalized.length() - 1);
    }
    return normalized;
  }

  static int scriptConfidence(
      boolean runtimeExec, boolean processBuilder, boolean reflectiveRuntimeExec, boolean nestedScriptEval) {
    if (runtimeExec || processBuilder) {
      return 94;
    }
    if (reflectiveRuntimeExec || nestedScriptEval) {
      return 90;
    }
    return 86;
  }

  static List<String> javaSourceTexts(Object value) {
    List<String> sources = new ArrayList<String>();
    if (value == null) {
      return sources;
    }
    if (value instanceof Iterable<?>) {
      for (Object item : (Iterable<?>) value) {
        String source = javaSourceText(item);
        if (source.length() > 0) {
          sources.add(source);
        }
      }
      return sources;
    }
    if (value instanceof Object[]) {
      Object[] values = (Object[]) value;
      for (int i = 0; i < values.length; i++) {
        String source = javaSourceText(values[i]);
        if (source.length() > 0) {
          sources.add(source);
        }
      }
      return sources;
    }
    String source = javaSourceText(value);
    if (source.length() > 0) {
      sources.add(source);
    }
    return sources;
  }

  static String javaSourceText(Object value) {
    if (value == null) {
      return "";
    }
    if (value instanceof CharSequence) {
      return String.valueOf(value);
    }
    try {
      Object content = charContent(value);
      if (content != null) {
        return String.valueOf(content);
      }
    } catch (Exception ignored) {
      // Fall through to String.valueOf for compiler implementations without source access.
    }
    return String.valueOf(value);
  }

  /**
   * getCharContent(true) on a compilation unit. A public type of the unit's hierarchy that declares the method comes
   * first (javax.tools.SimpleJavaFileObject, FileObject): setAccessible on the unit's own class fails on the modular JDKs when
   * that class is javac's own (com.sun.tools.javac.file.PathFileObject), in a module that does not open its
   * package. A type whose package is not exported fails the call with IllegalAccessException and the next one is tried.
   */
  static Object charContent(Object value) throws Exception {
    List<Class<?>> pending = new ArrayList<Class<?>>();
    pending.add(value.getClass());
    for (int i = 0; i < pending.size(); i++) {
      Class<?> candidate = pending.get(i);
      if (Modifier.isPublic(candidate.getModifiers())) {
        try {
          Method method = candidate.getMethod("getCharContent", boolean.class);
          if (Modifier.isPublic(method.getDeclaringClass().getModifiers())) {
            return method.invoke(value, Boolean.TRUE);
          }
        } catch (NoSuchMethodException | IllegalAccessException skipped) {
          // Try what the type extends and implements.
        }
      }
      if (candidate.getSuperclass() != null && !pending.contains(candidate.getSuperclass())) {
        pending.add(candidate.getSuperclass());
      }
      for (Class<?> implemented : candidate.getInterfaces()) {
        if (!pending.contains(implemented)) {
          pending.add(implemented);
        }
      }
    }
    Method method = value.getClass().getMethod("getCharContent", boolean.class);
    method.setAccessible(true);
    return method.invoke(value, Boolean.TRUE);
  }

  static Finding classifyFastjsonClassResource(String resource) {
    if (io.ohmyrasp.agent.rules.product.fastjson.FastjsonClassResource.mechanism(resource) == null) {
      return null;
    }
    return new Finding(
        rule("deserialization_fastjson_resource_url"),
        100,
        "Fastjson autoType attempted to resolve a URL-shaped class resource",
        "resource",
        abbreviate(resource, 1200));
  }
}
