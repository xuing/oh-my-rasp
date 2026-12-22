package io.ohmyrasp.agent.rules.request;

import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.containsRuntimeExpressionPrimitive;
import static io.ohmyrasp.agent.rules.general.ExpressionSyntax.looksLikeScriptCommandExecution;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.abbreviate;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.containsParentSegment;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.dangerousPolymorphicType;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodeJavaUnicodeEscapes;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.decodedVariants;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.firstNonBlankParameter;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.isBlank;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.isScriptTarget;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.jsonConfigBody;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.jsonStringFields;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.lower;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeJavaTypeName;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizeParameterName;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.normalizePath;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.percentDecode;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.protocolOf;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.setOf;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.stripWrappingQuotes;
import static io.ohmyrasp.agent.rules.request.RequestTextUtil.xmlGadgetClassPriority;
import static io.ohmyrasp.agent.serialization.StreamTypeNames.CONFIG_CONTEXT_TYPES;

import io.ohmyrasp.agent.net.NetworkHost;
import io.ohmyrasp.agent.net.OutboundUrlRules;
import io.ohmyrasp.agent.rules.request.RequestTextUtil.JsonStringField;
import io.ohmyrasp.agent.sql.JdbcCodeLoadingRules;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared scheduler, dynamic-script-config, template loader/parameter, typed-parameter/XML gadget,
 * and remote resource/import/repository request rules. Plain Java 8 with zero {@code invokedynamic}.
 */
public final class RequestConfigPayloadRules {
  private static final Pattern SCHEDULER_JOB_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:run|execute|trigger|executor|executors|job|jobs|scheduler|schedule|task|tasks)(?:[;/]|/|$)");

  private static final Pattern DYNAMIC_SCRIPT_CONFIG_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:actuator/gateway(?:/routes)?|api/setup/validate|setup/validate|h2-console/login\\.do|datasource/validate|connection/validate|context\\.json|dataimport|sampler|verification|checkscript|programexport|gremlin|console|_search|_scripts|config|configs|settings)(?:[;/]|/|$)");

  private static final Pattern BASE64_CONFIG_VALUE =
      Pattern.compile("(?is)^[A-Za-z0-9+/=_-]{32,8192}$");

  private static final Pattern JAVA_CONFIG_CONSTRUCTOR_ARGUMENT =
      Pattern.compile("(?s)[\"']([^\"']{1,2048})[\"']");

  private static final Pattern TEMPLATE_LOADER_ENABLE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:admin|config|configs|settings|schema|template|templates|velocity)(?:[;/]|/|$)");

  private static final Pattern TEMPLATE_PARAMETER_LOADER_ENABLE =
      Pattern.compile(
          "(?is)[\"']?\\s*((?:params?|parameters?|request)\\s*[._-]?\\s*resource\\s*[._-]?\\s*loader\\s*[._-]?\\s*enabled)\\s*[\"']?\\s*[:=]\\s*[\"']?\\s*(?:true|1|yes|on)\\b");

  private static final Pattern TEMPLATE_PARAMETER_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:select|query|queryfield|queryfieldbysql|search|render|report|template|templates|velocity|view|views)(?:[;/]|/|$)");

  private static final Pattern TEMPLATE_PARAMETER_MESSAGE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:contactadministrators|contact|support|feedback|message|messages|mail|email)(?:[!.;/]|/|$)");

  private static final Pattern REQUEST_TYPED_PARAMETER_CLASS =
      Pattern.compile("^(?:\\[+L?)?[A-Za-z_$][\\w$]*(?:[.$][A-Za-z_$][\\w$]*){1,}(?:;|\\[\\])?$");

  private static final Pattern XML_PAYLOAD_CLASS_ATTRIBUTE =
      Pattern.compile("(?is)\\b(?:class|type|classname|className|javaClass)\\s*=\\s*['\"]([^'\"<>]{1,512})['\"]");

  private static final Pattern XML_PAYLOAD_CLASS_ELEMENT =
      Pattern.compile(
          "(?is)<\\s*(?:[A-Za-z0-9_.-]+:)?(?:class|type|classname|className|javaClass)\\b[^>]*>\\s*([^<\\s]{1,512})\\s*</\\s*(?:[A-Za-z0-9_.-]+:)?(?:class|type|classname|className|javaClass)\\s*>");

  private static final Pattern XML_PAYLOAD_JAVA_TYPE_TAG =
      Pattern.compile("(?is)<\\s*/?\\s*([A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*){1,80})\\b");

  private static final Pattern REMOTE_CONTENT_STREAM_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:admin|config|configs|settings|debug|dump|select|stream|streams|content)(?:[;/]|/|$)");

  private static final Pattern REMOTE_CONTENT_STREAM_ENABLE =
      Pattern.compile(
          "(?is)(?:request\\s*dispatcher\\s*\\.\\s*request\\s*parsers\\s*\\.\\s*enable\\s*remote\\s*streaming|requestdispatcher\\.requestparsers\\.enableremotestreaming|enable\\s*remote\\s*streaming|enableremotestreaming|remote[_-]?streaming)\\s*[\"']?\\s*[:=]\\s*(?:true|1|yes)\\b");

  private static final Pattern REMOTE_IMPORT_SCRIPT_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:admin|control|dataimport|datafile|import|imports|load|loads|manage|management|upload|viewdatafile|webtools)(?:[;/]|/|$)");

  private static final Pattern REPOSITORY_WEBROOT_WRITE_CONTROL_PATH =
      Pattern.compile("(?i)(?:^|/)(?:_snapshot|snapshot|snapshots|backup|backups|repository|repositories|repo)(?:[;/]|/|$)");

  private static final Pattern SCRIPT_FILE_TOKEN =
      Pattern.compile(
          "(?is)(?:[a-z]:)?(?:[./][^\\s\"'<>;,)]*)?[^\\s\"'<>;,)]*\\.(?:aspx?|jspx?|php[345]?|phar|phtml|sh|py|pl|rb|so|dll|dylib|ashx|cer|asa)\\.?");

  private static final Set<String> REMOTE_CONFIG_PROTOCOLS = setOf("http", "https", "ftp", "ldap", "rmi");

  private static final Set<String> SCHEDULER_JOB_TYPE_PARAMETERS =
      setOf("gluetype", "scripttype", "jobtype", "commandtype", "tasktype", "executortype");

  private static final Set<String> SCHEDULER_JOB_SOURCE_PARAMETERS =
      setOf("gluesource", "script", "source", "command", "commandline", "shell", "code", "payload");

  private static final Set<String> SCHEDULER_JOB_CONTEXT_PARAMETERS =
      setOf(
          "jobid",
          "logid",
          "logdatetime",
          "executorhandler",
          "executorparams",
          "executorblockstrategy",
          "broadcastindex",
          "broadcasttotal",
          "glueupdatetime",
          "gluetype",
          "gluesource");

  private static final Set<String> DYNAMIC_SCRIPT_CONFIG_PARAMETERS =
      setOf(
          "dataconfig",
          "routeconfig",
          "routedefinition",
          "gatewayroute",
          "filterconfig",
          "scriptfields",
          "scriptfield",
          "scriptconfig",
          "validationrules",
          "groovyprogram");

  private static final Set<String> TEMPLATE_PARAMETER_NAMES =
      setOf(
          "template",
          "templatebody",
          "templatecontent",
          "templatesource",
          "templatepayload",
          "templatecustom",
          "v.template.custom",
          "vtemplatecustom",
          "velocitytemplate",
          "freemarkertemplate",
          "ftltemplate",
          "thymeleaftemplate");

  private static final Set<String> TEMPLATE_ENGINE_PARAMETER_NAMES =
      setOf("wt", "engine", "renderer", "renderengine", "templateengine", "viewengine");

  private static final Set<String> TEMPLATE_ENGINE_VALUES =
      setOf("velocity", "freemarker", "ftl", "thymeleaf", "mustache", "pebble", "template");

  private static final Set<String> TEMPLATE_MESSAGE_PARAMETER_NAMES =
      setOf("body", "comment", "content", "description", "details", "message", "subject", "text");

  private static final Set<String> REMOTE_CONTENT_STREAM_URL_PARAMETERS =
      setOf(
          "stream.url",
          "streamurl",
          "streamsource",
          "streamsourceurl",
          "contentstreamurl",
          "content.stream.url",
          "resource.stream.url");

  private static final Set<String> REMOTE_CONTENT_STREAM_CONFIG_PARAMETERS =
      setOf("config", "body", "payload", "json", "data", "settings", "setproperty", "property");

  private static final Set<String> REMOTE_IMPORT_SOURCE_PARAMETERS =
      setOf(
          "datafilelocation",
          "definitionlocation",
          "schemalocation",
          "templateurl",
          "templateuri",
          "template",
          "sourceurl",
          "sourceuri",
          "remoteurl",
          "dataurl",
          "fileurl",
          "url");

  private static final Set<String> REMOTE_IMPORT_TARGET_PARAMETERS =
      setOf(
          "datafilesave",
          "savepath",
          "savefile",
          "targetpath",
          "targetfile",
          "outputpath",
          "outputfile",
          "destination",
          "dest",
          "path");

  private static final Set<String> REMOTE_IMPORT_URL_FLAG_PARAMETERS =
      setOf("datafileisurl", "definitionisurl", "isurl", "remote", "fromurl", "urlinput");

  /** The names, as an engine normalizes them, of what a debug endpoint launches. */
  public static final Set<String> DEBUG_PROCESS_LAUNCH_PARAMETERS =
      setOf("exepath", "executable", "executablepath", "command", "commandline", "cmd");

  private static final Pattern TEMPLATE_SOURCE_SENSITIVE_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:web\\.xml|server\\.xml|context\\.xml|confluence\\.cfg\\.xml|database\\.properties|application\\.properties|password\\.properties|proc/self/environ|passwd|shadow|[^/]*(?:access|application|coldfusion-out|error|server)\\.log)(?:$|[?#])");

  private static final Set<String> TEMPLATE_SOURCE_PARAMETER_NAMES =
      setOf(
          "class",
          "classname",
          "bundle",
          "bundlefile",
          "bundlepath",
          "javaclass",
          "locale",
          "localefile",
          "localepath",
          "messagebundle",
          "messagebundlepath",
          "resource",
          "resourcefile",
          "resourcepath",
          "resourceurl",
          "template",
          "templatepath",
          "templatefile",
          "templateurl",
          "templatesource",
          "templatesourceurl",
          "templatesourcepath");

  private static final Pattern TYPED_PAYLOAD_CLASS_ATTRIBUTE =
      Pattern.compile(
          "(?is)\\b(?:type|class|classname|className|javaClass|@type)\\s*=\\s*['\"]([^'\"]{1,512})['\"]");

  private static final Pattern TYPED_PAYLOAD_JSON_TYPE =
      Pattern.compile(
          "(?is)[\"'](?:@type|class|classname|className|javaClass)[\"']\\s*:\\s*[\"']([^\"']{1,512})[\"']");

  private static final Pattern TYPED_PAYLOAD_YAML_TAG =
      Pattern.compile("(?m)!{1,2}\\s*([A-Za-z_$][\\w$]*(?:[./$][A-Za-z_$][\\w$]*){1,80})");

  private static final Pattern TYPED_PAYLOAD_REMOTE_NAMING_URL =
      Pattern.compile("(?is)\\b(ldap|ldaps|rmi|iiop|corba|corbaname|corbaloc)://[^\\s\"'<>]+");

  private static final Pattern H2_INIT = Pattern.compile("(?i)\\binit\\s*=");

  private RequestConfigPayloadRules() {}

  /** Whether the rule {@code family} withholds this value: see {@link SharedRequestEvaluator#reported}. */
  static boolean withholds(String family, HttpRequestView request, String name, String value) {
    switch (family) {
      case "request_scheduler_shell_job":
        return SCHEDULER_JOB_SOURCE_PARAMETERS.contains(normalizeParameterName(name));
      case "request_debug_process_launch":
        return DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(name).replace(".", ""));
      case "request_dynamic_script_config":
        return dangerousDynamicScriptConfigValue(request.uri(), name, value,
            DYNAMIC_SCRIPT_CONFIG_CONTROL_PATH.matcher(request.uri()).find()) != null;
      case "request_template_loader_enable":
        return templateParameterLoaderEnableName(value) != null
            && templateLoaderEnableEngine(request, value).length() > 0;
      case "request_template_parameter":
        boolean strongName = isTemplateParameterName(name);
        return (strongName || templateMessageParameter(request, name))
            && isDangerousTemplateParameterValue(templateParameterEngine(request, name, value), value, !strongName);
      case "request_template_source":
        return isTemplateSourceName(normalizeParameterName(name).replace(".", "")) || holdsTemplateSource(value);
      case "request_typed_parameter_deserialization":
        return typedParameterName(name) != null && !isBlank(value);
      case "request_typed_payload_deserialization":
        return bindsTypedPayload(value);
      case "request_remote_content_stream":
        return REMOTE_CONTENT_STREAM_URL_PARAMETERS.contains(normalizeParameterName(name));
      case "request_remote_import_script_write":
        return isRemoteImportSourceName(name) || isRemoteImportTargetName(name);
      case "request_repository_webroot_write":
        return isRepositoryLocationName(name);
      default:
        return false;
    }
  }

  private static boolean templateMessageParameter(HttpRequestView request, String name) {
    return TEMPLATE_PARAMETER_MESSAGE_CONTROL_PATH.matcher(request.uri()).find()
        && TEMPLATE_MESSAGE_PARAMETER_NAMES.contains(normalizeParameterName(name));
  }

  public static RequestRuleMatch schedulerShellJob(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    boolean schedulerPath = SCHEDULER_JOB_CONTROL_PATH.matcher(request.uri()).find();
    String[] type = findSchedulerTypeParam(request.parameters());
    if (type != null) {
      String[] source = firstNonBlankParameter(request.parameters(), SCHEDULER_JOB_SOURCE_PARAMETERS);
      if (source != null && (schedulerPath || schedulerContextCount(request.parameters()) >= 3)) {
        return new RequestRuleMatch(
            "request_scheduler_shell_job",
            90,
            "Request dispatches a scheduler job with shell-backed source",
            "job",
            abbreviate(
                "uri=" + request.uri() + " type=" + type[1] + " sourceParameter=" + source[0],
                1200),
            "typeParameter", type[0], "typeValue", abbreviate(type[1], 300), "sourceParameter", source[0], "sourceLength", String.valueOf(source[1].length()));
      }
    }
    if (!jsonConfigBody(request)) {
      return null;
    }
    List<JsonStringField> fields = jsonStringFields(request.body());
    JsonStringField typeField = null;
    JsonStringField sourceField = null;
    Set<String> seenCtx = new HashSet<String>();
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField f = fields.get(i);
      String norm = normalizeParameterName(f.name);
      if (SCHEDULER_JOB_CONTEXT_PARAMETERS.contains(norm)) {
        seenCtx.add(norm);
      }
      if (typeField == null && SCHEDULER_JOB_TYPE_PARAMETERS.contains(norm) && isShellSchedulerType(f.value)) {
        typeField = f;
      }
      if (sourceField == null && SCHEDULER_JOB_SOURCE_PARAMETERS.contains(norm) && !isBlank(f.value)) {
        sourceField = f;
      }
    }
    if (typeField != null && sourceField != null && (schedulerPath || seenCtx.size() >= 3)) {
      return new RequestRuleMatch(
          "request_scheduler_shell_job",
          90,
          "Request dispatches a scheduler job with shell-backed source",
          "job",
          abbreviate(
              "uri=" + request.uri() + " type=" + typeField.value + " sourceParameter=body." + sourceField.name,
              1200),
            "typeParameter", RequestTextUtil.bodyField(typeField.name), "typeValue", abbreviate(typeField.value, 300), "sourceParameter", RequestTextUtil.bodyField(sourceField.name), "sourceLength", String.valueOf(sourceField.value.length()));
    }
    return null;
  }

  public static RequestRuleMatch dynamicScriptConfig(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    boolean controlPath = DYNAMIC_SCRIPT_CONFIG_CONTROL_PATH.matcher(request.uri()).find();
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String matched = dangerousDynamicScriptConfigValue(request.uri(), entry.getKey(), values.get(i), controlPath);
        if (matched != null) {
          String engine = dynamicScriptConfigEngine(request.uri(), entry.getKey(), matched);
          return new RequestRuleMatch(
              "request_dynamic_script_config",
              90,
              "Request submits dynamic script configuration with runtime execution",
              "config",
              abbreviate(
                  "uri=" + request.uri() + " parameter=" + entry.getKey() + " engine=" + engine,
                  1200),
            "parameter", entry.getKey(), "engine", engine, "sourceLength", String.valueOf(matched.length()));
        }
      }
    }
    if (!dynamicScriptJsonConfigBody(request, controlPath)) {
      return null;
    }
    List<JsonStringField> fields = jsonStringFields(request.body());
    String bodyEngine = dynamicScriptBodyEngineSignal(fields);
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField f = fields.get(i);
      String matched = dangerousDynamicScriptConfigValue(request.uri(), f.name, f.value, controlPath);
      if (matched != null) {
        String engine = !isBlank(bodyEngine) && isDynamicScriptSourceField(f.name) ? bodyEngine
            : dynamicScriptConfigEngine(request.uri(), f.name, matched);
        return new RequestRuleMatch(
            "request_dynamic_script_config",
            90,
            "Request submits dynamic script configuration with runtime execution",
            "config",
            abbreviate("uri=" + request.uri() + " parameter=body." + f.name + " engine=" + engine, 1200),
            "parameter", RequestTextUtil.bodyField(f.name), "engine", engine, "sourceLength", String.valueOf(matched.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch templateLoaderEnable(HttpRequestView request) {
    if (request == null || !request.active() || !isMutatingHttpMethod(request.method())) {
      return null;
    }
    if (!TEMPLATE_LOADER_ENABLE_CONTROL_PATH.matcher(request.uri()).find()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String val = values.get(i);
        if (templateParameterLoaderEnableName(val) != null) {
          String engine = templateLoaderEnableEngine(request, val);
          if (engine.length() > 0) {
            return new RequestRuleMatch(
                "request_template_loader_enable",
                88,
                "Request enables parameter-loaded template resources",
                "template",
                abbreviate(
                    "uri=" + request.uri() + " source=parameter parameter=" + entry.getKey() + " engine=" + engine,
                    1200),
            "source", "parameter", "parameter", entry.getKey(), "engine", engine, "sourceLength", String.valueOf(val.length()));
          }
        }
      }
    }
    if (!jsonConfigBody(request)) {
      return null;
    }
    String bodyField = templateParameterLoaderEnableField(request.body());
    if (bodyField == null) {
      return null;
    }
    String engine = templateLoaderEnableEngine(request, request.body());
    if (engine.length() == 0) {
      return null;
    }
    return new RequestRuleMatch(
        "request_template_loader_enable",
        88,
        "Request enables parameter-loaded template resources",
        "template",
        abbreviate("uri=" + request.uri() + " source=body parameter=body." + bodyField + " engine=" + engine, 1200),
            "source", "body", "parameter", RequestTextUtil.bodyField(bodyField), "engine", engine, "sourceLength", String.valueOf(request.body().length()));
  }

  public static RequestRuleMatch templateParameter(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    boolean controlPath = TEMPLATE_PARAMETER_CONTROL_PATH.matcher(request.uri()).find();
    boolean messagePath = TEMPLATE_PARAMETER_MESSAGE_CONTROL_PATH.matcher(request.uri()).find();
    boolean engineSignal = templateEngineSignal(request.parameters()).length() > 0;
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      boolean strongName = isTemplateParameterName(entry.getKey());
      boolean weakMsg = !strongName && messagePath && TEMPLATE_MESSAGE_PARAMETER_NAMES.contains(normalizeParameterName(entry.getKey()));
      if (!strongName && !weakMsg) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (isBlank(value)) {
          continue;
        }
        String engine = templateParameterEngine(request, entry.getKey(), value);
        boolean strongCtx = strongName && (controlPath || engineSignal || !"template".equals(engine));
        if ((strongCtx || weakMsg) && isDangerousTemplateParameterValue(engine, value, weakMsg)) {
          return new RequestRuleMatch(
              "request_template_parameter",
              90,
              "Request parameter carries a runtime template payload",
              "template",
              abbreviate("uri=" + request.uri() + " parameter=" + entry.getKey() + " engine=" + engine, 1200),
            "parameter", entry.getKey(), "engine", engine, "sourceLength", String.valueOf(value.length()));
        }
      }
    }
    if (!jsonConfigBody(request)) {
      return null;
    }
    List<JsonStringField> fields = jsonStringFields(request.body());
    boolean bodyEngineSignal = engineSignal || templateEngineSignalFields(fields).length() > 0;
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField f = fields.get(i);
      boolean strongField = isTemplateParameterName(f.name);
      if (!strongField && !isWeakTemplateBodyFieldName(f.name)) {
        continue;
      }
      if (isBlank(f.value)) {
        continue;
      }
      String engine = templateParameterEngine(request, f.name, f.value);
      if ((controlPath || bodyEngineSignal || strongField)
          && isDangerousTemplateParameterValue(engine, f.value)) {
        return new RequestRuleMatch(
            "request_template_parameter",
            90,
            "Request parameter carries a runtime template payload",
            "template",
            abbreviate("uri=" + request.uri() + " parameter=body." + f.name + " engine=" + engine, 1200),
            "parameter", RequestTextUtil.bodyField(f.name), "engine", engine, "sourceLength", String.valueOf(f.value.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch typedParameterDeserialization(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String[] typed = typedParameterName(entry.getKey());
      if (typed == null) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String value = values.get(i);
        if (!isBlank(value)) {
          return new RequestRuleMatch(
              "request_typed_parameter_deserialization",
              92,
              "Request parameter declares a dangerous Java binding type",
              "parameter",
              abbreviate(
                  "uri=" + request.uri() + " parameter=" + typed[0] + " class=" + typed[1],
                  1200),
            "parameter", typed[0], "class", typed[1], "valueLength", String.valueOf(value.length()));
        }
      }
    }
    return null;
  }

  public static RequestRuleMatch xmlPolymorphicGadget(HttpRequestView request) {
    if (request == null || !request.active() || isBlank(request.body())) {
      return null;
    }
    String body = request.body();
    String contentType = lower(request.headerValue("content-type"));
    List<String> variants = decodedVariants(body);
    for (int i = 0; i < variants.size(); i++) {
      String variant = variants.get(i);
      if (!looksLikeXmlPayload(variant, contentType)) {
        continue;
      }
      String bestClass = null;
      String bestSource = null;
      int bestPriority = Integer.MAX_VALUE;
      List<String[]> candidates = xmlTypeCandidates(variant);
      for (int j = 0; j < candidates.size(); j++) {
        String[] c = candidates.get(j);
        String matched = dangerousTypedPayloadClassCandidate(c[0]);
        if (matched != null) {
          int priority = xmlGadgetClassPriority(matched);
          if (priority < bestPriority) {
            bestPriority = priority;
            bestClass = matched;
            bestSource = c[1];
            if (bestPriority == 0) {
              break;
            }
          }
        }
      }
      if (bestClass != null) {
        return new RequestRuleMatch(
            "request_xml_polymorphic_gadget",
            93,
            "XML request payload declares a dangerous polymorphic gadget type",
            "xml",
            abbreviate(
                "uri=" + request.uri() + " class=" + bestClass + " source=" + bestSource + " bodyLength=" + body.length(),
                1200),
            "class", bestClass, "source", bestSource, "bodyLength", String.valueOf(body.length()));
      }
    }
    return null;
  }

  public static RequestRuleMatch remoteContentStream(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!REMOTE_CONTENT_STREAM_URL_PARAMETERS.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String scheme = unsafeContentStreamScheme(values.get(i));
        if (scheme.length() > 0) {
          return new RequestRuleMatch(
              "request_remote_content_stream",
              88,
              "Request enables or uses unsafe remote content streaming",
              "stream",
              abbreviate(
                  "uri=" + request.uri() + " mode=stream-url parameter=" + entry.getKey() + " scheme=" + scheme,
                  1200),
            "mode", "stream-url", "parameter", entry.getKey(), "scheme", scheme, "sourceLength", String.valueOf(values.get(i).length()));
        }
      }
    }
    if (!REMOTE_CONTENT_STREAM_CONTROL_PATH.matcher(request.uri()).find()) {
      return null;
    }
    if (!isBlank(request.body()) && REMOTE_CONTENT_STREAM_ENABLE.matcher(request.body()).find()) {
      return new RequestRuleMatch(
          "request_remote_content_stream",
          88,
          "Request enables or uses unsafe remote content streaming",
          "stream",
          abbreviate("uri=" + request.uri() + " mode=enable-config parameter=body", 1200),
            "mode", "enable-config", "parameter", "body", "scheme", "remote-streaming", "sourceLength", String.valueOf(request.body().length()));
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String norm = normalizeParameterName(entry.getKey());
      if (!REMOTE_CONTENT_STREAM_CONFIG_PARAMETERS.contains(norm)
          && norm.indexOf("config") < 0
          && norm.indexOf("setting") < 0) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String val = values.get(i);
        if (val != null && REMOTE_CONTENT_STREAM_ENABLE.matcher(val).find()) {
          return new RequestRuleMatch(
              "request_remote_content_stream",
              88,
              "Request enables or uses unsafe remote content streaming",
              "stream",
              abbreviate("uri=" + request.uri() + " mode=enable-config parameter=" + entry.getKey(), 1200),
            "mode", "enable-config", "parameter", entry.getKey(), "scheme", "remote-streaming", "sourceLength", String.valueOf(val.length()));
        }
      }
    }
    return null;
  }

  public static RequestRuleMatch remoteImportScriptWrite(HttpRequestView request) {
    if (request == null || !request.active() || request.parameters().isEmpty()) {
      return null;
    }
    String sourceParam = null;
    int remoteSources = 0;
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!isRemoteImportSourceName(entry.getKey())) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        if (remoteImportSourceScheme(values.get(i)).length() > 0) {
          remoteSources++;
          if (sourceParam == null) sourceParam = entry.getKey();
        }
      }
    }
    if (sourceParam == null) {
      return null;
    }
    String targetParam = null;
    String targetValue = null;
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!isRemoteImportTargetName(entry.getKey())) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String val = values.get(i);
        if (isScriptTarget(normalizePath(val))) {
          targetParam = entry.getKey();
          targetValue = val;
          break;
        }
      }
      if (targetParam != null) {
        break;
      }
    }
    if (targetParam == null) {
      return null;
    }
    if (!REMOTE_IMPORT_SCRIPT_CONTROL_PATH.matcher(request.uri()).find()
        && !hasRemoteImportUrlFlag(request.parameters())) {
      return null;
    }
    String normTarget = normalizePath(targetValue);
    int dot = normTarget.lastIndexOf('.');
    String targetType = (dot < 0 || dot == normTarget.length() - 1) ? "script" : normTarget.substring(dot + 1);
    return new RequestRuleMatch(
        "request_remote_import_script_write",
        90,
        "Request imports remote content into a server-side script target",
        "import",
        abbreviate(
            "uri="
                + request.uri()
                + " sourceParameter="
                + sourceParam
                + " targetParameter="
                + targetParam
                + " targetType="
                + targetType,
            1200),
            "sourceParameter", sourceParam, "targetParameter", targetParam, "targetType", targetType, "remoteSourceCount", String.valueOf(remoteSources));
  }

  public static RequestRuleMatch repositoryWebrootWrite(HttpRequestView request) {
    if (request == null || !request.active()) {
      return null;
    }
    String method = lower(request.method()).replaceAll("[^a-z]", "");
    if (!"put".equals(method) && !"post".equals(method) && !"patch".equals(method)) {
      return null;
    }
    if (!REPOSITORY_WEBROOT_WRITE_CONTROL_PATH.matcher(request.uri()).find()) {
      return null;
    }
    String scriptType = repositoryWebrootScriptTargetType(request);
    if (scriptType == null) {
      return null;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!isRepositoryLocationName(entry.getKey())) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        if (repositoryWebDeploymentPath(values.get(i))) {
          return new RequestRuleMatch(
              "request_repository_webroot_write",
              90,
              "Request configures repository persistence into a web-executable location",
              "repository",
              abbreviate(
                  "uri=" + request.uri() + " parameter=" + entry.getKey() + " targetType=" + scriptType,
                  1200),
            "parameter", entry.getKey(), "targetType", scriptType, "locationType", "webroot", "valueLength", String.valueOf(values.get(i).length()));
        }
      }
    }
    if (jsonConfigBody(request)) {
      List<JsonStringField> fields = jsonStringFields(request.body());
      for (int i = 0; i < fields.size(); i++) {
        JsonStringField f = fields.get(i);
        if (isRepositoryLocationName(f.name) && repositoryWebDeploymentPath(f.value)) {
          return new RequestRuleMatch(
              "request_repository_webroot_write",
              90,
              "Request configures repository persistence into a web-executable location",
              "repository",
              abbreviate(
                  "uri=" + request.uri() + " parameter=body." + f.name + " targetType=" + scriptType,
                  1200),
            "parameter", RequestTextUtil.bodyField(f.name), "targetType", scriptType, "locationType", "webroot", "valueLength", String.valueOf(f.value.length()));
        }
      }
    }
    return null;
  }

  private static String[] findSchedulerTypeParam(Map<String, List<String>> parameters) {
    for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
      if (!SCHEDULER_JOB_TYPE_PARAMETERS.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        if (isShellSchedulerType(values.get(i))) {
          return new String[] {entry.getKey(), values.get(i)};
        }
      }
    }
    return null;
  }

  public static boolean isShellSchedulerType(String value) {
    String norm = value == null ? "" : value.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
    return "glueshell".equals(norm)
        || "shell".equals(norm)
        || "bash".equals(norm)
        || "sh".equals(norm)
        || "cmd".equals(norm)
        || "powershell".equals(norm)
        || "pwsh".equals(norm)
        || "shellscript".equals(norm);
  }

  private static int schedulerContextCount(Map<String, List<String>> parameters) {
    int count = 0;
    for (String name : parameters.keySet()) {
      if (SCHEDULER_JOB_CONTEXT_PARAMETERS.contains(normalizeParameterName(name))) {
        count++;
      }
    }
    return count;
  }

  private static String dynamicScriptBodyEngineSignal(List<JsonStringField> fields) {
    for (JsonStringField field : fields) {
      String normalizedName = normalizeParameterName(field.name);
      if (!normalizedName.equals("lang")
          && !normalizedName.equals("language")
          && !normalizedName.endsWith("lang")
          && !normalizedName.endsWith("language")) {
        continue;
      }
      String engine = dynamicScriptLanguageEngineName(field.value);
      if (!isBlank(engine)) {
        return engine;
      }
    }
    return "";
  }

  private static String dynamicScriptLanguageEngineName(String value) {
    String normalized = normalizeParameterName(value);
    if (normalized.equals("mvel")) {
      return "mvel";
    }
    if (normalized.equals("groovy") || normalized.equals("gremlingroovy")) {
      return "groovy";
    }
    if (normalized.equals("javascript") || normalized.equals("js")) {
      return "javascript";
    }
    if (normalized.equals("spel") || normalized.equals("springel")) {
      return "spel";
    }
    if (normalized.equals("ognl")) {
      return "ognl";
    }
    return "";
  }

  private static boolean isDynamicScriptSourceField(String name) {
    String normalized = normalizeParameterName(name);
    return normalized.equals("script")
        || normalized.equals("source")
        || normalized.equals("code")
        || normalized.equals("expression")
        || normalized.endsWith("script")
        || normalized.endsWith("source")
        || normalized.endsWith("code")
        || normalized.endsWith("expression");
  }

  private static String dangerousDynamicScriptConfigValue(
      String uri, String name, String value, boolean controlPath) {
    if (!controlPath && !DYNAMIC_SCRIPT_CONFIG_PARAMETERS.contains(normalizeParameterName(name))) {
      return null;
    }
    if (isBlank(value)) {
      return null;
    }
    List<String> candidates = new ArrayList<String>(3);
    candidates.add(value);
    String unicodeDecoded = decodeJavaUnicodeEscapes(value);
    if (!unicodeDecoded.equals(value)) {
      candidates.add(unicodeDecoded);
    }
    String b64 = decodedBase64H2Config(value);
    if (b64 != null) {
      candidates.add(b64);
    }
    for (int i = 0; i < candidates.size(); i++) {
      String inspected = candidates.get(i);
      String engine = dynamicScriptConfigEngine(uri, name, inspected);
      if (containsRuntimeExpressionPrimitive(engine, inspected)
          || looksLikeScriptCommandExecution(inspected)
          || h2JdbcInitConfig(inspected)
          || dangerousJavaConfigConstructor(inspected)) {
        return inspected;
      }
    }
    return null;
  }

  private static String decodedBase64H2Config(String value) {
    String compact = value.replaceAll("\\s+", "");
    if (!BASE64_CONFIG_VALUE.matcher(compact).matches()) {
      return null;
    }
    String text;
    try {
      text = new String(Base64.getDecoder().decode(compact), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException first) {
      try {
        text = new String(Base64.getUrlDecoder().decode(compact), StandardCharsets.UTF_8);
      } catch (IllegalArgumentException second) {
        return null;
      }
    }
    return lower(text).indexOf("jdbc:h2:") >= 0 ? text : null;
  }

  private static boolean h2JdbcInitConfig(String value) {
    return !isBlank(value)
        && lower(value).indexOf("jdbc:h2:") >= 0
        && JdbcCodeLoadingRules.H2_INIT_SETTING.matcher(value).find()
        && JdbcCodeLoadingRules.isDangerousH2SqlText(value);
  }

  private static boolean dangerousJavaConfigConstructor(String value) {
    List<String> variants = decodedVariants(value);
    for (int i = 0; i < variants.size(); i++) {
      String variant = variants.get(i);
      String normalized = lower(variant).replace('/', '.');
      for (String type : CONFIG_CONTEXT_TYPES) {
        String normType = lower(type);
        int idx = normalized.indexOf(normType);
        if (idx < 0) {
          continue;
        }
        int paren = normalized.indexOf('(', idx + normType.length());
        if (paren < 0) {
          continue;
        }
        String args = variant.substring(Math.min(paren + 1, variant.length()));
        Matcher matcher = JAVA_CONFIG_CONSTRUCTOR_ARGUMENT.matcher(args);
        while (matcher.find()) {
          String scheme = protocolOf(matcher.group(1).trim());
          if (REMOTE_CONFIG_PROTOCOLS.contains(scheme)) {
            return true;
          }
        }
      }
    }
    return false;
  }

  private static boolean dynamicScriptJsonConfigBody(HttpRequestView request, boolean controlPath) {
    if (jsonConfigBody(request)) {
      return true;
    }
    if (!controlPath || isBlank(request.body())) {
      return false;
    }
    String method = lower(request.method());
    if (!"post".equals(method) && !"put".equals(method) && !"patch".equals(method)) {
      return false;
    }
    String trimmed = request.body().trim();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
      return false;
    }
    String ct = lower(request.headerValue("content-type"));
    return ct.indexOf("text") >= 0 || ct.indexOf("x-www-form-urlencoded") >= 0;
  }

  private static String dynamicScriptConfigEngine(String uri, String parameter, String value) {
    String normUri = lower(uri);
    String normParam = normalizeParameterName(parameter);
    String normVal = lower(value);
    if (normVal.indexOf("jdbc:h2:") >= 0) {
      return "h2";
    }
    if (normVal.indexOf("filesystemxmlapplicationcontext") >= 0
        || normVal.indexOf("classpathxmlapplicationcontext") >= 0
        || normVal.indexOf("resourcexmlapplicationcontext") >= 0) {
      return "spring";
    }
    if (normVal.indexOf("shellsession") >= 0) {
      return "mvel";
    }
    if (normUri.indexOf("/actuator/gateway") >= 0
        || normVal.indexOf("#{") >= 0
        || normVal.indexOf("t(java.lang.") >= 0) {
      return "spel";
    }
    if (normVal.indexOf("script::") >= 0 || normParam.indexOf("mvel") >= 0) {
      return "mvel";
    }
    if (normUri.indexOf("groovy") >= 0
        || normParam.indexOf("groovy") >= 0
        || normUri.indexOf("gremlin") >= 0
        || "gremlin".equals(normParam)
        || normVal.indexOf("gremlin-groovy") >= 0) {
      return "groovy";
    }
    String compact = normVal.replaceAll("\\s+", "");
    if (compact.indexOf("#runtimeclass") >= 0
        || (compact.indexOf("#this") >= 0
            && compact.indexOf("getdeclaredmethods") >= 0
            && compact.indexOf("invoke") >= 0)) {
      return "ognl";
    }
    if (normUri.indexOf("dataimport") >= 0
        || "dataconfig".equals(normParam)
        || "validationrules".equals(normParam)
        || "function".equals(normParam)
        || normVal.indexOf("function") >= 0
        || normVal.indexOf("//javascript") >= 0
        || normVal.indexOf("<script") >= 0
        || normVal.indexOf("transformer=\"script:") >= 0) {
      return "javascript";
    }
    if (normUri.indexOf("_search") >= 0
        || "scriptfields".equals(normParam)
        || "scriptfield".equals(normParam)) {
      return "mvel";
    }
    return "script";
  }

  private static boolean isMutatingHttpMethod(String method) {
    String norm = lower(method);
    return "post".equals(norm) || "put".equals(norm) || "patch".equals(norm) || "delete".equals(norm);
  }

  private static String templateParameterLoaderEnableName(String value) {
    if (isBlank(value)) {
      return null;
    }
    List<String> variants = decodedVariants(value);
    for (int i = 0; i < variants.size(); i++) {
      Matcher matcher = TEMPLATE_PARAMETER_LOADER_ENABLE.matcher(variants.get(i));
      if (matcher.find()) {
        return matcher.group(1).replaceAll("\\s+", "");
      }
    }
    return null;
  }

  private static String templateParameterLoaderEnableField(String body) {
    List<JsonStringField> fields = jsonStringFields(body);
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField f = fields.get(i);
      String norm = normalizeParameterName(f.name).replace(".", "");
      boolean enableName =
          "paramresourceloaderenabled".equals(norm)
              || "paramsresourceloaderenabled".equals(norm)
              || "parameterresourceloaderenabled".equals(norm)
              || "parametersresourceloaderenabled".equals(norm)
              || "requestresourceloaderenabled".equals(norm);
      if (enableName && isTruthy(stripWrappingQuotes(lower(percentDecode(f.value)).trim()))) {
        return f.name;
      }
    }
    return templateParameterLoaderEnableName(body);
  }

  private static String templateLoaderEnableEngine(HttpRequestView request, String source) {
    String engine = templateEngineSignal(request.parameters());
    if (engine.length() > 0) {
      return engine;
    }
    if (jsonConfigBody(request)) {
      engine = templateEngineSignalFields(jsonStringFields(request.body()));
      if (engine.length() > 0) {
        return engine;
      }
    }
    String inspected = lower(percentDecode(request.uri() + "\n" + (source == null ? "" : source)));
    if (inspected.indexOf("velocityresponsewriter") >= 0
        || inspected.indexOf("velocity") >= 0
        || inspected.indexOf("apache.velocity") >= 0) {
      return "velocity";
    }
    if (inspected.indexOf("freemarker") >= 0 || inspected.indexOf("ftl") >= 0) {
      return "freemarker";
    }
    if (inspected.indexOf("thymeleaf") >= 0) {
      return "thymeleaf";
    }
    if (inspected.indexOf("template") >= 0) {
      return "template";
    }
    return "";
  }

  static String templateParameterEngine(HttpRequestView request, String parameter, String value) {
    String normParam = normalizeParameterName(parameter);
    String normVal = lower(value);
    String signal = request == null ? "" : templateEngineSignal(request.parameters());
    if (normParam.startsWith("v.template")
        || normParam.indexOf("velocity") >= 0
        || looksLikeVelocityTemplateSyntax(value)
        || "velocity".equals(signal)) {
      return "velocity";
    }
    if (normParam.indexOf("freemarker") >= 0
        || normParam.indexOf("ftl") >= 0
        || normVal.indexOf("freemarker.template") >= 0
        || "freemarker".equals(signal)) {
      return "freemarker";
    }
    if (normParam.indexOf("thymeleaf") >= 0
        || normVal.indexOf("org.thymeleaf") >= 0
        || "thymeleaf".equals(signal)) {
      return "thymeleaf";
    }
    return "template";
  }

  static boolean isDangerousTemplateParameterValue(String engine, String value) {
    return isDangerousTemplateParameterValue(engine, value, false);
  }

  static boolean isDangerousTemplateParameterValue(
      String engine, String value, boolean weakMessageName) {
    String normVal = lower(value);
    boolean freemarkerExec =
        ("freemarker".equals(lower(engine)) || normVal.indexOf("freemarker.template") >= 0)
            && (normVal.indexOf("freemarker.template.utility.execute") >= 0
                || normVal.indexOf("template.utility.execute") >= 0);
    if (!containsRuntimeExpressionPrimitive(engine, value)
        && !looksLikeScriptCommandExecution(value)
        && !freemarkerExec) {
      return false;
    }
    if (!weakMessageName) {
      return true;
    }
    String compact = normVal.replaceAll("\\s+", "");
    return looksLikeVelocityTemplateSyntax(value)
        || normVal.indexOf("freemarker.template") >= 0
        || normVal.indexOf("<#") >= 0
        || compact.indexOf("${") >= 0
        || compact.indexOf("?new()") >= 0;
  }

  private static boolean looksLikeVelocityTemplateSyntax(String value) {
    String compact = lower(value).replaceAll("\\s+", "");
    return compact.indexOf("#set(") >= 0
        || compact.indexOf("#if(") >= 0
        || compact.indexOf("#foreach(") >= 0
        || compact.indexOf("$i18n.") >= 0
        || compact.indexOf("$!i18n.") >= 0
        || (compact.indexOf('$') >= 0 && compact.indexOf(".getclass().forname(") >= 0);
  }

  private static boolean isTemplateParameterName(String name) {
    String normalized = normalizeParameterName(name);
    return TEMPLATE_PARAMETER_NAMES.contains(normalized)
        || normalized.startsWith("v.template.")
        || normalized.endsWith(".template")
        || (normalized.indexOf("template") >= 0
            && (normalized.indexOf("body") >= 0
                || normalized.indexOf("content") >= 0
                || normalized.indexOf("source") >= 0
                || normalized.indexOf("payload") >= 0
                || normalized.indexOf("custom") >= 0))
        || normalized.indexOf("velocitytemplate") >= 0
        || normalized.indexOf("freemarkertemplate") >= 0;
  }

  private static boolean isWeakTemplateBodyFieldName(String name) {
    String norm = normalizeParameterName(name);
    return "sql".equals(norm)
        || "query".equals(norm)
        || "body".equals(norm)
        || "content".equals(norm)
        || "text".equals(norm)
        || "message".equals(norm);
  }

  private static String templateEngineSignal(Map<String, List<String>> parameters) {
    for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
      String normName = normalizeParameterName(entry.getKey());
      if (!TEMPLATE_ENGINE_PARAMETER_NAMES.contains(normName) && normName.indexOf("templateengine") < 0) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String val = lower(values.get(i)).trim();
        if (TEMPLATE_ENGINE_VALUES.contains(val)) {
          return "ftl".equals(val) ? "freemarker" : val;
        }
      }
    }
    return "";
  }

  private static String templateEngineSignalFields(List<JsonStringField> fields) {
    for (int i = 0; i < fields.size(); i++) {
      JsonStringField f = fields.get(i);
      String normName = normalizeParameterName(f.name);
      if (!TEMPLATE_ENGINE_PARAMETER_NAMES.contains(normName) && normName.indexOf("templateengine") < 0) {
        continue;
      }
      String val = lower(f.value).trim();
      if (TEMPLATE_ENGINE_VALUES.contains(val)) {
        return "ftl".equals(val) ? "freemarker" : val;
      }
    }
    return "";
  }

  private static String[] typedParameterName(String rawName) {
    if (isBlank(rawName)) {
      return null;
    }
    String decoded = percentDecode(rawName).trim();
    int sep = decoded.lastIndexOf(':');
    if (sep <= 0 || sep == decoded.length() - 1) {
      return null;
    }
    String parameter = decoded.substring(0, sep).trim();
    String type = decoded.substring(sep + 1).trim();
    if (type.endsWith("[]")) {
      type = type.substring(0, type.length() - 2);
    }
    String normalized = normalizeJavaTypeName(type);
    if (!REQUEST_TYPED_PARAMETER_CLASS.matcher(type).matches()
        && !REQUEST_TYPED_PARAMETER_CLASS.matcher(normalized).matches()) {
      return null;
    }
    if (!dangerousPolymorphicType(normalized)) {
      return null;
    }
    return new String[] {parameter, normalized};
  }

  /** Whether {@code normalized}, a name as an engine normalizes it, names a template's source. */
  public static boolean isTemplateSourceName(String normalized) {
    return TEMPLATE_SOURCE_PARAMETER_NAMES.contains(normalized)
        || (normalized.contains("decorator") && normalized.contains("location"))
        || (normalized.contains("screen") && normalized.contains("location"))
        || (normalized.contains("template")
            && (normalized.contains("source")
                || normalized.contains("path")
                || normalized.contains("file")
                || normalized.contains("url")));
  }

  /** What makes {@code source}, a template's source once decoded, unsafe, or "". */
  public static String templateSourceTarget(String source) {
    String scheme;
    try {
      scheme = lower(URI.create(source).getScheme());
    } catch (IllegalArgumentException e) {
      scheme = "";
    }
    if (REMOTE_CONFIG_PROTOCOLS.contains(scheme)) {
      return "remote-url";
    }
    if ("file".equals(scheme) || "jar".equals(scheme) || "netdoc".equals(scheme)) {
      return "local-url";
    }
    for (String variant : RequestPaths.pathVariants(source)) {
      String path = lower(variant.trim().replace('\\', '/'));
      while (path.startsWith(". ")) {
        path = path.substring(1).trim();
      }
      if (containsParentSegment(path)) {
        return "path-traversal";
      }
      if (RequestPaths.PROTECTED_WEBAPP_RESOURCE.matcher(path).find()) {
        return "protected-resource";
      }
      if (TEMPLATE_SOURCE_SENSITIVE_PATH.matcher(path).find()) {
        return "sensitive-file";
      }
    }
    return "";
  }

  /** Whether {@code value} is JSON with an unsafe template source in it. */
  private static boolean holdsTemplateSource(String value) {
    for (JsonStringField field : jsonStringFields(value)) {
      if (isTemplateSourceName(normalizeParameterName(field.name).replace(".", ""))
          && templateSourceTarget(percentDecode(field.value.trim())).length() > 0) {
        return true;
      }
    }
    return false;
  }

  private static boolean bindsTypedPayload(String value) {
    if (isBlank(value)) {
      return false;
    }
    for (String variant : decodedVariants(value.length() > 8192 ? value.substring(0, 8192) : value)) {
      if (typedPayload(variant) != null) {
        return true;
      }
    }
    return false;
  }

  /**
   * The dangerous type {@code text} binds and what it triggers, as {class, trigger}, or null. The trigger
   * {@code jdbc-h2-init} is an INIT setting of any SQL: JDK 21 and 25 decide only on dangerous SQL, JDK 8, 11 and 17
   * on any.
   */
  public static String[] typedPayload(String text) {
    String className = null;
    for (Pattern binding : new Pattern[] {
        TYPED_PAYLOAD_CLASS_ATTRIBUTE, TYPED_PAYLOAD_JSON_TYPE, TYPED_PAYLOAD_YAML_TAG}) {
      Matcher matcher = binding.matcher(text);
      while (className == null && matcher.find()) {
        className = dangerousTypedPayloadClassCandidate(matcher.group(1));
      }
    }
    if (className == null) {
      return null;
    }
    Matcher naming = TYPED_PAYLOAD_REMOTE_NAMING_URL.matcher(text);
    if (naming.find()) {
      return new String[] {className, "jndi:" + lower(naming.group(1))};
    }
    String normalized = lower(text);
    if (normalized.contains("hexasciiserializedmap") || normalized.contains("aced0005")) {
      return new String[] {className, "serialized"};
    }
    return normalized.contains("jdbc:h2:") && H2_INIT.matcher(text).find()
        ? new String[] {className, "jdbc-h2-init"} : null;
  }

  private static boolean looksLikeXmlPayload(String value, String contentType) {
    if (isBlank(value)) {
      return false;
    }
    String trimmed = value.trim();
    if (!trimmed.startsWith("<")) {
      return false;
    }
    return isBlank(contentType)
        || contentType.indexOf("xml") >= 0
        || trimmed.startsWith("<?xml")
        || trimmed.regionMatches(true, 0, "<map", 0, 4)
        || trimmed.regionMatches(true, 0, "<list", 0, 5)
        || trimmed.regionMatches(true, 0, "<set", 0, 4)
        || trimmed.regionMatches(true, 0, "<object", 0, 7);
  }

  private static List<String[]> xmlTypeCandidates(String xml) {
    List<String[]> out = new ArrayList<String[]>();
    Matcher m1 = XML_PAYLOAD_CLASS_ATTRIBUTE.matcher(xml);
    while (m1.find()) {
      out.add(new String[] {m1.group(1), "xml-class-attribute"});
    }
    Matcher m2 = XML_PAYLOAD_CLASS_ELEMENT.matcher(xml);
    while (m2.find()) {
      out.add(new String[] {m2.group(1), "xml-class-element"});
    }
    Matcher m3 = XML_PAYLOAD_JAVA_TYPE_TAG.matcher(xml);
    while (m3.find()) {
      out.add(new String[] {m3.group(1), "xml-java-tag"});
    }
    return out;
  }

  private static String dangerousTypedPayloadClassCandidate(String rawClassName) {
    if (isBlank(rawClassName)) {
      return null;
    }
    String normalized = normalizeJavaTypeName(rawClassName);
    String[] candidates =
        (normalized.length() > 2 && normalized.startsWith("x") && normalized.endsWith("x"))
            ? new String[] {normalized, normalized.substring(1, normalized.length() - 1)}
            : new String[] {normalized};
    for (int i = 0; i < candidates.length; i++) {
      String className = normalizeJavaTypeName(candidates[i]);
      if (REQUEST_TYPED_PARAMETER_CLASS.matcher(className).matches()
          && dangerousPolymorphicType(className)) {
        return className;
      }
    }
    return null;
  }

  private static String unsafeContentStreamScheme(String value) {
    if (isBlank(value)) {
      return "";
    }
    URI uri;
    try {
      uri = URI.create(percentDecode(value.trim()));
    } catch (IllegalArgumentException e) {
      return "";
    }
    String scheme = lower(uri.getScheme());
    if (scheme.length() == 0) {
      return "";
    }
    if (OutboundUrlRules.isDangerousProtocol(scheme)) {
      return scheme;
    }
    if (("http".equals(scheme) || "https".equals(scheme))
        && NetworkHost.isInternal(NetworkHost.normalize(uri.getHost()))) {
      return scheme;
    }
    return "";
  }

  private static boolean isRemoteImportSourceName(String name) {
    String norm = normalizeParameterName(name);
    if (REMOTE_IMPORT_URL_FLAG_PARAMETERS.contains(norm) || norm.endsWith("isurl")) {
      return false;
    }
    return REMOTE_IMPORT_SOURCE_PARAMETERS.contains(norm)
        || norm.endsWith("location")
        || norm.endsWith("url")
        || norm.endsWith("uri");
  }

  private static boolean isRemoteImportTargetName(String name) {
    String norm = normalizeParameterName(name);
    return REMOTE_IMPORT_TARGET_PARAMETERS.contains(norm)
        || norm.indexOf("save") >= 0
        || norm.indexOf("target") >= 0
        || norm.indexOf("destination") >= 0
        || norm.indexOf("output") >= 0;
  }

  private static boolean hasRemoteImportUrlFlag(Map<String, List<String>> parameters) {
    for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
      String norm = normalizeParameterName(entry.getKey());
      if (!REMOTE_IMPORT_URL_FLAG_PARAMETERS.contains(norm) && !norm.endsWith("isurl")) {
        continue;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        if (isTruthy(lower(values.get(i)).trim())) {
          return true;
        }
      }
    }
    return false;
  }

  private static String remoteImportSourceScheme(String value) {
    if (isBlank(value)) {
      return "";
    }
    URI uri;
    try {
      uri = URI.create(percentDecode(value.trim()));
    } catch (IllegalArgumentException e) {
      return "";
    }
    String scheme = lower(uri.getScheme());
    return ("http".equals(scheme) || "https".equals(scheme) || "ftp".equals(scheme)) ? scheme : "";
  }

  private static boolean isRepositoryLocationName(String name) {
    String norm = normalizeParameterName(name);
    return "location".equals(norm)
        || "path".equals(norm)
        || "repositorylocation".equals(norm)
        || "repositorypath".equals(norm)
        || "repopath".equals(norm)
        || "repodir".equals(norm)
        || "basedir".equals(norm)
        || norm.endsWith("location")
        || norm.endsWith("path");
  }

  private static String repositoryWebrootScriptTargetType(HttpRequestView request) {
    String uriType = scriptFileType(request.uri());
    if (uriType != null) {
      return uriType;
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      String nameType = scriptFileType(entry.getKey());
      if (nameType != null) {
        return nameType;
      }
      List<String> values = entry.getValue();
      if (values == null) {
        continue;
      }
      for (int i = 0; i < values.size(); i++) {
        String valType = scriptFileType(values.get(i));
        if (valType != null) {
          return valType;
        }
      }
    }
    if (jsonConfigBody(request)) {
      List<JsonStringField> fields = jsonStringFields(request.body());
      for (int i = 0; i < fields.size(); i++) {
        String valType = scriptFileType(fields.get(i).value);
        if (valType != null) {
          return valType;
        }
      }
    }
    return null;
  }

  private static String scriptFileType(String value) {
    if (isBlank(value)) {
      return null;
    }
    List<String> variants = decodedVariants(value);
    for (int i = 0; i < variants.size(); i++) {
      Matcher matcher = SCRIPT_FILE_TOKEN.matcher(normalizePath(variants.get(i)));
      while (matcher.find()) {
        String target = normalizePath(matcher.group());
        if (isScriptTarget(target)) {
          int dot = target.lastIndexOf('.');
          return (dot < 0 || dot == target.length() - 1) ? "script" : target.substring(dot + 1);
        }
      }
    }
    return null;
  }

  public static boolean repositoryWebDeploymentPath(String value) {
    if (isBlank(value)) {
      return false;
    }
    String normalized = normalizePath(percentDecode(value));
    return normalized.indexOf("/webapps/") >= 0
        || normalized.endsWith("/webapps")
        || normalized.indexOf("/webroot/") >= 0
        || normalized.endsWith("/webroot")
        || normalized.indexOf("/wwwroot/") >= 0
        || normalized.endsWith("/wwwroot")
        || normalized.indexOf("/htdocs/") >= 0
        || normalized.endsWith("/htdocs")
        || normalized.indexOf("/public_html/") >= 0
        || normalized.endsWith("/public_html")
        || normalized.indexOf("/var/www/") >= 0
        || "/var/www".equals(normalized)
        || normalized.startsWith("/var/www/")
        || normalized.indexOf("/srv/www/") >= 0
        || "/srv/www".equals(normalized)
        || normalized.startsWith("/srv/www/")
        || normalized.indexOf("/usr/share/nginx/html") >= 0;
  }

  private static boolean isTruthy(String normalized) {
    return "true".equals(normalized)
        || "1".equals(normalized)
        || "yes".equals(normalized)
        || "y".equals(normalized)
        || "on".equals(normalized);
  }
}
