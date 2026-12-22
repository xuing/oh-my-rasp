package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import static io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules.DEBUG_PROCESS_LAUNCH_PARAMETERS;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.DetectorStrings.lower;
import static io.ohmyrasp.agent.detect.DetectorStrings.normalizeParameterName;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;
import static io.ohmyrasp.agent.detect.RequestJson.jsonConfigBody;
import static io.ohmyrasp.agent.detect.RequestJson.jsonStringFields;

import io.ohmyrasp.agent.detect.RequestJson.JsonStringField;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Scheduler, dynamic configuration, selector and JNDI request rules. */
final class RequestConfigurationDetector {
  private RequestConfigurationDetector() {}

  static Optional<Detection> configuration(RequestContext request) {
    var schedulerJob = RequestConfigPayloadRules.schedulerShellJob(request);
    if (schedulerJob != null) return Optional.of(RequestValues.finding(schedulerJob, request));
    Optional<DebugProcessLaunchMatch> debugProcess = debugProcessLaunch(request);
    if (debugProcess.isPresent()) {
      DebugProcessLaunchMatch match = debugProcess.orElseThrow();
      RequestContext redactedRequest = RequestValues.reported("request_debug_process_launch", request);
      return Optional.of(
          Detection.log(
              "request",
              "request_debug_process_launch",
              88,
              "Request invokes a debug process launch endpoint with an executable parameter",
              redactedRequest,
              Map.of(
                  "parameter", match.parameter(),
                  "commandLength", String.valueOf(match.commandLength()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())));
    }
    var dynamicConfig = RequestConfigPayloadRules.dynamicScriptConfig(request);
    if (dynamicConfig != null) return Optional.of(RequestValues.finding(dynamicConfig, request));
    return Optional.empty();
  }

  static Optional<Detection> messageSelector(RequestContext request) {
    var messageSelectorExpression = RequestExpressionRules.messageSelectorExpression(request);
    if (messageSelectorExpression != null) return Optional.of(RequestValues.finding(messageSelectorExpression, request));
    return Optional.empty();
  }

  static Optional<Detection> naming(RequestContext request) {
    var jndiLookup = RequestExpressionRules.jndiLookup(request);
    if (jndiLookup != null) return Optional.of(RequestValues.finding(jndiLookup, request));
    return Optional.empty();
  }

  private record DebugProcessLaunchMatch(String parameter, int commandLength) {}

  private static Optional<DebugProcessLaunchMatch> debugProcessLaunch(RequestContext request) {
    if (request == null || !request.active() || !debugProcessLaunchContext(request)) {
      return Optional.empty();
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      if (!DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(entry.getKey()))) {
        continue;
      }
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        if (value != null && !value.isBlank()) {
          return Optional.of(new DebugProcessLaunchMatch(entry.getKey(), value.length()));
        }
      }
    }
    if (jsonConfigBody(request)) {
      for (JsonStringField field : jsonStringFields(request.body())) {
        if (DEBUG_PROCESS_LAUNCH_PARAMETERS.contains(normalizeParameterName(field.name()))
            && field.value() != null
            && !field.value().isBlank()) {
          return Optional.of(
              new DebugProcessLaunchMatch("body." + field.name(), field.value().length()));
        }
      }
    }
    return Optional.empty();
  }

  private static boolean debugProcessLaunchContext(RequestContext request) {
    String method = lower(request.method()).replaceAll("[^a-z]", "");
    if (!Set.of("post", "put", "patch").contains(method)) {
      return false;
    }
    String uri = lower(percentDecode(request.uri() == null ? "" : request.uri())).replace('\\', '/');
    return (uri.contains("/debug/") || uri.endsWith("/debug"))
        && (uri.contains("/process") || uri.contains("/processes"));
  }
}
