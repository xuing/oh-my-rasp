package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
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
import java.util.regex.Pattern;

/** Template loader, parameter and source-path request rules. */
final class RequestTemplateDetector {
  private static final Pattern TEMPLATE_SOURCE_CONTROL_PATH =
      Pattern.compile(
          "(?i)(?:^|/)(?:admin|administrator|adminapi|ajax|cfc|control|filemanager|include|includes|macro|preview|render|resource|resources|template|templates|tinymce|view|views)(?:[!;/]|/|$)");

  private RequestTemplateDetector() {}

  static Optional<Detection> loader(RequestContext request) {
    var templateLoaderEnable = RequestConfigPayloadRules.templateLoaderEnable(request);
    if (templateLoaderEnable != null) return Optional.of(RequestValues.finding(templateLoaderEnable, request));
    return Optional.empty();
  }

  static Optional<Detection> content(RequestContext request) {
    var templateParameter = RequestConfigPayloadRules.templateParameter(request);
    if (templateParameter != null) return Optional.of(RequestValues.finding(templateParameter, request));
    Optional<TemplateSourceMatch> templateSource = templateSource(request);
    if (templateSource.isPresent()) {
      TemplateSourceMatch match = templateSource.orElseThrow();
      RequestContext redactedRequest = RequestValues.reported("request_template_source", request);
      return Optional.of(
          Detection.log(
              "request",
              "request_template_source",
              88,
              "Request selects an unsafe template source path or URL",
              redactedRequest,
              Map.of(
                  "source", match.source(),
                  "parameter", match.parameter(),
                  "targetType", match.targetType(),
                  "valueLength", String.valueOf(match.valueLength()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())));
    }
    return Optional.empty();
  }

  private record TemplateSourceMatch(
      String source, String parameter, String targetType, int valueLength) {}

  private static Optional<TemplateSourceMatch> templateSource(RequestContext request) {
    if (request == null || !request.active()) {
      return Optional.empty();
    }
    if (!TEMPLATE_SOURCE_CONTROL_PATH.matcher(request.uri() == null ? "" : request.uri()).find()) {
      return Optional.empty();
    }
    Optional<TemplateSourceMatch> parameterMatch = templateSourceParameters(request);
    if (parameterMatch.isPresent()) {
      return parameterMatch;
    }
    return templateSourceBody(request);
  }

  private static Optional<TemplateSourceMatch> templateSourceParameters(RequestContext request) {
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        Optional<TemplateSourceMatch> match = templateSourceParameterValue(entry.getKey(), value);
        if (match.isPresent()) {
          return match;
        }
      }
    }
    return Optional.empty();
  }

  private static Optional<TemplateSourceMatch> templateSourceParameterValue(
      String parameter, String value) {
    if (isTemplateSourceName(parameter)) {
      String targetType = templateSourceTargetType(value);
      if (!targetType.isBlank()) {
        return Optional.of(
            new TemplateSourceMatch(
                "parameter", parameter, targetType, value == null ? 0 : value.length()));
      }
    }
    if (value == null || value.isBlank()) {
      return Optional.empty();
    }
    for (JsonStringField field : jsonStringFields(value)) {
      if (!isTemplateSourceName(field.name())) {
        continue;
      }
      String targetType = templateSourceTargetType(field.value());
      if (!targetType.isBlank()) {
        return Optional.of(
            new TemplateSourceMatch(
                "parameter",
                parameter + "." + field.name(),
                targetType,
                field.value().length()));
      }
    }
    return Optional.empty();
  }

  private static Optional<TemplateSourceMatch> templateSourceBody(RequestContext request) {
    if (!jsonConfigBody(request)) {
      return Optional.empty();
    }
    for (JsonStringField field : jsonStringFields(request.body())) {
      if (!isTemplateSourceName(field.name())) {
        continue;
      }
      String targetType = templateSourceTargetType(field.value());
      if (!targetType.isBlank()) {
        return Optional.of(
            new TemplateSourceMatch(
                "body", "body." + field.name(), targetType, field.value().length()));
      }
    }
    return Optional.empty();
  }

  private static boolean isTemplateSourceName(String name) {
    return RequestConfigPayloadRules.isTemplateSourceName(normalizeParameterName(name));
  }

  private static String templateSourceTargetType(String value) {
    return value == null ? "" : RequestConfigPayloadRules.templateSourceTarget(percentDecode(value.trim()));
  }
}
