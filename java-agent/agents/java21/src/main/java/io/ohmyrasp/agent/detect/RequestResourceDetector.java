package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import static io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules.isRemoteImportTargetName;
import static io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules.isRemoteImportSourceName;
import static io.ohmyrasp.agent.detect.DetectorStrings.normalizeParameterName;
import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Request-selected remote resources, output paths and script writes. */
final class RequestResourceDetector {

  private static final Set<String> REMOTE_CONTENT_STREAM_URL_PARAMETERS =
      Set.of(
          "stream.url",
          "streamurl",
          "streamsource",
          "streamsourceurl",
          "contentstreamurl",
          "content.stream.url",
          "resource.stream.url");

  private static final Set<String> PLOT_COMMAND_PARAMETERS =
      Set.of("yrange", "y2range", "xrange", "x2range", "key");

  private RequestResourceDetector() {}

  static Optional<Detection> resource(RequestContext request) {
    var remoteContentStream = RequestConfigPayloadRules.remoteContentStream(request);
    if (remoteContentStream != null) return Optional.of(RequestValues.finding(remoteContentStream, redactRemoteContentStreamRequest(request)));
    var remoteImportScriptWrite = RequestConfigPayloadRules.remoteImportScriptWrite(request);
    if (remoteImportScriptWrite != null) return Optional.of(RequestValues.finding(remoteImportScriptWrite, redactRemoteImportScriptWriteRequest(request)));
    var repositoryWebrootWrite = RequestConfigPayloadRules.repositoryWebrootWrite(request);
    if (repositoryWebrootWrite != null) return Optional.of(RequestValues.finding(repositoryWebrootWrite, redactRepositoryWebrootWriteRequest(request)));
    var plotCommandInjection = RequestExpressionRules.plotCommandInjection(request);
    if (plotCommandInjection != null) return Optional.of(RequestValues.finding(plotCommandInjection, redactPlotCommandInjectionRequest(request)));
    return Optional.empty();
  }

  private static RequestContext redactRemoteContentStreamRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (isRemoteContentStreamUrlName(name)) {
        parameters.put(name, List.of("[redacted]"));
      } else {
        parameters.put(name, values == null ? List.of() : values);
      }
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactRemoteContentStreamQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactRemoteContentStreamQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = parts[i].substring(0, separator);
      if (isRemoteContentStreamUrlName(percentDecode(name))) {
        parts[i] = name + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static boolean isRemoteContentStreamUrlName(String name) {
    return REMOTE_CONTENT_STREAM_URL_PARAMETERS.contains(normalizeParameterName(name));
  }

  private static boolean isRepositoryLocationName(String name) {
    String normalized = normalizeParameterName(name);
    return normalized.equals("location")
        || normalized.equals("path")
        || normalized.equals("repositorylocation")
        || normalized.equals("repositorypath")
        || normalized.equals("repopath")
        || normalized.equals("repodir")
        || normalized.equals("basedir")
        || normalized.endsWith("location")
        || normalized.endsWith("path");
  }

  private static boolean isRemoteImportSensitiveName(String name) {
    return isRemoteImportSourceName(name) || isRemoteImportTargetName(name);
  }

  private static RequestContext redactRemoteImportScriptWriteRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (isRemoteImportSensitiveName(name)) {
        parameters.put(name, List.of("[redacted]"));
      } else {
        parameters.put(name, values == null ? List.of() : values);
      }
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactRemoteImportScriptWriteQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactRemoteImportScriptWriteQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = parts[i].substring(0, separator);
      if (isRemoteImportSensitiveName(percentDecode(name))) {
        parts[i] = name + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static RequestContext redactRepositoryWebrootWriteRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      if (isRepositoryLocationName(name)) {
        parameters.put(name, List.of("[redacted]"));
      } else {
        parameters.put(name, values == null ? List.of() : values);
      }
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactRepositoryWebrootWriteQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactRepositoryWebrootWriteQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = parts[i].substring(0, separator);
      if (isRepositoryLocationName(percentDecode(name))) {
        parts[i] = name + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }

  private static boolean isPlotCommandParameterName(String name) {
    return PLOT_COMMAND_PARAMETERS.contains(normalizeParameterName(name));
  }

  private static boolean dangerousPlotCommandValue(String value) {
    if (value == null || value.isBlank() || value.length() > 4096) {
      return false;
    }
    return HostFileMutationDetector.containsGeneratedOperation(percentDecode(value));
  }

  private static RequestContext redactPlotCommandInjectionRequest(RequestContext request) {
    if (request == null) {
      return RequestContext.empty();
    }
    var parameters = new LinkedHashMap<String, List<String>>();
    for (var field : request.parameters().entrySet()) {
      var name = field.getKey();
      var values = field.getValue();
      var redactedValues = new ArrayList<String>();
      for (String value : values == null ? List.<String>of() : values) {
        redactedValues.add(
            isPlotCommandParameterName(name) && dangerousPlotCommandValue(value)
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactPlotCommandInjectionQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactPlotCommandInjectionQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      if (separator <= 0) {
        continue;
      }
      String name = percentDecode(parts[i].substring(0, separator));
      String value = percentDecode(parts[i].substring(separator + 1));
      if (isPlotCommandParameterName(name) && dangerousPlotCommandValue(value)) {
        parts[i] = parts[i].substring(0, separator) + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }
}
