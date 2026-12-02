package io.ohmyrasp.agent.detect;

import static io.ohmyrasp.agent.detect.DetectorStrings.percentDecode;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.rules.request.RequestCredentialRules;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;

/** Recognize and redact serialized client state in an HTTP request. */
final class SerializedRequestState {
  private SerializedRequestState() {}

  static Optional<Detection> serializedClientStateFinding(RequestContext request) {
    var match = RequestCredentialRules.serializedClientState(request);
    return match == null ? Optional.empty() : Optional.of(RequestValues.finding(match, redactSerializedClientStateRequest(request)));
  }

  private static RequestContext redactSerializedClientStateRequest(RequestContext request) {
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
            RequestCredentialRules.isClientStateParameterName(name)
                    && RequestCredentialRules.serializedClientStatePayload(value) != null
                ? "[redacted]"
                : value);
      }
      parameters.put(name, List.copyOf(redactedValues));
    }
    return new RequestContext(
        request.method(),
        request.uri(),
        redactSerializedClientStateQuery(request.query()),
        parameters,
        request.headers());
  }

  private static String redactSerializedClientStateQuery(String query) {
    if (query == null || query.isBlank()) {
      return query == null ? "" : query;
    }
    String[] parts = query.split("&", -1);
    for (int i = 0; i < parts.length; i++) {
      int separator = parts[i].indexOf('=');
      String name = separator < 0 ? parts[i] : parts[i].substring(0, separator);
      if (RequestCredentialRules.isClientStateParameterName(percentDecode(name))) {
        parts[i] = name + "=[redacted]";
      }
    }
    return String.join("&", parts);
  }
}
