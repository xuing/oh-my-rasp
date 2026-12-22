package io.ohmyrasp.agent.detect;

import io.ohmyrasp.agent.rules.request.RequestExpressionRules;
import io.ohmyrasp.agent.rules.request.RequestConfigPayloadRules;
import static io.ohmyrasp.agent.detect.DetectorStrings.abbreviate;
import static io.ohmyrasp.agent.detect.JdbcDetector.h2JdbcInitConfig;
import static io.ohmyrasp.agent.detect.RequestDecoding.decodedVariants;

import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** XML entity and polymorphic binding request rules. */
final class RequestPayloadDetector {
  private RequestPayloadDetector() {}

  static Optional<Detection> binding(RequestContext request) {
    var xxePayload = RequestExpressionRules.xxePayload(request);
    if (xxePayload != null) return Optional.of(RequestValues.finding(xxePayload, request));
    var typedParameter = RequestConfigPayloadRules.typedParameterDeserialization(request);
    if (typedParameter != null) return Optional.of(RequestValues.finding(typedParameter, request));
    var xmlGadgetPayload = RequestConfigPayloadRules.xmlPolymorphicGadget(request);
    if (xmlGadgetPayload != null) return Optional.of(RequestValues.finding(xmlGadgetPayload, request));
    Optional<TypedPayloadDeserializationMatch> typedPayload =
        typedPayloadDeserialization(request);
    if (typedPayload.isPresent()) {
      TypedPayloadDeserializationMatch match = typedPayload.orElseThrow();
      RequestContext redactedRequest = RequestValues.reported("request_typed_payload_deserialization", request);
      return Optional.of(
          Detection.log(
              "request",
              "request_typed_payload_deserialization",
              92,
              "Request payload declares a dangerous Java binding type",
              redactedRequest,
              Map.of(
                  "source", match.source(),
                  "parameter", match.parameter(),
                  "class", match.className(),
                  "trigger", match.trigger(),
                  "valueLength", String.valueOf(match.valueLength()),
                  "uri", abbreviate(request.uri()),
                  "method", request.method())));
    }
    return Optional.empty();
  }

  private record TypedPayloadDeserializationMatch(
      String source, String parameter, String className, String trigger, int valueLength) {}

  private record TypedPayloadValue(String className, String trigger) {}

  private static Optional<TypedPayloadDeserializationMatch> typedPayloadDeserialization(
      RequestContext request) {
    if (request == null || !request.active()) {
      return Optional.empty();
    }
    for (Map.Entry<String, List<String>> entry : request.parameters().entrySet()) {
      for (String value : entry.getValue() == null ? List.<String>of() : entry.getValue()) {
        Optional<TypedPayloadValue> payload = typedPayloadValue(value);
        if (payload.isPresent()) {
          TypedPayloadValue match = payload.orElseThrow();
          return Optional.of(
              new TypedPayloadDeserializationMatch(
                  "parameter", entry.getKey(), match.className(), match.trigger(), value.length()));
        }
      }
    }
    Optional<TypedPayloadValue> bodyPayload = typedPayloadValue(request.body());
    if (bodyPayload.isEmpty()) return Optional.empty();
    var match = bodyPayload.get();
    return Optional.of(new TypedPayloadDeserializationMatch(
        "body", "body", match.className(), match.trigger(), request.body().length()));
  }

  private static Optional<TypedPayloadValue> typedPayloadValue(String value) {
    if (value == null || value.isBlank()) {
      return Optional.empty();
    }
    String inspected = value.length() > 8192 ? value.substring(0, 8192) : value;
    if (!mayCarryBindingSyntax(inspected)) {
      return Optional.empty();
    }
    for (String variant : decodedVariants(inspected)) {
      String[] payload = RequestConfigPayloadRules.typedPayload(variant);
      if (payload != null && (!payload[1].equals("jdbc-h2-init") || h2JdbcInitConfig(variant))) {
        return Optional.of(new TypedPayloadValue(payload[0], payload[1]));
      }
    }
    return Optional.empty();
  }

  /**
   * Whether some decoding of the value can hold binding syntax: each form RequestConfigPayloadRules.typedPayload
   * reads needs one of these characters, and percent-decoding, the only decoding applied, needs a '%' to produce one.
   */
  private static boolean mayCarryBindingSyntax(String value) {
    for (int i = 0; i < value.length(); i++) {
      switch (value.charAt(i)) {
        case '<', '=', '"', '\'', '!', '@', '%' -> {
          return true;
        }
        default -> { }
      }
    }
    return false;
  }
}
