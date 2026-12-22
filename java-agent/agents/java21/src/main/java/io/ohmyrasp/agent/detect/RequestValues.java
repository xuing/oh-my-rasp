package io.ohmyrasp.agent.detect;

import static io.ohmyrasp.agent.detect.RequestJson.jsonConfigBody;
import static io.ohmyrasp.agent.detect.RequestJson.jsonStringFields;
import io.ohmyrasp.agent.detect.RequestJson.JsonStringField;
import io.ohmyrasp.agent.model.RequestContext;
import io.ohmyrasp.agent.model.Detection;
import io.ohmyrasp.agent.rules.request.HttpRequestInput;
import io.ohmyrasp.agent.rules.request.RequestRuleMatch;
import io.ohmyrasp.agent.rules.request.SharedRequestEvaluator;
import java.util.Map;

/** Read request values used for correlation with runtime operands. */
final class RequestValues {
  /** The finding {@code match} makes on {@code request}, which it reports on as {@link #reported} has it. */
  static Detection finding(RequestRuleMatch match, RequestContext request) {
    RequestContext display = reported(match.family, request);
    Map<String, String> details = new java.util.LinkedHashMap<>(match.evidence);
    details.put("uri", DetectorStrings.abbreviate(display.uri()));
    details.put("method", display.method());
    return Detection.log("request", match.family, match.confidence, match.message, display, details);
  }

  private RequestValues() {}

  /** {@code request} without what its rule {@code family} withholds: see {@link SharedRequestEvaluator#reported}. */
  static RequestContext reported(String family, RequestContext request) {
    HttpRequestInput shown = SharedRequestEvaluator.reported(family, request);
    return request.rewritten(shown.query(), shown.parameters(), shown.headers()).withUri(shown.uri());
  }

  static boolean bodyHasSinkValue(RequestContext request, String value) {
    String body = request.body();
    if (body.isEmpty()) {
      return false;
    }
    if (value.equals(body.trim())) {
      return true;
    }
    if ((!body.contains(value) && body.indexOf('\\') < 0) || !jsonConfigBody(request)) {
      return false;
    }
    for (JsonStringField field : jsonStringFields(body)) {
      if (value.equals(field.value())) {
        return true;
      }
    }
    return false;
  }
}
