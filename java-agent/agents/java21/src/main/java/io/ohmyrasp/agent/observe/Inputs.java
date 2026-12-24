package io.ohmyrasp.agent.observe;

import io.ohmyrasp.agent.core.Request;
import io.ohmyrasp.agent.http.InputCorrelation;
import io.ohmyrasp.agent.model.RequestContext;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Everything a client can write in a request, each text in every form the program may have decoded it to. */
final class Inputs {
  private Inputs() {}

  static List<Request.Input> of(RequestContext request) {
    var inputs = new ArrayList<Request.Input>();
    add(inputs, "path", request.uri());
    add(inputs, "query", request.query());
    for (Map.Entry<String, List<String>> parameter : request.inputParameters().entrySet()) {
      add(inputs, "name", parameter.getKey());
      for (String value : parameter.getValue()) add(inputs, "parameter " + parameter.getKey(), value);
    }
    for (Map.Entry<String, String> header : request.headers().entrySet()) add(inputs, "header " + header.getKey(), header.getValue());
    add(inputs, "body", request.body());
    return inputs;
  }

  private static void add(List<Request.Input> inputs, String place, String text) {
    if (text == null || text.length() < 2) return;
    for (String form : InputCorrelation.representations(text)) inputs.add(new Request.Input(place, form));
  }
}
